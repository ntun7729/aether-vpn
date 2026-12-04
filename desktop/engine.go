package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/phantom"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/session"
)

type EngineStateSnapshot struct {
	Version        string        `json:"version"`
	OS             string        `json:"os"`
	IsAdmin        bool          `json:"is_admin"`
	TUNSupported   bool          `json:"tun_supported"`
	Status         string        `json:"status"` // disconnected | connecting | connected
	Error          string        `json:"error,omitempty"`
	ActiveMode     string        `json:"active_mode"` // proxy | tun
	ProxyAddr      string        `json:"proxy_addr"`
	SysProxyActive bool          `json:"sys_proxy_active"`
	TUNActive      bool          `json:"tun_active"`
	UptimeSec      int64         `json:"uptime_sec"`
	DownMbps       float64       `json:"down_mbps"`
	UpMbps         float64       `json:"up_mbps"`
	FakeIPActive   bool          `json:"fake_ip_active"`
	FakeIPEntries  int           `json:"fake_ip_entries"`
	Stats          session.Stats `json:"stats"`
	Config         DesktopConfig `json:"config"`
	ECHDomains     []string      `json:"ech_domains"`
}

type DesktopEngine struct {
	mu           sync.Mutex
	cfg          DesktopConfig
	status       string // disconnected | connecting | connected
	lastErr      string
	activeMode   string
	mgr          *session.ClientManager
	proxy        *LocalProxy
	tun          *TunBridge
	sysProxyOn   bool
	connectGen   uint64
	connectCanc  context.CancelFunc
	connectedAt  time.Time
	activeIface  string
	preResolved  map[string]string // hostname -> IPv4 pre-resolved before TUN opens (prevents FakeIP loop)
	onStateHooks []func(connected, connecting bool, mode, tip string)

	syncMu   sync.Mutex
	syncJSON string
	syncSeq  atomic.Int64

	speedMu  sync.Mutex
	lastRx   uint64
	lastTx   uint64
	lastTick time.Time
	downMbps float64
	upMbps   float64

	logMu sync.Mutex
	logs  []string
}

func NewDesktopEngine(cfg DesktopConfig) *DesktopEngine {
	normalizeConfig(&cfg)
	e := &DesktopEngine{
		cfg:        cfg,
		status:     "disconnected",
		activeMode: cfg.RoutingMode,
		lastTick:   time.Now(),
	}
	e.logf("AetherVPN Desktop v%s ready (%s, admin=%v)", desktopVersion, runtime.GOOS, IsAdmin())
	go e.speedSampleLoop()
	return e
}

func (e *DesktopEngine) OnStateChange(fn func(connected, connecting bool, mode, tip string)) {
	e.mu.Lock()
	e.onStateHooks = append(e.onStateHooks, fn)
	e.mu.Unlock()
}

func (e *DesktopEngine) emitState() {
	e.mu.Lock()
	st := e.status
	mode := e.activeMode
	mgr := e.mgr
	hooks := append([]func(bool, bool, string, string){}, e.onStateHooks...)
	e.mu.Unlock()

	connected := st == "connected"
	connecting := st == "connecting"
	tip := "AetherVPN v" + desktopVersion + " — Disconnected"
	if connecting {
		tip = "AetherVPN — Connecting..."
	} else if connected && mgr != nil {
		s := mgr.Stats()
		modeTag := "Proxy"
		if mode == "tun" {
			modeTag = "TUN"
		}
		tr := strings.ToUpper(s.ActiveTransport)
		if tr == "" {
			tr = "AUTO"
		}
		tip = fmt.Sprintf("AetherVPN — Connected (%s · %s · %dms)", tr, modeTag, s.RTTMs)
	}
	for _, fn := range hooks {
		fn(connected, connecting, mode, tip)
	}
}

func (e *DesktopEngine) logf(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	e.logMu.Lock()
	e.logs = append(e.logs, line)
	if len(e.logs) > 200 {
		e.logs = e.logs[len(e.logs)-200:]
	}
	e.logMu.Unlock()
}

func (e *DesktopEngine) Logs() []string {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	out := make([]string, len(e.logs))
	copy(out, e.logs)
	return out
}

func (e *DesktopEngine) speedSampleLoop() {
	tk := time.NewTicker(1 * time.Second)
	defer tk.Stop()
	ticks := 0
	for range tk.C {
		e.mu.Lock()
		mgr := e.mgr
		st := e.status
		e.mu.Unlock()
		now := time.Now()
		if st != "connected" || mgr == nil {
			e.speedMu.Lock()
			e.downMbps = 0
			e.upMbps = 0
			e.lastRx = 0
			e.lastTx = 0
			e.lastTick = now
			e.speedMu.Unlock()
			ticks = 0
			continue
		}
		stats := mgr.Stats()
		e.speedMu.Lock()
		dt := now.Sub(e.lastTick).Seconds()
		if dt >= 0.2 && e.lastTick.Unix() > 0 && (e.lastRx > 0 || e.lastTx > 0) {
			if stats.RxBytes >= e.lastRx {
				e.downMbps = float64(stats.RxBytes-e.lastRx) * 8.0 / dt / 1e6
			}
			if stats.TxBytes >= e.lastTx {
				e.upMbps = float64(stats.TxBytes-e.lastTx) * 8.0 / dt / 1e6
			}
		}
		e.lastRx = stats.RxBytes
		e.lastTx = stats.TxBytes
		e.lastTick = now
		e.speedMu.Unlock()

		// Periodically refresh Windows tray tooltip with live RTT & active transport.
		ticks++
		if ticks%5 == 0 {
			e.emitState()
		}
	}
}

func (e *DesktopEngine) Config() DesktopConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.cfg
	c.Endpoints = append([]carrier.Endpoint{}, e.cfg.Endpoints...)
	return c
}

func configRequiresReconnect(a, b DesktopConfig) bool {
	if a.RoutingMode != b.RoutingMode ||
		a.ProxyPort != b.ProxyPort ||
		a.PSK != b.PSK ||
		a.ActiveNodeIdx != b.ActiveNodeIdx ||
		a.Transport != b.Transport ||
		a.MediaProfile != b.MediaProfile ||
		a.Carriers != b.Carriers ||
		a.Cipher != b.Cipher ||
		a.ECHEnabled != b.ECHEnabled ||
		a.ECHDomain != b.ECHDomain ||
		a.PQEnabled != b.PQEnabled ||
		a.Fingerprint != b.Fingerprint ||
		a.FragmentMode != b.FragmentMode ||
		a.FragDelayMs != b.FragDelayMs ||
		a.UAProfile != b.UAProfile ||
		a.CustomReferer != b.CustomReferer ||
		a.ALPNMode != b.ALPNMode ||
		a.CustomPath != b.CustomPath ||
		a.RotatePaths != b.RotatePaths ||
		a.DialTimeoutSec != b.DialTimeoutSec ||
		a.BindInterface != b.BindInterface ||
		len(a.Endpoints) != len(b.Endpoints) {
		return true
	}
	for i := range a.Endpoints {
		if a.Endpoints[i] != b.Endpoints[i] {
			return true
		}
	}
	return false
}

func (e *DesktopEngine) SaveConfig(cfg DesktopConfig) error {
	return e.saveConfigInternal(cfg, true)
}

func (e *DesktopEngine) saveConfigInternal(cfg DesktopConfig, allowReconnect bool) error {
	normalizeConfig(&cfg)
	if err := saveDesktopConfig(cfg); err != nil {
		return err
	}
	if err := SetStartWithWindows(cfg.StartWithWindows); err != nil {
		e.logf("Start-with-Windows registry warning: %v", err)
	}
	e.mu.Lock()
	prevCfg := e.cfg
	e.cfg = cfg
	mgr := e.mgr
	tb := e.tun
	lp := e.proxy
	wasConnected := e.status == "connected"
	activeMode := e.activeMode
	sysProxyOn := e.sysProxyOn
	if e.status == "disconnected" {
		e.activeMode = cfg.RoutingMode
	}
	e.mu.Unlock()

	if mgr != nil {
		mgr.SetPaddingMode(cfg.PaddingMode)
		mgr.SetWindowProfile(cfg.WindowProfile)
		mgr.SetStripedMode(cfg.StripedMode)
		mgr.SetChaffMode(cfg.ChaffMode)
		mgr.SetConnRotateSec(cfg.ConnRotateSec)
		mgr.SetPingIntervalSec(cfg.PingIntervalSec)
		mgr.SetRekeyIntervalMin(cfg.RekeyIntervalMin)
		mgr.SetAutoReturnPrimary(cfg.AutoReturnPrimary)
		mgr.SetIdlePower(cfg.IdlePower)
	}
	if tb != nil {
		tb.SetLiveOptions(cfg.FakeIP, cfg.FilterAAAA, cfg.BlockDoT, cfg.QUICMode)
	}

	needsReconnect := allowReconnect && wasConnected && configRequiresReconnect(prevCfg, cfg)
	if !needsReconnect && wasConnected && activeMode == "proxy" && lp != nil && cfg.AutoSystemProxy != sysProxyOn {
		if cfg.AutoSystemProxy {
			if err := EnableSystemProxy(lp.Addr()); err != nil {
				e.logf("System proxy warning: %v", err)
			} else {
				e.mu.Lock()
				e.sysProxyOn = true
				e.mu.Unlock()
				e.logf("Windows System Proxy enabled -> %s", lp.Addr())
			}
		} else {
			_ = DisableSystemProxy()
			e.mu.Lock()
			e.sysProxyOn = false
			e.mu.Unlock()
			e.logf("Windows System Proxy disabled")
		}
	}

	e.emitState()

	if needsReconnect {
		e.logf("Tunnel configuration changed — reconnecting seamlessly...")
		go func() {
			e.Disconnect()
			_ = e.Connect()
		}()
	}
	return nil
}

func (e *DesktopEngine) TriggerRoaming() {
	e.mu.Lock()
	mgr := e.mgr
	st := e.status
	e.mu.Unlock()
	if st == "connected" && mgr != nil {
		e.logf("System wake/network change detected — refreshing tunnel carriers")
		mgr.TriggerRoaming()
	}
}

func (e *DesktopEngine) Snapshot() EngineStateSnapshot {
	e.mu.Lock()
	cfg := e.cfg
	cfg.Endpoints = append([]carrier.Endpoint{}, e.cfg.Endpoints...)
	st := e.status
	errStr := e.lastErr
	mode := e.activeMode
	mgr := e.mgr
	proxy := e.proxy
	tun := e.tun
	sysOn := e.sysProxyOn
	connAt := e.connectedAt
	e.mu.Unlock()

	e.speedMu.Lock()
	down := e.downMbps
	up := e.upMbps
	e.speedMu.Unlock()

	snap := EngineStateSnapshot{
		Version:        desktopVersion,
		OS:             runtime.GOOS,
		IsAdmin:        IsAdmin(),
		TUNSupported:   isTUNSupported(),
		Status:         st,
		Error:          errStr,
		ActiveMode:     mode,
		SysProxyActive: sysOn,
		TUNActive:      tun != nil,
		DownMbps:       down,
		UpMbps:         up,
		Config:         cfg,
		ECHDomains:     carrier.DefaultECHDomains,
	}
	if proxy != nil {
		snap.ProxyAddr = proxy.Addr()
	} else {
		snap.ProxyAddr = fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	}
	if st == "connected" && !connAt.IsZero() {
		snap.UptimeSec = int64(time.Since(connAt).Seconds())
	}
	if mgr != nil {
		snap.Stats = mgr.Stats()
	}
	if tun != nil {
		snap.FakeIPActive, snap.FakeIPEntries = tun.FakeIPStats()
	}
	return snap
}

func (e *DesktopEngine) Connections() []session.ConnRecord {
	e.mu.Lock()
	mgr := e.mgr
	e.mu.Unlock()
	if mgr == nil {
		return []session.ConnRecord{}
	}
	conns := mgr.RecentConns()
	if conns == nil {
		return []session.ConnRecord{}
	}
	return conns
}

// preResolveEndpointsForTUN resolves VPN server hostnames to real IPv4 addresses BEFORE Wintun opens
// so carrier rotation/reconnect never loops through FakeIP DNS, while preserving TLS SNI & HTTP Host.
func preResolveEndpointsForTUN(endpoints []carrier.Endpoint) ([]carrier.Endpoint, []string, map[string]string) {
	out := make([]carrier.Endpoint, len(endpoints))
	copy(out, endpoints)
	seenIP := make(map[string]struct{})
	var bypassIPs []string
	resolvedMap := make(map[string]string)

	addIP := func(ip string) {
		if ip == "" {
			return
		}
		if _, ok := seenIP[ip]; !ok {
			seenIP[ip] = struct{}{}
			bypassIPs = append(bypassIPs, ip)
		}
	}

	for i := range out {
		ep := &out[i]
		if ep.ResolveIP != "" {
			addIP(ep.ResolveIP)
		}
		raw := strings.Replace(ep.URL, "wss://", "https://", 1)
		raw = strings.Replace(raw, "ws://", "http://", 1)
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := u.Hostname()
		if net.ParseIP(host) != nil {
			addIP(host)
			continue
		}
		if ips, err := net.LookupIP(host); err == nil {
			var firstV4 string
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					s := ip4.String()
					addIP(s)
					if firstV4 == "" {
						firstV4 = s
					}
				}
			}
			if firstV4 != "" {
				resolvedMap[strings.ToLower(host)] = firstV4
				if ep.ResolveIP == "" {
					ep.ResolveIP = firstV4
					if ep.SNIHost == "" {
						ep.SNIHost = host
					}
					if ep.HostHeader == "" {
						ep.HostHeader = u.Host
					}
				}
			}
		}
	}
	return out, bypassIPs, resolvedMap
}

func (e *DesktopEngine) applyServerSyncPayload(raw []byte, force bool) (DesktopConfig, bool) {
	var patch map[string]any
	if err := json.Unmarshal(raw, &patch); err != nil {
		return e.Config(), false
	}
	cfg := e.Config()
	if !force && !cfg.AutoSync {
		return cfg, false
	}
	if v, ok := patch["updated_at"].(float64); ok && int64(v) > 0 {
		if !force && int64(v) == cfg.ConfigUpdatedAt {
			return cfg, false
		}
		cfg.ConfigUpdatedAt = int64(v)
	}
	changed := false
	if v, ok := patch["protocol_profile"].(string); ok && v != "" {
		cfg.ProtocolProfile = v
		changed = true
	}
	if v, ok := patch["dns_preset"].(string); ok && v != "" {
		cfg.DNSPreset = v
		changed = true
	}
	if v, ok := patch["custom_dns"].(string); ok {
		cfg.CustomDNS = strings.TrimSpace(v)
		changed = true
	} else if cfg.DNSPreset != "custom" && cfg.CustomDNS != "" {
		cfg.CustomDNS = ""
		changed = true
	}
	if v, ok := patch["block_dot"].(bool); ok {
		cfg.BlockDoT = v
		changed = true
	}
	if v, ok := patch["adblock_sni"].(bool); ok {
		cfg.AdblockSNI = v
		changed = true
	}
	if v, ok := patch["filter_aaaa"].(bool); ok {
		cfg.FilterAAAA = v
		changed = true
	}
	if v, ok := patch["cipher"].(string); ok && v != "" {
		cfg.Cipher = v
		changed = true
	}
	if v, ok := patch["transport"].(string); ok && v != "" {
		if strings.EqualFold(v, "sse") {
			v = "range"
		}
		cfg.Transport = v
		changed = true
	}
	if v, ok := patch["media_profile"].(string); ok && v != "" {
		cfg.MediaProfile = v
		changed = true
	}
	if v, ok := patch["ech_enabled"].(bool); ok {
		cfg.ECHEnabled = v
		changed = true
	}
	if v, ok := patch["ech_domain"].(string); ok && strings.TrimSpace(v) != "" {
		cfg.ECHDomain = strings.TrimSpace(v)
		changed = true
	}
	if v, ok := patch["pq_enabled"].(bool); ok {
		cfg.PQEnabled = v
		changed = true
	}
	if v, ok := patch["fake_ip"].(bool); ok {
		cfg.FakeIP = v
		changed = true
	}
	if v, ok := patch["fingerprint"].(string); ok && v != "" {
		cfg.Fingerprint = v
		changed = true
	}
	if v, ok := patch["padding_mode"].(string); ok && v != "" {
		cfg.PaddingMode = v
		changed = true
	}
	if v, ok := patch["fragment_mode"].(string); ok && v != "" {
		cfg.FragmentMode = v
		changed = true
	}
	if v, ok := patch["frag_delay_ms"].(float64); ok && v >= 0 {
		cfg.FragDelayMs = int(v)
		changed = true
	}
	if v, ok := patch["ua_profile"].(string); ok && v != "" {
		cfg.UAProfile = v
		changed = true
	}
	if v, ok := patch["custom_referer"].(string); ok {
		cfg.CustomReferer = strings.TrimSpace(v)
		changed = true
	}
	if v, ok := patch["alpn_mode"].(string); ok && v != "" {
		cfg.ALPNMode = v
		changed = true
	}
	if v, ok := patch["quic_mode"].(string); ok && v != "" {
		cfg.QUICMode = v
		changed = true
	}
	if v, ok := patch["window_profile"].(string); ok && v != "" {
		cfg.WindowProfile = v
		changed = true
	}
	if v, ok := patch["striped_mode"].(string); ok && v != "" {
		cfg.StripedMode = v
		changed = true
	}
	if v, ok := patch["custom_path"].(string); ok && strings.TrimSpace(v) != "" {
		cfg.CustomPath = strings.TrimSpace(v)
		changed = true
	}
	if v, ok := patch["rotate_paths"].(bool); ok {
		cfg.RotatePaths = v
		changed = true
	}
	if v, ok := patch["chaff_mode"].(string); ok && v != "" {
		cfg.ChaffMode = v
		changed = true
	}
	if v, ok := patch["conn_rotate_sec"].(float64); ok && v >= 0 {
		cfg.ConnRotateSec = int(v)
		changed = true
	}
	if v, ok := patch["ping_interval_sec"].(float64); ok && v > 0 {
		cfg.PingIntervalSec = int(v)
		changed = true
	}
	if v, ok := patch["rekey_interval_min"].(float64); ok {
		cfg.RekeyIntervalMin = int(v)
		changed = true
	}
	if v, ok := patch["dial_timeout_sec"].(float64); ok && v > 0 {
		cfg.DialTimeoutSec = int(v)
		changed = true
	}
	if v, ok := patch["session_ttl_sec"].(float64); ok && v >= 30 {
		cfg.SessionTTLSec = int(v)
		changed = true
	}
	if v, ok := patch["decoy_url"].(string); ok {
		cfg.DecoyURL = strings.TrimSpace(v)
		changed = true
	}
	if v, ok := patch["idle_power"].(bool); ok {
		cfg.IdlePower = v
		changed = true
	}
	if v, ok := patch["auto_return_primary"].(bool); ok {
		cfg.AutoReturnPrimary = v
		changed = true
	}
	if v, ok := patch["carriers"].(float64); ok && int(v) >= 1 && int(v) <= 8 {
		cfg.Carriers = int(v)
		changed = true
	}
	if changed {
		e.logf("Applied server config sync (dns=%s cipher=%s transport=%s)", cfg.DNSPreset, cfg.Cipher, cfg.Transport)
		_ = e.SaveConfig(cfg)
	}
	return e.Config(), changed
}

func (e *DesktopEngine) handleServerConfigSync(raw []byte) {
	e.syncMu.Lock()
	e.syncJSON = string(raw)
	e.syncMu.Unlock()
	e.syncSeq.Add(1)
	e.applyServerSyncPayload(raw, false)
}

func (e *DesktopEngine) httpSyncRequest(method string, body []byte) ([]byte, error) {
	cfg := e.Config()
	psk := strings.TrimSpace(cfg.PSK)
	if psk == "" {
		return nil, errors.New("AETHER_PSK is empty")
	}
	eps := buildOrderedEndpoints(cfg, "")
	if len(eps) == 0 {
		return nil, errors.New("no server endpoints configured")
	}

	e.mu.Lock()
	preRes := e.preResolved
	e.mu.Unlock()

	tsStr := strconv.FormatInt(time.Now().Unix(), 10)
	bodySum := sha256.Sum256(body)
	msg := "aether-http-sync-v1:" + method + ":" + tsStr + ":" + hex.EncodeToString(bodySum[:])
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte(msg))
	authHex := hex.EncodeToString(mac.Sum(nil))

	var lastErr error
	for _, ep := range eps {
		raw := strings.TrimSpace(ep.URL)
		low := strings.ToLower(raw)
		switch {
		case strings.HasPrefix(low, "wss://"):
			raw = "https://" + raw[6:]
		case strings.HasPrefix(low, "ws://"):
			raw = "http://" + raw[5:]
		case !strings.Contains(raw, "://"):
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		basePath := strings.TrimSuffix(strings.TrimSpace(ep.CustomPath), "/")
		if basePath == "" {
			basePath = strings.TrimSuffix(u.Path, "/")
		}
		if basePath == "" {
			basePath = "/ws/sync"
		}
		if !strings.HasPrefix(basePath, "/") {
			basePath = "/" + basePath
		}
		syncURL := u.Scheme + "://" + u.Host + basePath + "/cfg"
		port := u.Port()
		if port == "" {
			if u.Scheme == "http" {
				port = "80"
			} else {
				port = "443"
			}
		}
		sni := strings.TrimSpace(ep.SNIHost)
		if sni == "" {
			sni = u.Hostname()
		}
		resolveIP := strings.TrimSpace(ep.ResolveIP)
		if resolveIP == "" && preRes != nil {
			resolveIP = preRes[strings.ToLower(u.Hostname())]
		}
		tr := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				nd := &net.Dialer{Timeout: 4500 * time.Millisecond}
				if resolveIP != "" {
					return nd.DialContext(ctx, "tcp4", net.JoinHostPort(resolveIP, port))
				}
				return nd.DialContext(ctx, network, addr)
			},
		}
		hc := &http.Client{Timeout: 6500 * time.Millisecond, Transport: tr}
		var reader io.Reader
		if len(body) > 0 {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, syncURL, reader)
		if err != nil {
			tr.CloseIdleConnections()
			lastErr = err
			continue
		}
		if hh := strings.TrimSpace(ep.HostHeader); hh != "" {
			req.Host = hh
		} else {
			req.Host = u.Host
		}
		req.Header.Set("X-Sync-Ts", tsStr)
		req.Header.Set("X-Sync-Auth", authHex)
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req)
		if err != nil {
			tr.CloseIdleConnections()
			lastErr = err
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		_ = resp.Body.Close()
		tr.CloseIdleConnections()

		trimmed := bytes.TrimSpace(respBody)
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && (strings.Contains(ct, "json") || (len(trimmed) > 0 && trimmed[0] == '{')) {
			return trimmed, nil
		}
		lastErr = fmt.Errorf("sync rejected (HTTP %d) on %s", resp.StatusCode, u.Host)
	}
	if lastErr == nil {
		lastErr = errors.New("all sync endpoints failed")
	}
	return nil, lastErr
}

// PushToServer pushes the current Desktop configuration to the server (in-tunnel when connected, signed /cfg HTTPS when disconnected).
func (e *DesktopEngine) PushToServer() (DesktopConfig, error) {
	cfg := e.Config()
	rawPatch, err := json.Marshal(cfg.toSyncPatchMap())
	if err != nil {
		return cfg, err
	}
	e.mu.Lock()
	mgr := e.mgr
	st := e.status
	e.mu.Unlock()

	if st == "connected" && mgr != nil {
		if err := mgr.SendConfigSync(rawPatch); err == nil {
			e.logf("Pushed settings to server over encrypted tunnel")
			return e.Config(), nil
		}
	}
	resp, err := e.httpSyncRequest(http.MethodPost, rawPatch)
	if err != nil {
		return cfg, err
	}
	var parsed struct {
		OK         bool            `json:"ok"`
		SyncConfig json.RawMessage `json:"sync_config"`
	}
	if json.Unmarshal(resp, &parsed) == nil && parsed.OK && len(parsed.SyncConfig) > 0 {
		updated, _ := e.applyServerSyncPayload(parsed.SyncConfig, true)
		e.logf("Pushed settings to server over signed HTTPS (/cfg)")
		return updated, nil
	}
	return e.Config(), nil
}

// PullFromServer pulls the latest configuration from the server (in-tunnel when connected, signed /cfg HTTPS when disconnected).
func (e *DesktopEngine) PullFromServer() (DesktopConfig, error) {
	e.mu.Lock()
	mgr := e.mgr
	st := e.status
	e.mu.Unlock()

	if st == "connected" && mgr != nil {
		before := e.syncSeq.Load()
		if err := mgr.SendConfigSync([]byte(`{"pull":true}`)); err == nil {
			deadline := time.Now().Add(4 * time.Second)
			tk := time.NewTicker(25 * time.Millisecond)
			for time.Now().Before(deadline) {
				if e.syncSeq.Load() > before {
					tk.Stop()
					e.syncMu.Lock()
					raw := []byte(e.syncJSON)
					e.syncMu.Unlock()
					updated, _ := e.applyServerSyncPayload(raw, true)
					return updated, nil
				}
				<-tk.C
			}
			tk.Stop()
		}
	}

	resp, err := e.httpSyncRequest(http.MethodGet, nil)
	if err != nil {
		return e.Config(), err
	}
	updated, _ := e.applyServerSyncPayload(resp, true)
	return updated, nil
}

func (e *DesktopEngine) Connect() error {
	e.mu.Lock()
	if e.status == "connected" || e.status == "connecting" {
		e.mu.Unlock()
		return nil
	}
	cfg := e.cfg
	cfg.Endpoints = append([]carrier.Endpoint{}, e.cfg.Endpoints...)
	if strings.TrimSpace(cfg.PSK) == "" {
		e.lastErr = "Pre-Shared Key (AETHER_PSK) is empty — paste your key or import an aether:// URI in the Servers tab"
		e.mu.Unlock()
		e.logf("Connect blocked: %s", e.lastErr)
		e.emitState()
		return errors.New(e.lastErr)
	}
	validEndpoints := buildOrderedEndpoints(cfg, "")
	if len(validEndpoints) == 0 {
		e.lastErr = "No server endpoints configured — add a server node or import an aether:// URI in the Servers tab"
		e.mu.Unlock()
		e.logf("Connect blocked: %s", e.lastErr)
		e.emitState()
		return errors.New(e.lastErr)
	}

	e.status = "connecting"
	e.lastErr = ""
	e.activeMode = cfg.RoutingMode
	e.connectGen++
	myGen := e.connectGen
	dialTimeout := 18 * time.Second
	if cfg.DialTimeoutSec > 8 {
		dialTimeout = time.Duration(cfg.DialTimeoutSec*2) * time.Second
	}
	dialCtx, dialCancel := context.WithTimeout(context.Background(), dialTimeout)
	e.connectCanc = dialCancel
	e.mu.Unlock()
	e.emitState()

	fail := func(err error) error {
		dialCancel()
		e.mu.Lock()
		if e.connectGen == myGen {
			e.status = "disconnected"
			e.lastErr = err.Error()
			e.connectCanc = nil
		}
		e.mu.Unlock()
		e.logf("Connect failed: %v", err)
		e.emitState()
		return err
	}

	var bindIface string
	var physRoute *physicalRoute
	var bypassIPs []string
	var preRes map[string]string
	endpoints := buildOrderedEndpoints(cfg, "")
	if cfg.RoutingMode == "tun" {
		var err error
		bindIface, physRoute, err = preTUNDetect()
		if err != nil {
			return fail(err)
		}
		endpoints = buildOrderedEndpoints(cfg, bindIface)
		endpoints, bypassIPs, preRes = preResolveEndpointsForTUN(endpoints)
		e.logf("TUN pre-check ok: physical if=%s gw=%s (%d server bypass IPs)", bindIface, physRoute.Gateway, len(bypassIPs))
	}
	if len(endpoints) == 0 {
		return fail(errors.New("no valid server endpoints configured"))
	}
	e.logf("Dialing %s via %s (%d carriers, PQ=%v, ECH=%v, mode=%s)...",
		endpoints[0].Name, strings.ToUpper(cfg.Transport), cfg.Carriers, cfg.PQEnabled, cfg.ECHEnabled, cfg.RoutingMode)

	var proxyPtr atomic.Pointer[LocalProxy]
	var tunPtr atomic.Pointer[TunBridge]

	pqBool := cfg.PQEnabled
	autoRet := cfg.AutoReturnPrimary
	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:               cfg.PSK,
		Endpoints:         endpoints,
		Carriers:          cfg.Carriers,
		Cipher:            cfg.Cipher,
		PaddingMode:       cfg.PaddingMode,
		WindowProfile:     cfg.WindowProfile,
		StripedMode:       cfg.StripedMode,
		ChaffMode:         cfg.ChaffMode,
		RotatePaths:       cfg.RotatePaths,
		ConnRotateSec:     cfg.ConnRotateSec,
		PingIntervalSec:   cfg.PingIntervalSec,
		RekeyIntervalMin:  cfg.RekeyIntervalMin,
		DialTimeoutSec:    cfg.DialTimeoutSec,
		AutoReturnPrimary: &autoRet,
		PQEnabled:         &pqBool,
		IdlePower:         cfg.IdlePower,
		OnConfigSync:      e.handleServerConfigSync,
	}, func(flowID uint32, addr proto.Address, payload []byte) {
		if flowID&0x80000000 != 0 {
			if p := proxyPtr.Load(); p != nil {
				p.OnRemoteUDP(flowID, addr, payload)
			}
		} else {
			if t := tunPtr.Load(); t != nil {
				t.OnRemoteUDP(flowID, addr, payload)
			}
		}
	})
	if err != nil {
		return fail(err)
	}

	if err := mgr.Start(dialCtx); err != nil {
		_ = mgr.Close()
		return fail(err)
	}
	dialCancel()

	e.mu.Lock()
	if e.connectGen != myGen || e.status != "connecting" {
		e.mu.Unlock()
		_ = mgr.Close()
		return errors.New("connection cancelled")
	}
	e.mu.Unlock()

	listenAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	lp, err := StartLocalProxy(listenAddr, mgr)
	if err != nil {
		_ = mgr.Close()
		return fail(fmt.Errorf("local proxy %s failed: %w", listenAddr, err))
	}
	proxyPtr.Store(lp)

	var tb *TunBridge
	sysOn := false
	if cfg.RoutingMode == "tun" {
		dev, mtu, err := openPlatformTUN(physRoute, bypassIPs, e.logf)
		if err != nil {
			_ = lp.Close()
			_ = mgr.Close()
			return fail(err)
		}
		tb, err = StartTunBridge(dev, mtu, mgr, cfg)
		if err != nil {
			_ = dev.Close()
			_ = lp.Close()
			_ = mgr.Close()
			return fail(err)
		}
		tunPtr.Store(tb)
	} else if cfg.AutoSystemProxy {
		if err := EnableSystemProxy(lp.Addr()); err != nil {
			e.logf("System proxy warning: %v", err)
		} else {
			sysOn = true
			e.logf("Windows System Proxy enabled -> %s", lp.Addr())
		}
	}

	e.mu.Lock()
	if e.connectGen != myGen {
		e.mu.Unlock()
		if sysOn {
			_ = DisableSystemProxy()
		}
		tb.Close()
		_ = lp.Close()
		_ = mgr.Close()
		return errors.New("connection cancelled")
	}
	e.mgr = mgr
	e.proxy = lp
	e.tun = tb
	e.sysProxyOn = sysOn
	e.activeIface = bindIface
	e.preResolved = preRes
	e.status = "connected"
	e.lastErr = ""
	e.connectedAt = time.Now()
	e.connectCanc = nil
	e.mu.Unlock()

	st := mgr.Stats()
	e.logf("Connected! transport=%s endpoint=%s handshake=%dms PQ=%v ECH=%v",
		strings.ToUpper(st.ActiveTransport), st.Endpoint, st.HandshakeMs, st.PQActive, st.ECHAccepted)
	e.emitState()
	return nil
}

func (e *DesktopEngine) Disconnect() {
	e.mu.Lock()
	e.connectGen++
	canc := e.connectCanc
	e.connectCanc = nil
	mgr := e.mgr
	lp := e.proxy
	tb := e.tun
	sysOn := e.sysProxyOn
	e.mgr = nil
	e.proxy = nil
	e.tun = nil
	e.sysProxyOn = false
	e.activeIface = ""
	e.preResolved = nil
	e.status = "disconnected"
	e.lastErr = ""
	e.mu.Unlock()

	if canc != nil {
		canc()
	}
	if sysOn {
		_ = DisableSystemProxy()
		e.logf("Windows System Proxy restored")
	}
	if tb != nil {
		tb.Close()
		e.logf("Wintun TUN interface, routes & NRPT removed")
	}
	if lp != nil {
		_ = lp.Close()
	}
	if mgr != nil {
		_ = mgr.Close()
	}
	e.logf("Disconnected")
	e.emitState()
}

func (e *DesktopEngine) ToggleConnect() {
	e.mu.Lock()
	st := e.status
	e.mu.Unlock()
	if st == "disconnected" {
		_ = e.Connect()
	} else {
		e.Disconnect()
	}
}

// PingEndpoint probes an endpoint's /health URL and returns RTT in ms (-1 on error).
func PingEndpoint(ep carrier.Endpoint, bindIface string) int64 {
	raw := strings.TrimSpace(ep.URL)
	raw = strings.Replace(raw, "wss://", "https://", 1)
	raw = strings.Replace(raw, "ws://", "http://", 1)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return -1
	}
	healthURL := u.Scheme + "://" + u.Host + "/health"
	sni := strings.TrimSpace(ep.SNIHost)
	if sni == "" {
		sni = u.Hostname()
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	nd := &net.Dialer{Timeout: 3500 * time.Millisecond}
	_ = bindIface
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if ep.ResolveIP != "" {
				return nd.DialContext(ctx, "tcp4", net.JoinHostPort(ep.ResolveIP, port))
			}
			return nd.DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Timeout: 4500 * time.Millisecond, Transport: tr}
	req, _ := http.NewRequest(http.MethodGet, healthURL, nil)
	if ep.HostHeader != "" {
		req.Host = ep.HostHeader
	} else {
		req.Host = u.Host
	}
	t0 := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return -1
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return -1
	}
	return time.Since(t0).Milliseconds()
}

type ProtocolBenchResult struct {
	Transport string `json:"transport"`
	OK        bool   `json:"ok"`
	RTTMs     int64  `json:"rtt_ms"`
	PQ        bool   `json:"pq"`
	ECH       bool   `json:"ech"`
	Error     string `json:"error,omitempty"`
}

// BenchmarkProtocols probes all 13 Aether transports against the active node in parallel (bounded concurrency),
// performing a real bidirectional authenticated handshake probe (creating zero server sessions) and sorting fastest-first.
func (e *DesktopEngine) BenchmarkProtocols() []ProtocolBenchResult {
	cfg := e.Config()
	if strings.TrimSpace(cfg.PSK) == "" {
		return []ProtocolBenchResult{{Transport: "none", OK: false, RTTMs: -1, Error: "Set AETHER_PSK before benchmarking"}}
	}
	e.mu.Lock()
	activeIface := e.activeIface
	preRes := e.preResolved
	e.mu.Unlock()
	eps := buildOrderedEndpoints(cfg, activeIface)
	if len(eps) == 0 {
		return []ProtocolBenchResult{{Transport: "none", OK: false, RTTMs: -1, Error: "No server endpoints configured"}}
	}
	epBase := eps[0]
	if epBase.ResolveIP == "" && preRes != nil {
		raw := strings.Replace(strings.Replace(epBase.URL, "wss://", "https://", 1), "ws://", "http://", 1)
		if u, err := url.Parse(raw); err == nil {
			if ip := preRes[strings.ToLower(u.Hostname())]; ip != "" {
				epBase.ResolveIP = ip
			}
		}
	}
	protos := []string{"phantom", "ws", "h3", "xhttp", "media", "range"}
	results := make([]ProtocolBenchResult, len(protos))
	psk := []byte(strings.TrimSpace(cfg.PSK))
	pqWanted := cfg.PQEnabled

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, tr := range protos {
		wg.Add(1)
		go func(idx int, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ep := epBase
			ep.Transport = name
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if name == "phantom" {
				pqLvl := "768"
				if !pqWanted {
					pqLvl = "off"
				}
				rtt, pqOK, err := phantom.ProbeEndpoint(ctx, ep, phantom.HandshakeConfig{
					PSK:      psk,
					CipherID: phantom.ParseCipherID(cfg.Cipher),
					PQLevel:  pqLvl,
				}, 4500*time.Millisecond)
				if err != nil {
					results[idx] = ProtocolBenchResult{Transport: name, OK: false, RTTMs: -1, Error: err.Error()}
					return
				}
				host := ep.SNIHost
				if host == "" {
					if u, perr := url.Parse(ep.URL); perr == nil {
						host = u.Hostname()
					}
				}
				results[idx] = ProtocolBenchResult{
					Transport: name,
					OK:        true,
					RTTMs:     rtt,
					PQ:        pqOK,
					ECH:       ep.ECHEnabled && carrier.WasECHAccepted(host),
				}
				return
			}
			t0 := time.Now()
			c, err := carrier.Dial(ctx, ep, 4500*time.Millisecond)
			if err != nil {
				results[idx] = ProtocolBenchResult{Transport: name, OK: false, RTTMs: -1, Error: err.Error()}
				return
			}
			stopWatch := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer func() {
				stopWatch()
				_ = c.Close()
			}()

			var sid [16]byte
			var nonce [acrypto.KeySize]byte
			_, _ = rand.Read(sid[:])
			_, _ = rand.Read(nonce[:])
			var pqEncap []byte
			if pqWanted {
				if dk, perr := acrypto.GeneratePQKeyPair(); perr == nil {
					pqEncap = dk.EncapsulationKey().Bytes()
				}
			}
			ch := carrier.EncodeClientHello(carrier.ClientHello{
				Version:    proto.Version,
				Mode:       carrier.ModeAttachCarrier,
				SessionID:  sid,
				PubKey:     nonce,
				Timestamp:  time.Now().Unix(),
				PQEncapKey: pqEncap,
			}, psk)
			if err := c.WritePacket(ch); err != nil {
				results[idx] = ProtocolBenchResult{Transport: name, OK: false, RTTMs: -1, Error: err.Error()}
				return
			}
			raw, err := c.ReadPacket()
			if err != nil {
				results[idx] = ProtocolBenchResult{Transport: name, OK: false, RTTMs: -1, Error: err.Error()}
				return
			}
			sh, err := carrier.DecodeServerHello(raw, sid, psk)
			if err != nil || (sh.Status != carrier.StatusOK && sh.Status != carrier.StatusUnknownSession) {
				errMsg := "handshake verification failed"
				if err != nil {
					errMsg = err.Error()
				}
				results[idx] = ProtocolBenchResult{Transport: name, OK: false, RTTMs: -1, Error: errMsg}
				return
			}
			rtt := time.Since(t0).Milliseconds()
			host := ep.SNIHost
			if host == "" {
				if u, perr := url.Parse(ep.URL); perr == nil {
					host = u.Hostname()
				}
			}
			results[idx] = ProtocolBenchResult{
				Transport: name,
				OK:        true,
				RTTMs:     rtt,
				PQ:        len(sh.PQCiphertext) == acrypto.MLKEM768CiphertextSize || (sh.Status == carrier.StatusUnknownSession && pqWanted),
				ECH:       carrier.WasECHAccepted(host),
			}
		}(i, tr)
	}
	wg.Wait()
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].OK != results[j].OK {
			return results[i].OK
		}
		return results[i].RTTMs < results[j].RTTMs
	})
	return results
}

type SpeedtestResult struct {
	OK          bool    `json:"ok"`
	DownMbps    float64 `json:"down_mbps"`
	UpMbps      float64 `json:"up_mbps"`
	LatencyMs   int64   `json:"latency_ms"`
	JitterMs    int64   `json:"jitter_ms"`
	Burst24Ms   int64   `json:"burst24_ms"`
	Burst24OK   int     `json:"burst24_ok"`
	BytesRead   int64   `json:"bytes_read"`
	DurationSec float64 `json:"duration_sec"`
	ExternalIP  string  `json:"external_ip,omitempty"`
	Country     string  `json:"country,omitempty"`
	Colo        string  `json:"colo,omitempty"`
	Error       string  `json:"error,omitempty"`
}

// RunSpeedtest runs a real tunneled download + upload speedtest + jitter/IP probe + 24-image concurrent burst through the active tunnel.
func (e *DesktopEngine) RunSpeedtest() SpeedtestResult {
	e.mu.Lock()
	mgr := e.mgr
	st := e.status
	e.mu.Unlock()
	if st != "connected" || mgr == nil {
		return SpeedtestResult{OK: false, Error: "Connect VPN first to run tunneled speedtest"}
	}

	tunTransport := &http.Transport{
		DisableKeepAlives:   false,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 32,
		DisableCompression:  true,
		ForceAttemptHTTP2:   true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			h, pStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			p, err := strconv.Atoi(pStr)
			if err != nil || p <= 0 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", pStr)
			}
			return mgr.OpenStream(ctx, h, uint16(p))
		},
	}
	defer tunTransport.CloseIdleConnections()
	hc := &http.Client{Transport: tunTransport, Timeout: 20 * time.Second}

	// 1. Latency + Jitter + External IP / Country / Colo (4 quick probes)
	var pings []int64
	var extIP, country, colo string
	for i := 0; i < 4; i++ {
		tPing := time.Now()
		resp, err := hc.Get("https://1.1.1.1/cdn-cgi/trace")
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}
		pings = append(pings, time.Since(tPing).Milliseconds())
		if extIP == "" {
			for _, line := range strings.Split(string(body), "\n") {
				if strings.HasPrefix(line, "ip=") {
					extIP = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
				} else if strings.HasPrefix(line, "loc=") {
					country = strings.TrimSpace(strings.TrimPrefix(line, "loc="))
				} else if strings.HasPrefix(line, "colo=") {
					colo = strings.TrimSpace(strings.TrimPrefix(line, "colo="))
				}
			}
		}
	}
	if len(pings) == 0 {
		return SpeedtestResult{OK: false, Error: "latency probe failed"}
	}
	sort.Slice(pings, func(i, j int) bool { return pings[i] < pings[j] })
	latMs := pings[len(pings)/2]
	var jitterMs int64
	if len(pings) >= 2 {
		jitterMs = pings[len(pings)-1] - pings[0]
	}

	// 2. Sustained 10 MB download
	t0 := time.Now()
	resp, err := hc.Get("https://speed.cloudflare.com/__down?bytes=10000000")
	if err != nil {
		return SpeedtestResult{OK: false, LatencyMs: latMs, JitterMs: jitterMs, ExternalIP: extIP, Country: country, Colo: colo, Error: err.Error()}
	}
	nBytes, readErr := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	dur := time.Since(t0).Seconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || (readErr != nil && nBytes == 0) {
		return SpeedtestResult{OK: false, LatencyMs: latMs, JitterMs: jitterMs, ExternalIP: extIP, Country: country, Colo: colo, Error: fmt.Sprintf("download HTTP %d", resp.StatusCode)}
	}
	mbps := float64(nBytes) * 8.0 / max(dur, 0.01) / 1e6

	// 3. Upload Throughput (1.5 MB)
	var upMbps float64
	ulPayload := make([]byte, 1500000)
	_, _ = rand.Read(ulPayload[:4096])
	tUL := time.Now()
	if uResp, uErr := hc.Post("https://speed.cloudflare.com/__up", "application/octet-stream", bytes.NewReader(ulPayload)); uErr == nil {
		_, _ = io.Copy(io.Discard, uResp.Body)
		_ = uResp.Body.Close()
		uSec := time.Since(tUL).Seconds()
		if uResp.StatusCode >= 200 && uResp.StatusCode < 300 && uSec > 0 {
			upMbps = float64(len(ulPayload)) * 8.0 / (uSec * 1e6)
		}
	}

	// 4. 24-image concurrent burst test
	tBurst := time.Now()
	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, err := hc.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=32768&b=%d", idx))
			if err != nil {
				return
			}
			n, _ := io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			if r.StatusCode == 200 && n >= 32768 {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	return SpeedtestResult{
		OK:          true,
		DownMbps:    mbps,
		UpMbps:      upMbps,
		LatencyMs:   latMs,
		JitterMs:    jitterMs,
		Burst24Ms:   time.Since(tBurst).Milliseconds(),
		Burst24OK:   int(okCount.Load()),
		BytesRead:   nBytes,
		DurationSec: dur,
		ExternalIP:  extIP,
		Country:     country,
		Colo:        colo,
	}
}

type CFScanEntry struct {
	IP    string `json:"ip"`
	RTTMs int64  `json:"rtt_ms"`
}

var cfCIDRs = []string{
	"104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.159.0.0/16",
	"188.114.96.0/20", "198.41.128.0/17", "141.101.64.0/18", "190.93.240.0/20",
	"108.162.192.0/18", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"131.0.72.0/22", "197.234.240.0/22",
}

func ScanCloudflareCleanIPs(rawURL string, count int) []CFScanEntry {
	if count < 8 {
		count = 24
	}
	if count > 48 {
		count = 48
	}
	uStr := strings.Replace(strings.Replace(strings.TrimSpace(rawURL), "wss://", "https://", 1), "ws://", "http://", 1)
	u, err := url.Parse(uStr)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	reqHost := host
	if port != "443" {
		reqHost = net.JoinHostPort(host, port)
	}
	healthURL := "https://" + reqHost + "/health"

	candidates := make([]string, 0, count)
	seen := make(map[string]struct{})
	var rnd [8]byte
	for len(candidates) < count {
		_, _ = rand.Read(rnd[:])
		cidr := cfCIDRs[int(binary.BigEndian.Uint32(rnd[0:4]))%len(cfCIDRs)]
		_, ipnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		ip4 := ipnet.IP.To4()
		ones, _ := ipnet.Mask.Size()
		hostBits := uint32(32 - ones)
		base := binary.BigEndian.Uint32(ip4)
		mask := ^uint32(0) << hostBits
		sz := uint32(1) << hostBits
		off := 1 + (binary.BigEndian.Uint32(rnd[4:8]) % (sz - 2))
		ipNum := (base & mask) | off
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], ipNum)
		ip := net.IPv4(b[0], b[1], b[2], b[3]).String()
		if _, dup := seen[ip]; !dup {
			seen[ip] = struct{}{}
			candidates = append(candidates, ip)
		}
	}

	var mu sync.Mutex
	var out []CFScanEntry
	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup
	for _, ip := range candidates {
		wg.Add(1)
		sem <- struct{}{}
		go func(targetIP string) {
			defer func() { <-sem; wg.Done() }()
			tr := &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(targetIP, port))
				},
			}
			defer tr.CloseIdleConnections()
			hc := &http.Client{Timeout: 2500 * time.Millisecond, Transport: tr}
			req, _ := http.NewRequest(http.MethodGet, healthURL, nil)
			req.Host = reqHost
			t0 := time.Now()
			resp, err := hc.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				mu.Lock()
				out = append(out, CFScanEntry{IP: targetIP, RTTMs: time.Since(t0).Milliseconds()})
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].RTTMs < out[j].RTTMs })
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}
