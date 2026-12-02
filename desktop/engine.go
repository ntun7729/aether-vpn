package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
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
	onStateHooks []func(connected, connecting bool, mode, tip string)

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

func (e *DesktopEngine) SaveConfig(cfg DesktopConfig) error {
	normalizeConfig(&cfg)
	if err := saveDesktopConfig(cfg); err != nil {
		return err
	}
	if err := SetStartWithWindows(cfg.StartWithWindows); err != nil {
		e.logf("Start-with-Windows registry warning: %v", err)
	}
	e.mu.Lock()
	e.cfg = cfg
	mgr := e.mgr
	tb := e.tun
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
	e.emitState()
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

// resolveEndpointIPs resolves ONLY actual VPN server hostnames/ResolveIPs for /32 physical bypass routes.
// Public DNS IPs (1.1.1.1, 8.8.8.8, etc.) are intentionally NOT bypassed so TUN mode cannot leak DNS!
func resolveEndpointIPs(endpoints []carrier.Endpoint) []string {
	var ips []string
	for _, ep := range endpoints {
		if ep.ResolveIP != "" {
			ips = append(ips, ep.ResolveIP)
		}
		raw := strings.Replace(ep.URL, "wss://", "https://", 1)
		raw = strings.Replace(raw, "ws://", "http://", 1)
		if u, err := url.Parse(raw); err == nil {
			host := u.Hostname()
			if net.ParseIP(host) != nil {
				ips = append(ips, host)
			} else if resolved, err := net.LookupIP(host); err == nil {
				for _, ip := range resolved {
					if ip4 := ip.To4(); ip4 != nil {
						ips = append(ips, ip4.String())
					}
				}
			}
		}
	}
	return ips
}

func (e *DesktopEngine) handleServerConfigSync(raw []byte) {
	var patch map[string]any
	if err := json.Unmarshal(raw, &patch); err != nil {
		return
	}
	cfg := e.Config()
	changed := false
	if v, ok := patch["padding_mode"].(string); ok && v != "" {
		cfg.PaddingMode = v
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
	if v, ok := patch["rekey_interval_min"].(float64); ok && v >= 0 {
		cfg.RekeyIntervalMin = int(v)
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
	if changed {
		e.logf("Applied live server config sync")
		_ = e.SaveConfig(cfg)
	}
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
	if cfg.RoutingMode == "tun" {
		var err error
		bindIface, physRoute, err = preTUNDetect()
		if err != nil {
			return fail(err)
		}
		bypassIPs = resolveEndpointIPs(validEndpoints)
		e.logf("TUN pre-check ok: physical if=%s gw=%s (%d server bypass IPs)", bindIface, physRoute.Gateway, len(bypassIPs))
	}

	endpoints := buildOrderedEndpoints(cfg, bindIface)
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
	Error     string `json:"error,omitempty"`
}

// BenchmarkProtocols probes all 13 Aether transports against the active node in parallel,
// performing a real bidirectional authenticated handshake probe (creating zero server sessions).
func (e *DesktopEngine) BenchmarkProtocols() []ProtocolBenchResult {
	cfg := e.Config()
	eps := buildOrderedEndpoints(cfg, "")
	if len(eps) == 0 {
		return []ProtocolBenchResult{{Transport: "none", OK: false, RTTMs: -1, Error: "No server endpoints configured"}}
	}
	epBase := eps[0]
	protos := []string{"ws", "quic", "h3", "media", "range", "h2", "grpc", "rpc", "xhttp", "wsh2", "asset", "pulse", "doh"}
	results := make([]ProtocolBenchResult, len(protos))
	psk := []byte(cfg.PSK)
	hasPSK := strings.TrimSpace(cfg.PSK) != ""

	var wg sync.WaitGroup
	for i, tr := range protos {
		wg.Add(1)
		go func(idx int, name string) {
			defer wg.Done()
			ep := epBase
			ep.Transport = name
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			t0 := time.Now()
			c, err := carrier.Dial(ctx, ep, 4500*time.Millisecond)
			if err != nil {
				results[idx] = ProtocolBenchResult{Transport: name, OK: false, RTTMs: -1, Error: err.Error()}
				return
			}
			defer c.Close()
			if hasPSK {
				// Send a lightweight ModeAttachCarrier probe with a random sessionID so the server
				// replies with an authenticated StatusUnknownSession without allocating any session state.
				var sid [16]byte
				var nonce [acrypto.KeySize]byte
				_, _ = rand.Read(sid[:])
				_, _ = rand.Read(nonce[:])
				ch := carrier.EncodeClientHello(carrier.ClientHello{
					Version:   proto.Version,
					Mode:      carrier.ModeAttachCarrier,
					SessionID: sid,
					PubKey:    nonce,
					Timestamp: time.Now().Unix(),
				}, psk)
				stopWatch := context.AfterFunc(ctx, func() { _ = c.Close() })
				err = c.WritePacket(ch)
				var raw []byte
				if err == nil {
					raw, err = c.ReadPacket()
				}
				stopWatch()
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
			}
			rtt := time.Since(t0).Milliseconds()
			results[idx] = ProtocolBenchResult{Transport: name, OK: true, RTTMs: rtt}
		}(i, tr)
	}
	wg.Wait()
	return results
}

type SpeedtestResult struct {
	OK          bool    `json:"ok"`
	DownMbps    float64 `json:"down_mbps"`
	LatencyMs   int64   `json:"latency_ms"`
	Burst24Ms   int64   `json:"burst24_ms"`
	Burst24OK   int     `json:"burst24_ok"`
	BytesRead   int64   `json:"bytes_read"`
	DurationSec float64 `json:"duration_sec"`
	Error       string  `json:"error,omitempty"`
}

// RunSpeedtest runs a real tunneled download speedtest + 24-image concurrent burst through the active tunnel.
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
	hc := &http.Client{Transport: tunTransport, Timeout: 18 * time.Second}

	// 1. Latency check
	tPing := time.Now()
	pingResp, err := hc.Get("https://speed.cloudflare.com/__down?bytes=1024")
	if err != nil {
		return SpeedtestResult{OK: false, Error: "latency probe failed: " + err.Error()}
	}
	_, _ = io.Copy(io.Discard, pingResp.Body)
	_ = pingResp.Body.Close()
	latMs := time.Since(tPing).Milliseconds()

	// 2. Sustained 10 MB download
	t0 := time.Now()
	resp, err := hc.Get("https://speed.cloudflare.com/__down?bytes=10000000")
	if err != nil {
		return SpeedtestResult{OK: false, LatencyMs: latMs, Error: err.Error()}
	}
	nBytes, readErr := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	dur := time.Since(t0).Seconds()
	if readErr != nil && nBytes == 0 {
		return SpeedtestResult{OK: false, LatencyMs: latMs, Error: readErr.Error()}
	}
	mbps := float64(nBytes) * 8.0 / max(dur, 0.01) / 1e6

	// 3. 24-image concurrent burst test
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
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			if r.StatusCode == 200 {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	return SpeedtestResult{
		OK:          true,
		DownMbps:    mbps,
		LatencyMs:   latMs,
		Burst24Ms:   time.Since(tBurst).Milliseconds(),
		Burst24OK:   int(okCount.Load()),
		BytesRead:   nBytes,
		DurationSec: dur,
	}
}

type CFScanEntry struct {
	IP    string `json:"ip"`
	RTTMs int64  `json:"rtt_ms"`
}

var cfCIDRs = []string{
	"104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.159.0.0/16",
	"188.114.96.0/20", "198.41.128.0/17", "141.101.64.0/18",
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
	healthURL := "https://" + host + "/health"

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
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(targetIP, "443"))
				},
			}
			defer tr.CloseIdleConnections()
			hc := &http.Client{Timeout: 2500 * time.Millisecond, Transport: tr}
			req, _ := http.NewRequest(http.MethodGet, healthURL, nil)
			req.Host = host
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
