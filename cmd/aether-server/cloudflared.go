package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/http2"
)

// startLocalH2Listener opens a loopback-only ephemeral TLS 1.3 + HTTP/2 server (default 127.0.0.1:8443)
// so an embedded cloudflared sidecar can use http2Origin=true against localhost with zero disk certs.
func startLocalH2Listener(handler http.Handler, h2s *http2.Server, debugLogs bool) *http.Server {
	addr := strings.TrimSpace(os.Getenv("INTERNAL_H2_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	cert, err := generateLoopbackCert()
	if err != nil {
		return nil
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	s := &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	if debugLogs {
		s.ErrorLog = nil
	}
	_ = http2.ConfigureServer(s, h2s)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil
	}
	go func() {
		if debugLogs {
			log.Printf("[service] internal loopback TLS+H2 listening on %s", addr)
		}
		_ = s.Serve(tls.NewListener(ln, tlsCfg))
	}()
	return s
}

func generateLoopbackCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// CloudflaredStatus is the safe, non-secret telemetry view exposed to the admin dashboard.
type CloudflaredStatus struct {
	Available     bool   `json:"available"`
	Running       bool   `json:"running"`
	Configured    bool   `json:"configured"`
	Source        string `json:"source"` // "dashboard" | "env" | "none"
	EnvConfigured bool   `json:"env_configured"`
	Protocol      string `json:"protocol"` // "quic" | "http2" | "auto"
	MaskedPreview string `json:"masked_preview,omitempty"`
	StartedAt     int64  `json:"started_at,omitempty"`
	Restarts        int      `json:"restarts"`
	Persisted       bool     `json:"persisted"`
	StorageBackend  string   `json:"storage_backend"` // "cf_kv" | "disk" | "none"
	OverrideRev     uint64   `json:"override_rev,omitempty"`
	PersistedRev    uint64   `json:"persisted_rev,omitempty"`
	DiscoveredHosts []string `json:"discovered_hosts,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	PersistError    string   `json:"persist_error,omitempty"`
}

type encryptedTunnelFile struct {
	Version    int    `json:"v"`
	Protocol   string `json:"protocol,omitempty"`
	Ciphertext string `json:"ct,omitempty"` // base64(nonce24 || xchacha20poly1305(token))
	UpdatedAt  int64  `json:"updated_at"`
}

// CloudflaredManager supervises an embedded cloudflared sidecar with live Dashboard reload,
// supporting either CF_TUNNEL_TOKEN env var or an encrypted-at-rest Dashboard override.
type CloudflaredManager struct {
	mu                sync.Mutex
	persistMu         sync.Mutex
	psk               []byte
	store             *StateStore
	debugLogs         bool
	binPath           string
	ensureLocalH2     func()
	onHostsDiscovered func([]string)

	envToken        string
	envProto        string
	dashboardToken  string
	dashboardProto  string
	discoveredHosts []string

	cancelRun         context.CancelFunc
	runGen            uint64
	overrideRev       uint64
	persistedRev      uint64
	persistErrRev     uint64
	running           bool
	startedAt         int64
	restarts          int
	lastError         string
	persistError      string
	beforePersistHook func(rev uint64) // optional test hook invoked after releasing mu and before commitTunnelSave
}

func normalizeCFProto(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "quic", "http2", "auto":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "auto"
	}
}

func findCloudflaredBinary() string {
	if p, err := exec.LookPath("cloudflared"); err == nil {
		return p
	}
	if _, err := os.Stat("/usr/local/bin/cloudflared"); err == nil {
		return "/usr/local/bin/cloudflared"
	}
	return ""
}

func maskTunnelToken(tok string) string {
	s := strings.TrimSpace(tok)
	if len(s) <= 12 {
		if s == "" {
			return ""
		}
		return "••••••"
	}
	return s[:6] + "••••••••" + s[len(s)-4:]
}

func deriveTunnelKey(psk []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, psk, []byte("aether-cf-tunnel-salt-v1"), "aether-cf-tunnel-token-v1", chacha20poly1305.KeySize)
}

func encryptTunnelToken(psk []byte, token string) (string, error) {
	if strings.TrimSpace(token) == "" {
		return "", nil
	}
	key, err := deriveTunnelKey(psk)
	if err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(token), []byte("cf-tunnel-v1"))
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptTunnelToken(psk []byte, ctB64 string) (string, error) {
	if strings.TrimSpace(ctB64) == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ctB64))
	if err != nil {
		return "", err
	}
	key, err := deriveTunnelKey(psk)
	if err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	ns := aead.NonceSize()
	if len(raw) <= ns {
		return "", errors.New("ciphertext too short")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], []byte("cf-tunnel-v1"))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func NewCloudflaredManager(psk []byte, store *StateStore, debugLogs bool, ensureLocalH2 func()) *CloudflaredManager {
	m := &CloudflaredManager{
		psk:           append([]byte(nil), psk...),
		store:         store,
		debugLogs:     debugLogs,
		binPath:       findCloudflaredBinary(),
		ensureLocalH2: ensureLocalH2,
		envToken:      strings.TrimSpace(os.Getenv("CF_TUNNEL_TOKEN")),
		envProto:      normalizeCFProto(os.Getenv("CF_TUNNEL_PROTOCOL")),
	}
	m.loadEncryptedOverride()
	return m
}

func (m *CloudflaredManager) loadEncryptedOverride() {
	if m.store == nil || !m.store.Persisted() {
		return
	}
	raw, err := m.store.Load("tunnel")
	if err != nil || len(raw) == 0 {
		return
	}
	var tf encryptedTunnelFile
	if err := json.Unmarshal(raw, &tf); err != nil {
		return
	}
	if tf.Protocol != "" {
		m.dashboardProto = normalizeCFProto(tf.Protocol)
	}
	if tf.Ciphertext != "" {
		if tok, derr := decryptTunnelToken(m.psk, tf.Ciphertext); derr == nil && strings.TrimSpace(tok) != "" {
			m.dashboardToken = strings.TrimSpace(tok)
		}
	}
}

type preparedTunnelSave struct {
	rev       uint64
	doPersist bool
	isDelete  bool
	raw       []byte
	err       error
}

func (m *CloudflaredManager) prepareEncryptedOverrideLocked() preparedTunnelSave {
	if m.store == nil || !m.store.Persisted() {
		return preparedTunnelSave{rev: m.overrideRev}
	}
	if m.dashboardToken == "" && m.dashboardProto == "" {
		return preparedTunnelSave{rev: m.overrideRev, doPersist: true, isDelete: true}
	}
	ct, err := encryptTunnelToken(m.psk, m.dashboardToken)
	if err != nil {
		return preparedTunnelSave{rev: m.overrideRev, doPersist: true, err: err}
	}
	tf := encryptedTunnelFile{
		Version:    1,
		Protocol:   m.dashboardProto,
		Ciphertext: ct,
		UpdatedAt:  time.Now().Unix(),
	}
	raw, err := json.MarshalIndent(tf, "", "  ")
	if err != nil {
		return preparedTunnelSave{rev: m.overrideRev, doPersist: true, err: err}
	}
	return preparedTunnelSave{rev: m.overrideRev, doPersist: true, raw: raw}
}

func (m *CloudflaredManager) commitTunnelSave(p preparedTunnelSave) error {
	if !p.doPersist {
		return nil
	}
	// Serialize KV/disk I/O outside m.mu so Status() never blocks on slow remote storage writes,
	// while enforcing monotonic revision ordering so a delayed older Apply can NEVER overwrite
	// a newer save/clear revision (R12/R19).
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	if p.rev < m.overrideRev {
		// Superseded by a newer Apply() revision; skip stale write without touching storage or status.
		m.mu.Unlock()
		return nil
	}
	if p.err != nil {
		m.persistError = p.err.Error()
		m.persistErrRev = p.rev
		m.mu.Unlock()
		return p.err
	}
	m.mu.Unlock()

	var err error
	if p.isDelete {
		err = m.store.Delete("tunnel")
	} else {
		err = m.store.Save("tunnel", p.raw)
	}

	m.mu.Lock()
	// Bind success/error status strictly to non-superseded revisions so an obsolete in-flight
	// write never clobbers a newer revision's status.
	if p.rev >= m.overrideRev {
		if err != nil {
			m.persistError = err.Error()
			m.persistErrRev = p.rev
		} else {
			m.persistError = ""
			m.persistedRev = p.rev
			m.persistErrRev = p.rev
		}
	}
	m.mu.Unlock()
	return err
}

func (m *CloudflaredManager) activeTokenAndProtoLocked() (token, proto, source string) {
	proto = m.envProto
	if m.dashboardProto != "" {
		proto = m.dashboardProto
	}
	if m.dashboardToken != "" {
		return m.dashboardToken, proto, "dashboard"
	}
	if m.envToken != "" {
		return m.envToken, proto, "env"
	}
	return "", proto, "none"
}

// StartIfConfigured starts cloudflared on boot if either dashboard override or CF_TUNNEL_TOKEN env is set.
func (m *CloudflaredManager) StartIfConfigured() {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, proto, _ := m.activeTokenAndProtoLocked()
	if tok != "" {
		m.startLocked(tok, proto)
	}
}

// Apply updates the dashboard tunnel token/protocol override, live-restarts cloudflared,
// and persists the override outside m.mu (returning any storage persistence error explicitly).
func (m *CloudflaredManager) Apply(newToken, newProto string, clearOverride bool) (CloudflaredStatus, error) {
	m.mu.Lock()
	if clearOverride {
		m.dashboardToken = ""
		m.dashboardProto = ""
	} else {
		if t := strings.TrimSpace(newToken); t != "" {
			m.dashboardToken = t
		}
		if p := strings.TrimSpace(newProto); p != "" {
			m.dashboardProto = normalizeCFProto(p)
		}
	}
	m.overrideRev++
	prep := m.prepareEncryptedOverrideLocked()
	hook := m.beforePersistHook
	m.stopLocked()
	tok, proto, _ := m.activeTokenAndProtoLocked()
	if tok != "" {
		m.startLocked(tok, proto)
	}
	m.mu.Unlock()

	if hook != nil {
		hook(prep.rev)
	}
	persistErr := m.commitTunnelSave(prep)
	return m.Status(), persistErr
}

// Restart restarts the currently active cloudflared connector (if configured).
func (m *CloudflaredManager) Restart() CloudflaredStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	tok, proto, _ := m.activeTokenAndProtoLocked()
	if tok != "" {
		m.startLocked(tok, proto)
	}
	return m.statusLocked()
}

// Stop stops any running cloudflared sidecar cleanly.
func (m *CloudflaredManager) Stop() CloudflaredStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	return m.statusLocked()
}

func (m *CloudflaredManager) Status() CloudflaredStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *CloudflaredManager) SetHostsCallback(fn func([]string)) {
	m.mu.Lock()
	m.onHostsDiscovered = fn
	hosts := append([]string(nil), m.discoveredHosts...)
	m.mu.Unlock()
	if fn != nil && len(hosts) > 0 {
		fn(hosts)
	}
}

func (m *CloudflaredManager) statusLocked() CloudflaredStatus {
	tok, proto, src := m.activeTokenAndProtoLocked()
	var hosts []string
	if len(m.discoveredHosts) > 0 {
		hosts = append([]string(nil), m.discoveredHosts...)
	}
	return CloudflaredStatus{
		Available:       m.binPath != "",
		Running:         m.running,
		Configured:      tok != "",
		Source:          src,
		EnvConfigured:   m.envToken != "",
		Protocol:        proto,
		MaskedPreview:   maskTunnelToken(tok),
		StartedAt:       m.startedAt,
		Restarts:        m.restarts,
		Persisted:       m.store != nil && m.store.Persisted(),
		StorageBackend:  m.store.Backend(),
		OverrideRev:     m.overrideRev,
		PersistedRev:    m.persistedRev,
		DiscoveredHosts: hosts,
		LastError:       m.lastError,
		PersistError:    m.persistError,
	}
}

func (m *CloudflaredManager) stopLocked() {
	if m.cancelRun != nil {
		m.cancelRun()
		m.cancelRun = nil
	}
	m.runGen++
	m.running = false
	m.startedAt = 0
	m.discoveredHosts = nil
}

func (m *CloudflaredManager) recordDiscoveredHosts(gen uint64, hosts []string) {
	if len(hosts) == 0 {
		return
	}
	m.mu.Lock()
	if m.runGen != gen {
		m.mu.Unlock()
		return
	}
	m.discoveredHosts = append([]string(nil), hosts...)
	cb := m.onHostsDiscovered
	m.mu.Unlock()
	if cb != nil {
		cb(hosts)
	}
}

var cfHostnameRE = regexp.MustCompile(`"hostname"\s*:\s*"([^"]+)"`)

func isValidPublicCFHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.Contains(h, "*") || !strings.Contains(h, ".") || h == "localhost" {
		return false
	}
	if net.ParseIP(h) != nil {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return !strings.HasPrefix(h, ".") && !strings.HasPrefix(h, "-") && !strings.HasSuffix(h, "-")
}

// extractCloudflaredIngressHosts parses live tunnel public hostnames logged by cloudflared
// ("Updated to new configuration config=\"{\\\"ingress\\\":[...]}\"" or JSON log equivalents).
func extractCloudflaredIngressHosts(line string) []string {
	if !strings.Contains(line, "ingress") && !strings.Contains(line, "hostname") {
		return nil
	}
	type ingressRule struct {
		Hostname string `json:"hostname"`
	}
	type ingressPayload struct {
		Ingress []ingressRule `json:"ingress"`
	}
	type jsonLogLine struct {
		Config  *ingressPayload `json:"config"`
		Ingress []ingressRule   `json:"ingress"`
	}

	collect := func(rules []ingressRule) []string {
		seen := make(map[string]struct{}, len(rules))
		out := make([]string, 0, len(rules))
		for _, r := range rules {
			h := strings.ToLower(strings.TrimSpace(r.Hostname))
			if !isValidPublicCFHost(h) {
				continue
			}
			if _, dup := seen[h]; dup {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
		return out
	}

	// 1. Try cloudflared console log format: config="{\"ingress\":[...]}"
	if idx := strings.Index(line, `config="`); idx >= 0 {
		rest := line[idx+len(`config=`):]
		// Find matching unescaped closing quote.
		end := -1
		for i := 1; i < len(rest); i++ {
			if rest[i] == '\\' {
				i++
				continue
			}
			if rest[i] == '"' {
				end = i + 1
				break
			}
		}
		if end > 0 {
			if unq, err := strconv.Unquote(rest[:end]); err == nil {
				var p ingressPayload
				if json.Unmarshal([]byte(unq), &p) == nil && len(p.Ingress) > 0 {
					if hosts := collect(p.Ingress); len(hosts) > 0 {
						return hosts
					}
				}
			}
		}
	}

	// 2. Try structured JSON log line directly.
	if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "{") {
		var jl jsonLogLine
		if json.Unmarshal([]byte(trimmed), &jl) == nil {
			if jl.Config != nil && len(jl.Config.Ingress) > 0 {
				if hosts := collect(jl.Config.Ingress); len(hosts) > 0 {
					return hosts
				}
			}
			if len(jl.Ingress) > 0 {
				if hosts := collect(jl.Ingress); len(hosts) > 0 {
					return hosts
				}
			}
		}
	}

	// 3. Fallback regex on unescaped quotes if the line carries an ingress array.
	if strings.Contains(line, "ingress") {
		norm := strings.ReplaceAll(line, `\"`, `"`)
		matches := cfHostnameRE.FindAllStringSubmatch(norm, -1)
		seen := make(map[string]struct{}, len(matches))
		out := make([]string, 0, len(matches))
		for _, mm := range matches {
			if len(mm) < 2 {
				continue
			}
			h := strings.ToLower(strings.TrimSpace(mm[1]))
			if !isValidPublicCFHost(h) {
				continue
			}
			if _, dup := seen[h]; dup {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// cloudflaredLogTap scans lines from cloudflared stdout/stderr without unbounded memory growth.
type cloudflaredLogTap struct {
	forward io.Writer
	onLine  func(string)
	buf     []byte
}

func (t *cloudflaredLogTap) Write(p []byte) (int, error) {
	if t.forward != nil {
		_, _ = t.forward.Write(p)
	}
	const maxLine = 64 << 10
	for _, b := range p {
		if b == '\n' {
			if len(t.buf) > 0 && t.onLine != nil {
				t.onLine(string(t.buf))
			}
			t.buf = t.buf[:0]
			continue
		}
		if len(t.buf) < maxLine {
			t.buf = append(t.buf, b)
		}
	}
	return len(p), nil
}

func (m *CloudflaredManager) startLocked(token, proto string) {
	if token == "" {
		return
	}
	if m.ensureLocalH2 != nil {
		m.ensureLocalH2()
	}
	if m.binPath == "" {
		m.binPath = findCloudflaredBinary()
	}
	if m.binPath == "" {
		m.lastError = "cloudflared binary not installed in container"
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancelRun = cancel
	m.runGen++
	myGen := m.runGen
	m.running = true
	m.startedAt = time.Now().Unix()
	m.lastError = ""
	binPath := m.binPath
	debugLogs := m.debugLogs

	go func() {
		backoff := 2 * time.Second
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			cmd := exec.CommandContext(
				ctx,
				binPath,
				"tunnel",
				"--no-autoupdate",
				"--protocol", proto,
				"--grace-period", "10s",
				"--metrics", "127.0.0.1:0",
				"run",
			)
			// Clean child env: inject TUNNEL_TOKEN + generous Go heap, never inherit AETHER_PSK / ADMIN_KEY!
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				"HOME=/tmp",
				"GOMEMLIMIT=160MiB",
				"TUNNEL_TOKEN=" + token,
			}
			onLogLine := func(line string) {
				if hosts := extractCloudflaredIngressHosts(line); len(hosts) > 0 {
					m.recordDiscoveredHosts(myGen, hosts)
				}
			}
			if debugLogs {
				cmd.Stdout = &cloudflaredLogTap{forward: os.Stdout, onLine: onLogLine}
				cmd.Stderr = &cloudflaredLogTap{forward: os.Stderr, onLine: onLogLine}
			} else {
				cmd.Stdout = &cloudflaredLogTap{onLine: onLogLine}
				cmd.Stderr = &cloudflaredLogTap{onLine: onLogLine}
			}
			started := time.Now()
			err := cmd.Run()
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			if m.runGen == myGen {
				m.restarts++
				if err != nil {
					m.lastError = err.Error()
				}
			}
			m.mu.Unlock()
			if time.Since(started) > 30*time.Second {
				backoff = 2 * time.Second
			}
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			if backoff < 15*time.Second {
				backoff *= 2
				if backoff > 15*time.Second {
					backoff = 15 * time.Second
				}
			}
		}
	}()
}
