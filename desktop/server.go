package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
)

//go:embed ui.html
var embeddedUIHTML []byte

type UIServer struct {
	engine      *DesktopEngine
	onQuit      func()
	ln          net.Listener
	srv         *http.Server
	baseURL     string
	allowedHost string
	altHost     string
	apiToken    string
	renderedUI  []byte
}

func generateAPIToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b[:])
}

func StartUIServer(engine *DesktopEngine, onQuit func()) (*UIServer, error) {
	// Prefer fixed localhost port 17890 so Edge --app profile remembers window position; fall back to random port if busy.
	ln, err := net.Listen("tcp", "127.0.0.1:17890")
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
	}
	return startUIServerOnListener(ln, engine, onQuit), nil
}

func startUIServerOnListener(ln net.Listener, engine *DesktopEngine, onQuit func()) *UIServer {
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	tok := generateAPIToken()
	metaTag := []byte(`<meta name="aether-token" content="` + tok + `" />`)
	rendered := bytes.Replace(embeddedUIHTML, []byte("<head>"), append([]byte("<head>\n"), metaTag...), 1)

	u := &UIServer{
		engine:      engine,
		onQuit:      onQuit,
		ln:          ln,
		baseURL:     "http://" + addr,
		allowedHost: addr,
		altHost:     "localhost:" + port,
		apiToken:    tok,
		renderedUI:  rendered,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", u.guardPage(u.handleIndex))
	mux.HandleFunc("/api/state", u.guardAPI(u.handleState))
	mux.HandleFunc("/api/connect", u.guardAPI(u.handleConnect))
	mux.HandleFunc("/api/disconnect", u.guardAPI(u.handleDisconnect))
	mux.HandleFunc("/api/config", u.guardAPI(u.handleConfig))
	mux.HandleFunc("/api/sync-push", u.guardAPI(u.handleSyncPush))
	mux.HandleFunc("/api/sync-pull", u.guardAPI(u.handleSyncPull))
	mux.HandleFunc("/api/import-uri", u.guardAPI(u.handleImportURI))
	mux.HandleFunc("/api/export-uri", u.guardAPI(u.handleExportURI))
	mux.HandleFunc("/api/export-qr", u.guardAPI(u.handleExportQR))
	mux.HandleFunc("/api/ping", u.guardAPI(u.handlePing))
	mux.HandleFunc("/api/bench", u.guardAPI(u.handleBench))
	mux.HandleFunc("/api/speedtest", u.guardAPI(u.handleSpeedtest))
	mux.HandleFunc("/api/security-check", u.guardAPI(u.handleSecurityCheck))
	mux.HandleFunc("/api/cf-scan", u.guardAPI(u.handleCFScan))
	mux.HandleFunc("/api/cf-domains", u.guardAPI(u.handleCFDomains))
	mux.HandleFunc("/api/ech-probe", u.guardAPI(u.handleECHProbe))
	mux.HandleFunc("/api/connections", u.guardAPI(u.handleConnections))
	mux.HandleFunc("/api/logs", u.guardAPI(u.handleLogs))
	mux.HandleFunc("/api/elevate", u.guardAPI(u.handleElevate))
	mux.HandleFunc("/api/quit", u.guardAPI(u.handleQuit))

	u.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() { _ = u.srv.Serve(ln) }()
	return u
}

func (u *UIServer) URL() string   { return u.baseURL }
func (u *UIServer) Token() string { return u.apiToken }

func (u *UIServer) Close() {
	if u == nil || u.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = u.srv.Shutdown(ctx)
}

func (u *UIServer) isValidHost(r *http.Request) bool {
	h := strings.ToLower(strings.TrimSpace(r.Host))
	return h == strings.ToLower(u.allowedHost) || h == strings.ToLower(u.altHost)
}

func (u *UIServer) isValidOrigin(r *http.Request) bool {
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
		o := strings.ToLower(orig)
		if o != "http://"+strings.ToLower(u.allowedHost) && o != "http://"+strings.ToLower(u.altHost) {
			return false
		}
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return false
		}
	}
	return true
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

func (u *UIServer) guardPage(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if !u.isValidHost(r) || !u.isValidOrigin(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		next(w, r)
	}
}

func (u *UIServer) guardAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if !u.isValidHost(r) || !u.isValidOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden origin/host"})
			return
		}
		got := r.Header.Get("X-Aether-Token")
		if subtle.ConstantTimeCompare([]byte(got), []byte(u.apiToken)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (u *UIServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(u.renderedUI)
}

func (u *UIServer) handleState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, u.engine.Snapshot())
}

func (u *UIServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	go func() { _ = u.engine.Connect() }()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (u *UIServer) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	u.engine.Disconnect()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (u *UIServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, u.engine.Config())
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}
	var cfg DesktopConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err := u.engine.SaveConfig(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": u.engine.Config()})
}

func (u *UIServer) handleSyncPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	cfg, err := u.engine.PushToServer()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": cfg})
}

func (u *UIServer) handleSyncPull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	cfg, err := u.engine.PullFromServer()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": cfg})
}

func (u *UIServer) handleImportURI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		URI string `json:"uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	cfg, err := importAetherURI(body.URI, u.engine.Config())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err := u.engine.SaveConfig(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	u.engine.logf("Imported aether:// configuration (%d nodes)", len(cfg.Endpoints))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": u.engine.Config()})
}

func (u *UIServer) handleExportURI(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"uri": exportAetherURI(u.engine.Config())})
}

func (u *UIServer) handleExportQR(w http.ResponseWriter, _ *http.Request) {
	uri := exportAetherURI(u.engine.Config())
	dataURI, err := encodeQRCodeDataURI(uri)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "uri": uri})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "uri": uri, "svg_data_uri": dataURI})
}

func (u *UIServer) handlePing(w http.ResponseWriter, _ *http.Request) {
	cfg := u.engine.Config()
	type pingRes struct {
		Index int    `json:"index"`
		Name  string `json:"name"`
		URL   string `json:"url"`
		RTTMs int64  `json:"rtt_ms"`
	}
	if len(cfg.Endpoints) == 0 {
		writeJSON(w, http.StatusOK, []pingRes{})
		return
	}
	res := make([]pingRes, len(cfg.Endpoints))
	u.engine.mu.Lock()
	activeIface := u.engine.activeIface
	preRes := u.engine.preResolved
	u.engine.mu.Unlock()
	if activeIface == "" {
		activeIface = cfg.BindInterface
	}
	done := make(chan struct{}, len(cfg.Endpoints))
	for i, ep := range cfg.Endpoints {
		go func(idx int, endpoint carrier.Endpoint) {
			if endpoint.ResolveIP == "" && preRes != nil {
				raw := strings.Replace(strings.Replace(endpoint.URL, "wss://", "https://", 1), "ws://", "http://", 1)
				if u, perr := url.Parse(raw); perr == nil && u.Hostname() != "" {
					if ip := preRes[strings.ToLower(u.Hostname())]; ip != "" {
						endpoint.ResolveIP = ip
					}
				}
			}
			rtt := PingEndpoint(endpoint, activeIface)
			res[idx] = pingRes{Index: idx, Name: endpoint.Name, URL: endpoint.URL, RTTMs: rtt}
			done <- struct{}{}
		}(i, ep)
	}
	for range cfg.Endpoints {
		<-done
	}
	writeJSON(w, http.StatusOK, res)
}

func (u *UIServer) handleBench(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, u.engine.BenchmarkProtocols())
}

func (u *UIServer) handleSpeedtest(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, u.engine.RunSpeedtest())
}

func (u *UIServer) handleSecurityCheck(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, u.engine.RunSecurityCheck())
}

func (u *UIServer) pickScanTargetURL(r *http.Request) string {
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))
	if rawURL != "" {
		return rawURL
	}
	cfg := u.engine.Config()
	for _, ep := range cfg.Endpoints {
		if strings.Contains(strings.ToLower(ep.Name), "cloudflare") || strings.Contains(strings.ToLower(ep.Name), "edge") {
			return ep.URL
		}
	}
	if len(cfg.Endpoints) > 0 {
		idx := cfg.ActiveNodeIdx
		if idx < 0 || idx >= len(cfg.Endpoints) {
			idx = 0
		}
		return cfg.Endpoints[idx].URL
	}
	return ""
}

func (u *UIServer) handleCFScan(w http.ResponseWriter, r *http.Request) {
	rawURL := u.pickScanTargetURL(r)
	if rawURL == "" {
		writeJSON(w, http.StatusOK, []CFScanEntry{})
		return
	}
	res := ScanCloudflareCleanIPs(rawURL, 24)
	if res == nil {
		res = []CFScanEntry{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (u *UIServer) handleCFDomains(w http.ResponseWriter, r *http.Request) {
	rawURL := u.pickScanTargetURL(r)
	if rawURL == "" {
		writeJSON(w, http.StatusOK, []CFScanEntry{})
		return
	}
	res := ScanCloudflareCleanDomains(rawURL)
	if res == nil {
		res = []CFScanEntry{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (u *UIServer) handleECHProbe(w http.ResponseWriter, r *http.Request) {
	dom := strings.TrimSpace(r.URL.Query().Get("domain"))
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	res := carrier.ProbeECHDomain(ctx, dom, u.engine.Config().BindInterface)
	writeJSON(w, http.StatusOK, res)
}

func (u *UIServer) handleConnections(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, u.engine.Connections())
}

func (u *UIServer) handleLogs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, u.engine.Logs())
}

func (u *UIServer) handleElevate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	cfg := u.engine.Config()
	cfg.RoutingMode = "tun"
	_ = u.engine.SaveConfig(cfg)
	u.engine.Disconnect()

	if err := RelaunchElevated("--tun --autoconnect --wait-elevate"); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(350 * time.Millisecond)
		if u.onQuit != nil {
			u.onQuit()
		}
	}()
}

func (u *UIServer) handleQuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(150 * time.Millisecond)
		if u.onQuit != nil {
			u.onQuit()
		}
	}()
}
