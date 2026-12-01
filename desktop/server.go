package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
)

//go:embed ui.html
var embeddedUIHTML []byte

type UIServer struct {
	engine  *DesktopEngine
	onQuit  func()
	onOpen  func()
	ln      net.Listener
	srv     *http.Server
	baseURL string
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

	u := &UIServer{
		engine:  engine,
		onQuit:  onQuit,
		ln:      ln,
		baseURL: "http://" + ln.Addr().String(),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", u.handleIndex)
	mux.HandleFunc("/api/state", u.handleState)
	mux.HandleFunc("/api/connect", u.handleConnect)
	mux.HandleFunc("/api/disconnect", u.handleDisconnect)
	mux.HandleFunc("/api/config", u.handleConfig)
	mux.HandleFunc("/api/import-uri", u.handleImportURI)
	mux.HandleFunc("/api/export-uri", u.handleExportURI)
	mux.HandleFunc("/api/ping", u.handlePing)
	mux.HandleFunc("/api/bench", u.handleBench)
	mux.HandleFunc("/api/speedtest", u.handleSpeedtest)
	mux.HandleFunc("/api/cf-scan", u.handleCFScan)
	mux.HandleFunc("/api/ech-probe", u.handleECHProbe)
	mux.HandleFunc("/api/connections", u.handleConnections)
	mux.HandleFunc("/api/logs", u.handleLogs)
	mux.HandleFunc("/api/elevate", u.handleElevate)
	mux.HandleFunc("/api/quit", u.handleQuit)

	u.srv = &http.Server{Handler: mux}
	go func() { _ = u.srv.Serve(ln) }()
	return u, nil
}

func (u *UIServer) URL() string { return u.baseURL }

func (u *UIServer) Close() {
	if u == nil || u.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = u.srv.Shutdown(ctx)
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
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(embeddedUIHTML)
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
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": cfg})
}

func (u *UIServer) handleExportURI(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"uri": exportAetherURI(u.engine.Config())})
}

func (u *UIServer) handlePing(w http.ResponseWriter, _ *http.Request) {
	cfg := u.engine.Config()
	type pingRes struct {
		Index int    `json:"index"`
		Name  string `json:"name"`
		URL   string `json:"url"`
		RTTMs int64  `json:"rtt_ms"`
	}
	res := make([]pingRes, len(cfg.Endpoints))
	done := make(chan struct{}, len(cfg.Endpoints))
	for i, ep := range cfg.Endpoints {
		go func(idx int, endpoint carrier.Endpoint) {
			rtt := PingEndpoint(endpoint, cfg.BindInterface)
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

func (u *UIServer) handleCFScan(w http.ResponseWriter, r *http.Request) {
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))
	if rawURL == "" {
		cfg := u.engine.Config()
		for _, ep := range cfg.Endpoints {
			if strings.Contains(strings.ToLower(ep.Name), "cloudflare") || strings.Contains(strings.ToLower(ep.URL), "novv.tech") {
				rawURL = ep.URL
				break
			}
		}
		if rawURL == "" && len(cfg.Endpoints) > 0 {
			rawURL = cfg.Endpoints[cfg.ActiveNodeIdx].URL
		}
	}
	res := ScanCloudflareCleanIPs(rawURL, 24)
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
	// Save routing_mode = "tun" before relaunching as Administrator
	cfg := u.engine.Config()
	cfg.RoutingMode = "tun"
	_ = u.engine.SaveConfig(cfg)
	u.engine.Disconnect()

	if err := RelaunchElevated("--tun --autoconnect"); err != nil {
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
