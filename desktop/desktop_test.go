package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aether-vpn/aether/core/carrier"
)

func TestZeroHardcodedEndpointsAndDeleteLastNode(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)

	// Fresh default config must have ZERO hardcoded endpoints
	def := defaultDesktopConfig()
	if len(def.Endpoints) != 0 {
		t.Fatalf("defaultDesktopConfig must have 0 hardcoded endpoints, got %d", len(def.Endpoints))
	}

	// Save 1 node, reload, then delete it down to 0 and verify it stays 0 (never resurrects defaults!)
	def.PSK = "test-psk-unit"
	def.Endpoints = []carrier.Endpoint{{Name: "My Server", URL: "wss://example.org/ws/sync"}}
	if err := saveDesktopConfig(def); err != nil {
		t.Fatalf("save 1 node: %v", err)
	}
	loaded := loadDesktopConfig()
	if len(loaded.Endpoints) != 1 || loaded.Endpoints[0].URL != "wss://example.org/ws/sync" {
		t.Fatalf("unexpected loaded endpoints: %+v", loaded.Endpoints)
	}

	loaded.Endpoints = []carrier.Endpoint{}
	if err := saveDesktopConfig(loaded); err != nil {
		t.Fatalf("save 0 nodes: %v", err)
	}
	reloaded := loadDesktopConfig()
	if len(reloaded.Endpoints) != 0 {
		t.Fatalf("deleting last node resurrected %d endpoints!", len(reloaded.Endpoints))
	}

	// Connecting with 0 nodes or empty PSK must return a clean error and NEVER panic
	eng := NewDesktopEngine(reloaded)
	if err := eng.Connect(); err == nil {
		t.Fatal("expected error when connecting with 0 endpoints")
	}
	if st := eng.Snapshot().Status; st != "disconnected" {
		t.Fatalf("expected disconnected status after blocked connect, got %s", st)
	}
}

func TestECHDisableAndAetherURIRoundTrip(t *testing.T) {
	cfg := defaultDesktopConfig()
	cfg.PSK = "roundtrip-secret-key"
	cfg.ECHEnabled = false
	cfg.PQEnabled = true
	cfg.BlockDoT = true
	cfg.ALPNMode = "h3"
	cfg.Transport = "quic"
	cfg.Endpoints = []carrier.Endpoint{
		{Name: "Node A", URL: "wss://alpha.example/ws/sync", ECHEnabled: true},
		{Name: "Node B", URL: "wss://beta.example/ws/sync"},
	}

	// Global ECHEnabled=false must actually disable ECH on built endpoints
	ordered := buildOrderedEndpoints(cfg, "")
	if len(ordered) != 2 {
		t.Fatalf("expected 2 endpoints, got %d", len(ordered))
	}
	if ordered[0].ECHEnabled {
		t.Fatal("expected ECHEnabled=false when global ECH toggle is off")
	}

	// Export -> Import round-trip
	uri := exportAetherURI(cfg)
	if !strings.HasPrefix(uri, "aether://") {
		t.Fatalf("invalid URI prefix: %s", uri)
	}
	parsed, err := importAetherURI(uri, defaultDesktopConfig())
	if err != nil {
		t.Fatalf("importAetherURI failed: %v", err)
	}
	if parsed.PSK != cfg.PSK || parsed.ALPNMode != "h3" || parsed.Transport != "h3" || len(parsed.Endpoints) != 2 {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}

	// Android primary_url/fallback_url format compatibility
	androidJSON := `{"psk":"android-key","primary_url":"wss://one.example/ws/sync","fallback_url":"wss://two.example/ws/sync","pq_enabled":true,"block_dot":true}`
	androidURI := "aether://" + base64.RawURLEncoding.EncodeToString([]byte(androidJSON))
	fromAndroid, err := importAetherURI(androidURI, defaultDesktopConfig())
	if err != nil {
		t.Fatalf("import Android URI failed: %v", err)
	}
	if fromAndroid.PSK != "android-key" || len(fromAndroid.Endpoints) != 2 ||
		fromAndroid.Endpoints[0].URL != "wss://one.example/ws/sync" ||
		fromAndroid.Endpoints[1].URL != "wss://two.example/ws/sync" {
		t.Fatalf("Android URI import mismatch: %+v", fromAndroid)
	}
}

func TestDesktopUIServerSecurityAndCRUD(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)

	eng := NewDesktopEngine(defaultDesktopConfig())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := startUIServerOnListener(ln, eng, nil)
	defer srv.Close()

	hc := &http.Client{}

	// 1. GET / must inject meta aether-token and security headers
	resp, err := hc.Get(srv.URL() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", resp.StatusCode)
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %+v", resp.Header)
	}
	if !bytes.Contains(body, []byte(`<meta name="aether-token" content="`+srv.Token()+`" />`)) {
		t.Fatal("GET / did not inject aether-token meta tag")
	}

	// 2. Unauthenticated GET /api/state MUST return 403 Forbidden
	rNoTok, err := hc.Get(srv.URL() + "/api/state")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	rNoTok.Body.Close()
	if rNoTok.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without token, got %d", rNoTok.StatusCode)
	}

	// 3. Cross-origin / DNS-rebinding requests MUST return 403 Forbidden even with token!
	reqEvilOrigin, _ := http.NewRequest(http.MethodGet, srv.URL()+"/api/state", nil)
	reqEvilOrigin.Header.Set("X-Aether-Token", srv.Token())
	reqEvilOrigin.Header.Set("Origin", "https://evil.example")
	rEvilOrig, _ := hc.Do(reqEvilOrigin)
	rEvilOrig.Body.Close()
	if rEvilOrig.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for evil Origin, got %d", rEvilOrig.StatusCode)
	}

	reqEvilSFS, _ := http.NewRequest(http.MethodGet, srv.URL()+"/api/state", nil)
	reqEvilSFS.Header.Set("X-Aether-Token", srv.Token())
	reqEvilSFS.Header.Set("Sec-Fetch-Site", "cross-site")
	rEvilSFS, _ := hc.Do(reqEvilSFS)
	rEvilSFS.Body.Close()
	if rEvilSFS.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", rEvilSFS.StatusCode)
	}

	reqRebind, _ := http.NewRequest(http.MethodGet, srv.URL()+"/api/state", nil)
	reqRebind.Host = "evil-rebind.example:17890"
	reqRebind.Header.Set("X-Aether-Token", srv.Token())
	rRebind, _ := hc.Do(reqRebind)
	rRebind.Body.Close()
	if rRebind.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS-rebinding Host, got %d", rRebind.StatusCode)
	}

	// 4. Valid token + valid localhost host succeeds, and POST /api/config with empty endpoints persists []
	reqOK, _ := http.NewRequest(http.MethodPost, srv.URL()+"/api/config", strings.NewReader(`{"psk":"abc","endpoints":[]}`))
	reqOK.Header.Set("X-Aether-Token", srv.Token())
	reqOK.Header.Set("Content-Type", "application/json")
	rOK, err := hc.Do(reqOK)
	if err != nil {
		t.Fatalf("valid POST /api/config: %v", err)
	}
	var out struct {
		OK     bool          `json:"ok"`
		Config DesktopConfig `json:"config"`
	}
	_ = json.NewDecoder(rOK.Body).Decode(&out)
	rOK.Body.Close()
	if rOK.StatusCode != http.StatusOK || !out.OK || len(out.Config.Endpoints) != 0 {
		t.Fatalf("unexpected POST /api/config response: status=%d out=%+v", rOK.StatusCode, out)
	}
}

func TestDesktopPerNodeOverridesAndSignedHTTPSync(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)

	// 1. Verify buildOrderedEndpoints preserves per-node Transport, Fingerprint, CustomPath, HostHeader, SNIHost
	cfg := defaultDesktopConfig()
	cfg.PSK = "sync-psk-desktop-71"
	cfg.Transport = "auto"
	cfg.Fingerprint = "chrome"
	cfg.CustomPath = "/ws/sync"
	cfg.Endpoints = []carrier.Endpoint{
		{
			Name:        "Edge",
			URL:         "wss://edge.example/ws/sync",
			Transport:   "h3",
			Fingerprint: "firefox",
			CustomPath:  "/api/v2/events",
			SNIHost:     "sni.example",
			HostHeader:  "host.example",
			ResolveIP:   "104.16.1.1",
		},
		{
			Name: "Direct",
			URL:  "wss://direct.example/ws/sync",
		},
	}
	ordered := buildOrderedEndpoints(cfg, "")
	if len(ordered) != 2 {
		t.Fatalf("expected 2 endpoints, got %d", len(ordered))
	}
	if ordered[0].Transport != "h3" || ordered[0].Fingerprint != "firefox" || ordered[0].CustomPath != "/api/v2/events" {
		t.Fatalf("per-node overrides were clobbered: %+v", ordered[0])
	}
	if ordered[1].Transport != "auto" || ordered[1].Fingerprint != "chrome" {
		t.Fatalf("node 2 should inherit global defaults: %+v", ordered[1])
	}

	// 2. Full v7 URI roundtrip with fragment suffix and DNS/adblock/profile fields
	cfg.DNSPreset = "custom"
	cfg.CustomDNS = "9.9.9.9:53"
	cfg.AdblockSNI = true
	cfg.ProtocolProfile = "ghost"
	uri := exportAetherURI(cfg) + "#MyProfile"
	imp, err := importAetherURI(uri, defaultDesktopConfig())
	if err != nil {
		t.Fatalf("importAetherURI: %v", err)
	}
	if imp.DNSPreset != "custom" || imp.CustomDNS != "9.9.9.9:53" || !imp.AdblockSNI || imp.ProtocolProfile != "ghost" {
		t.Fatalf("v7 fields lost in roundtrip: %+v", imp)
	}
	if len(imp.Endpoints) != 2 || imp.Endpoints[0].Transport != "h3" || imp.Endpoints[0].CustomPath != "/api/v2/events" {
		t.Fatalf("per-node overrides lost in URI roundtrip: %+v", imp.Endpoints)
	}

	// 3. Bidirectional signed /cfg HTTP Push & Pull against mock server
	serverDNS := "cloudflare"
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws/sync/cfg" {
			http.NotFound(w, r)
			return
		}
		ts := r.Header.Get("X-Sync-Ts")
		sig := r.Header.Get("X-Sync-Auth")
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		mac := hmac.New(sha256.New, []byte(cfg.PSK))
		mac.Write([]byte("aether-http-sync-v1:" + r.Method + ":" + ts + ":" + hex.EncodeToString(sum[:])))
		if sig != hex.EncodeToString(mac.Sum(nil)) {
			w.WriteHeader(http.StatusOK)
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>decoy</html>"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"updated_at":         1700000000000,
				"dns_preset":         serverDNS,
				"rekey_interval_min": -1,
				"adblock_sni":        true,
			})
			return
		}
		var patch map[string]any
		_ = json.Unmarshal(body, &patch)
		if d, ok := patch["dns_preset"].(string); ok && d != "" {
			serverDNS = d
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"sync_config": map[string]any{
				"updated_at": 1700000001000,
				"dns_preset": serverDNS,
			},
		})
	}))
	defer mockSrv.Close()

	syncCfg := defaultDesktopConfig()
	syncCfg.PSK = cfg.PSK
	syncCfg.DNSPreset = "adguard"
	syncCfg.Endpoints = []carrier.Endpoint{{Name: "Mock", URL: "ws" + strings.TrimPrefix(mockSrv.URL, "http") + "/ws/sync"}}
	eng := NewDesktopEngine(syncCfg)

	pulled, err := eng.PullFromServer()
	if err != nil {
		t.Fatalf("PullFromServer: %v", err)
	}
	if pulled.DNSPreset != "cloudflare" || pulled.RekeyIntervalMin != -1 || !pulled.AdblockSNI {
		t.Fatalf("PullFromServer mismatch: %+v", pulled)
	}

	pulled.DNSPreset = "google"
	_ = eng.SaveConfig(pulled)
	pushed, err := eng.PushToServer()
	if err != nil {
		t.Fatalf("PushToServer: %v", err)
	}
	if pushed.DNSPreset != "google" || serverDNS != "google" {
		t.Fatalf("PushToServer mismatch: pushed=%q serverDNS=%q", pushed.DNSPreset, serverDNS)
	}
}

func TestV14ParityQRAndProxySplitRouting(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)

	// 1. Legacy "media" normalizes to "prism", and all v14 fields + split-routing rules round-trip via aether:// URI.
	cfg := defaultDesktopConfig()
	cfg.PSK = "v14-prism-secret-key"
	cfg.Transport = "media"
	cfg.ProtocolProfile = "prism"
	cfg.DNSPreset = "adguard_doq"
	cfg.PQEnabled = true
	cfg.PQLevel = "1024"
	cfg.RecordSplit = true
	cfg.WireMask = true
	cfg.MorphMode = "video"
	cfg.RedundantCtrl = true
	cfg.FECMode = "always"
	cfg.TOTPPaths = true
	cfg.ZeroRTT = true
	cfg.AsymmetricSwarm = true
	cfg.AdblockSNI = true
	cfg.AdblockBlock = []string{"ads.bad.example"}
	cfg.AdblockAllow = []string{"ok.good.example"}
	cfg.DirectDomains = []string{"bank.local"}
	cfg.ProxyDomains = []string{"openai.com"}
	cfg.BlockDomains = []string{"blocked.test"}
	cfg.DirectCIDRs = []string{"10.0.0.0/8"}
	cfg.Endpoints = []carrier.Endpoint{{Name: "Prism Edge", URL: "wss://edge.example/ws/sync", ResolveIP: "saas.sin.fan"}}
	normalizeConfig(&cfg)

	if cfg.Transport != "prism" {
		t.Fatalf("expected legacy media -> prism, got %q", cfg.Transport)
	}
	if tunMTUForConfig(cfg) != 1360 {
		t.Fatalf("expected 1360 MTU for prism, got %d", tunMTUForConfig(cfg))
	}

	uri := exportAetherURI(cfg)
	imp, err := importAetherURI(uri, defaultDesktopConfig())
	if err != nil {
		t.Fatalf("importAetherURI v14: %v", err)
	}
	if imp.Transport != "prism" || imp.DNSPreset != "adguard_doq" || imp.PQLevel != "1024" || !imp.PQEnabled ||
		!imp.RecordSplit || !imp.WireMask || imp.MorphMode != "video" || !imp.RedundantCtrl ||
		imp.FECMode != "always" || !imp.TOTPPaths || !imp.ZeroRTT || !imp.AsymmetricSwarm ||
		len(imp.BlockDomains) != 1 || imp.BlockDomains[0] != "blocked.test" ||
		len(imp.DirectCIDRs) != 1 || imp.DirectCIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("v14 URI round-trip mismatch: %+v", imp)
	}

	// 2. Pure-Go QR encoder + /api/export-qr endpoint produce valid CSP-safe SVG data URI.
	eng := NewDesktopEngine(imp)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := startUIServerOnListener(ln, eng, nil)
	defer srv.Close()

	reqQR, _ := http.NewRequest(http.MethodGet, srv.URL()+"/api/export-qr", nil)
	reqQR.Header.Set("X-Aether-Token", srv.Token())
	respQR, err := http.DefaultClient.Do(reqQR)
	if err != nil {
		t.Fatalf("GET /api/export-qr: %v", err)
	}
	var qrOut struct {
		OK         bool   `json:"ok"`
		URI        string `json:"uri"`
		SVGDataURI string `json:"svg_data_uri"`
	}
	_ = json.NewDecoder(respQR.Body).Decode(&qrOut)
	respQR.Body.Close()
	if respQR.StatusCode != http.StatusOK || !qrOut.OK || !strings.HasPrefix(qrOut.SVGDataURI, "data:image/svg+xml;base64,") {
		t.Fatalf("invalid /api/export-qr response: status=%d out=%+v", respQR.StatusCode, qrOut)
	}
	svgBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(qrOut.SVGDataURI, "data:image/svg+xml;base64,"))
	if err != nil || !bytes.Contains(svgBytes, []byte("<svg")) || !bytes.Contains(svgBytes, []byte("</svg>")) {
		t.Fatalf("decoded QR SVG invalid: err=%v len=%d", err, len(svgBytes))
	}

	// 3. LocalProxy enforces BLOCK split-routing rule with HTTP 403 Forbidden locally.
	lp, err := StartLocalProxy("127.0.0.1:0", nil, imp, "")
	if err != nil {
		t.Fatalf("StartLocalProxy: %v", err)
	}
	defer lp.Close()

	conn, err := net.Dial("tcp", lp.Addr())
	if err != nil {
		t.Fatalf("dial local proxy: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n"))
	reply := make([]byte, 256)
	n, _ := conn.Read(reply)
	if !strings.Contains(string(reply[:n]), "403 Forbidden") {
		t.Fatalf("expected 403 Forbidden for blocked.test, got %q", string(reply[:n]))
	}
}
