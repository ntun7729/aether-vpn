package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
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
	if parsed.PSK != cfg.PSK || parsed.ALPNMode != "h3" || parsed.Transport != "quic" || len(parsed.Endpoints) != 2 {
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
