package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/session"
)

func signClientSyncRequest(method, psk string, ts int64, body []byte) (string, string) {
	tsStr := strconv.FormatInt(ts, 10)
	bodySum := sha256.Sum256(body)
	msg := "aether-http-sync-v1:" + method + ":" + tsStr + ":" + hex.EncodeToString(bodySum[:])
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte(msg))
	return tsStr, hex.EncodeToString(mac.Sum(nil))
}

func TestClientSyncHTTPRouteSecurityAndDNSSync(t *testing.T) {
	const psk = "unit-psk-sync-123"
	const adminKey = "unit-admin-key-999"
	srv := NewServer(psk, adminKey, "/ws/sync", false, true, true, []string{"94.140.14.14:53", "94.140.15.15:53"}, "")
	defer srv.CloseAll()

	tsrv := httptest.NewServer(srv)
	defer tsrv.Close()
	hc := tsrv.Client()

	// 1. Unsigned GET /ws/sync/cfg must return stealth HTML decoy (no info leak)
	resp, err := hc.Get(tsrv.URL + "/ws/sync/cfg")
	if err != nil {
		t.Fatalf("unsigned GET /cfg: %v", err)
	}
	resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("expected stealth text/html decoy on unsigned GET /cfg, got %q", ct)
	}

	// 2. Stale timestamp or bad HMAC must also return stealth HTML decoy
	staleTS, staleSig := signClientSyncRequest(http.MethodGet, psk, time.Now().Unix()-600, nil)
	reqStale, _ := http.NewRequest(http.MethodGet, tsrv.URL+"/ws/sync/cfg", nil)
	reqStale.Header.Set("X-Sync-Ts", staleTS)
	reqStale.Header.Set("X-Sync-Auth", staleSig)
	respStale, err := hc.Do(reqStale)
	if err != nil {
		t.Fatalf("stale GET /cfg: %v", err)
	}
	respStale.Body.Close()
	if ct := respStale.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("expected stealth text/html decoy on stale timestamp, got %q", ct)
	}

	// 3. Valid HMAC-signed GET /ws/sync/cfg returns JSON SyncConfig with initial adguard preset
	nowTS, goodSig := signClientSyncRequest(http.MethodGet, psk, time.Now().Unix(), nil)
	reqGet, _ := http.NewRequest(http.MethodGet, tsrv.URL+"/ws/sync/cfg", nil)
	reqGet.Header.Set("X-Sync-Ts", nowTS)
	reqGet.Header.Set("X-Sync-Auth", goodSig)
	rGet, err := hc.Do(reqGet)
	if err != nil {
		t.Fatalf("signed GET /cfg: %v", err)
	}
	var gotCfg SyncConfig
	if err := json.NewDecoder(rGet.Body).Decode(&gotCfg); err != nil {
		rGet.Body.Close()
		t.Fatalf("decode GET /cfg: %v", err)
	}
	rGet.Body.Close()
	if gotCfg.DNSPreset != "adguard" || len(gotCfg.UpstreamDNS) == 0 || gotCfg.UpstreamDNS[0] != "94.140.14.14:53" {
		t.Fatalf("unexpected initial GET /cfg: %+v", gotCfg)
	}

	// Helper to send signed POST /ws/sync/cfg
	postSigned := func(patchJSON string) SyncConfig {
		body := []byte(patchJSON)
		tsStr, sig := signClientSyncRequest(http.MethodPost, psk, time.Now().Unix(), body)
		req, _ := http.NewRequest(http.MethodPost, tsrv.URL+"/ws/sync/cfg", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Sync-Ts", tsStr)
		req.Header.Set("X-Sync-Auth", sig)
		res, err := hc.Do(req)
		if err != nil {
			t.Fatalf("signed POST /cfg: %v", err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("POST /cfg status=%d body=%s", res.StatusCode, raw)
		}
		var out struct {
			OK         bool       `json:"ok"`
			SyncConfig SyncConfig `json:"sync_config"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || !out.OK {
			t.Fatalf("decode POST /cfg: err=%v raw=%s", err, raw)
		}
		return out.SyncConfig
	}

	// 4. Switch DNS preset to cloudflare
	afterCF := postSigned(`{"dns_preset":"cloudflare"}`)
	if afterCF.DNSPreset != "cloudflare" || len(afterCF.UpstreamDNS) < 1 || afterCF.UpstreamDNS[0] != "1.1.1.1:53" {
		t.Fatalf("expected cloudflare preset, got %+v", afterCF)
	}
	if ups := srv.dnsCache.Upstreams(); len(ups) < 1 || ups[0] != "1.1.1.1:53" {
		t.Fatalf("expected dnsCache upstreams updated to 1.1.1.1:53, got %v", ups)
	}

	// 5. SSRF custom_dns must be rejected cleanly (keeping cloudflare)
	afterSSRF := postSigned(`{"dns_preset":"custom","custom_dns":"127.0.0.1:53,169.254.169.254:53"}`)
	if afterSSRF.DNSPreset != "cloudflare" || afterSSRF.UpstreamDNS[0] != "1.1.1.1:53" {
		t.Fatalf("SSRF custom_dns should have been rejected! got %+v", afterSSRF)
	}

	// 6. Valid public custom_dns succeeds AND decoy_url is ignored (admin-only!)
	afterCustom := postSigned(`{"dns_preset":"custom","custom_dns":"9.9.9.9:53","decoy_url":"https://evil.example"}`)
	if afterCustom.DNSPreset != "custom" || len(afterCustom.UpstreamDNS) != 1 || afterCustom.UpstreamDNS[0] != "9.9.9.9:53" {
		t.Fatalf("expected custom 9.9.9.9:53, got %+v", afterCustom)
	}
	if afterCustom.DecoyURL != "" {
		t.Fatalf("non-admin POST /cfg modified admin-only decoy_url to %q", afterCustom.DecoyURL)
	}
	if ups := srv.dnsCache.Upstreams(); len(ups) != 1 || ups[0] != "9.9.9.9:53" {
		t.Fatalf("expected dnsCache upstreams updated to 9.9.9.9:53, got %v", ups)
	}
}

func TestInTunnelPullAndDNSSync(t *testing.T) {
	const psk = "unit-psk-tunnel-sync"
	srv := NewServer(psk, "unit-admin-tunnel", "/ws/sync", false, true, true, []string{"94.140.14.14:53"}, "")
	defer srv.CloseAll()

	tsrv := httptest.NewServer(srv)
	defer tsrv.Close()
	wsURL := "ws" + strings.TrimPrefix(tsrv.URL, "http") + "/ws/sync"

	var syncMu sync.Mutex
	var lastPayload []byte
	syncCh := make(chan SyncConfig, 4)

	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:      psk,
		Carriers: 1,
		Endpoints: []carrier.Endpoint{
			{Name: "test", URL: wsURL, Transport: "ws", Priority: 0},
		},
		OnConfigSync: func(payload []byte) {
			syncMu.Lock()
			lastPayload = append([]byte(nil), payload...)
			syncMu.Unlock()
			var sc SyncConfig
			if json.Unmarshal(payload, &sc) == nil {
				select {
				case syncCh <- sc:
				default:
				}
			}
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("mgr.Start: %v", err)
	}
	sess, err := mgr.Session()
	if err != nil {
		t.Fatalf("mgr.Session: %v", err)
	}

	// 1. Send {"pull":true} even though s.cfgModified is still false -> server must reply with current SyncConfig!
	if err := sess.SendConfigSync([]byte(`{"pull":true}`)); err != nil {
		t.Fatalf("SendConfigSync pull: %v", err)
	}
	select {
	case pulled := <-syncCh:
		if pulled.DNSPreset != "adguard" || len(pulled.UpstreamDNS) == 0 || pulled.UpstreamDNS[0] != "94.140.14.14:53" {
			t.Fatalf("unexpected pulled config: %+v (raw=%s)", pulled, lastPayload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-tunnel pull reply")
	}

	// 2. Push {"dns_preset":"google"} in-tunnel -> server must update upstreamDNS & dnsCache
	if err := sess.SendConfigSync([]byte(`{"dns_preset":"google"}`)); err != nil {
		t.Fatalf("SendConfigSync dns_preset: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.getSyncConfig().DNSPreset == "google" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	cur := srv.getSyncConfig()
	if cur.DNSPreset != "google" || len(cur.UpstreamDNS) < 1 || cur.UpstreamDNS[0] != "8.8.8.8:53" {
		t.Fatalf("expected server DNS preset google, got %+v", cur)
	}
	if ups := srv.dnsCache.Upstreams(); len(ups) < 1 || ups[0] != "8.8.8.8:53" {
		t.Fatalf("expected dnsCache updated to 8.8.8.8:53, got %v", ups)
	}
}

func TestV71ServerFixesStripedModeTrimmedPSKCustomDNSAndUDPAdblock(t *testing.T) {
	// 1. Trimmed PSK + custom UPSTREAM_DNS detection in NewServer
	srv := NewServer("  trimmed-psk-v71 \n", "admin-v71", "/ws/sync", false, true, true, []string{"9.9.9.9:53"}, "")
	defer srv.CloseAll()

	sc := srv.getSyncConfig()
	if sc.DNSPreset != "custom" || sc.CustomDNS != "9.9.9.9:53" {
		t.Fatalf("expected custom DNS preset 9.9.9.9:53, got preset=%q custom=%q", sc.DNSPreset, sc.CustomDNS)
	}
	if string(srv.psk) != "trimmed-psk-v71" {
		t.Fatalf("expected trimmed PSK, got %q", string(srv.psk))
	}

	tsrv := httptest.NewServer(srv)
	defer tsrv.Close()
	hc := tsrv.Client()

	// 2. Signed GET /ws/sync/cfg with trimmed PSK succeeds
	tsStr, sig := signClientSyncRequest(http.MethodGet, "trimmed-psk-v71", time.Now().Unix(), nil)
	req, _ := http.NewRequest(http.MethodGet, tsrv.URL+"/ws/sync/cfg", nil)
	req.Header.Set("X-Sync-Ts", tsStr)
	req.Header.Set("X-Sync-Auth", sig)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET /cfg with trimmed PSK: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON 200 OK with trimmed PSK, got status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// 3. Admin API auth (SHA-256 constant-time) + custom_path reflected in ws_url
	adminResp, err := hc.Get(tsrv.URL + "/wrong-admin-key/api/stats")
	if err != nil {
		t.Fatalf("wrong admin GET: %v", err)
	}
	adminResp.Body.Close()
	if !strings.Contains(adminResp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("wrong admin key must return stealth HTML, got %q", adminResp.Header.Get("Content-Type"))
	}

	cp := "/api/v2/events"
	_, _ = srv.applySyncPatch(SyncPatch{CustomPath: &cp, StripedMode: "smart"}, [16]byte{}, false, true)
	goodAdmin, err := hc.Get(tsrv.URL + "/admin-v71/api/stats")
	if err != nil {
		t.Fatalf("good admin GET: %v", err)
	}
	var statsBody struct {
		Version string `json:"version"`
		WSURL   string `json:"ws_url"`
	}
	_ = json.NewDecoder(goodAdmin.Body).Decode(&statsBody)
	goodAdmin.Body.Close()
	if statsBody.Version != serverVersion || !strings.HasSuffix(statsBody.WSURL, "/api/v2/events") {
		t.Fatalf("unexpected statsBody: %+v", statsBody)
	}

	// 4. UDP/QUIC adblock blocks known ad host and records blocked connection
	wsURL := "ws" + strings.TrimPrefix(tsrv.URL, "http") + "/api/v2/events"
	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:      "trimmed-psk-v71",
		Carriers: 1,
		Endpoints: []carrier.Endpoint{
			{Name: "test", URL: wsURL, Transport: "ws", Priority: 0},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("mgr.Start: %v", err)
	}
	// Send a QUIC/UDP:443 packet addressed to an ad domain (as FakeIP clients do)
	if err := mgr.SendUDP(77, "doubleclick.net", 443, []byte("quic-client-hello")); err != nil {
		t.Fatalf("SendUDP: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	foundBlocked := false
	for time.Now().Before(deadline) && !foundBlocked {
		srv.mu.Lock()
		for _, ss := range srv.sessions {
			for _, rec := range ss.sess.RecentConns() {
				if rec.Status == "BLOCKED" && rec.Host == "doubleclick.net" && rec.Port == 443 {
					foundBlocked = true
					break
				}
			}
		}
		srv.mu.Unlock()
		if !foundBlocked {
			time.Sleep(25 * time.Millisecond)
		}
	}
	if !foundBlocked {
		t.Fatal("expected UDP:443 ad domain doubleclick.net to be blocked and recorded by adblockSNI")
	}
}

func TestSyncClearAdblockEmitsEmptyArraysAndMonotonicTimestamp(t *testing.T) {
	psk := "test-sync-clear-v904"
	srv := NewServer(psk, "admin-key-904", "/ws/sync", true, true, true, []string{"1.1.1.1:53"}, "")
	defer srv.CloseAll()

	// 1. Set custom adblock lists and custom_path + session_ttl_sec via non-admin PSK patch
	cp := "/api/v2/events"
	ttl := 120
	blk := FlexibleStringList{"ads.example.com", "track.example.net"}
	alw := FlexibleStringList{"ok.example.com"}
	cfg1, err := srv.applySyncPatch(SyncPatch{
		ProtocolProfile: "mux",
		Transport:       "h3", // overrides mux preset -> must recompute to "custom"!
		CustomPath:      &cp,
		SessionTTLSec:   &ttl,
		AdblockBlock:    &blk,
		AdblockAllow:    &alw,
	}, [16]byte{}, false, false)
	if err != nil {
		t.Fatalf("applySyncPatch 1: %v", err)
	}
	if cfg1.ProtocolProfile != "custom" {
		t.Fatalf("expected protocol_profile=custom after overriding mux transport, got %q", cfg1.ProtocolProfile)
	}
	if cfg1.CustomPath != "/api/v2/events" || cfg1.SessionTTLSec != 120 {
		t.Fatalf("expected PSK-authenticated custom_path and session_ttl_sec to apply, got path=%q ttl=%d", cfg1.CustomPath, cfg1.SessionTTLSec)
	}

	// 2. Clear both custom adblock lists and verify JSON explicitly emits [] (never omitted or null)
	empty := FlexibleStringList{}
	cfg2, err := srv.applySyncPatch(SyncPatch{
		AdblockBlock: &empty,
		AdblockAllow: &empty,
	}, [16]byte{}, false, false)
	if err != nil {
		t.Fatalf("applySyncPatch 2: %v", err)
	}
	if cfg2.UpdatedAt <= cfg1.UpdatedAt {
		t.Fatalf("expected strictly monotonic updated_at: %d <= %d", cfg2.UpdatedAt, cfg1.UpdatedAt)
	}
	raw, err := json.Marshal(cfg2)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	s := string(raw)
	if !strings.Contains(s, `"adblock_block":[]`) || !strings.Contains(s, `"adblock_allow":[]`) {
		t.Fatalf("expected cleared adblock lists to serialize explicitly as [], got: %s", s)
	}
}

func TestV15StrataVortexWSWireMaskAdminHardeningReplayAndPersistence(t *testing.T) {
	const psk = "v15-strata-hardening-psk-secret-999"
	const adminKey = "v15-admin-key-secret-777"

	// Local TCP echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := strconv.Atoi(echoPortStr)

	// 1. Test runtime config persistence across NewServer restarts
	stateFile := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("STATE_PATH", stateFile)

	srv1 := NewServer(psk, adminKey, "/ws/sync", true, true, true, []string{"94.140.14.14:53"}, "")
	_, err = srv1.applySyncPatch(SyncPatch{ProtocolProfile: "strata", DNSPreset: "adguard_doq"}, [16]byte{}, false, true)
	if err != nil {
		srv1.CloseAll()
		t.Fatalf("applySyncPatch strata: %v", err)
	}
	// Wait briefly for async savePersistedConfig
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(stateFile); err == nil && st.Size() > 10 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv1.CloseAll()

	srv := NewServer(psk, adminKey, "/ws/sync", true, false, false, []string{"1.1.1.1:53"}, "")
	defer srv.CloseAll()
	loaded := srv.getSyncConfig()
	if loaded.Transport != "strata" || loaded.ProtocolProfile != "strata" || loaded.DNSPreset != "adguard_doq" || loaded.WindowProfile != "auto" || loaded.StripedMode != "smart" {
		t.Fatalf("persisted config not restored on restart: %+v", loaded)
	}

	tsrv := httptest.NewServer(srv)
	defer tsrv.Close()
	hc := tsrv.Client()

	// 2. Dashboard auth hardening: no plaintext PSK in /api/stats, /api/provision returns PSK, X-Admin-Key & cookie work, CSRF rejected
	reqStats, _ := http.NewRequest(http.MethodGet, tsrv.URL+"/api/stats", nil)
	reqStats.Header.Set("X-Admin-Key", adminKey)
	resStats, err := hc.Do(reqStats)
	if err != nil {
		t.Fatalf("X-Admin-Key /api/stats: %v", err)
	}
	rawStats, _ := io.ReadAll(resStats.Body)
	resStats.Body.Close()
	if resStats.StatusCode != http.StatusOK || strings.Contains(string(rawStats), psk) || !strings.Contains(string(rawStats), `"psk_set":true`) {
		t.Fatalf("/api/stats leaked psk or failed: status=%d body=%s", resStats.StatusCode, string(rawStats))
	}

	// GET /{adminKey}/ sets HttpOnly session cookie
	resDash, err := hc.Get(tsrv.URL + "/" + adminKey + "/")
	if err != nil {
		t.Fatalf("GET dashboard: %v", err)
	}
	resDash.Body.Close()
	var adminCookie *http.Cookie
	for _, c := range resDash.Cookies() {
		if c.Name == "aether_admin" {
			adminCookie = c
		}
	}
	if adminCookie == nil || !adminCookie.HttpOnly {
		t.Fatalf("expected HttpOnly aether_admin cookie, got %v", resDash.Cookies())
	}

	// Cookie auth on /api/provision returns PSK
	reqProv, _ := http.NewRequest(http.MethodGet, tsrv.URL+"/api/provision", nil)
	reqProv.AddCookie(adminCookie)
	resProv, err := hc.Do(reqProv)
	if err != nil {
		t.Fatalf("cookie /api/provision: %v", err)
	}
	var provBody struct {
		PSK string `json:"psk"`
	}
	_ = json.NewDecoder(resProv.Body).Decode(&provBody)
	resProv.Body.Close()
	if resProv.StatusCode != http.StatusOK || provBody.PSK != psk {
		t.Fatalf("expected PSK from /api/provision, got status=%d psk=%q", resProv.StatusCode, provBody.PSK)
	}

	// Cross-site POST to admin API must be rejected with 403
	reqCSRF, _ := http.NewRequest(http.MethodPost, tsrv.URL+"/api/dns/flush", nil)
	reqCSRF.AddCookie(adminCookie)
	reqCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
	resCSRF, err := hc.Do(reqCSRF)
	if err != nil {
		t.Fatalf("CSRF POST: %v", err)
	}
	resCSRF.Body.Close()
	if resCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site POST, got %d", resCSRF.StatusCode)
	}

	// 3. Replay rejection on duplicate POST /ws/sync/cfg
	body := []byte(`{"padding_mode":"stealth"}`)
	tsStr, sig := signClientSyncRequest(http.MethodPost, psk, time.Now().Unix(), body)
	req1, _ := http.NewRequest(http.MethodPost, tsrv.URL+"/ws/sync/cfg", bytes.NewReader(body))
	req1.Header.Set("X-Sync-Ts", tsStr)
	req1.Header.Set("X-Sync-Auth", sig)
	r1, err := hc.Do(req1)
	if err != nil {
		t.Fatalf("POST /cfg 1: %v", err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK || !strings.Contains(r1.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON 200 on first POST /cfg, got status=%d ct=%q", r1.StatusCode, r1.Header.Get("Content-Type"))
	}
	req2, _ := http.NewRequest(http.MethodPost, tsrv.URL+"/ws/sync/cfg", bytes.NewReader(body))
	req2.Header.Set("X-Sync-Ts", tsStr)
	req2.Header.Set("X-Sync-Auth", sig)
	r2, err := hc.Do(req2)
	if err != nil {
		t.Fatalf("POST /cfg replay: %v", err)
	}
	r2.Body.Close()
	if !strings.Contains(r2.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("expected stealth HTML decoy on replayed POST /cfg, got ct=%q", r2.Header.Get("Content-Type"))
	}

	// 4. End-to-end Aether-Strata swarm stream proxy + SyncAckSeq verification
	wsURL := "ws" + strings.TrimPrefix(tsrv.URL, "http") + "/ws/sync"
	ackCh := make(chan int64, 4)
	strataMgr, err := session.NewClientManager(session.ClientConfig{
		PSK:           psk,
		Carriers:      3,
		StripedMode:   "smart",
		WindowProfile: "auto",
		Endpoints: []carrier.Endpoint{
			{Name: "strata-test", URL: wsURL, Transport: "strata", WireMask: true, Priority: 0},
		},
		OnConfigSync: func(payload []byte) {
			var sc SyncConfig
			if json.Unmarshal(payload, &sc) == nil && sc.SyncAckSeq > 0 {
				select {
				case ackCh <- sc.SyncAckSeq:
				default:
				}
			}
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager(strata): %v", err)
	}
	defer strataMgr.Close()
	sctx, scancel := context.WithTimeout(context.Background(), 6*time.Second)
	if err := strataMgr.Start(sctx); err != nil {
		scancel()
		t.Fatalf("strataMgr.Start: %v", err)
	}
	scancel()

	// Verify SyncAckSeq echo on live patch
	if err := strataMgr.SendConfigSync([]byte(`{"window_profile":"balanced","sync_seq":42}`)); err != nil {
		t.Fatalf("strata SendConfigSync: %v", err)
	}
	select {
	case gotAck := <-ackCh:
		if gotAck != 42 {
			t.Fatalf("expected SyncAckSeq 42, got %d", gotAck)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SyncAckSeq=42")
	}

	octx, ocancel := context.WithTimeout(context.Background(), 5*time.Second)
	st, err := strataMgr.OpenStream(octx, echoHost, uint16(echoPort))
	ocancel()
	if err != nil {
		t.Fatalf("strata OpenStream: %v", err)
	}
	payload := bytes.Repeat([]byte("AETHER-STRATA-V15-MULTI-ALPN!"), 3000)
	wErrCh := make(chan error, 1)
	go func() {
		if _, werr := st.Write(payload); werr != nil {
			wErrCh <- werr
			return
		}
		wErrCh <- st.CloseWrite()
	}()
	echoed, err := io.ReadAll(st)
	st.Close()
	if err != nil || <-wErrCh != nil || !bytes.Equal(echoed, payload) {
		t.Fatalf("strata echo failed: err=%v len=%d/%d", err, len(echoed), len(payload))
	}

	// 4b. End-to-end Aether-Vortex stream proxy with WireMask
	vortexMgr, err := session.NewClientManager(session.ClientConfig{
		PSK:      psk,
		Carriers: 2,
		Endpoints: []carrier.Endpoint{
			{Name: "vortex-test", URL: wsURL, Transport: "vortex", WireMask: true, Priority: 0},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager(vortex): %v", err)
	}
	defer vortexMgr.Close()
	vctx, vcancel := context.WithTimeout(context.Background(), 6*time.Second)
	if err := vortexMgr.Start(vctx); err != nil {
		vcancel()
		t.Fatalf("vortexMgr.Start: %v", err)
	}
	vcancel()
	octxV, ocancelV := context.WithTimeout(context.Background(), 5*time.Second)
	stV, err := vortexMgr.OpenStream(octxV, echoHost, uint16(echoPort))
	ocancelV()
	if err != nil {
		t.Fatalf("vortex OpenStream: %v", err)
	}
	vPayload := bytes.Repeat([]byte("AETHER-VORTEX-V15-STREAMING!"), 2000)
	vErrCh := make(chan error, 1)
	go func() {
		if _, werr := stV.Write(vPayload); werr != nil {
			vErrCh <- werr
			return
		}
		vErrCh <- stV.CloseWrite()
	}()
	vEchoed, err := io.ReadAll(stV)
	stV.Close()
	if err != nil || <-vErrCh != nil || !bytes.Equal(vEchoed, vPayload) {
		t.Fatalf("vortex echo failed: err=%v len=%d/%d", err, len(vEchoed), len(vPayload))
	}

	// 5. End-to-end WebSocket WireMask stream proxy
	wsMgr, err := session.NewClientManager(session.ClientConfig{
		PSK:      psk,
		Carriers: 1,
		Endpoints: []carrier.Endpoint{
			{Name: "ws-mask", URL: wsURL, Transport: "ws", WireMask: true, Priority: 0},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager(ws wiremask): %v", err)
	}
	defer wsMgr.Close()
	wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := wsMgr.Start(wctx); err != nil {
		wcancel()
		t.Fatalf("wsMgr.Start(wiremask): %v", err)
	}
	wcancel()
	octx2, ocancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	st2, err := wsMgr.OpenStream(octx2, echoHost, uint16(echoPort))
	ocancel2()
	if err != nil {
		t.Fatalf("ws wiremask OpenStream: %v", err)
	}
	msg2 := []byte("ws-wiremask-v14-verified")
	_, _ = st2.Write(msg2)
	_ = st2.CloseWrite()
	got2, _ := io.ReadAll(st2)
	st2.Close()
	if !bytes.Equal(got2, msg2) {
		t.Fatalf("ws wiremask echo mismatch: got %q want %q", got2, msg2)
	}
}

// TestClientSyncHTTPGoldenVectorsAndRevision verifies the exact cross-language PSK-HMAC signing
// formula shared with Android ConfigStore.buildHttpSyncSignature (empty GET + non-empty POST),
// confirms the expected updated_at revision is returned, and rejects the old swapped nonce/bodyHex order.
func TestClientSyncHTTPGoldenVectorsAndRevision(t *testing.T) {
	const (
		psk   = "test-golden-psk-0123456789"
		ts    = "1797418800"
		nonce = "0123456789abcdef"
	)
	// Fixed cross-language golden signatures verified identically in Android HorizonStateTest.
	const (
		wantGetSig  = "5e05e45825a90b3b06a06129065a6915119504e971b256ba57e9fa0f4ba13487"
		wantPostSig = "dbace4750e5eb62cc4e279d23cf544e3cd681b149da90340bdc2f12f5b041b49"
	)
	postBody := []byte(`{"gaming_mode":true,"sync_seq":7}`)

	sign := func(method, tsStr, nonceStr string, body []byte, swapped bool) string {
		bh := sha256.Sum256(body)
		bodyHex := hex.EncodeToString(bh[:])
		var msg string
		if swapped {
			msg = "aether-http-sync-v1:" + method + ":" + tsStr + ":" + nonceStr + ":" + bodyHex
		} else {
			msg = "aether-http-sync-v1:" + method + ":" + tsStr + ":" + bodyHex + ":" + nonceStr
		}
		mac := hmac.New(sha256.New, []byte(psk))
		mac.Write([]byte(msg))
		return hex.EncodeToString(mac.Sum(nil))
	}
	if got := sign("GET", ts, nonce, nil, false); got != wantGetSig {
		t.Fatalf("GET golden vector mismatch: got %s want %s", got, wantGetSig)
	}
	if got := sign("POST", ts, nonce, postBody, false); got != wantPostSig {
		t.Fatalf("POST golden vector mismatch: got %s want %s", got, wantPostSig)
	}

	srv := NewServer(psk, "admin-key-test", "/ws/sync", true, false, false, nil, "")
	liveTs := strconv.FormatInt(time.Now().Unix(), 10)

	// Negative control: old Android swapped format ($ts:$nonce:$bodyHex) MUST be rejected with decoy HTML.
	badReq := httptest.NewRequest(http.MethodPost, "http://example.com/ws/sync/cfg", bytes.NewReader(postBody))
	badReq.Header.Set("X-Sync-Ts", liveTs)
	badReq.Header.Set("X-Sync-Nonce", "badnonce00000001")
	badReq.Header.Set("X-Sync-Auth", sign("POST", liveTs, "badnonce00000001", postBody, true))
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if !strings.Contains(strings.ToLower(badRec.Header().Get("Content-Type")), "text/html") {
		t.Fatalf("expected swapped HMAC order to receive decoy text/html, got Content-Type=%q", badRec.Header().Get("Content-Type"))
	}

	// Valid POST with canonical format ($ts:$bodyHex:$nonce) MUST return JSON ok=true with revision updated_at > 0.
	postReq := httptest.NewRequest(http.MethodPost, "http://example.com/ws/sync/cfg", bytes.NewReader(postBody))
	postReq.Header.Set("X-Sync-Ts", liveTs)
	postReq.Header.Set("X-Sync-Nonce", "goodnonce0000001")
	postReq.Header.Set("X-Sync-Auth", sign("POST", liveTs, "goodnonce0000001", postBody, false))
	postRec := httptest.NewRecorder()
	srv.ServeHTTP(postRec, postReq)
	if !strings.Contains(strings.ToLower(postRec.Header().Get("Content-Type")), "application/json") {
		t.Fatalf("expected valid POST to return application/json, got %q body=%s", postRec.Header().Get("Content-Type"), postRec.Body.String())
	}
	var postResp struct {
		OK         bool       `json:"ok"`
		SyncConfig SyncConfig `json:"sync_config"`
	}
	if err := json.Unmarshal(postRec.Body.Bytes(), &postResp); err != nil {
		t.Fatalf("unmarshal POST resp: %v", err)
	}
	if !postResp.OK || !postResp.SyncConfig.GamingMode || postResp.SyncConfig.UpdatedAt <= 0 {
		t.Fatalf("unexpected POST response: %+v", postResp)
	}

	// Valid empty GET MUST return the exact same updated_at revision and gaming_mode=true.
	getReq := httptest.NewRequest(http.MethodGet, "http://example.com/ws/sync/cfg", nil)
	getReq.Header.Set("X-Sync-Ts", liveTs)
	getReq.Header.Set("X-Sync-Nonce", "goodnonce0000002")
	getReq.Header.Set("X-Sync-Auth", sign("GET", liveTs, "goodnonce0000002", nil, false))
	getRec := httptest.NewRecorder()
	srv.ServeHTTP(getRec, getReq)
	if !strings.Contains(strings.ToLower(getRec.Header().Get("Content-Type")), "application/json") {
		t.Fatalf("expected valid GET to return application/json, got %q", getRec.Header().Get("Content-Type"))
	}
	var getCfg SyncConfig
	if err := json.Unmarshal(getRec.Body.Bytes(), &getCfg); err != nil {
		t.Fatalf("unmarshal GET resp: %v", err)
	}
	if !getCfg.GamingMode || getCfg.UpdatedAt != postResp.SyncConfig.UpdatedAt {
		t.Fatalf("GET revision mismatch: got gaming=%v updated_at=%d want gaming=true updated_at=%d",
			getCfg.GamingMode, getCfg.UpdatedAt, postResp.SyncConfig.UpdatedAt)
	}
}
