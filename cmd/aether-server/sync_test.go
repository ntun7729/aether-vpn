package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
