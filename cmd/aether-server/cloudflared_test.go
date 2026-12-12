package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestCloudflaredManagerEncryptedTokenAndEnvFallback(t *testing.T) {
	psk := []byte("test-psk-for-cf-tunnel-encryption-2026")
	t.Setenv("CF_TUNNEL_TOKEN", "env-token-1234567890abcdef")
	t.Setenv("CF_TUNNEL_PROTOCOL", "quic")

	t.Setenv("CF_KV_ACCOUNT_ID", "")
	t.Setenv("CF_KV_NAMESPACE_ID", "")
	t.Setenv("CF_KV_API_TOKEN", "")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "aether-config.json")

	mgr := NewCloudflaredManager(psk, NewStateStore(psk, cfgPath), false, nil)
	mgr.binPath = "" // avoid spawning real cloudflared during unit test

	st := mgr.Status()
	if !st.Configured || st.Source != "env" || st.Protocol != "quic" {
		t.Fatalf("expected env source quic, got %+v", st)
	}
	if st.MaskedPreview == "" || st.MaskedPreview == "env-token-1234567890abcdef" {
		t.Fatalf("expected masked preview, got %q", st.MaskedPreview)
	}

	// Save dashboard override token -> encrypted on disk, takes precedence over env
	st2, err := mgr.Apply("dash-token-xyz9876543210", "http2", false)
	if err != nil {
		t.Fatalf("Apply save failed: %v", err)
	}
	if st2.Source != "dashboard" || st2.Protocol != "http2" || !st2.Persisted {
		t.Fatalf("expected persisted dashboard override, got %+v", st2)
	}

	// Reload fresh manager from disk -> must decrypt and restore dashboard override
	mgr2 := NewCloudflaredManager(psk, NewStateStore(psk, cfgPath), false, nil)
	mgr2.binPath = ""
	stReload := mgr2.Status()
	if stReload.Source != "dashboard" || stReload.Protocol != "http2" {
		t.Fatalf("expected decrypted dashboard override after reload, got %+v", stReload)
	}

	// Clear override -> reverts cleanly to env token
	stCleared, err := mgr2.Apply("", "", true)
	if err != nil {
		t.Fatalf("Apply clear failed: %v", err)
	}
	if stCleared.Source != "env" || stCleared.Protocol != "quic" {
		t.Fatalf("expected fallback to env after clear, got %+v", stCleared)
	}
}

func TestExtractCloudflaredIngressHosts(t *testing.T) {
	consoleLine := `2026-12-10T09:18:00Z INF Updated to new configuration config="{\"ingress\":[{\"hostname\":\"cdn.tfuu.tech\",\"service\":\"https://127.0.0.1:8443\"},{\"hostname\":\"up.tfuu.tech\",\"service\":\"https://127.0.0.1:8443\"},{\"hostname\":\"down.tfuu.tech\",\"service\":\"https://127.0.0.1:8443\"},{\"hostname\":\"*.wild.tfuu.tech\",\"service\":\"https://127.0.0.1:8443\"},{\"service\":\"http_status:404\"}],\"warp-routing\":{\"enabled\":false}}" version=2`
	want := []string{"cdn.tfuu.tech", "up.tfuu.tech", "down.tfuu.tech"}
	if got := extractCloudflaredIngressHosts(consoleLine); !reflect.DeepEqual(got, want) {
		t.Fatalf("consoleLine: got %v, want %v", got, want)
	}

	jsonLine := `{"level":"info","config":{"ingress":[{"hostname":"main.example.com","service":"https://127.0.0.1:8443"},{"hostname":"up.example.com","service":"https://127.0.0.1:8443"},{"service":"http_status:404"}]},"message":"Updated to new configuration"}`
	want2 := []string{"main.example.com", "up.example.com"}
	if got := extractCloudflaredIngressHosts(jsonLine); !reflect.DeepEqual(got, want2) {
		t.Fatalf("jsonLine: got %v, want %v", got, want2)
	}

	var tapped []string
	tap := &cloudflaredLogTap{
		onLine: func(l string) {
			if h := extractCloudflaredIngressHosts(l); len(h) > 0 {
				tapped = h
			}
		},
	}
	_, _ = tap.Write([]byte("noise line\n" + consoleLine + "\n"))
	if !reflect.DeepEqual(tapped, want) {
		t.Fatalf("logTap: got %v, want %v", tapped, want)
	}
}

// TestAuditR12TunnelPersistFailureReportsError verifies R12 & R19:
// 1. When Cloudflare KV returns HTTP 503 during save or clear, handleAPITunnel
//    must return HTTP 502 with ok=false and persisted=false (not HTTP 200 ok=true).
// 2. While KV persistence is blocked in-flight, Status() must not block on the
//    manager mutex (R19).
func TestAuditR12TunnelPersistFailureReportsError(t *testing.T) {
	inFlight := make(chan struct{})
	release := make(chan struct{})
	kvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodDelete {
			select {
			case <-inFlight:
			default:
				close(inFlight)
			}
			<-release
			http.Error(w, "kv backend unavailable", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer kvSrv.Close()

	psk := []byte("test-psk-for-cf-kv-failure-audit-r12")
	t.Setenv("CF_TUNNEL_TOKEN", "env-token-1234567890abcdef")
	t.Setenv("CF_TUNNEL_PROTOCOL", "http2")
	t.Setenv("CF_KV_ACCOUNT_ID", "acct-test")
	t.Setenv("CF_KV_NAMESPACE_ID", "ns-test")
	t.Setenv("CF_KV_API_TOKEN", "tok-test")
	t.Setenv("CF_KV_API_BASE", kvSrv.URL)

	store := NewStateStore(psk, "")
	mgr := NewCloudflaredManager(psk, store, false, nil)
	mgr.binPath = ""

	srv := &Server{cfMgr: mgr}

	// Run a clear request in a goroutine so we can verify Status() doesn't block (R19).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/tunnel", bytes.NewBufferString(`{"action":"clear"}`))
	done := make(chan struct{})
	go func() {
		srv.handleAPITunnel(rec, req)
		close(done)
	}()

	select {
	case <-inFlight:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("KV delete request was never issued")
	}

	// R19: Status() must return immediately even while KV I/O is blocked.
	statusDone := make(chan CloudflaredStatus, 1)
	go func() {
		statusDone <- mgr.Status()
	}()
	select {
	case <-statusDone:
	case <-time.After(200 * time.Millisecond):
		close(release)
		t.Fatal("Status() blocked on KV persistence I/O (R19)")
	}

	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleAPITunnel did not finish after KV response")
	}

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected HTTP 502 on KV 503 failure, got HTTP %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if ok, _ := resp["ok"].(bool); ok {
		t.Fatalf("expected ok=false on KV failure, got %+v", resp)
	}
	if persisted, _ := resp["persisted"].(bool); persisted {
		t.Fatalf("expected persisted=false on KV failure, got %+v", resp)
	}
	if errStr, _ := resp["error"].(string); errStr == "" {
		t.Fatalf("expected non-empty error string, got %+v", resp)
	}
}
