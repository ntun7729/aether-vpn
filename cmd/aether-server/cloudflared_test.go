package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sync/atomic"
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

// TestAuditR12TunnelSaveClearReverseCompletionOrder verifies R12/R19:
// When Apply A pauses before persistence while newer Apply B finishes, resuming A must NEVER
// overwrite B's persisted state in either save->clear or clear->save reverse completion order.
func TestAuditR12TunnelSaveClearReverseCompletionOrder(t *testing.T) {
	psk := []byte("test-psk-r12-reverse-order-2026")
	t.Setenv("CF_TUNNEL_TOKEN", "env-token-default-999999")
	t.Setenv("CF_TUNNEL_PROTOCOL", "quic")
	t.Setenv("CF_KV_ACCOUNT_ID", "")
	t.Setenv("CF_KV_NAMESPACE_ID", "")
	t.Setenv("CF_KV_API_TOKEN", "")

	// Case 1: save (rev=1) pauses before commit -> clear (rev=2) completes -> save resumes.
	// Reloaded manager must see CLEARED state (Source == "env").
	t.Run("save_then_clear_reversed", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "aether-config.json")
		mgr := NewCloudflaredManager(psk, NewStateStore(psk, cfgPath), false, nil)
		mgr.binPath = ""

		paused := make(chan struct{})
		resume := make(chan struct{})
		mgr.beforePersistHook = func(rev uint64) {
			if rev == 1 {
				close(paused)
				<-resume
			}
		}

		doneA := make(chan error, 1)
		go func() {
			_, err := mgr.Apply("stale-dashboard-token-111", "http2", false)
			doneA <- err
		}()
		<-paused

		// Apply B clears the override and completes persistence while A is paused.
		if _, err := mgr.Apply("", "", true); err != nil {
			close(resume)
			t.Fatalf("Apply B clear failed: %v", err)
		}
		close(resume)
		if err := <-doneA; err != nil {
			t.Fatalf("Apply A returned unexpected error: %v", err)
		}

		reloaded := NewCloudflaredManager(psk, NewStateStore(psk, cfgPath), false, nil)
		reloaded.binPath = ""
		if st := reloaded.Status(); st.Source != "env" {
			t.Fatalf("stale save undid newer clear! reloaded status=%+v", st)
		}
	})

	// Case 2: clear (rev=2) pauses before commit -> save (rev=3) completes -> clear resumes.
	// Reloaded manager must see SAVED state (Source == "dashboard").
	t.Run("clear_then_save_reversed", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "aether-config.json")
		mgr := NewCloudflaredManager(psk, NewStateStore(psk, cfgPath), false, nil)
		mgr.binPath = ""

		if _, err := mgr.Apply("initial-token-000", "http2", false); err != nil {
			t.Fatalf("initial save: %v", err)
		}

		paused := make(chan struct{})
		resume := make(chan struct{})
		mgr.beforePersistHook = func(rev uint64) {
			if rev == 2 {
				close(paused)
				<-resume
			}
		}

		doneClear := make(chan error, 1)
		go func() {
			_, err := mgr.Apply("", "", true)
			doneClear <- err
		}()
		<-paused

		if _, err := mgr.Apply("newest-dashboard-token-222", "quic", false); err != nil {
			close(resume)
			t.Fatalf("Apply save failed: %v", err)
		}
		close(resume)
		if err := <-doneClear; err != nil {
			t.Fatalf("Apply clear returned unexpected error: %v", err)
		}

		reloaded := NewCloudflaredManager(psk, NewStateStore(psk, cfgPath), false, nil)
		reloaded.binPath = ""
		if st := reloaded.Status(); st.Source != "dashboard" || st.Protocol != "quic" {
			t.Fatalf("stale clear undid newer save! reloaded status=%+v", st)
		}
	})
}

// TestAuditR12GeneralConfigPersistFailureExposedInStatus verifies that /api/config reports
// pending durability and exposes asynchronous KV write failures through configPersistStatus().
func TestAuditR12GeneralConfigPersistFailureExposedInStatus(t *testing.T) {
	kvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "kv write rejected", http.StatusServiceUnavailable)
	}))
	defer kvSrv.Close()

	psk := []byte("test-psk-r12-config-status-2026")
	t.Setenv("CF_KV_ACCOUNT_ID", "acct-cfg")
	t.Setenv("CF_KV_NAMESPACE_ID", "ns-cfg")
	t.Setenv("CF_KV_API_TOKEN", "tok-cfg")
	t.Setenv("CF_KV_API_BASE", kvSrv.URL)

	srv := NewServer(string(psk), "", "/ws/test", true, false, false, nil, "")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"gaming_mode":true}`))
	srv.handleAPIConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 for applied config, got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /api/config response: %v", err)
	}
	if applied, _ := resp["applied"].(bool); !applied {
		t.Fatalf("expected applied=true, got %+v", resp)
	}
	if pState, _ := resp["persistence"].(string); pState != "pending" && pState != "failed" {
		t.Fatalf("expected persistence pending/failed, got %q", pState)
	}

	// Wait briefly for the async KV save goroutine to record the 503 failure in configPersistStatus().
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ps := srv.configPersistStatus()
		if ps.LastError != "" {
			if ps.SavedUpdatedAt >= ps.AppliedUpdatedAt {
				t.Fatalf("expected saved_updated_at < applied_updated_at on failed save, got %+v", ps)
			}
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("expected configPersistStatus().LastError to report KV 503 failure, got %+v", srv.configPersistStatus())
}

// TestAuditR12QueuedConfigDoesNotInheritPreviousKVError verifies R12/R19:
// After revision A fails KV persistence, a newer queued revision B must report persistence="pending"
// (not "failed") before its save runs, and then transition cleanly to persisted or failed on B's own result.
func TestAuditR12QueuedConfigDoesNotInheritPreviousKVError(t *testing.T) {
	var failKV atomic.Bool
	failKV.Store(true)
	kvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failKV.Load() {
			http.Error(w, "kv write rejected", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer kvSrv.Close()

	psk := []byte("test-psk-r12-queued-revision-2026")
	t.Setenv("CF_KV_ACCOUNT_ID", "acct-q")
	t.Setenv("CF_KV_NAMESPACE_ID", "ns-q")
	t.Setenv("CF_KV_API_TOKEN", "tok-q")
	t.Setenv("CF_KV_API_BASE", kvSrv.URL)

	runSubcase := func(t *testing.T, succeedB bool) {
		failKV.Store(true)
		srv := NewServer(string(psk), "", "/ws/test", true, false, false, nil, "")

		// 1. POST revision A and wait for KV 503 failure to be recorded for revision A.
		recA := httptest.NewRecorder()
		srv.handleAPIConfig(recA, httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"gaming_mode":true}`)))
		if recA.Code != http.StatusOK {
			t.Fatalf("POST A failed: %d", recA.Code)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if ps := srv.configPersistStatus(); ps.LastError != "" {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if ps := srv.configPersistStatus(); ps.LastError == "" {
			t.Fatalf("expected revision A failure to be recorded, got %+v", ps)
		}

		// 2. Hold stateMu so revision B's async save is queued and cannot start yet.
		if succeedB {
			failKV.Store(false)
		}
		srv.stateMu.Lock()
		recB := httptest.NewRecorder()
		srv.handleAPIConfig(recB, httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewBufferString(`{"gaming_mode":false}`)))
		var respB map[string]any
		if err := json.Unmarshal(recB.Body.Bytes(), &respB); err != nil {
			srv.stateMu.Unlock()
			t.Fatalf("decode POST B: %v", err)
		}
		psWhileBlocked := srv.configPersistStatus()
		srv.stateMu.Unlock()

		if pState, _ := respB["persistence"].(string); pState != "pending" {
			t.Fatalf("revision B inherited A's failure: persistence=%q want pending (body=%s)", pState, recB.Body.String())
		}
		if !psWhileBlocked.Pending || psWhileBlocked.LastError != "" || psWhileBlocked.PreviousError == "" {
			t.Fatalf("expected pending=true, last_error='', previous_error!='' while B queued; got %+v", psWhileBlocked)
		}

		// 3. After releasing stateMu, verify B transitions cleanly to its own outcome.
		deadline2 := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline2) {
			ps := srv.configPersistStatus()
			if succeedB {
				if !ps.Pending && ps.SavedUpdatedAt >= ps.AppliedUpdatedAt && ps.LastError == "" && ps.PreviousError == "" {
					return
				}
			} else {
				if !ps.Pending && ps.LastError != "" && ps.LastFailedUpdatedAt >= ps.AppliedUpdatedAt {
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("revision B did not settle to expected state (succeedB=%v): %+v", succeedB, srv.configPersistStatus())
	}

	t.Run("failed_A_blocked_B_succeeds", func(t *testing.T) { runSubcase(t, true) })
	t.Run("failed_A_blocked_B_fails", func(t *testing.T) { runSubcase(t, false) })
}
