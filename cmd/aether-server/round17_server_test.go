package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/adblock"
)

type trackingPipeBody struct {
	r            *io.PipeReader
	readActive   atomic.Int32
	readReturned chan struct{}
}

func (b *trackingPipeBody) Read(p []byte) (int, error) {
	b.readActive.Add(1)
	n, err := b.r.Read(p)
	b.readActive.Add(-1)
	if err != nil {
		select {
		case <-b.readReturned:
		default:
			close(b.readReturned)
		}
	}
	return n, err
}
func (b *trackingPipeBody) Close() error { return b.r.Close() }

// F-09 regression: Vortex m=one must interrupt r.Body and join FeedStream before ServeHTTP returns.
func TestVortexStreamOneJoinsFeedStreamBeforeServeHTTPReturn(t *testing.T) {
	srv := NewServer("test-psk-0123456789abcdef", "admin-key-test", "/ws/sync", true, false, false, nil, "")
	pr, pw := io.Pipe()
	defer pw.Close()
	tb := &trackingPipeBody{r: pr, readReturned: make(chan struct{})}

	go func() {
		_, _ = pw.Write([]byte{0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8})
	}()

	req := httptest.NewRequest(http.MethodPost, "http://example.com/ws/sync/vortex?m=one&id=r17audit1234", tb)
	rec := httptest.NewRecorder()
	srv.serveVortexRoute(rec, req)

	if tb.readActive.Load() != 0 {
		t.Fatalf("FeedStream still reading r.Body after ServeHTTP returned (readActive=%d)", tb.readActive.Load())
	}
	select {
	case <-tb.readReturned:
	default:
		t.Fatalf("FeedStream goroutine had not exited when ServeHTTP returned")
	}
	if rec.Header().Get("X-Vortex-Mode") != "" {
		t.Fatalf("unexpected X-Vortex-Mode header leaked: %q", rec.Header().Get("X-Vortex-Mode"))
	}
}

// F-11 regression: unknown-ID probes on Turbo/Vortex/Burst return decoy HTML instead of 410 Gone.
func TestUnknownIDProbesReturnDecoyHTML(t *testing.T) {
	srv := NewServer("test-psk-0123456789abcdef", "admin-key-test", "/ws/sync", true, false, false, nil, "")
	paths := []struct {
		method string
		url    string
	}{
		{http.MethodPost, "http://example.com/ws/sync/h2?id=unknown12345"},
		{http.MethodGet, "http://example.com/ws/sync/h2?id=unknown12345&lane=2"},
		{http.MethodPost, "http://example.com/ws/sync/vortex?m=ul&id=unknown12345"},
		{http.MethodPost, "http://example.com/ws/sync/vortex?m=pkt&id=unknown12345"},
		{http.MethodPost, "http://example.com/ws/sync/pulse?m=u&id=unknown12345"},
	}
	for _, tc := range paths {
		req := httptest.NewRequest(tc.method, tc.url, nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Header().Get("Content-Type")), "text/html") {
			t.Fatalf("%s %s leaked status=%d ct=%q instead of decoy HTML", tc.method, tc.url, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
}

// F-12 regression: POST /api/adblock/refresh must survive HTTP handler return and concurrent Configure(listB) must not be dropped.
func TestAdblockRefreshSurvivesHTTPContextAndConcurrentPresetSwitch(t *testing.T) {
	var hitsA, hitsB atomic.Int32
	unblockA := make(chan struct{})
	inA := make(chan struct{})
	var blockA atomic.Bool

	listSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/delayed.txt":
			time.Sleep(120 * time.Millisecond)
			_, _ = w.Write([]byte("delayed-ad.example.com\n"))
		case "/listA.txt":
			if hitsA.Add(1) >= 2 && blockA.Load() {
				select {
				case <-inA:
				default:
					close(inA)
				}
				<-unblockA
			}
			_, _ = w.Write([]byte("ads-a.example.com\n"))
		case "/listB.txt":
			hitsB.Add(1)
			_, _ = w.Write([]byte("ads-b.example.com\n"))
		}
	}))
	defer listSrv.Close()

	// Part 1: Real HTTP /api/adblock/refresh against delayed filter list server.
	srv := NewServer("test-psk-0123456789abcdef", "admin-key-test", "/ws/sync", true, false, false, nil, "")
	stopCh := make(chan struct{})
	defer close(stopCh)
	srv.adblockMgr.Start(stopCh)
	srv.adblockMgr.Configure("off", []string{listSrv.URL + "/delayed.txt"}, nil, nil, false)
	// Wait for initial configure fetch, then re-trigger via HTTP endpoint using a canceled-on-return request ctx.
	time.Sleep(250 * time.Millisecond)

	apiSrv := httptest.NewServer(srv)
	defer apiSrv.Close()
	req, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/adblock/refresh", nil)
	req.Header.Set("X-Admin-Key", "admin-key-test")
	resp, err := apiSrv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /api/adblock/refresh: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh status=%d", resp.StatusCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.adblockMgr.Blocker().IsBlocked("delayed-ad.example.com") && srv.adblockMgr.Stats().LastError == "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !srv.adblockMgr.Blocker().IsBlocked("delayed-ad.example.com") || srv.adblockMgr.Stats().LastError != "" {
		t.Fatalf("adblock refresh failed after HTTP return: blocked=%v stats=%+v",
			srv.adblockMgr.Blocker().IsBlocked("delayed-ad.example.com"), srv.adblockMgr.Stats())
	}

	// Part 2: Concurrent Configure(listB) while external RefreshNow(listA) is active MUST re-trigger and load listB.
	mgr := adblock.NewListManager(listSrv.Client(), nil)
	stop2 := make(chan struct{})
	defer close(stop2)
	mgr.Start(stop2)
	mgr.Configure("off", []string{listSrv.URL + "/listA.txt"}, nil, nil, false)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && hitsA.Load() < 1 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)

	blockA.Store(true)
	extDone := make(chan struct{})
	go func() {
		defer close(extDone)
		_ = mgr.RefreshNow(context.Background())
	}()
	select {
	case <-inA:
	case <-time.After(2 * time.Second):
		t.Fatalf("external RefreshNow did not enter listA")
	}

	mgr.Configure("off", []string{listSrv.URL + "/listB.txt"}, nil, nil, false)
	time.Sleep(100 * time.Millisecond)
	close(unblockA)
	<-extDone

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !mgr.Blocker().IsBlocked("ads-b.example.com") {
		time.Sleep(20 * time.Millisecond)
	}
	if !mgr.Blocker().IsBlocked("ads-b.example.com") || hitsB.Load() == 0 {
		t.Fatalf("concurrent preset switch to listB was dropped: hitsB=%d blocked=%v",
			hitsB.Load(), mgr.Blocker().IsBlocked("ads-b.example.com"))
	}
}

// F-20 & F-21 regression: cleared SyncConfig emits explicit empty arrays/strings AND dashboard exposes direct_zero_copy + adblock_custom_urls.
func TestSyncConfigExplicitClearsAndDashboardParity(t *testing.T) {
	srv := NewServer("test-psk-0123456789abcdef", "admin-key-test", "/ws/sync", true, false, false, nil, "")

	urls := FlexibleStringList{"https://example.com/list.txt"}
	up := "up.example.com"
	dn := "dn.example.com"
	pool := FlexibleStringList{"a.example.com"}
	dzc := true
	if _, err := srv.applySyncPatch(SyncPatch{
		AdblockCustomURLs: &urls,
		UploadDomain:      &up,
		DownloadDomain:    &dn,
		DomainPool:        &pool,
		DirectZeroCopy:    &dzc,
	}, [16]byte{}, false, true); err != nil {
		t.Fatalf("populate: %v", err)
	}

	emptyList := FlexibleStringList{}
	emptyStr := ""
	updated, err := srv.applySyncPatch(SyncPatch{
		AdblockCustomURLs: &emptyList,
		UploadDomain:      &emptyStr,
		DownloadDomain:    &emptyStr,
		DomainPool:        &emptyList,
	}, [16]byte{}, false, true)
	if err != nil {
		t.Fatalf("clear: %v", err)
	}
	raw, _ := json.Marshal(updated)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, k := range []string{"adblock_custom_urls", "upload_domain", "download_domain", "domain_pool"} {
		v, ok := m[k]
		if !ok || v == nil {
			t.Fatalf("cleared SyncConfig omitted or nulled key %q: %s", k, string(raw))
		}
	}

	// Verify /api/stats config & dashboardHTML parity for direct_zero_copy and adblock_custom_urls.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/api/stats", nil)
	req.Header.Set("X-Admin-Key", "admin-key-test")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var statsResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &statsResp); err != nil {
		t.Fatalf("unmarshal /api/stats: %v", err)
	}
	cfgMap, _ := statsResp["config"].(map[string]any)
	if cfgMap["direct_zero_copy"] != true {
		t.Fatalf("expected /api/stats config.direct_zero_copy=true, got %v", cfgMap["direct_zero_copy"])
	}
	if _, ok := cfgMap["adblock_custom_urls"]; !ok {
		t.Fatalf("missing adblock_custom_urls in /api/stats config")
	}
	if !strings.Contains(dashboardHTML, "direct_zero_copy") || !strings.Contains(dashboardHTML, "adblock_custom_urls") {
		t.Fatalf("dashboardHTML missing direct_zero_copy or adblock_custom_urls controls/URI fields")
	}
}

// F-22 regression: runLoadedBenchmarkProbe must record a stalled in-flight probe rather than discarding it on dlDone.
func TestLoadedBenchmarkProbeCapturesStalledInFlightProbe(t *testing.T) {
	var pingCount atomic.Int32
	dlBytes := 64 * 1024
	dlPayload := bytes.Repeat([]byte("A"), dlBytes)

	pingClient, pingServer := net.Pipe()
	defer pingClient.Close()
	go func() {
		defer pingServer.Close()
		buf := make([]byte, 32)
		for {
			n, err := pingServer.Read(buf)
			if err != nil {
				return
			}
			if pingCount.Add(1) >= 4 {
				time.Sleep(2000 * time.Millisecond)
			} else {
				time.Sleep(5 * time.Millisecond)
			}
			_, _ = pingServer.Write(buf[:n])
		}
	}()

	openDL := func(ctx context.Context) (net.Conn, error) {
		dlClient, dlServer := net.Pipe()
		go func() {
			defer dlServer.Close()
			chunk := dlBytes / 5
			for off := 0; off < dlBytes; off += chunk {
				end := off + chunk
				if end > dlBytes {
					end = dlBytes
				}
				_, _ = dlServer.Write(dlPayload[off:end])
				time.Sleep(110 * time.Millisecond)
			}
		}()
		return dlClient, nil
	}

	res, err := runLoadedBenchmarkProbe(pingClient, openDL, loadedBenchOpts{
		dlBytes:          dlBytes,
		probeInterval:    80 * time.Millisecond,
		probeTimeout:     4 * time.Second,
		transferDeadline: 5 * time.Second,
		minProbes:        2,
	})
	if err != nil {
		t.Fatalf("runLoadedBenchmarkProbe: %v", err)
	}
	if res.maxLoadedMs < 200 {
		t.Fatalf("stalled 3rd loaded probe was discarded! maxLoadedMs=%dms (want >=200ms)", res.maxLoadedMs)
	}
}

// F-28 regression: restarting from persisted state must report Pending=false and SavedUpdatedAt==AppliedUpdatedAt.
func TestLoadPersistedConfigMarksRevisionSaved(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "state.json")
	t.Setenv("STATE_PATH", stateFile)

	srv1 := NewServer("test-psk-0123456789abcdef", "admin-key-test", "/ws/sync", true, false, false, nil, "")
	gm := true
	if _, err := srv1.applySyncPatch(SyncPatch{GamingMode: &gm}, [16]byte{}, false, true); err != nil {
		t.Fatalf("applySyncPatch: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := srv1.configPersistStatus()
		if !st.Pending && st.SavedUpdatedAt > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	srv2 := NewServer("test-psk-0123456789abcdef", "admin-key-test", "/ws/sync", true, false, false, nil, "")
	st := srv2.configPersistStatus()
	if st.Pending || st.SavedUpdatedAt != st.AppliedUpdatedAt || st.SavedUpdatedAt == 0 {
		t.Fatalf("expected Pending=false and SavedUpdatedAt==AppliedUpdatedAt>0 after restart, got %+v", st)
	}
}
