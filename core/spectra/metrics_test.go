package spectra

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

func TestEdgeMetricsDurationRingWindowAndGenerationReset(t *testing.T) {
	var m EdgeMetrics
	var wg sync.WaitGroup
	wg.Add(4)
	for g := 0; g < 4; g++ {
		go func(offset int) {
			defer wg.Done()
			for i := 1; i <= 50; i++ {
				m.recordDataRespHeaders(0, time.Duration(i+offset)*time.Millisecond)
				m.recordFirstPayload(0, time.Duration(i+offset+5)*time.Millisecond)
				m.recordAbortLeaseRelease(0, time.Duration(i)*time.Microsecond)
			}
		}(g * 10)
	}
	wg.Wait()

	snap := m.Snapshot(0, [3]int32{}, [3]int32{}, [4]int32{}, [4]int32{})
	if snap.WindowGeneration != 0 {
		t.Fatalf("expected WindowGeneration=0, got %d", snap.WindowGeneration)
	}
	if snap.DataRespHeadersUs.TotalCount != 200 || snap.DataRespHeadersUs.WindowSize != durationRingSize || snap.DataRespHeadersUs.WindowSamples != durationRingSize {
		t.Fatalf("unexpected header ring metadata: %+v", snap.DataRespHeadersUs)
	}
	if snap.DataRespHeadersUs.P50Us <= 0 || snap.DataRespHeadersUs.P95Us < snap.DataRespHeadersUs.P50Us || snap.DataRespHeadersUs.MaxUs < snap.DataRespHeadersUs.P95Us {
		t.Fatalf("invalid header percentile ordering: %+v", snap.DataRespHeadersUs)
	}
	if snap.DataFirstPayloadUs.TotalCount != 200 || snap.AbortToLeaseReleaseUs.TotalCount != 200 {
		t.Fatalf("unexpected counts: payload=%+v abort=%+v", snap.DataFirstPayloadUs, snap.AbortToLeaseReleaseUs)
	}

	// Advancing network generation must clear rolling windows and reject stale gen-0 samples.
	m.ResetForGeneration(1)
	m.recordDataRespHeaders(0, 999*time.Millisecond)
	m.recordFirstPayload(0, 999*time.Millisecond)
	m.recordAbortLeaseRelease(0, 999*time.Millisecond)

	snap1 := m.Snapshot(1, [3]int32{}, [3]int32{}, [4]int32{}, [4]int32{})
	if snap1.WindowGeneration != 1 {
		t.Fatalf("expected WindowGeneration=1, got %d", snap1.WindowGeneration)
	}
	if snap1.DataRespHeadersUs.TotalCount != 0 || snap1.DataRespHeadersUs.MaxUs != 0 ||
		snap1.DataFirstPayloadUs.TotalCount != 0 || snap1.AbortToLeaseReleaseUs.TotalCount != 0 {
		t.Fatalf("stale generation 0 leaked into generation 1 window: %+v", snap1)
	}
	if snap1.StaleGenDrops < 3 {
		t.Fatalf("expected >= 3 StaleGenDrops for stale gen-0 samples, got %d", snap1.StaleGenDrops)
	}
}

func TestEdgeMetricsClassificationCleanEOFPreOpenAbortRejectionAndRoaming(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(0x31 + i)
	}

	var rejectNext atomicBoolInt
	sv := NewServer(
		psk,
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			if addr.Host == "hang.internal.example" {
				// Send one greeting byte so headers + first payload arrive, then hold open until client aborts.
				_, _ = st.Write([]byte("hi"))
				<-ctx.Done()
				return
			}
			// Clean echo then FIN/EOF once client calls CloseWrite.
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
		nil,
		nil,
		nil,
	)
	defer sv.Close()

	h2cServer := newH2CTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if rejectNext.Load() {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>decoy</html>"))
			return
		}
		sv.ServeHTTP(w, r)
	})
	defer h2cServer.Close()

	ep := carrier.Endpoint{
		Name:        "local-metrics-h2c",
		URL:         h2cServer.URL + "/ws/sync",
		PSK:         string(psk),
		SpectraMode: "edge",
		OuterPolicy: transportpolicy.OuterRequireH2,
	}
	hsCfg := HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := DialSession(ctx, ep, hsCfg, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession failed: %v", err)
	}
	defer sess.Close()

	// 1. Pre-open close (no lease acquired): MUST NOT count as lease-backed abort!
	stPre, err := newClientStream(ctx, sess, Address{Host: "preopen.internal.example", Port: 443}, 1, sess.masterSecret, acrypto.CipherXChaCha20, false, false, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = stPre.Close()

	snap := sess.EdgeMetrics()
	if snap.StreamsClosedPreOpen != 1 || snap.StreamsAbortedWithLease != 0 || snap.AbortToLeaseReleaseUs.TotalCount != 0 {
		t.Fatalf("pre-open close misclassified: preOpen=%d abortedWithLease=%d abortSamples=%d",
			snap.StreamsClosedPreOpen, snap.StreamsAbortedWithLease, snap.AbortToLeaseReleaseUs.TotalCount)
	}

	// 2. Clean EOF stream: MUST increment StreamsCleanEOF + DataRespHeadersUs + DataFirstPayloadUs, NOT abort!
	stEOF, err := sess.OpenStream(ctx, "secret.internal.example", 443)
	if err != nil {
		t.Fatalf("OpenStream EOF failed: %v", err)
	}
	if _, err := stEOF.Write([]byte("ping")); err != nil {
		_ = stEOF.Close()
		t.Fatalf("Write EOF failed: %v", err)
	}
	if err := stEOF.CloseWrite(); err != nil {
		_ = stEOF.Close()
		t.Fatalf("CloseWrite failed: %v", err)
	}
	got, err := io.ReadAll(stEOF)
	if err != nil || string(got) != "ping" {
		_ = stEOF.Close()
		t.Fatalf("ReadAll EOF failed: got=%q err=%v", string(got), err)
	}
	_ = stEOF.Close()

	snap = sess.EdgeMetrics()
	if snap.StreamsCleanEOF != 1 || snap.StreamsAbortedWithLease != 0 || snap.AbortToLeaseReleaseUs.TotalCount != 0 {
		t.Fatalf("clean EOF misclassified: cleanEOF=%d abortedWithLease=%d abortSamples=%d",
			snap.StreamsCleanEOF, snap.StreamsAbortedWithLease, snap.AbortToLeaseReleaseUs.TotalCount)
	}
	if snap.DataRespHeadersUs.TotalCount != 1 || snap.DataFirstPayloadUs.TotalCount != 1 {
		t.Fatalf("expected 1 header and 1 first-payload sample, got hdr=%+v payload=%+v",
			snap.DataRespHeadersUs, snap.DataFirstPayloadUs)
	}

	// 3. Rejected decoy response: MUST increment DataErrorsH2 + StreamsOpenFailed, NOT DataRespHeadersUs!
	rejectNext.Store(true)
	stRej, err := sess.OpenStream(ctx, "rejected.internal.example", 443)
	if err != nil {
		t.Fatalf("OpenStream rejected failed: %v", err)
	}
	if _, err := stRej.Write([]byte("trigger")); err != nil {
		_ = stRej.Close()
		t.Fatalf("Write rejected failed: %v", err)
	}
	var tmp [16]byte
	if _, rerr := stRej.Read(tmp[:]); rerr == nil {
		_ = stRej.Close()
		t.Fatal("expected decoy response to fail Read")
	}
	_ = stRej.Close()
	rejectNext.Store(false)

	snap = sess.EdgeMetrics()
	if snap.DataErrorsH2 < 1 || snap.StreamsOpenFailed != 1 {
		t.Fatalf("decoy rejection not counted as error/open-failed: errH2=%d openFailed=%d", snap.DataErrorsH2, snap.StreamsOpenFailed)
	}
	if snap.DataRespHeadersUs.TotalCount != 1 {
		t.Fatalf("decoy response polluted valid DataRespHeadersUs count: got %d, want 1", snap.DataRespHeadersUs.TotalCount)
	}
	if snap.StreamsAbortedWithLease != 0 || snap.AbortToLeaseReleaseUs.TotalCount != 0 {
		t.Fatalf("open-failed stream misclassified as abort: aborted=%d samples=%d", snap.StreamsAbortedWithLease, snap.AbortToLeaseReleaseUs.TotalCount)
	}

	// 4. Genuine mid-stream abort with an active lease: MUST record StreamsAbortedWithLease + AbortToLeaseReleaseUs!
	stAbort, err := sess.OpenStream(ctx, "hang.internal.example", 443)
	if err != nil {
		t.Fatalf("OpenStream abort failed: %v", err)
	}
	var greet [8]byte
	n, err := stAbort.Read(greet[:])
	if err != nil || string(greet[:n]) != "hi" {
		_ = stAbort.Close()
		t.Fatalf("expected greeting before abort, got n=%d err=%v", n, err)
	}
	_ = stAbort.Close()

	snap = sess.EdgeMetrics()
	if snap.StreamsAbortedWithLease != 1 || snap.AbortToLeaseReleaseUs.TotalCount != 1 {
		t.Fatalf("lease-backed abort not recorded: aborted=%d samples=%+v", snap.StreamsAbortedWithLease, snap.AbortToLeaseReleaseUs)
	}

	// Privacy check: serialized metrics must NEVER contain destination hosts, URLs, or payloads.
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal EdgeMetricsSnapshot: %v", err)
	}
	js := string(raw)
	for _, forbidden := range []string{"secret.internal.example", "hang.internal.example", "preopen.internal.example", "/ws/sync", "ping"} {
		if strings.Contains(js, forbidden) {
			t.Fatalf("EdgeMetricsSnapshot leaked %q: %s", forbidden, js)
		}
	}

	// 5. Roaming with an in-flight stream: TriggerRoaming resets rolling window to gen 1;
	// closing the old gen-0 stream after roaming must NOT pollute gen-1 timing samples.
	stRoam, err := sess.OpenStream(ctx, "hang.internal.example", 443)
	if err != nil {
		t.Fatalf("OpenStream roam failed: %v", err)
	}
	if _, err := stRoam.Read(greet[:]); err != nil {
		_ = stRoam.Close()
		t.Fatalf("expected greeting before roam: %v", err)
	}
	sess.reconnecting.Store(true) // isolate generation bump without background dial race
	sess.TriggerRoaming()
	_ = stRoam.Close()

	snapAfterRoam := sess.EdgeMetrics()
	if snapAfterRoam.WindowGeneration != 1 {
		t.Fatalf("expected WindowGeneration=1 after TriggerRoaming, got %d", snapAfterRoam.WindowGeneration)
	}
	if snapAfterRoam.AbortToLeaseReleaseUs.TotalCount != 0 || snapAfterRoam.DataRespHeadersUs.TotalCount != 0 {
		t.Fatalf("in-flight gen-0 stream polluted gen-1 rolling window after roaming: %+v", snapAfterRoam)
	}
}

type atomicBoolInt struct {
	mu sync.Mutex
	v  bool
}

func (a *atomicBoolInt) Store(b bool) {
	a.mu.Lock()
	a.v = b
	a.mu.Unlock()
}

func (a *atomicBoolInt) Load() bool {
	a.mu.Lock()
	b := a.v
	a.mu.Unlock()
	return b
}

// Round 9: Concurrent generation resets and sample writes must never yield a snapshot whose
// WindowGeneration disagrees with the duration samples inside its rolling windows.
func TestEdgeMetricsSnapshotNeverMixesGenerations(t *testing.T) {
	var m EdgeMetrics
	var done atomic.Bool
	var mismatch atomic.Value

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !done.Load() {
			snap := m.Snapshot(m.activeWindow().gen, [3]int32{}, [3]int32{}, [4]int32{}, [4]int32{})
			if snap.DataFirstPayloadUs.WindowSamples > 0 {
				want := int64(snap.WindowGeneration)
				if snap.DataFirstPayloadUs.LastUs != want || snap.DataFirstPayloadUs.MaxUs != want {
					mismatch.CompareAndSwap(nil, [3]int64{want, snap.DataFirstPayloadUs.LastUs, snap.DataFirstPayloadUs.MaxUs})
					return
				}
			}
			runtime.Gosched()
		}
	}()

	for g := uint64(1); g < 3000; g++ {
		if mismatch.Load() != nil {
			break
		}
		m.ResetForGeneration(g)
		m.recordFirstPayload(g, time.Duration(g)*time.Microsecond)
		runtime.Gosched()
	}
	done.Store(true)
	wg.Wait()

	if v := mismatch.Load(); v != nil {
		arr := v.([3]int64)
		t.Fatalf("mixed-generation snapshot detected: WindowGeneration=%d but LastUs=%d MaxUs=%d", arr[0], arr[1], arr[2])
	}
}

// Round 9: Split 2-domain streams must record distinct split header/payload/error/abort timings
// cleanly without leaving split benchmarks empty or double-counting paired rejections.
func TestEdgeMetricsSplitModeInstrumentationAndErrors(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(0x55 + i)
	}

	var decoyDL atomic.Bool
	sv := NewServer(
		psk,
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			if addr.Host == "split-hang.internal.example" {
				_, _ = st.Write([]byte("yo"))
				<-ctx.Done()
				return
			}
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
		nil,
		nil,
		nil,
	)
	defer sv.Close()

	h2cServer := newH2CTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if decoyDL.Load() {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>decoy</html>"))
			return
		}
		sv.ServeHTTP(w, r)
	})
	defer h2cServer.Close()

	// Distinct upload ("localhost") and download ("127.0.0.1") hostnames hitting the same local server.
	dlURL := h2cServer.URL + "/ws/sync"
	ulURL := strings.Replace(dlURL, "127.0.0.1", "localhost", 1)

	ep := carrier.Endpoint{
		Name:        "local-split-h2c",
		URL:         dlURL,
		DomainMode:  "split",
		UploadURL:   ulURL,
		DownloadURL: dlURL,
		PSK:         string(psk),
		SpectraMode: "edge",
		OuterPolicy: transportpolicy.OuterRequireH2,
	}
	hsCfg := HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := DialSession(ctx, ep, hsCfg, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession split failed: %v", err)
	}
	defer sess.Close()
	if !sess.splitDomain {
		t.Fatal("expected splitDomain=true")
	}
	if ul, dl := sess.SplitLegsConfirmed(); ul || dl {
		t.Fatalf("expected unconfirmed split legs before first stream, got ul=%v dl=%v", ul, dl)
	}

	// 1. Clean split EOF echo.
	stEOF, err := sess.OpenStream(ctx, "split-echo.internal.example", 443)
	if err != nil {
		t.Fatalf("OpenStream split EOF: %v", err)
	}
	if _, err := stEOF.Write([]byte("ping")); err != nil {
		_ = stEOF.Close()
		t.Fatalf("Write split EOF: %v", err)
	}
	if err := stEOF.CloseWrite(); err != nil {
		_ = stEOF.Close()
		t.Fatalf("CloseWrite split EOF: %v", err)
	}
	got, err := io.ReadAll(stEOF)
	if err != nil || string(got) != "ping" {
		_ = stEOF.Close()
		t.Fatalf("ReadAll split EOF: got=%q err=%v", string(got), err)
	}
	_ = stEOF.Close()
	// Wait briefly for the paired split upload goroutine to finish reading 200 OK headers.
	deadline := time.Now().Add(2 * time.Second)
	for {
		ul, dl := sess.SplitLegsConfirmed()
		if ul && dl {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected SplitLegsConfirmed()=(true,true) after split stream, got (%v,%v)", ul, dl)
		}
		time.Sleep(10 * time.Millisecond)
	}

	snap := sess.EdgeMetrics()
	if snap.SplitOpensH2 != 1 || snap.SplitRespHeadersUs.TotalCount != 1 || snap.SplitFirstPayloadUs.TotalCount != 1 {
		t.Fatalf("split metrics missing on clean echo: opens=%d hdr=%+v payload=%+v",
			snap.SplitOpensH2, snap.SplitRespHeadersUs, snap.SplitFirstPayloadUs)
	}
	if snap.DataRespHeadersUs.TotalCount != 0 || snap.DataFirstPayloadUs.TotalCount != 0 {
		t.Fatalf("split stream polluted single-domain counters: hdr=%+v payload=%+v", snap.DataRespHeadersUs, snap.DataFirstPayloadUs)
	}
	if snap.StreamsCleanEOF != 1 || snap.StreamsAbortedWithLease != 0 {
		t.Fatalf("split clean EOF misclassified: cleanEOF=%d aborted=%d", snap.StreamsCleanEOF, snap.StreamsAbortedWithLease)
	}

	// 2. Split abort with active leases.
	stAbort, err := sess.OpenStream(ctx, "split-hang.internal.example", 443)
	if err != nil {
		t.Fatalf("OpenStream split abort: %v", err)
	}
	var buf [8]byte
	if n, err := stAbort.Read(buf[:]); err != nil || string(buf[:n]) != "yo" {
		_ = stAbort.Close()
		t.Fatalf("expected split greeting, got n=%d err=%v", n, err)
	}
	_ = stAbort.Close()

	snap = sess.EdgeMetrics()
	if snap.StreamsAbortedWithLease != 1 || snap.AbortToLeaseReleaseUs.TotalCount != 1 {
		t.Fatalf("split lease-backed abort not recorded: aborted=%d samples=%+v", snap.StreamsAbortedWithLease, snap.AbortToLeaseReleaseUs)
	}

	// 3. Split decoy rejection must be counted once as SplitErrorsH2 + StreamsOpenFailed, never as valid headers.
	decoyDL.Store(true)
	stDecoy, err := sess.OpenStream(ctx, "split-decoy.internal.example", 443)
	if err != nil {
		t.Fatalf("OpenStream split decoy: %v", err)
	}
	if _, rerr := stDecoy.Read(buf[:]); rerr == nil {
		_ = stDecoy.Close()
		t.Fatal("expected split decoy to fail Read")
	}
	_ = stDecoy.Close()
	decoyDL.Store(false)

	snap = sess.EdgeMetrics()
	if snap.SplitErrorsH2 != 1 {
		t.Fatalf("expected split decoy rejection counted once in SplitErrorsH2, got %d", snap.SplitErrorsH2)
	}
	if snap.SplitRespHeadersUs.TotalCount != 2 {
		t.Fatalf("split decoy polluted valid SplitRespHeadersUs: got %d, want 2", snap.SplitRespHeadersUs.TotalCount)
	}

	// 4. Roaming resets split rolling windows cleanly.
	sess.reconnecting.Store(true)
	sess.TriggerRoaming()
	snapRoam := sess.EdgeMetrics()
	if snapRoam.WindowGeneration != 1 || snapRoam.SplitRespHeadersUs.TotalCount != 0 || snapRoam.SplitFirstPayloadUs.TotalCount != 0 {
		t.Fatalf("roaming did not reset split rolling windows: %+v", snapRoam)
	}
	if ul, dl := sess.SplitLegsConfirmed(); ul || dl {
		t.Fatalf("roaming did not reset SplitLegsConfirmed(): got (%v,%v)", ul, dl)
	}
}
