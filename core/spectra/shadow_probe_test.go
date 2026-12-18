package spectra

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

func TestShadowProbeDefaultOff(t *testing.T) {
	if ShadowProbeEnabled() {
		t.Fatal("expected ShadowProbeEnabled() to be false by default")
	}
}

func TestEnvKindProbeServerAuthBoundsAndRateLimit(t *testing.T) {
	psk := []byte("spectra-shadow-probe-server-test-psk-012345")
	srv := NewServer(psk, nil, nil, nil, nil, nil)
	defer srv.Close()

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(srv)
	ts.Config.Protocols = h2cProtocols
	ts.Start()
	defer ts.Close()

	ep := carrier.Endpoint{
		Name:        "probe-test",
		URL:         ts.URL + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: "require_h2",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	// 1. Unauthenticated POST must return HTML decoy.
	resp, err := http.Post(ts.URL+RotatingEdgePaths[0], "application/grpc", bytes.NewReader([]byte("not-an-envelope")))
	if err != nil {
		t.Fatalf("unauth POST: %v", err)
	}
	if !carrier.IsHTMLDecoyResponse(resp) {
		t.Fatalf("expected HTML decoy for unauthenticated POST, got content-type=%q status=%d", resp.Header.Get("Content-Type"), resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 2. Authenticated probe requesting 10 MiB must be server-clamped to MaxShadowProbeBytes (512 KiB).
	cs.epochMu.RLock()
	epNum := cs.curEpoch
	epKey := cs.epochs[epNum]
	cs.epochMu.RUnlock()

	sendProbe := func(reqBytes uint32, salt [12]byte) (*http.Response, *StreamCipher, error) {
		var sz [4]byte
		binary.BigEndian.PutUint32(sz[:], reqBytes)
		wire, err := BuildStreamOpenEnvelope(psk, EnvKindProbe, cs.sid, epNum, salt, false, Address{}, sz[:])
		if err != nil {
			return nil, nil, err
		}
		sc, err := NewStreamCipher(epKey, salt[:], cs.cipherID, false, "probe")
		if err != nil {
			return nil, nil, err
		}
		r, err := http.Post(ts.URL+RotatingEdgePaths[0], "application/grpc", bytes.NewReader(wire))
		return r, sc, err
	}

	var salt1 [12]byte
	_, _ = rand.Read(salt1[:])
	r1, sc1, err := sendProbe(10*1024*1024, salt1)
	if err != nil {
		t.Fatalf("sendProbe #1: %v", err)
	}
	if r1.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(r1) {
		t.Fatalf("probe #1 unexpected response: status=%d ct=%q", r1.StatusCode, r1.Header.Get("Content-Type"))
	}
	scratch := make([]byte, MaxChunkPayload+MaxChunkPad+64)
	var got1 int
	for {
		flags, pl, rerr := sc1.ReadChunk(r1.Body, scratch)
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			t.Fatalf("probe #1 ReadChunk: %v", rerr)
		}
		got1 += len(pl)
		if flags&FlagFIN != 0 {
			break
		}
	}
	_ = r1.Body.Close()
	if got1 != MaxShadowProbeBytes {
		t.Fatalf("probe #1 clamped payload=%d, want MaxShadowProbeBytes=%d", got1, MaxShadowProbeBytes)
	}

	// 3. Replaying the exact same salt must be rejected with HTML decoy.
	rReplay, _, err := sendProbe(MinShadowProbeBytes, salt1)
	if err != nil {
		t.Fatalf("replay POST: %v", err)
	}
	if !carrier.IsHTMLDecoyResponse(rReplay) {
		t.Fatalf("expected HTML decoy for replayed probe salt, got ct=%q", rReplay.Header.Get("Content-Type"))
	}
	_ = rReplay.Body.Close()

	// 4. Token bucket (burst=2): second probe succeeds, immediate third probe returns clean 0-byte FIN.
	var salt2, salt3 [12]byte
	_, _ = rand.Read(salt2[:])
	_, _ = rand.Read(salt3[:])

	r2, sc2, err := sendProbe(MinShadowProbeBytes, salt2)
	if err != nil {
		t.Fatalf("sendProbe #2: %v", err)
	}
	var got2 int
	for {
		flags, pl, rerr := sc2.ReadChunk(r2.Body, scratch)
		if rerr != nil {
			break
		}
		got2 += len(pl)
		if flags&FlagFIN != 0 {
			break
		}
	}
	_ = r2.Body.Close()
	if got2 != MinShadowProbeBytes {
		t.Fatalf("probe #2 payload=%d, want %d", got2, MinShadowProbeBytes)
	}

	r3, sc3, err := sendProbe(MinShadowProbeBytes, salt3)
	if err != nil {
		t.Fatalf("sendProbe #3: %v", err)
	}
	var got3 int
	for {
		flags, pl, rerr := sc3.ReadChunk(r3.Body, scratch)
		if rerr != nil {
			break
		}
		got3 += len(pl)
		if flags&FlagFIN != 0 {
			break
		}
	}
	_ = r3.Body.Close()
	if got3 != 0 {
		t.Fatalf("rate-limited probe #3 payload=%d, want 0", got3)
	}
}

func TestShadowProbeBackwardCompatOldServerDecoy(t *testing.T) {
	prev := ShadowProbeEnabled()
	SetShadowProbeEnabled(true)
	t.Cleanup(func() { SetShadowProbeEnabled(prev) })

	psk := []byte("spectra-shadow-probe-compat-test-psk-01234")
	srv := NewServer(psk, nil, nil, nil, nil, nil)
	defer srv.Close()

	// Simulate an older server that treats EnvKindProbe as unknown and returns HTML decoy.
	// EnvKindProbe uses a bounded single-shot POST (ContentLength > 0); control/data streams are full-duplex (ContentLength == -1).
	oldServerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 0 && r.ContentLength <= maxEnvelopeWire {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				srv.decoy(w, r)
				return
			}
			plain, _, perr := ReadEnvelope(bytes.NewReader(body), psk, "spectra-v1-open-c2s", nil)
			if perr == nil && len(plain) > 0 && plain[0] == EnvKindProbe {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<!doctype html><html><body>Old Server Decoy</body></html>"))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		srv.ServeHTTP(w, r)
	})

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(oldServerHandler)
	ts.Config.Protocols = h2cProtocols
	ts.Start()
	defer ts.Close()

	ep := carrier.Endpoint{
		Name:        "compat-test",
		URL:         ts.URL + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: "adaptive",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	// Directly invoke runShadowProbe against H2 on the simulated old server.
	cs.runShadowProbe(ctx, cs.netGen.Load(), false)

	if !cs.probeUnsupported.Load() {
		t.Fatal("expected probeUnsupported=true after old-server HTML decoy response")
	}
	em := cs.EdgeMetrics()
	if em.ShadowProbesUnsupported != 1 {
		t.Fatalf("ShadowProbesUnsupported=%d, want 1", em.ShadowProbesUnsupported)
	}
	if em.ShadowProbesTimedOut != 0 || em.DataErrorsH2 != 0 {
		t.Fatalf("old-server fallback must not record errors/timeouts: %+v", em)
	}
}

func TestShadowProbeRoamCancelsInFlightAndDropsStaleGen(t *testing.T) {
	prev := ShadowProbeEnabled()
	SetShadowProbeEnabled(true)
	t.Cleanup(func() { SetShadowProbeEnabled(prev) })

	psk := []byte("spectra-shadow-probe-roam-test-psk-0123456")
	srv := NewServer(psk, nil, nil, nil, nil, nil)
	defer srv.Close()

	probeStarted := make(chan struct{})
	probeCanceled := make(chan struct{})
	blockingHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 0 && r.ContentLength <= maxEnvelopeWire {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				plain, _, perr := ReadEnvelope(bytes.NewReader(body), psk, "spectra-v1-open-c2s", nil)
				if perr == nil && len(plain) > 0 && plain[0] == EnvKindProbe {
					close(probeStarted)
					<-r.Context().Done()
					close(probeCanceled)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
		}
		srv.ServeHTTP(w, r)
	})

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(blockingHandler)
	ts.Config.Protocols = h2cProtocols
	ts.Start()
	defer ts.Close()

	ep := carrier.Endpoint{
		Name:        "roam-probe-test",
		URL:         ts.URL + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: "adaptive",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	gen0 := cs.netGen.Load()
	cs.startShadowProbe(gen0, false)

	select {
	case <-probeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for shadow probe to reach server")
	}

	// Simulate roaming: must cancel the blocked probe immediately and drop its result as stale-gen.
	cs.resetRoamGeneration()

	select {
	case <-probeCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected roaming resetRoamGeneration to cancel in-flight shadow probe")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		em := cs.EdgeMetrics()
		if em.StaleGenDrops >= 1 && em.ShadowProbesTimedOut == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected stale-gen drop without timeout penalty, got %+v", cs.EdgeMetrics())
}

func TestShadowProbeDeferredDuringActiveBulkFlushesOnIdle(t *testing.T) {
	prev := ShadowProbeEnabled()
	SetShadowProbeEnabled(true)
	t.Cleanup(func() { SetShadowProbeEnabled(prev) })

	psk := []byte("spectra-shadow-probe-defer-test-psk-012345")
	srv := NewServer(psk, nil, nil, nil, nil, nil)
	defer srv.Close()

	probeHit := make(chan struct{}, 2)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 0 && r.ContentLength <= maxEnvelopeWire {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				plain, _, perr := ReadEnvelope(bytes.NewReader(body), psk, "spectra-v1-open-c2s", nil)
				if perr == nil && len(plain) > 0 && plain[0] == EnvKindProbe {
					select {
					case probeHit <- struct{}{}:
					default:
					}
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
		}
		srv.ServeHTTP(w, r)
	})

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(h)
	ts.Config.Protocols = h2cProtocols
	ts.Start()
	defer ts.Close()

	ep := carrier.Endpoint{
		Name:        "defer-test",
		URL:         ts.URL + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: "adaptive",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	// Simulate an active bulk H2 transfer: shadow probe must defer instead of contending immediately.
	cs.h2LaneBulk[0].Store(1)
	cs.startShadowProbe(cs.netGen.Load(), false)

	select {
	case <-probeHit:
		t.Fatal("shadow probe fired immediately while bulk transfer was active; expected idle-gap deferral")
	case <-time.After(150 * time.Millisecond):
	}

	// Bulk finishes -> idle gap flushes the deferred probe immediately.
	cs.h2LaneBulk[0].Store(0)
	cs.maybeFlushPendingShadowProbe()

	select {
	case <-probeHit:
	case <-time.After(2 * time.Second):
		t.Fatal("expected deferred shadow probe to fire immediately once bulk cleared")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if em := cs.EdgeMetrics(); em.ShadowProbesSucceeded == 1 && em.ShadowProbeBytesRx == DefaultShadowProbeBytes {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected completed deferred probe metrics, got %+v", cs.EdgeMetrics())
}

func TestH2CWNDReuseDefaultOffAndCleanEOFOnly(t *testing.T) {
	if H2CWNDReuseEnabled() {
		t.Fatal("expected H2CWNDReuseEnabled() to be false by default")
	}
	prev := H2CWNDReuseEnabled()
	SetH2CWNDReuseEnabled(true)
	t.Cleanup(func() { SetH2CWNDReuseEnabled(prev) })

	psk := []byte("spectra-h2-cwnd-reuse-test-psk-0123456789")
	srv := NewServer(psk, nil, nil, nil, nil, nil)
	defer srv.Close()

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(srv)
	ts.Config.Protocols = h2cProtocols
	ts.Start()
	defer ts.Close()

	ep := carrier.Endpoint{
		Name:        "cwnd-reuse",
		URL:         ts.URL + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: "require_h2",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	// Ensure lanes 0 and 1 are warm (DialSession may already have an in-flight pre-dial on lane 0/1,
	// so wait until IsSharedH2LaneWarm reports both lanes ready rather than returning early on c.preDialing).
	carrier.PrewarmSharedH2Lane(ep, cs.host, cs.port, cs.isCleartext, 2*time.Second, MaxStreamsPerSharedConn, 0)
	carrier.PrewarmSharedH2Lane(ep, cs.host, cs.port, cs.isCleartext, 2*time.Second, MaxStreamsPerSharedConn, 1)
	warmDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(warmDeadline) {
		if carrier.IsSharedH2LaneWarm(ep, cs.host, cs.port, cs.isCleartext, MaxStreamsPerSharedConn, 0) &&
			carrier.IsSharedH2LaneWarm(ep, cs.host, cs.port, cs.isCleartext, MaxStreamsPerSharedConn, 1) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !carrier.IsSharedH2LaneWarm(ep, cs.host, cs.port, cs.isCleartext, MaxStreamsPerSharedConn, 1) {
		t.Fatal("timed out waiting for H2 lane 1 to become warm")
	}

	// Clean-EOF bulk stream on lane 1 -> subsequent idle picks must reuse lane 1.
	stClean := &Stream{clientSess: cs, laneIdx: -1}
	stClean.attachLane(false, 1)
	stClean.trackStreamIO(300 * 1024)
	stClean.cleanEOF.Store(true)
	stClean.detachLane()

	for i := 0; i < 4; i++ {
		if got := cs.pickAdaptiveH2Lane(); got != 1 {
			t.Fatalf("iter %d after clean-EOF bulk on lane 1: got lane %d, want 1", i, got)
		}
	}

	// Aborted (!cleanEOF) bulk stream on lane 1 -> clears reuse preference (returns to round-robin rotation).
	stAbort := &Stream{clientSess: cs, laneIdx: -1}
	stAbort.attachLane(false, 1)
	stAbort.trackStreamIO(300 * 1024)
	stAbort.detachLane() // cleanEOF stays false

	if cs.h2WarmCWNDAtNs.Load() != 0 {
		t.Fatal("expected !cleanEOF bulk detach to clear h2WarmCWNDAtNs reuse preference")
	}
	seenOther := false
	for i := 0; i < 4; i++ {
		if cs.pickAdaptiveH2Lane() != 1 {
			seenOther = true
		}
	}
	if !seenOther {
		t.Fatal("expected round-robin rotation away from lane 1 after !cleanEOF bulk abort")
	}

	// Roaming must also clear CWND reuse preference.
	stClean2 := &Stream{clientSess: cs, laneIdx: -1}
	stClean2.attachLane(false, 1)
	stClean2.trackStreamIO(300 * 1024)
	stClean2.cleanEOF.Store(true)
	stClean2.detachLane()
	cs.resetRoamGeneration()
	if cs.h2WarmCWNDAtNs.Load() != 0 {
		t.Fatal("expected resetRoamGeneration to clear h2WarmCWNDAtNs")
	}
}

func TestShadowProbeFallbackDefersDuringFastTransfer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := carrier.NewHybridTransportBrain()
	b.RecordThroughputForGen(0, true, 10*1024*1024, time.Second) // ~84 Mbps (fast!)

	cs := &ClientSession{
		ctx:         ctx,
		cancel:      cancel,
		hybridBrain: b,
	}
	on := true
	cs.SetShadowProbeOverride(&on)
	cs.activeStreams.Store(1)
	cs.probeMu.Lock()
	cs.probePending = true
	cs.probePendingGen = 0
	cs.probePendingH3 = false
	cs.probePendingSince = time.Now().Add(-3 * time.Second) // < shadowProbeDeferMax (10s)
	cs.probeMu.Unlock()

	// Forced fallback while H3 is cruising at ~84 Mbps must keep deferring.
	cs.flushPendingShadowProbe(true)
	cs.probeMu.Lock()
	stillPending := cs.probePending
	tmr := cs.probePendingTimer
	cs.probePendingTimer = nil
	cs.probeMu.Unlock()
	if tmr != nil {
		tmr.Stop()
	}
	if !stillPending {
		t.Fatal("expected fallback timer to keep deferring while active transfer is cruising >=8 Mbps")
	}
}

func TestPerSessionFlagOverridesAndAsyncPipeTxWarmup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := carrier.NewHybridTransportBrain()
	cs := &ClientSession{ctx: ctx, cancel: cancel, hybridBrain: b}

	prevSP := ShadowProbeEnabled()
	prevCW := H2CWNDReuseEnabled()
	SetShadowProbeEnabled(false)
	SetH2CWNDReuseEnabled(false)
	t.Cleanup(func() {
		SetShadowProbeEnabled(prevSP)
		SetH2CWNDReuseEnabled(prevCW)
	})

	if cs.shadowProbeActive() || cs.h2CWNDReuseActive() {
		t.Fatal("zero-value session should inherit package false defaults")
	}
	on := true
	off := false
	cs.SetShadowProbeOverride(&on)
	cs.SetH2CWNDReuseOverride(&on)
	if !cs.shadowProbeActive() || !cs.h2CWNDReuseActive() {
		t.Fatal("per-session true override did not activate")
	}
	if ShadowProbeEnabled() || H2CWNDReuseEnabled() {
		t.Fatal("per-session override must not mutate package defaults")
	}
	SetShadowProbeEnabled(true)
	cs.SetShadowProbeOverride(&off)
	if cs.shadowProbeActive() {
		t.Fatal("per-session false override must beat package true default")
	}
	cs.SetShadowProbeOverride(nil)
	if !cs.shadowProbeActive() {
		t.Fatal("nil override should revert to inheriting package default")
	}

	// Buffered asyncPipe TX queuing must NOT record throughput samples into HybridTransportBrain.
	st := &Stream{clientSess: cs, laneIdx: -1}
	st.attachLane(true, 0)
	st.trackStreamTxQueued(1024 * 1024)
	if _, ok := b.LastMbpsForGen(0, true); ok {
		t.Fatal("trackStreamTxQueued must not feed buffered TX bursts into HybridTransportBrain")
	}
	// First 256 KiB drained is warmup; draining 256 KiB alone records nothing.
	st.trackStreamTxDrained(txBrainWarmupBytes)
	if _, ok := b.LastMbpsForGen(0, true); ok {
		t.Fatal("warmup TX drain must not record a sample")
	}
	// Subsequent >=512 KiB drained over >=15ms records a real upload sample.
	st.trackStreamTxDrained(64 * 1024)
	time.Sleep(25 * time.Millisecond)
	st.trackStreamTxDrained(512 * 1024)
	if mbps, ok := b.LastMbpsForGen(0, true); !ok || mbps <= 0 {
		t.Fatalf("expected wire-drained TX sample after warmup, got ok=%v mbps=%v", ok, mbps)
	}
	st.detachLane()
}

func TestShadowProbeDisableCancelsPendingTimerReservationAndInFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Prevent any real network dial even if a bug launches the goroutine.
	b := carrier.NewHybridTransportBrain()
	cs := &ClientSession{
		ctx:         ctx,
		ep:          carrier.Endpoint{URL: "https://edge.example.com/ws/sync", OuterPolicy: "adaptive"},
		host:        "edge.example.com",
		hybridBrain: b,
	}
	cs.useH3.Store(true)

	// 1. Reserve single-flight slot in brain and defer a probe while a stream is active.
	on := true
	cs.SetShadowProbeOverride(&on)
	dec := b.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !dec.ShadowProbe {
		t.Fatalf("expected initial ShadowProbe reservation, got %+v", dec)
	}
	cs.activeStreams.Store(1)
	cs.startShadowProbe(0, dec.ShadowProbeH3)

	cs.probeMu.Lock()
	if !cs.probePending || cs.probePendingTimer == nil {
		cs.probeMu.Unlock()
		t.Fatalf("expected deferred pending probe + timer, got pending=%v timer=%v", cs.probePending, cs.probePendingTimer)
	}
	cs.probeMu.Unlock()

	// 2. Disable shadow probing -> must stop & detach timer, clear pending, release brain reservation.
	off := false
	cs.SetShadowProbeOverride(&off)

	cs.probeMu.Lock()
	stillPending := cs.probePending
	stillTimer := cs.probePendingTimer
	cs.probeMu.Unlock()
	if stillPending || stillTimer != nil {
		t.Fatalf("disable left pending=%v timer=%v", stillPending, stillTimer)
	}

	// Late timer callback firing after disable must NOT advance probeID.
	cs.flushPendingShadowProbe(true)
	cs.probeMu.Lock()
	gotID := cs.probeID
	cs.probeMu.Unlock()
	if gotID != 0 {
		t.Fatalf("launcher advanced probeID to %d after disable", gotID)
	}

	// Single-flight reservation in HybridTransportBrain must have been released without needing ResetForGeneration!
	if b.ShadowProbeInFlight() {
		t.Fatal("disable leaked HybridTransportBrain single-flight reservation")
	}

	// 3. Disable -> Enable with a blocked callback from before disable:
	// Old timer callback carrying pre-disable epoch must NOT flush or steal the newly queued probe.
	b2 := carrier.NewHybridTransportBrain()
	cs2 := &ClientSession{
		ctx:         ctx,
		ep:          carrier.Endpoint{URL: "https://edge.example.com/ws/sync", OuterPolicy: "adaptive"},
		host:        "edge.example.com",
		hybridBrain: b2,
	}
	cs2.useH3.Store(true)
	cs2.SetShadowProbeOverride(&on)
	b2.RecordThroughput(false, 80*1024*1024/8, time.Second)
	d1 := b2.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !d1.ShadowProbe {
		t.Fatalf("expected reservation on b2, got %+v", d1)
	}
	cs2.activeStreams.Store(1)
	cs2.startShadowProbe(0, d1.ShadowProbeH3)
	cs2.probeMu.Lock()
	staleEpoch := cs2.probePendingEpoch
	cs2.probeMu.Unlock()

	// Disable, re-enable, and queue a fresh probe on the same generation.
	cs2.SetShadowProbeOverride(&off)
	if b2.ShadowProbeInFlight() {
		t.Fatal("disable on cs2 leaked single-flight reservation")
	}
	cs2.SetShadowProbeOverride(&on)
	b2.ResetForGeneration(1)
	cs2.netGen.Store(1)
	d2 := b2.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !d2.ShadowProbe {
		t.Fatalf("expected fresh reservation after re-enable, got %+v", d2)
	}
	cs2.startShadowProbe(1, d2.ShadowProbeH3)
	cs2.probeMu.Lock()
	freshEpoch := cs2.probePendingEpoch
	cs2.probeMu.Unlock()
	if freshEpoch == staleEpoch {
		t.Fatalf("expected fresh epoch != stale epoch (%d)", staleEpoch)
	}

	// Blocked callback from pre-disable epoch finally runs: must be ignored without advancing probeID or clearing new reservation.
	cs2.flushPendingShadowProbeForEpoch(true, staleEpoch)
	cs2.probeMu.Lock()
	if cs2.probeID != 0 || !cs2.probePending || cs2.probePendingEpoch != freshEpoch {
		cs2.probeMu.Unlock()
		t.Fatalf("stale pre-disable callback corrupted new pending probe: id=%d pending=%v epoch=%d want=%d",
			cs2.probeID, cs2.probePending, cs2.probePendingEpoch, freshEpoch)
	}
	cs2.probeMu.Unlock()
	if !b2.ShadowProbeInFlight() {
		t.Fatal("stale pre-disable callback prematurely cleared new single-flight reservation")
	}

	// 4. Roam with a blocked callback from pre-roam epoch: must not touch post-roam probe.
	cs2.netGen.Store(2)
	b2.ResetForGeneration(2)
	cs2.cancelShadowProbe()
	d3 := b2.PickTransportWithProbe("adaptive", true, true, 0, 0, 0, true)
	if !d3.ShadowProbe {
		t.Fatalf("expected post-roam reservation, got %+v", d3)
	}
	cs2.startShadowProbe(2, d3.ShadowProbeH3)
	cs2.probeMu.Lock()
	postRoamEpoch := cs2.probePendingEpoch
	cs2.probeMu.Unlock()
	cs2.flushPendingShadowProbeForEpoch(true, freshEpoch)
	cs2.probeMu.Lock()
	if cs2.probeID != 0 || !cs2.probePending || cs2.probePendingEpoch != postRoamEpoch {
		cs2.probeMu.Unlock()
		t.Fatalf("pre-roam blocked callback corrupted post-roam pending probe: id=%d pending=%v epoch=%d want=%d",
			cs2.probeID, cs2.probePending, cs2.probePendingEpoch, postRoamEpoch)
	}
	cs2.probeMu.Unlock()
	cs2.cancelShadowProbe()

	// 5. Disable cancels running probe OUTSIDE probeMu (acquiring probeMu inside cancel must not deadlock).
	canceledOutsideLock := make(chan bool, 1)
	cs2.SetShadowProbeOverride(&on)
	cs2.probeMu.Lock()
	cs2.probeCancel = func() {
		cs2.probeMu.Lock()
		cs2.probeMu.Unlock()
		canceledOutsideLock <- true
	}
	cs2.probeMu.Unlock()
	cs2.SetShadowProbeOverride(&off)
	select {
	case ok := <-canceledOutsideLock:
		if !ok {
			t.Fatal("expected cancel callback")
		}
	case <-time.After(time.Second):
		t.Fatal("disable did not cancel in-flight probe outside probeMu")
	}
}

func TestShadowProbeConcurrentModeLaunchesDuringActiveBulk(t *testing.T) {
	prev := ShadowProbeEnabled()
	SetShadowProbeEnabled(true)
	t.Cleanup(func() { SetShadowProbeEnabled(prev) })

	psk := []byte("spectra-shadow-probe-concurrent-psk-01234")
	srv := NewServer(psk, nil, nil, nil, nil, nil)
	defer srv.Close()

	probeHit := make(chan struct{}, 2)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 0 && r.ContentLength <= maxEnvelopeWire {
			body, err := io.ReadAll(r.Body)
			if err == nil {
				plain, _, perr := ReadEnvelope(bytes.NewReader(body), psk, "spectra-v1-open-c2s", nil)
				if perr == nil && len(plain) > 0 && plain[0] == EnvKindProbe {
					select {
					case probeHit <- struct{}{}:
					default:
					}
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
		}
		srv.ServeHTTP(w, r)
	})

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(h)
	ts.Config.Protocols = h2cProtocols
	ts.Start()
	defer ts.Close()

	ep := carrier.Endpoint{
		Name:        "concurrent-probe-test",
		URL:         ts.URL + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: "adaptive",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	// Even while a live bulk stream is active on H2, allowConcurrent=true must launch the bounded
	// probe immediately instead of deferring it until the stream finishes.
	cs.activeStreams.Store(1)
	cs.h2LaneBulk[0].Store(1)
	cs.startShadowProbeWithMode(cs.netGen.Load(), false, true)

	select {
	case <-probeHit:
	case <-time.After(2 * time.Second):
		t.Fatal("expected concurrent shadow probe to launch immediately during active bulk transfer")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if em := cs.EdgeMetrics(); em.ShadowProbesSucceeded == 1 && em.ShadowProbeBytesRx == DefaultShadowProbeBytes {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected completed concurrent probe metrics, got %+v", cs.EdgeMetrics())
}
