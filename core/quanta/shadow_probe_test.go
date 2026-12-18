package quanta

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

func TestQuantaShadowProbeDefaultOff(t *testing.T) {
	if ShadowProbeEnabled() {
		t.Fatal("expected Quanta ShadowProbeEnabled() to be false by default")
	}
}

func TestQuantaProbeServerBoundsReplayAndOldServerFallback(t *testing.T) {
	psk := []byte("quanta-shadow-probe-server-test-psk-012345")
	srv := NewServer(psk, nil, nil, nil, nil, nil)
	defer srv.CloseAll()

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(srv)
	ts.Config.Protocols = h2cProtocols
	ts.Start()
	defer ts.Close()

	ep := carrier.Endpoint{
		Name:        "quanta-probe-test",
		URL:         ts.URL + "/ws/sync",
		Transport:   "quanta",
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

	// 1. Unauthenticated m=p POST returns HTML decoy.
	rUnauth, err := http.Post(cs.probeURL(), "application/grpc", bytes.NewReader([]byte("bad")))
	if err != nil {
		t.Fatalf("unauth POST: %v", err)
	}
	if !carrier.IsHTMLDecoyResponse(rUnauth) {
		t.Fatalf("expected HTML decoy for unauth Quanta probe, got ct=%q", rUnauth.Header.Get("Content-Type"))
	}
	_ = rUnauth.Body.Close()

	// 2. Authenticated probe requesting 4096 KiB must clamp to MaxShadowProbeBytes (512 KiB).
	cs.epochMu.RLock()
	epNum := cs.curEpoch
	epKey := cs.epochs[epNum]
	cs.epochMu.RUnlock()

	var salt1 [12]byte
	_, _ = rand.Read(salt1[:])
	wire, err := SealStreamOpen(psk, epKey, epNum, cs.sid, salt1, Address{Host: "probe.internal", Port: 4096}, 16)
	if err != nil {
		t.Fatalf("SealStreamOpen: %v", err)
	}
	sc, err := NewStreamCipher(epKey, salt1[:], cs.cipherID, false, "probe")
	if err != nil {
		t.Fatalf("NewStreamCipher: %v", err)
	}
	r1, err := http.Post(cs.probeURL(), "application/grpc", bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("probe #1 POST: %v", err)
	}
	var pre [4]byte
	if _, err := io.ReadFull(r1.Body, pre[:]); err != nil || string(pre[:]) != StreamPreamble {
		t.Fatalf("probe #1 preamble=%q err=%v", string(pre[:]), err)
	}
	scratch := make([]byte, MaxChunkPayload+MaxChunkPad+64)
	var got1 int
	for {
		pl, flags, nextScratch, rerr := sc.ReadChunk(r1.Body, scratch)
		scratch = nextScratch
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
		t.Fatalf("Quanta probe #1 payload=%d, want MaxShadowProbeBytes=%d", got1, MaxShadowProbeBytes)
	}

	// 3. Replaying salt1 must return HTML decoy.
	rReplay, err := http.Post(cs.probeURL(), "application/grpc", bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("replay POST: %v", err)
	}
	if !carrier.IsHTMLDecoyResponse(rReplay) {
		t.Fatalf("expected HTML decoy for replayed Quanta probe, got ct=%q", rReplay.Header.Get("Content-Type"))
	}
	_ = rReplay.Body.Close()

	// 4. End-to-end client runShadowProbe records Stats telemetry cleanly.
	cs.runShadowProbe(ctx, cs.netGen.Load(), false)
	st := cs.Stats(0)
	if st.ShadowProbesStartedH2 != 1 || st.ShadowProbesSucceeded != 1 || st.ShadowProbeBytesRx != DefaultShadowProbeBytes {
		t.Fatalf("unexpected Quanta Stats after probe: %+v", st)
	}

	// 5. Old-server decoy simulation sets probeUnsupported=true without timeout penalty.
	oldHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("m") == "p" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<!doctype html><html><body>Old Quanta Decoy</body></html>"))
			return
		}
		srv.ServeHTTP(w, r)
	})
	tsOld := httptest.NewUnstartedServer(oldHandler)
	tsOld.Config.Protocols = h2cProtocols
	tsOld.Start()
	defer tsOld.Close()

	epOld := carrier.Endpoint{
		Name:        "quanta-old",
		URL:         tsOld.URL + "/ws/sync",
		Transport:   "quanta",
		OuterPolicy: "adaptive",
	}
	csOld, err := DialSession(ctx, epOld, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession(old): %v", err)
	}
	defer csOld.Close()

	csOld.runShadowProbe(ctx, csOld.netGen.Load(), false)
	if !csOld.probeUnsupported.Load() {
		t.Fatal("expected probeUnsupported=true against old Quanta server")
	}
	stOld := csOld.Stats(0)
	if stOld.ShadowProbesUnsupported != 1 || stOld.ShadowProbesTimedOut != 0 {
		t.Fatalf("unexpected old-server Quanta Stats: %+v", stOld)
	}
}

func TestQuantaH2CWNDReuseSetProbeBytesAndGenGuard(t *testing.T) {
	if H2CWNDReuseEnabled() {
		t.Fatal("expected Quanta H2CWNDReuseEnabled() default false")
	}
	prevBytes := int(shadowProbeBytes.Load())
	t.Cleanup(func() { shadowProbeBytes.Store(int32(prevBytes)) })
	SetShadowProbeBytes(1024)
	if got := int(shadowProbeBytes.Load()); got != MinShadowProbeBytes {
		t.Fatalf("SetShadowProbeBytes clamp min: got %d, want %d", got, MinShadowProbeBytes)
	}
	SetShadowProbeBytes(10 * 1024 * 1024)
	if got := int(shadowProbeBytes.Load()); got != MaxShadowProbeBytes {
		t.Fatalf("SetShadowProbeBytes clamp max: got %d, want %d", got, MaxShadowProbeBytes)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := carrier.NewHybridTransportBrain()
	cs := &ClientSession{ctx: ctx, cancel: cancel, hybridBrain: b}
	on := true
	cs.SetH2CWNDReuseOverride(&on)
	if !cs.h2CWNDReuseActive() || H2CWNDReuseEnabled() {
		t.Fatal("Quanta per-session H2CWNDReuse override failed")
	}

	// Clean-EOF bulk stream records warm lane; aborted stream clears it; stale gen does not pollute post-roam brain.
	st := &Stream{clientSess: cs, laneIdx: -1}
	st.attachLane(false, 2)
	st.trackStreamIO(300 * 1024)
	time.Sleep(25 * time.Millisecond)
	st.cleanEOF.Store(true)
	// Simulate roam before detach: stale gen 0 sample must be dropped by HybridTransportBrain (gen 1).
	cs.netGen.Store(1)
	b.ResetForGeneration(1)
	st.detachLane()
	if _, ok := b.LastMbpsForGen(1, false); ok {
		t.Fatal("stale pre-roam Quanta stream polluted post-roam HybridTransportBrain")
	}
	if cs.h2WarmCWNDLane.Load() != 2 || cs.h2WarmCWNDAtNs.Load() == 0 {
		t.Fatalf("expected clean-EOF bulk stream to record lane 2, got lane=%d at=%d", cs.h2WarmCWNDLane.Load(), cs.h2WarmCWNDAtNs.Load())
	}
	stAbort := &Stream{clientSess: cs, laneIdx: -1}
	stAbort.attachLane(false, 2)
	stAbort.trackStreamIO(300 * 1024)
	stAbort.detachLane()
	if cs.h2WarmCWNDAtNs.Load() != 0 {
		t.Fatal("expected !cleanEOF bulk stream to clear h2WarmCWNDAtNs")
	}
}
