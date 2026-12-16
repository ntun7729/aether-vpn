package spectra

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

type delayCtrlRW struct {
	http.ResponseWriter
	flusher     http.Flusher
	armDelay    atomic.Bool
	shouldDelay func() bool
	delayed     atomic.Bool
	hitCh       chan struct{}
	release     chan struct{}
	onceHit     sync.Once
}

func (d *delayCtrlRW) Flush() { d.flusher.Flush() }

func (d *delayCtrlRW) Write(p []byte) (int, error) {
	if d.armDelay.Load() && (d.shouldDelay == nil || d.shouldDelay()) && d.delayed.CompareAndSwap(false, true) {
		d.onceHit.Do(func() { close(d.hitCh) })
		<-d.release
	}
	return d.ResponseWriter.Write(p)
}

// TestSpectraRekeyRetryAfterDelayedAckPreservesEpochKey proves that delaying/losing
// the first CtrlRekeyAck and retrying initiateRekey() keeps client and server on the
// exact same epoch-2 key so subsequent brand-new streams transfer authentic data.
func TestSpectraRekeyRetryAfterDelayedAckPreservesEpochKey(t *testing.T) {
	psk := []byte("spectra-rekey-retry-test-psk-0123")
	sv := NewServer(
		psk,
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
		nil,
		nil,
		nil,
	)

	hitCh := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlockDelay := func() { releaseOnce.Do(func() { close(release) }) }
	defer unlockDelay()

	var ctrlRW atomic.Pointer[delayCtrlRW]
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Wrap the initial control stream response writer so we can delay the first CtrlRekeyAck.
		if ctrlRW.Load() == nil {
			if fl, ok := w.(http.Flusher); ok {
				drw := &delayCtrlRW{
					ResponseWriter: w,
					flusher:        fl,
					hitCh:          hitCh,
					release:        release,
				}
				if ctrlRW.CompareAndSwap(nil, drw) {
					sv.ServeHTTP(drw, r)
					return
				}
			}
		}
		sv.ServeHTTP(w, r)
	})

	h2s := &http2.Server{}
	ts := httptest.NewUnstartedServer(h2c.NewHandler(wrapped, h2s))
	ts.Start()
	defer ts.Close()
	defer unlockDelay()

	ep := carrier.Endpoint{
		URL:       ts.URL + "/ws/sync/sp",
		Transport: "spectra",
	}
	cs, err := DialSession(context.Background(), ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	// Wait for server session registration.
	var srvSess *ServerSession
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sv.mu.RLock()
		srvSess = sv.sessions[cs.ID()]
		sv.mu.RUnlock()
		if srvSess != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if srvSess == nil {
		t.Fatalf("server session not found")
	}
	drw := ctrlRW.Load()
	if drw == nil {
		t.Fatalf("control ResponseWriter wrapper not installed")
	}

	// Arm delay specifically for writes occurring after server installs epoch 2 (i.e. CtrlRekeyAck(2)).
	drw.shouldDelay = func() bool {
		srvSess.epochMu.RLock()
		ep := srvSess.curEpoch
		srvSess.epochMu.RUnlock()
		return ep >= 2
	}
	drw.armDelay.Store(true)

	// 1. Client initiates rekey #1 -> sends CtrlRekey(2, salt1).
	cs.initiateRekey()

	// Wait until server installs epoch 2 and tries to write CtrlRekeyAck(2) (held by delayCtrlRW).
	select {
	case <-hitCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for delayed CtrlRekeyAck(2)")
	}
	srvSess.epochMu.RLock()
	srvEp := srvSess.curEpoch
	srvKey := srvSess.epochs[2]
	srvSess.epochMu.RUnlock()
	if srvEp != 2 {
		t.Fatalf("expected server curEpoch=2, got %d", srvEp)
	}

	// Verify client has NOT yet advanced while ack #1 is delayed.
	cs.epochMu.RLock()
	if cs.curEpoch != 1 {
		cs.epochMu.RUnlock()
		t.Fatalf("expected client curEpoch=1 while ack delayed, got %d", cs.curEpoch)
	}
	salt1 := cs.pendingSalt
	cs.epochMu.RUnlock()

	// 2. Client retries initiateRekey() before ack #1 arrives!
	// Must reuse exact salt1 rather than generating a conflicting salt2.
	cs.initiateRekey()
	cs.epochMu.RLock()
	salt2 := cs.pendingSalt
	cs.epochMu.RUnlock()
	if salt1 != salt2 {
		t.Fatalf("rekey retry mutated pendingSalt (%x != %x)", salt1[:8], salt2[:8])
	}

	// 3. Release the delayed CtrlRekeyAck(2) and wait for client to commit epoch 2.
	unlockDelay()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cs.epochMu.RLock()
		epNow := cs.curEpoch
		cs.epochMu.RUnlock()
		if epNow == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cs.epochMu.RLock()
	clientEp := cs.curEpoch
	clientKey := cs.epochs[2]
	cs.epochMu.RUnlock()
	if clientEp != 2 {
		t.Fatalf("expected client curEpoch=2 after ack release, got %d", clientEp)
	}
	if clientKey != srvKey {
		t.Fatalf("epoch-2 key desync: client=%x server=%x", clientKey[:8], srvKey[:8])
	}

	// 4. Open a brand-new real data stream under epoch 2 and verify authentic bidirectional transfer.
	st, err := cs.OpenStream(context.Background(), "echo.example.com", 443)
	if err != nil {
		t.Fatalf("OpenStream post-rekey failed: %v", err)
	}
	defer st.Close()

	want := []byte("spectra-epoch-2-authentic-stream-payload-0123456789")
	if _, err := st.Write(want); err != nil {
		t.Fatalf("post-rekey Write failed: %v", err)
	}
	_ = st.CloseWrite()

	got := make([]byte, len(want))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("post-rekey ReadFull failed (possible AEAD epoch desync): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("post-rekey payload mismatch: got %q want %q", got, want)
	}
}

// TestSpectraServerRejectsConflictingDuplicateRekeySalt verifies that if an older peer
// retries CtrlRekey for an already-installed epoch with a different salt, the server
// does NOT emit a false CtrlRekeyAck that would commit a diverged key on the peer.
func TestSpectraServerRejectsConflictingDuplicateRekeySalt(t *testing.T) {
	psk := []byte("spectra-rekey-conflict-test-psk-0")
	sv := NewServer(psk, nil, nil, nil, nil, nil)
	var initKey [32]byte
	for i := range initKey {
		initKey[i] = byte(i + 7)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess := &ServerSession{
		ctx:      ctx,
		cancel:   cancel,
		curEpoch: 1,
		epochs:   map[uint32][32]byte{1: initKey},
		ctrlHiCh: make(chan ctrlMsg, 16),
	}

	// Feed real ctrl frames through runControlSessionLoop over in-memory pipes.
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	scC, err := NewStreamCipher(initKey, make([]byte, 12), acrypto.CipherXChaCha20, false, "ctrl")
	if err != nil {
		t.Fatalf("client ctrl cipher: %v", err)
	}
	scS, err := NewStreamCipher(initKey, make([]byte, 12), acrypto.CipherXChaCha20, true, "ctrl")
	if err != nil {
		t.Fatalf("server ctrl cipher: %v", err)
	}

	acks := make(chan uint32, 8)
	go func() {
		scratch := make([]byte, 1024)
		for {
			_, payload, rerr := scC.ReadChunk(s2cR, scratch)
			if rerr != nil {
				return
			}
			if len(payload) >= 5 && payload[0] == CtrlRekeyAck {
				acks <- binary.BigEndian.Uint32(payload[1:5])
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer s2cW.Close()
		sv.runControlSessionLoop(ctx, sess, scS, c2sR, func(wire []byte) error {
			_, werr := s2cW.Write(wire)
			return werr
		})
	}()

	sendRekey := func(ep uint32, saltByte byte) {
		var body [37]byte
		body[0] = CtrlRekey
		binary.BigEndian.PutUint32(body[1:5], ep)
		for i := 5; i < 37; i++ {
			body[i] = saltByte
		}
		wire, serr := scC.EncodeChunk(nil, body[:], 0, 0)
		if serr != nil {
			t.Fatalf("SealChunk: %v", serr)
		}
		if _, werr := c2sW.Write(wire); werr != nil {
			t.Fatalf("Write: %v", werr)
		}
	}

	// 1. Valid epoch-2 rekey with saltA -> server installs and emits 1 ack.
	sendRekey(2, 0xAA)
	select {
	case ep := <-acks:
		if ep != 2 {
			t.Fatalf("unexpected ack #1 epoch=%d", ep)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for valid CtrlRekeyAck(2)")
	}

	// 2. Identical retry with saltA -> server idempotently re-acks.
	sendRekey(2, 0xAA)
	select {
	case ep := <-acks:
		if ep != 2 {
			t.Fatalf("unexpected ack #2 epoch=%d", ep)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for idempotent CtrlRekeyAck(2)")
	}

	// 3. Conflicting duplicate with saltB != saltA -> server MUST NOT ack!
	sendRekey(2, 0xBB)
	select {
	case ep := <-acks:
		t.Fatalf("server falsely acknowledged conflicting duplicate saltB (ep=%d)", ep)
	case <-time.After(150 * time.Millisecond):
	}

	_ = c2sW.Close()
	cancel()
	<-done
}
