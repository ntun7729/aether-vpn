package quanta

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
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

// TestQuantaRekeyRetryAfterDelayedAckPreservesEpochKey proves that delaying/losing
// the first CtrlRekeyAck and retrying TriggerRekey() keeps client and server on the
// exact same epoch-2 key so subsequent brand-new streams transfer authentic data.
func TestQuantaRekeyRetryAfterDelayedAckPreservesEpochKey(t *testing.T) {
	psk := []byte("quanta-rekey-retry-test-psk-01234")
	qSrv := NewServer(
		psk,
		nil,
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
		nil,
		nil,
		nil,
	)
	defer qSrv.CloseAll()

	hitCh := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlockDelay := func() { releaseOnce.Do(func() { close(release) }) }
	defer unlockDelay()

	var ctrlRW atomic.Pointer[delayCtrlRW]
	mux := http.NewServeMux()
	mux.HandleFunc("/ws/sync/q", func(w http.ResponseWriter, r *http.Request) {
		if ctrlRW.Load() == nil && r.URL.Query().Get("m") == "ctrl" {
			if fl, ok := w.(http.Flusher); ok {
				drw := &delayCtrlRW{
					ResponseWriter: w,
					flusher:        fl,
					hitCh:          hitCh,
					release:        release,
				}
				if ctrlRW.CompareAndSwap(nil, drw) {
					qSrv.ServeHTTP(drw, r)
					return
				}
			}
		}
		qSrv.ServeHTTP(w, r)
	})
	ts := startH2CTestServer(t, mux)
	defer unlockDelay()

	ep := carrier.Endpoint{
		URL:       ts.URL + "/ws/sync/q",
		Transport: "quanta",
	}
	cs, err := DialSession(context.Background(), ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	var srvSess *ServerSession
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		qSrv.mu.RLock()
		srvSess = qSrv.sessions[cs.ID()]
		qSrv.mu.RUnlock()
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

	drw.shouldDelay = func() bool {
		srvSess.epochMu.RLock()
		ep := srvSess.curEpoch
		srvSess.epochMu.RUnlock()
		return ep >= 2
	}
	drw.armDelay.Store(true)

	// 1. Trigger rekey #1 -> sends CtrlRekey(2, salt1).
	if err := cs.TriggerRekey(); err != nil {
		t.Fatalf("TriggerRekey #1: %v", err)
	}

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

	cs.epochMu.RLock()
	if cs.curEpoch != 1 {
		cs.epochMu.RUnlock()
		t.Fatalf("expected client curEpoch=1 while ack delayed, got %d", cs.curEpoch)
	}
	salt1 := cs.pendingSalt
	cs.epochMu.RUnlock()

	// 2. Retry TriggerRekey() before ack #1 arrives -> must reuse exact salt1.
	if err := cs.TriggerRekey(); err != nil {
		t.Fatalf("TriggerRekey #2: %v", err)
	}
	cs.epochMu.RLock()
	salt2 := cs.pendingSalt
	cs.epochMu.RUnlock()
	if salt1 != salt2 {
		t.Fatalf("rekey retry mutated pendingSalt (%x != %x)", salt1[:8], salt2[:8])
	}

	// 3. Release delayed ack and wait for client epoch 2 commit.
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

	want := []byte("quanta-epoch-2-authentic-stream-payload-0123456789")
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

// TestQuantaServerRejectsConflictingDuplicateRekeySalt verifies that conflicting duplicate
// salts for an already-installed epoch are never acknowledged.
func TestQuantaServerRejectsConflictingDuplicateRekeySalt(t *testing.T) {
	qSrv := NewServer([]byte("quanta-rekey-conflict-test-psk-00"), nil, nil, nil, nil, nil)
	var initKey [32]byte
	for i := range initKey {
		initKey[i] = byte(i + 11)
	}
	sess := &ServerSession{
		curEpoch: 1,
		epochs:   map[uint32][32]byte{1: initKey},
		ctrlHiCh: make(chan ctrlMsg, 16),
	}

	makeBody := func(ep uint32, saltByte byte) []byte {
		var b [36]byte
		binary.BigEndian.PutUint32(b[0:4], ep)
		for i := 4; i < 36; i++ {
			b[i] = saltByte
		}
		return b[:]
	}

	// 1. Valid epoch 2 with saltA -> acked.
	qSrv.handleServerCtrlMsg(sess, CtrlRekey, makeBody(2, 0xAA))
	select {
	case msg := <-sess.ctrlHiCh:
		if msg.msgType != CtrlRekeyAck || binary.BigEndian.Uint32(msg.payload) != 2 {
			t.Fatalf("unexpected ack #1: %+v", msg)
		}
	default:
		t.Fatalf("expected CtrlRekeyAck(2) for valid rekey")
	}

	// 2. Identical retry with saltA -> idempotently re-acked.
	qSrv.handleServerCtrlMsg(sess, CtrlRekey, makeBody(2, 0xAA))
	select {
	case msg := <-sess.ctrlHiCh:
		if msg.msgType != CtrlRekeyAck || binary.BigEndian.Uint32(msg.payload) != 2 {
			t.Fatalf("unexpected ack #2: %+v", msg)
		}
	default:
		t.Fatalf("expected idempotent CtrlRekeyAck(2) for identical salt")
	}

	// 3. Conflicting duplicate with saltB != saltA -> MUST NOT ack!
	qSrv.handleServerCtrlMsg(sess, CtrlRekey, makeBody(2, 0xBB))
	select {
	case msg := <-sess.ctrlHiCh:
		t.Fatalf("server falsely acknowledged conflicting duplicate saltB: %+v", msg)
	default:
	}
}
