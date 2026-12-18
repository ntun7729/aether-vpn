package spectra

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

func TestStartupPongSeedsRTTWithoutArtificialHandshakeJitter(t *testing.T) {
	// Reproduce the handshakeMs (127ms) vs first 1-RTT CtrlPong (60ms) delta that previously
	// fabricated 16-24ms jitter on 0%-jitter links.
	var key [32]byte
	var nonce [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(nonce[:])

	srvSC, err := NewStreamCipher(key, nonce[:], acrypto.CipherXChaCha20, true, "ctrl")
	if err != nil {
		t.Fatalf("NewStreamCipher(srv): %v", err)
	}
	cliSC, err := NewStreamCipher(key, nonce[:], acrypto.CipherXChaCha20, false, "ctrl")
	if err != nil {
		t.Fatalf("NewStreamCipher(cli): %v", err)
	}

	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cs := &ClientSession{
		ctx:         ctx,
		cancel:      cancel,
		hybridBrain: carrier.NewHybridTransportBrain(),
	}
	cs.closed.Store(true) // suppress handleCtrlDrop on pipe EOF
	cs.handshakeMs = 127
	cs.rttMs.Store(127)   // multi-RTT handshakeMs

	if pre := cs.Stats(0).RTTMs; pre != 0 {
		t.Fatalf("Stats().RTTMs=%dms before first CtrlPong, want 0 (consistent with Quanta)", pre)
	}

	cp := &ctrlPipe{
		ctx:    ctx,
		cancel: cancel,
		sc:     cliSC,
		netGen: 0,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		cs.ctrlReadLoop(cp, pr)
	}()

	writePong := func(rtt time.Duration) {
		var frame [9]byte
		frame[0] = CtrlPong
		binary.BigEndian.PutUint64(frame[1:], uint64(time.Now().Add(-rtt).UnixNano()))
		wire, cerr := srvSC.EncodeChunk(nil, frame[:], 0, 0)
		if cerr != nil {
			t.Fatalf("EncodeChunk: %v", cerr)
		}
		if _, werr := pw.Write(wire); werr != nil {
			t.Fatalf("pw.Write: %v", werr)
		}
	}

	writePong(60 * time.Millisecond)
	writePong(60 * time.Millisecond)
	_ = pw.Close()
	<-done

	gotRTT := cs.rttMs.Load()
	gotJit := cs.jitterMs.Load()
	if gotRTT < 55 || gotRTT > 70 {
		t.Fatalf("seeded RTT=%dms, want ~60ms (not dragged up by 127ms handshakeMs)", gotRTT)
	}
	if gotJit > 2 {
		t.Fatalf("jitterMs=%dms after two clean 60ms pongs, want <=2ms (previously fabricated 16-24ms)", gotJit)
	}
	if post := cs.Stats(0).RTTMs; post != gotRTT {
		t.Fatalf("Stats().RTTMs=%dms after CtrlPong, want %dms", post, gotRTT)
	}
}
