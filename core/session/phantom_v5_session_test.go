package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/proto"
)

// pipeCarrier is an in-memory carrier.Conn supporting programmable packet drops and brutal kill.
type pipeCarrier struct {
	id        uint64
	ep        carrier.Endpoint
	rx        chan []byte
	tx        chan []byte
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
	onWritten atomic.Value
	dropOnce  atomic.Int32 // if >0, silently drop the next packet sent through tx!
}

func newPipeCarrierPair(idA, idB uint64, tr string) (*pipeCarrier, *pipeCarrier) {
	ch1 := make(chan []byte, 512)
	ch2 := make(chan []byte, 512)
	ep := carrier.Endpoint{Name: "pipe-" + tr, URL: "wss://pipe.local/ws/sync", Transport: tr}
	a := &pipeCarrier{id: idA, ep: ep, rx: ch1, tx: ch2, closeCh: make(chan struct{})}
	b := &pipeCarrier{id: idB, ep: ep, rx: ch2, tx: ch1, closeCh: make(chan struct{})}
	return a, b
}

func (p *pipeCarrier) CarrierID() uint64             { return p.id }
func (p *pipeCarrier) GetEndpoint() carrier.Endpoint { return p.ep }
func (p *pipeCarrier) IsClosed() bool                { return p.closed.Load() }
func (p *pipeCarrier) Degraded() bool                { return false }
func (p *pipeCarrier) QueueLen() int                 { return len(p.tx) }
func (p *pipeCarrier) SetOnWritten(fn func(int))     { p.onWritten.Store(fn) }
func (p *pipeCarrier) WritePacket(pkt []byte) error  { return p.WritePacketPriority(pkt, false) }

func (p *pipeCarrier) WritePacketPriority(pkt []byte, _ bool) error {
	if p.closed.Load() {
		return io.ErrClosedPipe
	}
	if p.dropOnce.Load() > 0 && p.dropOnce.Add(-1) >= 0 {
		// Simulate silent network packet drop without closing socket!
		return nil
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case p.tx <- cp:
		if fn, ok := p.onWritten.Load().(func(int)); ok && fn != nil {
			fn(len(cp))
		}
		return nil
	case <-p.closeCh:
		return io.ErrClosedPipe
	}
}

func (p *pipeCarrier) ReadPacket() ([]byte, error) {
	select {
	case pkt := <-p.rx:
		return pkt, nil
	case <-p.closeCh:
		return nil, io.EOF
	}
}

func (p *pipeCarrier) Close() error {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		close(p.closeCh)
	})
	return nil
}

func makeV5Sessions(t *testing.T, onOpen StreamOpenHandler) (*Session, *Session) {
	t.Helper()
	ckp, _ := acrypto.GenerateKeyPair()
	skp, _ := acrypto.GenerateKeyPair()
	pqDK, _ := acrypto.GeneratePQ1024KeyPair()
	pqS, pqCT, err := acrypto.EncapsulatePQ1024(pqDK.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pqC, err := pqDK.Decapsulate(pqCT)
	if err != nil {
		t.Fatal(err)
	}
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	th := sha256.Sum256([]byte("session-v5-test"))
	psk := []byte("phantom-v5-session-psk")

	cCipher, err := acrypto.DeriveSessionCipherV5(psk, ckp.Private, skp.Public, pqC, "mlkem1024", th[:], sid, false, acrypto.CipherXChaCha20)
	if err != nil {
		t.Fatal(err)
	}
	sCipher, err := acrypto.DeriveSessionCipherV5(psk, skp.Private, ckp.Public, pqS, "mlkem1024", th[:], sid, true, acrypto.CipherXChaCha20)
	if err != nil {
		t.Fatal(err)
	}
	cli := New(sid, cCipher, false, nil, nil)
	srv := New(sid, sCipher, true, onOpen, nil)
	return cli, srv
}

func TestV5ZeroDropSACKOnCarrierKillAndSilentPacketDrop(t *testing.T) {
	echoDone := make(chan error, 1)
	cli, srv := makeV5Sessions(t, func(ctx context.Context, st *Stream, addr proto.Address) error {
		defer st.Close()
		_, err := io.Copy(st, st)
		echoDone <- err
		return nil
	})
	defer cli.Close()
	defer srv.Close()

	c1, s1 := newPipeCarrierPair(101, 201, "h3")
	c2, s2 := newPipeCarrierPair(102, 202, "ws")
	cli.AttachCarrier(c1, nil)
	srv.AttachCarrier(s1, nil)
	cli.AttachCarrier(c2, nil)
	srv.AttachCarrier(s2, nil)
	cli.SetStripedMode("striped")
	srv.SetStripedMode("striped")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := cli.OpenStream(ctx, "example.com", 443)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	// 1. Simulate 2 silent packet drops on Carrier 1 AND brutally kill Carrier 1 mid-transfer!
	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)

	c1.dropOnce.Store(2)
	errCh := make(chan error, 1)
	go func() {
		// Write in 32 KB chunks, killing Carrier 1 right in the middle!
		for off := 0; off < len(payload); off += 32 * 1024 {
			if off == 192*1024 {
				_ = c1.Close()
				_ = s1.Close()
			}
			end := min(off+32*1024, len(payload))
			if _, werr := st.Write(payload[off:end]); werr != nil {
				errCh <- werr
				return
			}
		}
		errCh <- st.CloseWrite()
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull failed after mid-stream carrier kill (zero-drop violated!): %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write failed: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload mismatch after carrier kill + SACK replay!")
	}
	stats := cli.Stats()
	if stats.ProtocolVersion != acrypto.ProtocolVersionV5 || !stats.WFQActive {
		t.Fatalf("expected v5 telemetry, got %+v", stats)
	}
	if stats.SACKRetransmits == 0 {
		t.Fatalf("expected SACKRetransmits > 0 after silent drop + carrier kill, got 0")
	}
}

func TestV5AdaptiveCrossCarrierXORFECZeroRTTRecovery(t *testing.T) {
	enc := newFECEncoder("always")
	dec := newFECDecoder()

	// Encode K=8 packets, drop packet #3, deliver packets 0,1,2,4,5,6,7 + parity -> must recover #3 in 0 RTT!
	k := enc.ActiveK(0.0, 0)
	if k != 8 {
		t.Fatalf("expected K=8 in always mode, got %d", k)
	}
	packets := make([][]byte, k)
	var parity []byte
	var gid uint32
	for i := 0; i < k; i++ {
		packets[i] = bytes.Repeat([]byte{byte('A' + i)}, 200+i*37)
		var p []byte
		gid, _, p = enc.AddDataPacket(k, acrypto.V5FlagReliable, packets[i])
		if p != nil {
			parity = p
		}
	}
	if len(parity) == 0 {
		t.Fatal("expected XOR-FEC parity frame on K-th packet")
	}
	// Deliver all packets EXCEPT idx 3
	for i := 0; i < k; i++ {
		if i == 3 {
			continue
		}
		if _, _, ok := dec.RecordData(gid, k, uint8(i), acrypto.V5FlagReliable, packets[i]); ok {
			t.Fatalf("unexpected early recovery before parity")
		}
	}
	// Deliver parity from sibling carrier -> instant 0-RTT recovery of packet #3!
	recFlags, recPayload, ok := dec.RecordParity(parity)
	if !ok {
		t.Fatal("expected 0-RTT XOR-FEC recovery on parity arrival")
	}
	if recFlags != acrypto.V5FlagReliable || !bytes.Equal(recPayload, packets[3]) {
		t.Fatalf("recovered packet #3 mismatch: got len=%d want len=%d", len(recPayload), len(packets[3]))
	}
	if dec.RecoveredCount() != 1 {
		t.Fatalf("expected RecoveredCount=1, got %d", dec.RecoveredCount())
	}
}

func TestV5InBandAsymmetricPQDoubleRatchetLiveSession(t *testing.T) {
	cli, srv := makeV5Sessions(t, func(ctx context.Context, st *Stream, addr proto.Address) error {
		defer st.Close()
		_, _ = io.Copy(st, st)
		return nil
	})
	defer cli.Close()
	defer srv.Close()

	c1, s1 := newPipeCarrierPair(301, 401, "h3")
	c2, s2 := newPipeCarrierPair(302, 402, "ws")
	cli.AttachCarrier(c1, nil)
	srv.AttachCarrier(s1, nil)
	cli.AttachCarrier(c2, nil)
	srv.AttachCarrier(s2, nil)

	// Trigger live in-band 3-step X25519 + ML-KEM-1024 Double-Ratchet!
	if err := cli.TriggerPQRatchet(); err != nil {
		t.Fatalf("TriggerPQRatchet: %v", err)
	}
	// Wait up to 2s for 3-step PQ ratchet commit on both sides
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cGen, _ := cli.Cipher.CurrentEpoch()
		sGen, _ := srv.Cipher.CurrentEpoch()
		if cGen >= 1 && sGen >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cGen, _ := cli.Cipher.CurrentEpoch()
	sGen, _ := srv.Cipher.CurrentEpoch()
	if cGen < 1 || sGen < 1 {
		t.Fatalf("PQ Double-Ratchet did not complete on both sides: cliGen=%d srvGen=%d", cGen, sGen)
	}

	// Verify live stream traffic flows cleanly AFTER the PQ Double-Ratchet!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := cli.OpenStream(ctx, "post-ratchet.example", 443)
	if err != nil {
		t.Fatalf("OpenStream after PQ ratchet: %v", err)
	}
	defer st.Close()
	msg := []byte("post-compromise-security-verified-payload")
	if _, err := st.Write(msg); err != nil {
		t.Fatalf("Write after PQ ratchet: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull after PQ ratchet: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("mismatch after PQ ratchet: got %q", got)
	}
}

func TestV5PathBrainAndWFQAndShaper(t *testing.T) {
	pb := newPathBrain()
	pb.UpdateCarrier(1, "h3", ComputeCarrierReward(20*1024*1024, 0.0, 5, 2, false))
	pb.UpdateCarrier(2, "ws", ComputeCarrierReward(2*1024*1024, 0.15, 120, 200, true))
	if pb.CarrierScore(1) <= pb.CarrierScore(2) {
		t.Fatalf("expected healthy h3 score (%v) > degraded ws score (%v)", pb.CarrierScore(1), pb.CarrierScore(2))
	}
	if best := pb.PickBestTransport([]string{"ws", "h3"}); best != "h3" {
		t.Fatalf("expected PathBrain to pick h3, got %s", best)
	}

	// Verify WFQ assigns Tier 0/1/2/3 accurately
	if ClassifyFrameTier(&proto.Frame{Type: proto.FrameSessionAck}, 0, false) != TierCriticalControl {
		t.Fatal("SACK must be Tier 0")
	}
	if ClassifyFrameTier(&proto.Frame{Type: proto.FrameStreamData}, 1024, false) != TierInteractive {
		t.Fatal("first 32 KB of stream must be Tier 1")
	}
	if ClassifyFrameTier(&proto.Frame{Type: proto.FrameStreamData}, 128*1024, false) != TierBulk {
		t.Fatal("bulk stream data >= 32 KB must be Tier 3")
	}

	// Verify inner TLS-in-TLS ClientHello split triggers on 0x16 0x03 records
	fakeTLS := make([]byte, 240)
	fakeTLS[0], fakeTLS[1], fakeTLS[2] = 0x16, 0x03, 0x01
	if splitAt, ok := DetectInnerTLSClientHelloSplit(1, fakeTLS); !ok || splitAt < 32 || splitAt >= len(fakeTLS) {
		t.Fatalf("expected valid TLS-in-TLS ClientHello split, got (%d, %v)", splitAt, ok)
	}
}

func TestV5CrossCarrierSkewZeroSpuriousRetransmits(t *testing.T) {
	// Verify that when Carrier 1 (fast) delivers packets ahead of Carrier 2 (slower by >100ms),
	// ProcessSACK does NOT falsely fast-retransmit Carrier 2's in-flight packets!
	ring := newRetransmitRing()
	defer ring.Close()

	// Packet 1 sent on Carrier 2 (slow); packets 2..10 sent on Carrier 1 (fast)
	ring.Track(1, []byte("slow-carrier-frame"), false, 2)
	for seq := uint64(2); seq <= 10; seq++ {
		ring.Track(seq, []byte("fast-carrier-frame"), false, 1)
	}
	// Simulate 100ms elapsed
	ring.mu.Lock()
	for _, e := range ring.entries {
		e.sentAt = time.Now().Add(-120 * time.Millisecond)
	}
	ring.mu.Unlock()

	// Receive 5 consecutive SACKs acknowledging packets 2..10 (Carrier 1) while packet 1 (Carrier 2) is still in flight
	var sackLo uint64
	for bit := uint64(0); bit < 9; bit++ {
		sackLo |= 1 << bit // cumAck=0 -> bits 0..8 correspond to seq 1..9; wait: bit 0 is seq 1!
	}
	// cumAck=0: seq 2..10 are d=2..10 -> bits 1..9!
	sackLo = 0
	for seq := uint64(2); seq <= 10; seq++ {
		sackLo |= 1 << (seq - 1)
	}
	for i := 0; i < 5; i++ {
		if retrans := ring.ProcessSACK(0, sackLo, 0, 10_000_000); len(retrans) > 0 {
			t.Fatalf("unexpected spurious cross-carrier fast-retransmit on iteration %d: got %d", i, len(retrans))
		}
	}
	if got := ring.retransmits.Load(); got != 0 {
		t.Fatalf("expected 0 spurious retransmits under cross-carrier latency skew, got %d", got)
	}
	// Clean-link FEC must remain 0% overhead under normal internet jitter (40ms) with 0% loss
	enc := newFECEncoder("auto")
	if k := enc.ActiveK(0.0, 40); k != 0 {
		t.Fatalf("expected ActiveK=0 on clean link with 40ms jitter, got %d", k)
	}

	// Progress-aware RTO: a busy carrier draining a deep TCP/CDN buffer (actively ACKing packets)
	// must NOT spuriously time out queued frames within the defer bound (2*rto), whereas a truly
	// blackholed carrier MUST time out immediately at rto, and even a progressing lane must recover
	// once age exceeds maxDefer (2*rto).
	ring2 := newRetransmitRing()
	defer ring2.Close()
	ring2.Track(1, []byte("busy-frame"), false, 10)
	ring2.Track(2, []byte("stalled-frame"), false, 20)
	now := time.Now()
	ring2.mu.Lock()
	ring2.entries[1].sentAt = now.Add(-3 * time.Second)
	ring2.entries[2].sentAt = now.Add(-3 * time.Second)
	ring2.lastProgressByLane[carrierLaneKey{carrierID: 10, lane: 0}] = now.Add(-50 * time.Millisecond)
	ring2.lastProgressByCarrier[10] = now.Add(-50 * time.Millisecond) // Carrier 10 actively making progress!
	ring2.lastProgressByLane[carrierLaneKey{carrierID: 20, lane: 0}] = now.Add(-5 * time.Second)
	ring2.lastProgressByCarrier[20] = now.Add(-5 * time.Second) // Carrier 20 silently blackholed!
	ring2.mu.Unlock()
	expired := ring2.CollectTimedOut(now, 2*time.Second)
	if len(expired) != 1 || expired[0].relSeq != 2 {
		t.Fatalf("expected only blackholed carrier frame #2 to time out, got %+v", expired)
	}
	// Once frame #1 exceeds maxDefer (2*rto = 4s), bounded defer must recover it instead of stalling forever.
	ring2.mu.Lock()
	ring2.entries[1].sentAt = now.Add(-5 * time.Second)
	ring2.mu.Unlock()
	expired2 := ring2.CollectTimedOut(now, 2*time.Second)
	if len(expired2) != 1 || expired2[0].relSeq != 1 {
		t.Fatalf("expected frame #1 to recover past maxDefer, got %+v", expired2)
	}
}

func TestV5CipherNoneAetherFastRoundTrip(t *testing.T) {
	cliKP, _ := acrypto.GenerateKeyPair()
	srvKP, _ := acrypto.GenerateKeyPair()
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	th := sha256.Sum256([]byte("session-v5-fast-none"))
	psk := []byte("phantom-v5-fast-none-psk")

	cliC, err := acrypto.DeriveSessionCipherV5(psk, cliKP.Private, srvKP.Public, nil, "", th[:], sid, false, acrypto.CipherNone)
	if err != nil {
		t.Fatalf("DeriveSessionCipherV5 cli: %v", err)
	}
	srvC, err := acrypto.DeriveSessionCipherV5(psk, srvKP.Private, cliKP.Public, nil, "", th[:], sid, true, acrypto.CipherNone)
	if err != nil {
		t.Fatalf("DeriveSessionCipherV5 srv: %v", err)
	}

	cli := New(sid, cliC, false, nil, nil)
	srv := New(sid, srvC, true, func(ctx context.Context, st *Stream, addr proto.Address) error {
		defer st.Close()
		_, _ = io.Copy(st, st)
		return nil
	}, nil)
	defer cli.Close()
	defer srv.Close()

	c1, s1 := newPipeCarrierPair(301, 401, "ws")
	cli.AttachCarrier(c1, nil)
	srv.AttachCarrier(s1, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := cli.OpenStream(ctx, "fast.example.com", 443)
	if err != nil {
		t.Fatalf("OpenStream (CipherNone): %v", err)
	}
	defer st.Close()

	msg := bytes.Repeat([]byte("AetherFast-v10!"), 1024)
	go func() {
		_, _ = st.Write(msg)
		_ = st.CloseWrite()
	}()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("ReadFull (CipherNone): %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("CipherNone round-trip payload mismatch")
	}
}

func TestSACKDualLaneNoFalseFastRetransmit(t *testing.T) {
	ring := newRetransmitRing()
	defer ring.Close()

	// Bulk frame (seq=1) goes on carrier 7 lane 0 (Strand B / bulk POST)
	ring.TrackWithLane(1, bytes.Repeat([]byte("B"), 8192), false, 7, 0)
	// Express frames (seq=2..6) go on the SAME carrier 7 lane 1 (Strand A / express POST) and overtake seq=1!
	for seq := uint64(2); seq <= 6; seq++ {
		ring.TrackWithLane(seq, []byte("express-ctrl"), false, 7, 1)
	}
	// Age entry 1 past 120ms so any same-lane skip would fire
	ring.mu.Lock()
	ring.entries[1].sentAt = time.Now().Add(-300 * time.Millisecond)
	ring.mu.Unlock()

	// Receive 4 SACKs confirming Express frames 2..6 arrived ahead of Bulk frame 1 on carrier 7
	sackLo := uint64(0b11111) // bits 0..4 => seqs 1..5 ahead of cumAck=0 => wait: seqs 2..6 => cumAck=0, d=2..6 => bits 1..5
	sackLo = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5)
	for i := 0; i < 4; i++ {
		retrans := ring.ProcessSACK(0, sackLo, 0, 1024*1024)
		if len(retrans) != 0 {
			t.Fatalf("express frames on lane 1 must NEVER trigger false fast-retransmit of bulk frame on lane 0 (iter=%d, got=%d)", i, len(retrans))
		}
	}
	if ring.LossRate() != 0 {
		t.Fatalf("expected 0 false loss samples, got %.2f", ring.LossRate())
	}
}

func TestV5Pass2bProgressGuardNoSpuriousRetransmitWhileStallRescues(t *testing.T) {
	ring := newRetransmitRing()
	defer ring.Close()

	// Carrier 1 carries seq=1..2 (bulk); Carrier 2 carries seq=3..7 (delivers faster).
	ring.TrackWithLane(1, bytes.Repeat([]byte("A"), 8192), false, 1, 0)
	ring.TrackWithLane(2, bytes.Repeat([]byte("B"), 8192), false, 1, 0)
	for seq := uint64(3); seq <= 7; seq++ {
		ring.TrackWithLane(seq, bytes.Repeat([]byte("C"), 8192), false, 2, 0)
	}
	now := time.Now()
	ring.mu.Lock()
	ring.srttNs = int64(50 * time.Millisecond)
	ring.entries[2].sentAt = now.Add(-350 * time.Millisecond)
	ring.mu.Unlock()

	// 1. Carrier 1 just acked seq=1 (recent forward progress), while Carrier 2 acked seq=3..7.
	// Pass 2b must NOT falsely retransmit seq=2 while Carrier 1 is actively draining.
	// cumAck=1 => d=2..6 for seq=3..7 => bits 1..5.
	sackLo := uint64((1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5))
	if retrans := ring.ProcessSACK(1, sackLo, 0, 2_000_000); len(retrans) != 0 {
		t.Fatalf("Pass 2b spuriously retransmitted %d frame(s) on progressing carrier 1", len(retrans))
	}

	// 2. Now Carrier 1 genuinely stalls (no progress for > crossWin = 150ms) while Carrier 2 stays ahead.
	ring.mu.Lock()
	ring.lastProgressByCarrier[1] = time.Now().Add(-350 * time.Millisecond)
	ring.mu.Unlock()
	retrans := ring.ProcessSACK(1, sackLo, 0, 2_000_000)
	if len(retrans) != 1 || retrans[0].relSeq != 2 {
		t.Fatalf("Pass 2b failed to rescue genuinely stalled carrier 1: got %d entries (%+v)", len(retrans), retrans)
	}
}
