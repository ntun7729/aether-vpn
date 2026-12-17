package phantom

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

type r19StubLane struct {
	kind       string
	closed     chan struct{}
	writeBlock chan struct{}
}

func newR19StubLane(kind string) *r19StubLane {
	return &r19StubLane{kind: kind, closed: make(chan struct{})}
}
func (l *r19StubLane) WriteFrame(data []byte) error {
	if l.writeBlock != nil {
		select {
		case <-l.writeBlock:
		case <-l.closed:
			return ErrCellCorrupt
		}
	}
	return nil
}
func (l *r19StubLane) ReadFrame() ([]byte, error) {
	<-l.closed
	return nil, ErrCellCorrupt
}
func (l *r19StubLane) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}
func (l *r19StubLane) LaneKind() string { return l.kind }
func (l *r19StubLane) IsClosed() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

func TestPhantomRound19ZeroCopyOpenInPlaceAndPooledSeal(t *testing.T) {
	ciphers := []byte{CipherXChaCha20, CipherAES256GCM, CipherAES128GCM, CipherChaCha20, CipherNone}
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	payload := make([]byte, 48*1024)
	_, _ = rand.Read(payload)

	for _, cid := range ciphers {
		tx, err := NewCellCipher(cid, secret[:], "c2s")
		if err != nil {
			t.Fatalf("cipher %d tx: %v", cid, err)
		}
		rx, err := NewCellCipher(cid, secret[:], "c2s")
		if err != nil {
			t.Fatalf("cipher %d rx: %v", cid, err)
		}
		frame, bp, err := tx.SealCellPooled(Cell{Type: CellData, Flags: FlagSeq, StreamID: 7, Payload: payload}, 29)
		if err != nil {
			t.Fatalf("cipher %d SealCellPooled: %v", cid, err)
		}
		// Copy into an independent receive frame buffer (mirrors RawLane.ReadFrame) before returning tx pool buf.
		wire := append([]byte(nil), frame...)
		returnBuf(bp)

		if cid != CipherNone {
			tampered := append([]byte(nil), wire...)
			tampered[len(tampered)-1] ^= 0xFF
			if _, err := rx.OpenCellInPlace(tampered); err == nil {
				t.Fatalf("cipher %d accepted tampered frame", cid)
			}
			rx, _ = NewCellCipher(cid, secret[:], "c2s")
		}

		got, err := rx.OpenCellInPlace(wire)
		if err != nil {
			t.Fatalf("cipher %d OpenCellInPlace: %v", cid, err)
		}
		if got.Type != CellData || got.Flags != FlagSeq || got.StreamID != 7 || !bytes.Equal(got.Payload, payload) {
			t.Fatalf("cipher %d payload mismatch", cid)
		}
	}
}

func TestPhantomRound19NoFalseFECOnBenignReorderAndQueueJitter(t *testing.T) {
	enc := newPhantomFECEncoder("auto")
	// Moderate router-queue sawtooth jitter (70ms) with 0 degraded lanes & 0 sustained stalls MUST NOT engage FEC!
	if k := enc.ActiveKAdaptive(0, 70, 0, 3); k != 0 {
		t.Fatalf("expected FEC K=0 on 0%%-loss 70ms queue jitter, got K=%d", k)
	}
	// Genuinely degraded lane or sustained reorder stalls MUST engage FEC!
	if k := enc.ActiveKAdaptive(1, 20, 0, 3); k != 8 {
		t.Fatalf("expected FEC K=8 on 1 degraded lane, got K=%d", k)
	}
	if k := enc.ActiveKAdaptive(2, 20, 0, 3); k != 4 {
		t.Fatalf("expected FEC K=4 on 2 degraded lanes, got K=%d", k)
	}

	// Verify benign instantaneous 12-cell out-of-order burst on multi-lane TCP striping does NOT record stalls!
	var sid [16]byte
	sess := NewSession(sid, true, SessionKeys{CipherID: CipherXChaCha20}, "test", 10)
	defer sess.Close()
	st := newStream(1, sess, nil, 768*1024, 768*1024, "example.com", 443)
	for seq := uint32(2); seq <= 15; seq++ {
		st.deliverSeqData(seq, []byte("chunk"), false)
	}
	if got := sess.reorderStalls.Load(); got != 0 {
		t.Fatalf("benign instantaneous out-of-order burst falsely incremented reorderStalls to %d", got)
	}

	// Simulate gap persisting >= 160ms -> MUST record a real reorder stall!
	st.readMu.Lock()
	st.reorderGapSinceNs = time.Now().Add(-200 * time.Millisecond).UnixNano()
	st.readMu.Unlock()
	st.deliverSeqData(16, []byte("chunk"), false)
	if got := sess.reorderStalls.Load(); got == 0 {
		t.Fatal("expected sustained >=160ms reorder gap to record reorder stall")
	}
}

func TestPhantomRound19ExpressLaneProtection2Lanes(t *testing.T) {
	var sid [16]byte
	sess := NewSession(sid, false, SessionKeys{CipherID: CipherXChaCha20}, "test", 10)
	defer sess.Close()
	sess.SetAsymmetricSwarm(false)

	stub0 := newR19StubLane("p-ws")
	stub1 := newR19StubLane("p-ws")
	stub1.writeBlock = make(chan struct{})
	defer close(stub1.writeBlock)
	if err := sess.AddLane(1, stub0, nil); err != nil {
		t.Fatalf("AddLane 1: %v", err)
	}
	if err := sess.AddLane(2, stub1, nil); err != nil {
		t.Fatalf("AddLane 2: %v", err)
	}

	sess.lanesMu.RLock()
	l0, l1 := sess.lanes[0], sess.lanes[1]
	l0.rttNs.Store(int64(44 * time.Millisecond))
	l1.rttNs.Store(int64(40 * time.Millisecond))
	exp, healthy := sess.selectExpressLaneLocked()
	sess.lanesMu.RUnlock()

	if healthy != 2 || exp != l0 {
		t.Fatalf("expected deterministic Express lane l0 with healthy=2, got exp=%v healthy=%d", exp, healthy)
	}

	// New interactive stream should prefer clean Express lane l0.
	primary, _ := sess.pickLane(true, false)
	if primary != l0 {
		t.Fatalf("expected new interactive stream on Express lane l0, got %v", primary)
	}

	// Bulk striping MUST avoid Express lane l0 and stay on l1 even when l1 is genuinely backpressured!
	for i := 0; i < 6; i++ {
		_ = l1.enqueue(2, outboundCell{cell: Cell{Type: CellChaff}})
	}
	if q := l1.queueLen(); q < 4 {
		t.Fatalf("expected backpressured l1 queueLen >= 4, got %d", q)
	}
	next := sess.pickStripedLane(l0, true)
	if next != l1 {
		t.Fatalf("expected bulk striping to evacuate Express l0 -> l1, got %v", next)
	}
	next2 := sess.pickStripedLane(l1, true)
	if next2 != l1 {
		t.Fatalf("bulk striping spilled back onto Express l0 when l1 was queued (q=%d)", l1.queueLen())
	}

	// In explicit 2-lane "striped" mode (smart=false) with zero interactive streams, idle l0 CAN bond alongside l1!
	bond := sess.pickStripedLane(l1, false)
	if bond != l0 {
		t.Fatalf("expected 2-lane striped mode with 0 interactive streams to bond onto l0, got %v", bond)
	}

	// Under windowProfile="max", smart striping also allows using Express l0 when l1 is heavily queued.
	sess.SetWindowProfile("max")
	maxPick := sess.pickStripedLane(l1, true)
	if maxPick != l0 {
		t.Fatalf("expected windowProfile=max to bond onto l0 when l1 is queued, got %v", maxPick)
	}
	sess.SetWindowProfile("auto")

	// Client-side unacked stream must NOT engage multi-lane striping before CellOpenAck arrives.
	stUnacked := newStream(11, sess, l0, 768*1024, 768*1024, "example.com", 443)
	stUnacked.txBytes.Store(128 * 1024)
	if stUnacked.shouldUseMultiLaneStripe() {
		t.Fatal("unacked client stream engaged multi-lane striping before CellOpenAck")
	}
	// Receiving CellFlow for stUnacked must heal openAcked even if CellOpenAck was lost on a dead lane!
	sess.streamsMu.Lock()
	sess.streams[stUnacked.id] = stUnacked
	sess.streamsMu.Unlock()
	sess.handleCell(l0, Cell{Type: CellFlow, StreamID: stUnacked.id, Payload: []byte{0, 0, 1, 0}})
	if !stUnacked.shouldUseMultiLaneStripe() {
		t.Fatal("expected CellFlow receipt to heal openAcked and enable multi-lane striping")
	}
}
