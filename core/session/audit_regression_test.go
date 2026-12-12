package session

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"time"

	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/proto"
)

// R03: Missing frame #1 must NEVER be permanently acknowledged when >2048 higher frames arrive!
func TestAuditR03SACKPreservesGapBeyondWindow(t *testing.T) {
	ring := newRetransmitRing()
	defer ring.Close()
	rx := newReliableRxState()

	// Track a representative in-flight batch (including missing seq=1) without
	// exceeding retransmitRing's 2048-entry sender backpressure window.
	for seq := uint64(1); seq <= 256; seq++ {
		ring.Track(seq, []byte("frame"), false, 1)
	}
	// Withhold seq=1 and feed seq=2..2060 (crossing the 2048 rx horizon)
	for seq := uint64(2); seq <= 2060; seq++ {
		_, ackNow := rx.MarkReceived(seq, 64)
		if ackNow {
			if payload, ok := rx.BuildSACK(true); ok {
				cumAck := binary.BigEndian.Uint64(payload[0:8])
				sackLo := binary.BigEndian.Uint64(payload[8:16])
				sackHi := binary.BigEndian.Uint64(payload[16:24])
				rxBps := binary.BigEndian.Uint32(payload[24:28])
				if cumAck != 0 {
					t.Fatalf("cumAck jumped past missing seq=1 at seq=%d: cumAck=%d", seq, cumAck)
				}
				_ = ring.ProcessSACK(cumAck, sackLo, sackHi, rxBps)
			}
		}
	}

	ring.mu.Lock()
	_, stillTracked := ring.entries[1]
	ring.mu.Unlock()
	if !stillTracked {
		t.Fatal("sender discarded unreceived seq=1 after out-of-window packets")
	}

	// Late seq=1 must be accepted (not rejected as duplicate) and advance cumAck across 1..2048!
	isDup, _ := rx.MarkReceived(1, 64)
	if isDup {
		t.Fatal("late seq=1 was falsely rejected as duplicate")
	}
	payload, _ := rx.BuildSACK(true)
	cumAck := binary.BigEndian.Uint64(payload[0:8])
	if cumAck != 2048 {
		t.Fatalf("expected cumAck == 2048 after filling gap #1, got %d", cumAck)
	}
	// Retransmitted seq=2049 (previously dropped beyond the 2048 rx horizon) must now be accepted cleanly.
	if isDup2049, _ := rx.MarkReceived(2049, 64); isDup2049 {
		t.Fatal("retransmitted seq=2049 was falsely rejected as duplicate")
	}
	payload2, _ := rx.BuildSACK(true)
	if cumAck2 := binary.BigEndian.Uint64(payload2[0:8]); cumAck2 != 2049 {
		t.Fatalf("expected cumAck == 2049 after seq=2049, got %d", cumAck2)
	}
}

// R04: Reliable stream data arriving before stream registration must be buffered and delivered once registered!
func TestAuditR04EarlyReliableStreamDataPreserved(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, true, nil, nil)
	defer s.Close()

	want := []byte("early-tls-clienthello-payload")
	fr := &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 7,
		Seq:      1,
		Payload:  want,
	}
	frameWire, err := fr.Encode(0)
	if err != nil {
		t.Fatalf("fr.Encode: %v", err)
	}
	inner := make([]byte, 8+len(frameWire))
	binary.BigEndian.PutUint64(inner[0:8], 1) // relSeq = 1
	copy(inner[8:], frameWire)

	// 1. Deliver reliable FrameStreamData BEFORE stream 7 is registered
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner, len(inner)); err != nil {
		t.Fatalf("dispatchV5Inner: %v", err)
	}
	// 2. Register stream 7 afterwards
	st, created, rejected := s.registerStreamChecked(7, nil, false)
	if !created || rejected || st == nil {
		t.Fatalf("registerStreamChecked failed: created=%v rejected=%v", created, rejected)
	}
	// 3. Read from stream 7 -> must deliver the buffered early payload immediately!
	_ = st.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	got := make([]byte, len(want))
	n, err := st.Read(got)
	if err != nil {
		t.Fatalf("Read failed on buffered early reliable data: %v", err)
	}
	if !bytes.Equal(got[:n], want) {
		t.Fatalf("payload mismatch: got %q want %q", got[:n], want)
	}
}

func makeReliableInner(t *testing.T, relSeq uint64, fr *proto.Frame) []byte {
	t.Helper()
	wire, err := fr.Encode(0)
	if err != nil {
		t.Fatalf("fr.Encode: %v", err)
	}
	inner := make([]byte, 8+len(wire))
	binary.BigEndian.PutUint64(inner[0:8], relSeq)
	copy(inner[8:], wire)
	return inner
}

// R04a: Delayed OPEN with early DATA sequences 1..9 (including 5..9) and FIN arriving first
// must buffer cleanly without resetting and deliver the exact bytes + EOF upon registration.
func TestAuditR04aDelayedOpenWithSeq5To9AndFin(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, true, nil, nil)
	defer s.Close()

	var want bytes.Buffer
	for seq := uint64(1); seq <= 9; seq++ {
		chunk := []byte{byte('A' + seq - 1), byte('0' + seq)}
		want.Write(chunk)
		inner := makeReliableInner(t, seq, &proto.Frame{
			Type:     proto.FrameStreamData,
			StreamID: 11,
			Seq:      seq,
			Payload:  chunk,
		})
		if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner, len(inner)); err != nil {
			t.Fatalf("dispatch seq=%d: %v", seq, err)
		}
	}
	finInner := makeReliableInner(t, 10, &proto.Frame{
		Type:     proto.FrameStreamFin,
		StreamID: 11,
		Seq:      10,
	})
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, finInner, len(finInner)); err != nil {
		t.Fatalf("dispatch FIN: %v", err)
	}

	st, created, rejected := s.registerStreamChecked(11, nil, true)
	if !created || rejected || st == nil {
		t.Fatalf("registerStreamChecked failed: created=%v rejected=%v", created, rejected)
	}
	_ = st.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("payload mismatch: got %q want %q", got, want.Bytes())
	}
}

// R04b: Expiring a pending early stream MUST tombstone its ID so late OPEN is explicitly
// rejected instead of silently opening a stream missing acknowledged bytes.
func TestAuditR04bPendingExpiryTombstonesStream(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, true, nil, nil)
	s.pendingEarlyTTL = 20 * time.Millisecond
	defer s.Close()

	inner7 := makeReliableInner(t, 2, &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 7,
		Seq:      1,
		Payload:  []byte("early-before-expiry"),
	})
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner7, len(inner7)); err != nil {
		t.Fatalf("dispatch stream 7: %v", err)
	}
	time.Sleep(40 * time.Millisecond)

	// Trigger expiry pruning via another early stream frame
	inner9 := makeReliableInner(t, 3, &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 9,
		Seq:      1,
		Payload:  []byte("trigger-prune"),
	})
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner9, len(inner9)); err != nil {
		t.Fatalf("dispatch stream 9: %v", err)
	}

	// Late OPEN for expired stream 7 MUST be rejected (tombstoned), never silently accepted!
	st, created, rejected := s.registerStreamChecked(7, nil, false)
	if created || !rejected || st != nil {
		t.Fatalf("expected late OPEN for expired stream 7 to be rejected, got st=%v created=%v rejected=%v", st, created, rejected)
	}
}

// R04b: Overflow refusal must withhold reliable receipt so replaying the refused frame after
// stream registration delivers the payload cleanly.
func TestAuditR04bOverflowRefusalAndReplay(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, true, nil, nil)
	defer s.Close()

	// Fill all 64 pending stream slots
	for i := uint32(1); i <= 64; i++ {
		inner := makeReliableInner(t, uint64(i), &proto.Frame{
			Type:     proto.FrameStreamData,
			StreamID: i,
			Seq:      1,
			Payload:  []byte("fill"),
		})
		if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner, len(inner)); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}

	want := []byte("overflow-replayed-payload")
	innerOverflow := makeReliableInner(t, 100, &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 100,
		Seq:      1,
		Payload:  want,
	})
	// 1. Refused due to full pending table -> must NOT mark relSeq=100 received
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, innerOverflow, len(innerOverflow)); err != nil {
		t.Fatalf("dispatch overflow: %v", err)
	}
	// 2. Register stream 100
	st, created, rejected := s.registerStreamChecked(100, nil, false)
	if !created || rejected || st == nil {
		t.Fatalf("registerStreamChecked(100) failed: created=%v rejected=%v", created, rejected)
	}
	// 3. Replay exact same relSeq=100 -> must be accepted and delivered!
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, innerOverflow, len(innerOverflow)); err != nil {
		t.Fatalf("replay overflow: %v", err)
	}
	_ = st.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	got := make([]byte, len(want))
	n, err := st.Read(got)
	if err != nil {
		t.Fatalf("Read failed on replayed overflow payload: %v", err)
	}
	if !bytes.Equal(got[:n], want) {
		t.Fatalf("payload mismatch: got %q want %q", got[:n], want)
	}
}

// R05: Reserved timed-out retransmission entries must NOT consume retries when no carrier is available.
func TestAuditR05UnsentRetransmitDoesNotConsumeRetry(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, false, nil, nil)
	defer s.Close()
	s.retransRing = newRetransmitRing()

	s.retransRing.Track(1, []byte("payload-1"), false, 1)
	s.retransRing.Track(2, []byte("payload-2"), false, 1)

	reserved := s.retransRing.ReserveTimedOut(time.Now().Add(10*time.Second), 2*time.Second)
	if len(reserved) != 2 {
		t.Fatalf("expected 2 reserved timed-out entries, got %d", len(reserved))
	}
	// Session has 0 attached carriers -> retransmitEntriesReserved must release all reservations without consuming retries.
	s.retransmitEntriesReserved(reserved, true)

	s.retransRing.mu.Lock()
	for seq := uint64(1); seq <= 2; seq++ {
		e := s.retransRing.entries[seq]
		if e == nil {
			s.retransRing.mu.Unlock()
			t.Fatalf("entry %d unexpectedly missing", seq)
		}
		if e.retries != 0 || e.reserved {
			s.retransRing.mu.Unlock()
			t.Fatalf("entry %d expected retries=0 reserved=false after unsent release, got retries=%d reserved=%v", seq, e.retries, e.reserved)
		}
	}
	s.retransRing.mu.Unlock()
}
