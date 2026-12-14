package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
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

type failingWritePipeCarrier struct {
	*pipeCarrier
}

func (f *failingWritePipeCarrier) WritePacketPriority(_ []byte, _ bool) error {
	return io.ErrClosedPipe
}
func (f *failingWritePipeCarrier) WritePacket(_ []byte) error {
	return io.ErrClosedPipe
}

// R05 (Setup 1): Healthy original carrier 101 + failing backup carrier 102.
// Failed RTO write on 102 must preserve original carrierID=101 and retries=0 until a real write succeeds.
func TestAuditR05FailedWriteOnBackupCarrierPreservesOriginalAndRetries(t *testing.T) {
	client, server := makeV5Sessions(t, nil)
	defer client.Close()
	defer server.Close()

	c101, s101 := newPipeCarrierPair(101, 201, "ws")
	c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
	c102 := &failingWritePipeCarrier{pipeCarrier: c102Raw}
	client.AttachCarrier(c101, nil)
	server.AttachCarrier(s101, nil)
	client.AttachCarrier(c102, nil)
	server.AttachCarrier(s102, nil)

	client.retransRing.Track(1, []byte("x"), false, 101)
	batch := client.retransRing.ReserveTimedOut(time.Now().Add(10*time.Second), 2*time.Second)
	if len(batch) != 1 {
		t.Fatalf("expected 1 reserved entry, got %d", len(batch))
	}

	// Backup picker selects 102 (distinct from 101), which fails with ErrClosedPipe.
	client.retransmitEntriesReserved(batch, true)

	client.retransRing.mu.Lock()
	e := client.retransRing.entries[1]
	if e == nil {
		client.retransRing.mu.Unlock()
		t.Fatal("entry 1 was unexpectedly deleted on backup carrier write failure")
	}
	if e.reserved || e.retries != 0 || e.carrierID != 101 {
		client.retransRing.mu.Unlock()
		t.Fatalf("after failed write on 102: expected reserved=false retries=0 carrierID=101, got reserved=%v retries=%d carrierID=%d",
			e.reserved, e.retries, e.carrierID)
	}
	client.retransRing.mu.Unlock()

	// Next RTO attempt now writes onto healthy surviving carrier 101 and commits exactly once!
	batch2 := client.retransRing.ReserveTimedOut(time.Now().Add(10*time.Second), 2*time.Second)
	if len(batch2) != 1 {
		t.Fatalf("expected 1 reserved entry on recovery attempt, got %d", len(batch2))
	}
	client.retransmitEntriesReserved(batch2, true)

	client.retransRing.mu.Lock()
	e2 := client.retransRing.entries[1]
	if e2 == nil {
		client.retransRing.mu.Unlock()
		t.Fatal("entry 1 missing after healthy retransmit")
	}
	if e2.reserved || e2.retries != 1 || e2.carrierID != 101 {
		client.retransRing.mu.Unlock()
		t.Fatalf("after healthy write on 101: expected reserved=false retries=1 carrierID=101, got reserved=%v retries=%d carrierID=%d",
			e2.reserved, e2.retries, e2.carrierID)
	}
	client.retransRing.mu.Unlock()
}

// R05 (Setup 2): Only failing carrier 102 attached.
// Failed RTO write must NOT delete the unacknowledged entry; once a healthy carrier attaches, a write commits once.
func TestAuditR05FailedWriteOnOnlyCarrierPreservesEntryUntilRecovery(t *testing.T) {
	client, server := makeV5Sessions(t, nil)
	defer client.Close()
	defer server.Close()

	c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
	c102 := &failingWritePipeCarrier{pipeCarrier: c102Raw}
	detached := make(chan struct{})
	client.AttachCarrier(c102, func(_ carrier.Conn, _ error) {
		close(detached)
	})
	server.AttachCarrier(s102, nil)

	client.retransRing.Track(1, []byte("x"), false, 102)
	batch := client.retransRing.ReserveTimedOut(time.Now().Add(10*time.Second), 2*time.Second)
	if len(batch) != 1 {
		t.Fatalf("expected 1 reserved entry, got %d", len(batch))
	}

	client.retransmitEntriesReserved(batch, true)
	select {
	case <-detached:
	case <-time.After(2 * time.Second):
		t.Fatal("carrier 102 did not finish detaching")
	}

	client.retransRing.mu.Lock()
	e := client.retransRing.entries[1]
	if e == nil {
		client.retransRing.mu.Unlock()
		t.Fatal("entry 1 was deleted when only carrier failed write (R05)")
	}
	if e.reserved || e.retries != 0 {
		client.retransRing.mu.Unlock()
		t.Fatalf("expected reserved=false retries=0 after failed sole-carrier write, got reserved=%v retries=%d", e.reserved, e.retries)
	}
	client.retransRing.mu.Unlock()

	// Attach a new healthy carrier 103 and verify the preserved entry commits once on healthy write.
	c103, s103 := newPipeCarrierPair(103, 203, "ws")
	client.AttachCarrier(c103, nil)
	server.AttachCarrier(s103, nil)

	batch2 := client.retransRing.ReserveTimedOut(time.Now().Add(10*time.Second), 2*time.Second)
	if len(batch2) != 1 {
		t.Fatalf("expected 1 reserved entry after attaching carrier 103, got %d", len(batch2))
	}
	client.retransmitEntriesReserved(batch2, true)

	client.retransRing.mu.Lock()
	e2 := client.retransRing.entries[1]
	if e2 == nil {
		client.retransRing.mu.Unlock()
		t.Fatal("entry 1 missing after recovery write on 103")
	}
	if e2.reserved || e2.retries != 1 || e2.carrierID != 103 {
		client.retransRing.mu.Unlock()
		t.Fatalf("after recovery write on 103: expected reserved=false retries=1 carrierID=103, got reserved=%v retries=%d carrierID=%d",
			e2.reserved, e2.retries, e2.carrierID)
	}
	client.retransRing.mu.Unlock()
}

type countingWritePipeCarrier struct {
	*pipeCarrier
	writes atomic.Int32
}

func (c *countingWritePipeCarrier) WritePacketPriority(pkt []byte, high bool) error {
	if err := c.pipeCarrier.WritePacketPriority(pkt, high); err != nil {
		return err
	}
	c.writes.Add(1)
	return nil
}

// R05: Immediate reattach after sole-carrier write failure without synthetic double-timeout
// must produce exactly 1 wire write and 1 retry commit even without waiting for detach.
func TestAuditR05ImmediateReattachCommitsOnceWithoutDoubleSend(t *testing.T) {
	client, server := makeV5Sessions(t, nil)
	defer client.Close()
	defer server.Close()

	c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
	c102 := &failingWritePipeCarrier{pipeCarrier: c102Raw}
	client.AttachCarrier(c102, nil)
	server.AttachCarrier(s102, nil)

	client.retransRing.Track(1, []byte("x"), false, 102)
	batch := client.retransRing.ReserveTimedOut(time.Now().Add(10*time.Second), 2*time.Second)
	if len(batch) != 1 {
		t.Fatalf("expected 1 reserved entry, got %d", len(batch))
	}
	client.retransmitEntriesReserved(batch, true)

	// Immediately attach counted carrier 103 without waiting for c102's readLoop exit!
	c103Raw, s103 := newPipeCarrierPair(103, 203, "ws")
	c103 := &countingWritePipeCarrier{pipeCarrier: c103Raw}
	client.AttachCarrier(c103, nil)
	server.AttachCarrier(s103, nil)

	// Perform a single recovery attempt (no synthetic second timeout after commit).
	if batch2 := client.retransRing.ReserveTimedOut(time.Now().Add(10*time.Second), 2*time.Second); len(batch2) > 0 {
		client.retransmitEntriesReserved(batch2, true)
	}
	time.Sleep(30 * time.Millisecond)

	if gotW := c103.writes.Load(); gotW != 1 {
		t.Fatalf("expected exactly 1 write on carrier 103, got %d", gotW)
	}
	client.retransRing.mu.Lock()
	e := client.retransRing.entries[1]
	if e == nil || e.reserved || e.retries != 1 || e.carrierID != 103 {
		client.retransRing.mu.Unlock()
		t.Fatalf("expected single committed retry on carrier 103, got %+v", e)
	}
	client.retransRing.mu.Unlock()
}

// R05: SACK fast-retransmit and RTO timeout recovery MUST share exclusive reservation ownership
// across both same-lane and cross-carrier selection orderings without deleting on write failure.
func TestAuditR05SACKAndRTOExclusiveReservationOwnership(t *testing.T) {
	t.Run("rto_reserves_first_sack_skips_and_ack_frees", func(t *testing.T) {
		ring := newRetransmitRing()
		defer ring.Close()

		// 1. Same-lane: track 1..5 on carrier 101, age seq=1 by 10s, reserve via RTO
		for seq := uint64(1); seq <= 5; seq++ {
			ring.Track(seq, []byte("p"), false, 101)
		}
		ring.mu.Lock()
		ring.entries[1].sentAt = time.Now().Add(-10 * time.Second)
		ring.mu.Unlock()

		rtoBatch := ring.ReserveTimedOut(time.Now(), 2*time.Second)
		if len(rtoBatch) != 1 || rtoBatch[0].relSeq != 1 {
			t.Fatalf("expected RTO to reserve seq=1, got %d", len(rtoBatch))
		}
		// Three SACKs acknowledging 2..5 (mask 0x1e) must NOT select already-reserved seq=1!
		for i := 0; i < 3; i++ {
			if fast := ring.ProcessSACK(0, 0x1e, 0, 1_000_000); len(fast) != 0 {
				t.Fatalf("same-lane SACK iter %d selected already-reserved seq=1: %+v", i, fast)
			}
		}

		// 2. Cross-carrier Pass 2b: track 6..9 on carrier 102 and SACK them -> must still skip reserved seq=1!
		for seq := uint64(6); seq <= 9; seq++ {
			ring.Track(seq, []byte("q"), false, 102)
		}
		if fast := ring.ProcessSACK(0, 0x1e0|0x1e, 0, 1_000_000); len(fast) != 0 {
			t.Fatalf("cross-carrier Pass 2b SACK selected already-reserved seq=1: %+v", fast)
		}

		// 3. Genuine cumulative ACK (cumAck=1) MUST still remove the reserved entry!
		_ = ring.ProcessSACK(1, 0, 0, 1_000_000)
		ring.mu.Lock()
		_, stillThere := ring.entries[1]
		ring.mu.Unlock()
		if stillThere {
			t.Fatal("cumulative ACK failed to remove reserved seq=1")
		}
	})

	t.Run("sack_reserves_first_sole_carrier_fail_preserves_entry", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		c101Raw, s101 := newPipeCarrierPair(101, 201, "ws")
		c101 := &failingWritePipeCarrier{pipeCarrier: c101Raw}
		detached := make(chan struct{})
		client.AttachCarrier(c101, func(_ carrier.Conn, _ error) {
			close(detached)
		})
		server.AttachCarrier(s101, nil)

		for seq := uint64(1); seq <= 5; seq++ {
			client.retransRing.Track(seq, []byte("x"), false, 101)
		}
		client.retransRing.mu.Lock()
		client.retransRing.entries[1].sentAt = time.Now().Add(-10 * time.Second)
		client.retransRing.mu.Unlock()

		var fast []*sentReliableEntry
		for i := 0; i < 3; i++ {
			fast = client.retransRing.ProcessSACK(0, 0x1e, 0, 1_000_000)
		}
		if len(fast) != 1 || fast[0].relSeq != 1 {
			t.Fatalf("expected SACK to reserve seq=1 on 3rd skip, got %d", len(fast))
		}
		// While SACK holds seq=1 reserved, RTO must skip it and retries must still be 0!
		if rto := client.retransRing.ReserveTimedOut(time.Now(), 2*time.Second); len(rto) != 0 {
			t.Fatalf("RTO double-selected SACK-reserved seq=1: %d", len(rto))
		}
		client.retransRing.mu.Lock()
		if e := client.retransRing.entries[1]; e == nil || !e.reserved || e.retries != 0 {
			client.retransRing.mu.Unlock()
			t.Fatalf("expected seq=1 reserved=true retries=0 before wire write, got %+v", e)
		}
		client.retransRing.mu.Unlock()

		// Running the SACK fast-retransmit batch on sole failing carrier 101 must release WITHOUT deleting!
		client.retransmitEntries(fast)
		select {
		case <-detached:
		case <-time.After(2 * time.Second):
			t.Fatal("carrier 101 did not detach")
		}
		if client.closed.Load() {
			t.Fatal("session unexpectedly closed after sole-carrier write error")
		}
		client.retransRing.mu.Lock()
		if e := client.retransRing.entries[1]; e == nil || e.reserved || e.retries != 0 {
			client.retransRing.mu.Unlock()
			t.Fatalf("entry 1 lost or miscounted after failed SACK write: %+v", e)
		}
		client.retransRing.mu.Unlock()

		// Attach healthy carrier 103 and verify clean single commit on recovery!
		c103, s103 := newPipeCarrierPair(103, 203, "ws")
		client.AttachCarrier(c103, nil)
		server.AttachCarrier(s103, nil)

		rtoRecover := client.retransRing.ReserveTimedOut(time.Now().Add(10*time.Second), 2*time.Second)
		if len(rtoRecover) != 1 || rtoRecover[0].relSeq != 1 {
			t.Fatalf("expected recovery RTO to reserve preserved seq=1, got %d", len(rtoRecover))
		}
		client.retransmitEntriesReserved(rtoRecover, true)
		client.retransRing.mu.Lock()
		if e := client.retransRing.entries[1]; e == nil || e.reserved || e.retries != 1 || e.carrierID != 103 {
			client.retransRing.mu.Unlock()
			t.Fatalf("expected seq=1 committed once on carrier 103, got %+v", e)
		}
		client.retransRing.mu.Unlock()
	})
}

// R04b: Expired pre-OPEN tombstone MUST survive 256+ ordinary stream closes and reject delayed OPEN dispatch.
func TestAuditR04bExpiryTombstoneSurvives257OrdinaryClosesAndOpenDispatch(t *testing.T) {
	var opened atomic.Int32
	var sid [16]byte
	s := New(sid, nil, true, func(ctx context.Context, st *Stream, addr proto.Address) error {
		opened.Add(1)
		return nil
	}, nil)
	s.pendingEarlyTTL = 2 * time.Millisecond
	defer s.Close()

	inner7 := makeReliableInner(t, 2, &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 7,
		Seq:      1,
		Payload:  []byte("x"),
	})
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner7, len(inner7)); err != nil {
		t.Fatalf("dispatch stream 7: %v", err)
	}
	time.Sleep(15 * time.Millisecond)

	// Trigger pruning via stream 9
	inner9 := makeReliableInner(t, 3, &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 9,
		Seq:      1,
		Payload:  []byte("y"),
	})
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner9, len(inner9)); err != nil {
		t.Fatalf("dispatch stream 9: %v", err)
	}

	// Evict the entire 256-slot ordinary closedStreamRing (257 distinct ordinary closes)
	s.streamMu.Lock()
	for id := uint32(100); id < 100+257; id++ {
		s.markStreamClosedLocked(id, false)
	}
	s.streamMu.Unlock()

	// Direct registration check must still reject expired stream 7!
	if st, created, rejected := s.registerStreamChecked(7, nil, false); created || !rejected || st != nil {
		t.Fatalf("expired stream 7 reopened after 257 ordinary closes: st=%v created=%v rejected=%v", st, created, rejected)
	}

	// Delayed FrameStreamOpen through frame dispatch must also reject and never invoke onStreamOpen!
	s.handleFrame(nil, &proto.Frame{
		Type:     proto.FrameStreamOpen,
		StreamID: 7,
		Payload:  proto.EncodeAddress("example.com", 443),
	})
	time.Sleep(20 * time.Millisecond)
	if opened.Load() != 0 {
		t.Fatalf("delayed OPEN for expired stream 7 invoked onStreamOpen %d times", opened.Load())
	}
}

// R04b: Registration enforces pending expiry directly even when OPEN is the very next event
// (no unrelated early frames and no closes), while accepting non-expired pending entries.
func TestAuditR04bOpenEnforcesPendingExpiryWithoutUnrelatedTraffic(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, true, nil, nil)
	s.pendingEarlyTTL = 60 * time.Millisecond
	defer s.Close()

	// 1. Inside TTL boundary: stream 5 buffers and immediately registers -> succeeds and delivers bytes!
	want := []byte("fresh-early")
	inner5 := makeReliableInner(t, 1, &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 5,
		Seq:      1,
		Payload:  want,
	})
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner5, len(inner5)); err != nil {
		t.Fatalf("dispatch stream 5: %v", err)
	}
	st5, created5, rejected5 := s.registerStreamChecked(5, nil, false)
	if !created5 || rejected5 || st5 == nil {
		t.Fatalf("fresh pending stream 5 failed registration: created=%v rejected=%v", created5, rejected5)
	}
	_ = st5.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	got := make([]byte, len(want))
	if n, err := st5.Read(got); err != nil || !bytes.Equal(got[:n], want) {
		t.Fatalf("fresh pending stream 5 read mismatch: n=%d err=%v got=%q", n, err, got[:n])
	}

	// 2. Past TTL boundary with NO unrelated traffic: stream 7 expires and OPEN must be rejected!
	s.pendingEarlyTTL = 5 * time.Millisecond
	inner7 := makeReliableInner(t, 2, &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 7,
		Seq:      1,
		Payload:  []byte("expired-early"),
	})
	if err := s.dispatchV5Inner(nil, acrypto.V5FlagReliable, inner7, len(inner7)); err != nil {
		t.Fatalf("dispatch stream 7: %v", err)
	}
	time.Sleep(20 * time.Millisecond)

	if st7, created7, rejected7 := s.registerStreamChecked(7, nil, false); created7 || !rejected7 || st7 != nil {
		t.Fatalf("expired stream 7 bypassed TTL when OPEN was next event: st=%v created=%v rejected=%v", st7, created7, rejected7)
	}
}

// R04b: When expiredEarlyStreams reaches its 4096-tombstone bound, both OPEN-triggered and
// DATA-triggered exhaustion must immediately reject admission (never invoking onStreamOpen or
// buffering more pending bytes) and terminate the session.
func TestAuditR04bTombstoneExhaustionRejectsOpenAndDataDuringShutdown(t *testing.T) {
	baseLoops := countV5MaintenanceLoops()
	t.Cleanup(func() {
		deadline := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(deadline) {
			runtime.GC()
			if countV5MaintenanceLoops() <= baseLoops {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := countV5MaintenanceLoops(); got > baseLoops {
			t.Fatalf("leaked v5MaintenanceLoop goroutines: before=%d after=%d", baseLoops, got)
		}
	})
	t.Run("open_triggered_exhaustion_rejects_unrelated_open", func(t *testing.T) {
		var opened atomic.Int32
		client, server := makeV5Sessions(t, func(ctx context.Context, st *Stream, addr proto.Address) error {
			opened.Add(1)
			return nil
		})
		defer client.Close()
		defer server.Close()

		server.streamMu.Lock()
		server.expiredEarlyStreams = make(map[uint32]struct{}, maxExpiredEarlyTombstones)
		for i := uint32(10000); i < 10000+maxExpiredEarlyTombstones; i++ {
			server.expiredEarlyStreams[i] = struct{}{}
		}
		server.pendingEarlyStreams = map[uint32]*pendingEarlyStream{
			7: {createdAt: time.Now().Add(-6 * time.Second), frames: []pendingEarlyFrame{{seq: 1, payload: []byte("old")}}},
		}
		server.streamMu.Unlock()

		// Dispatch valid OPEN for unrelated stream 9 -> pruning ID 7 hits tombstone overflow!
		server.handleFrame(nil, &proto.Frame{
			Type:     proto.FrameStreamOpen,
			StreamID: 9,
			Payload:  proto.EncodeAddress("example.com", 443),
		})
		select {
		case <-server.ctx.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("session was not closed on OPEN-triggered tombstone exhaustion")
		}
		time.Sleep(20 * time.Millisecond)
		if opened.Load() != 0 {
			t.Fatalf("unrelated OPEN for stream 9 was admitted during tombstone-exhaustion shutdown (opened=%d)", opened.Load())
		}
	})

	t.Run("data_triggered_exhaustion_rejects_pending_bytes", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		server.streamMu.Lock()
		server.expiredEarlyStreams = make(map[uint32]struct{}, maxExpiredEarlyTombstones)
		for i := uint32(20000); i < 20000+maxExpiredEarlyTombstones; i++ {
			server.expiredEarlyStreams[i] = struct{}{}
		}
		server.pendingEarlyStreams = map[uint32]*pendingEarlyStream{
			7: {createdAt: time.Now().Add(-6 * time.Second), frames: []pendingEarlyFrame{{seq: 1, payload: []byte("old")}}},
		}
		server.streamMu.Unlock()

		accepted, knownClosed := server.bufferEarlyStreamFrame(nil, 11, 1, []byte("new-early"), false)
		if accepted || !knownClosed {
			t.Fatalf("expected DATA-triggered exhaustion to reject admission, got accepted=%v knownClosed=%v", accepted, knownClosed)
		}
		select {
		case <-server.ctx.Done():
		case <-time.After(2 * time.Second):
			t.Fatal("session was not closed on DATA-triggered tombstone exhaustion")
		}
		server.streamMu.RLock()
		_, buffered11 := server.pendingEarlyStreams[11]
		server.streamMu.RUnlock()
		if buffered11 {
			t.Fatal("stream 11 payload was buffered despite tombstone exhaustion shutdown")
		}
	})
}

func assertNoStaleCarrierState(t *testing.T, s *Session, cid uint64) {
	t.Helper()
	s.carrierMu.RLock()
	defer s.carrierMu.RUnlock()
	if _, ok := s.carrierPacer[cid]; ok {
		t.Fatalf("stale carrierPacer entry for carrier %d", cid)
	}
	if _, ok := s.carrierLastRx[cid]; ok {
		t.Fatalf("stale carrierLastRx entry for carrier %d", cid)
	}
	if _, ok := s.carrierTxBytes[cid]; ok {
		t.Fatalf("stale carrierTxBytes entry for carrier %d", cid)
	}
	if _, ok := s.carrierRxBytes[cid]; ok {
		t.Fatalf("stale carrierRxBytes entry for carrier %d", cid)
	}
	if _, ok := s.carrierRateBps[cid]; ok {
		t.Fatalf("stale carrierRateBps entry for carrier %d", cid)
	}
	if _, ok := s.carrierRateAt[cid]; ok {
		t.Fatalf("stale carrierRateAt entry for carrier %d", cid)
	}
	if _, ok := s.carrierRxRateBps[cid]; ok {
		t.Fatalf("stale carrierRxRateBps entry for carrier %d", cid)
	}
	if _, ok := s.carrierPongWait[cid]; ok {
		t.Fatalf("stale carrierPongWait entry for carrier %d", cid)
	}
	if _, ok := s.rotatingCarriers[cid]; ok {
		t.Fatalf("stale rotatingCarriers entry for carrier %d", cid)
	}
	if _, ok := s.carrierOutlierStreak[cid]; ok {
		t.Fatalf("stale carrierOutlierStreak entry for carrier %d", cid)
	}
}

// Round 6 Findings 1 & 2: All five planned retirement paths must clean up per-carrier maps,
// release pong waiters, and immediately replay unacked reliable frames onto a live survivor
// without waiting for the 2-6s RTO timer and without poisoning loss accounting.
func TestAuditR06PlannedRetirementCleansMapsAndReplaysPromptly(t *testing.T) {
	type retireMethod struct {
		name           string
		attach102First bool
		invoke         func(s *Session, c101 carrier.Conn)
	}
	methods := []retireMethod{
		{
			name: "CloseCarrier",
			invoke: func(s *Session, _ carrier.Conn) {
				s.CloseCarrier(101)
			},
		},
		{
			name: "ReplaceOldCarriers",
			invoke: func(s *Session, _ carrier.Conn) {
				s.ReplaceOldCarriers(102)
			},
		},
		{
			name: "DrainOldCarriers_immediate",
			invoke: func(s *Session, _ carrier.Conn) {
				s.DrainOldCarriers(102, 0)
			},
		},
		{
			name: "DrainOldCarriers_delayed_close",
			invoke: func(s *Session, c101 carrier.Conn) {
				s.DrainOldCarriers(102, 1500*time.Millisecond)
				_ = c101.Close()
			},
		},
		{
			name:           "ScaleDownCarriers",
			attach102First: true,
			invoke: func(s *Session, c101 carrier.Conn) {
				s.ScaleDownCarriers(1)
				_ = c101.Close()
			},
		},
		{
			name: "RetireCarrier",
			invoke: func(s *Session, c101 carrier.Conn) {
				s.RetireCarrier(101)
				_ = c101.Close()
			},
		},
	}

	for _, tc := range methods {
		t.Run(tc.name, func(t *testing.T) {
			client, server := makeV5Sessions(t, nil)
			defer client.Close()
			defer server.Close()

			c101, s101 := newPipeCarrierPair(101, 201, "ws")
			c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
			c102 := &countingWritePipeCarrier{pipeCarrier: c102Raw}

			detached101 := make(chan struct{})
			var retiredAtDetach atomic.Bool
			onDetach101 := func(c carrier.Conn, _ error) {
				retiredAtDetach.Store(client.IsCarrierRetired(c.CarrierID()))
				close(detached101)
			}

			if tc.attach102First {
				client.AttachCarrier(c102, nil)
				server.AttachCarrier(s102, nil)
				client.AttachCarrier(c101, onDetach101)
				server.AttachCarrier(s101, nil)
			} else {
				client.AttachCarrier(c101, onDetach101)
				server.AttachCarrier(s101, nil)
				client.AttachCarrier(c102, nil)
				server.AttachCarrier(s102, nil)
			}

			pongCh := make(chan time.Duration, 1)
			client.carrierMu.Lock()
			client.carrierPongWait[101] = pongCh
			client.carrierMu.Unlock()

			client.retransRing.Track(1, []byte("tail-frame"), false, 101)

			start := time.Now()
			tc.invoke(client, c101)

			select {
			case <-detached101:
			case <-time.After(1 * time.Second):
				t.Fatalf("%s: carrier 101 did not detach in time", tc.name)
			}

			if !retiredAtDetach.Load() {
				t.Fatalf("%s: IsCarrierRetired(101) was false during onDetach", tc.name)
			}

			// Pong waiter must have been released (closed) during finalization.
			select {
			case _, ok := <-pongCh:
				if ok {
					t.Fatalf("%s: unexpected pong duration on retired carrier waiter", tc.name)
				}
			default:
				t.Fatalf("%s: carrierPongWait[101] was not closed on finalization", tc.name)
			}

			// Wait up to 250ms real clock (well below 2000ms MinRTO) for immediate failover commit on 102.
			deadline := time.Now().Add(250 * time.Millisecond)
			committed := false
			for time.Now().Before(deadline) {
				client.retransRing.mu.Lock()
				e := client.retransRing.entries[1]
				if e != nil && !e.reserved && e.retries == 1 && e.carrierID == 102 {
					committed = true
				}
				client.retransRing.mu.Unlock()
				if committed {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			elapsed := time.Since(start)
			if !committed {
				t.Fatalf("%s: silent tail frame did not replay onto 102 within %v (fell back to RTO)", tc.name, elapsed)
			}

			// Wait briefly for readLoop defer cleanup to settle, then verify zero stale map entries.
			time.Sleep(20 * time.Millisecond)
			assertNoStaleCarrierState(t, client, 101)

			if got := c102.writes.Load(); got != 1 {
				t.Fatalf("%s: expected exactly 1 replay write on 102, got %d", tc.name, got)
			}
			if lr := client.retransRing.LossRate(); lr != 0 {
				t.Fatalf("%s: planned retirement poisoned loss rate: got %v, want 0", tc.name, lr)
			}
		})
	}
}

// Round 6 Finding 1 (real-clock latency): CloseCarrier must replay well under 100ms,
// and RetireCarrier natural 1.5s drain must wait out the drain then replay promptly on detach
// (without falling back to the 2s+ RTO timer).
func TestAuditR06PlannedRetirementRealClockSilentTail(t *testing.T) {
	t.Run("CloseCarrier_under_100ms", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		c101, s101 := newPipeCarrierPair(101, 201, "ws")
		c102, s102 := newPipeCarrierPair(102, 202, "ws")
		client.AttachCarrier(c101, nil)
		server.AttachCarrier(s101, nil)
		client.AttachCarrier(c102, nil)
		server.AttachCarrier(s102, nil)

		client.retransRing.Track(1, []byte("silent-tail"), false, 101)
		start := time.Now()
		client.CloseCarrier(101)

		deadline := time.Now().Add(200 * time.Millisecond)
		for time.Now().Before(deadline) {
			client.retransRing.mu.Lock()
			e := client.retransRing.entries[1]
			done := e != nil && !e.reserved && e.retries == 1 && e.carrierID == 102
			client.retransRing.mu.Unlock()
			if done {
				if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
					t.Fatalf("CloseCarrier replay took %v (want <= 100ms)", elapsed)
				}
				return
			}
			time.Sleep(1 * time.Millisecond)
		}
		t.Fatalf("CloseCarrier did not commit replay on 102 within 200ms (real clock)")
	})

	t.Run("RetireCarrier_natural_drain_replays_at_detach_not_RTO", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		c101, s101 := newPipeCarrierPair(101, 201, "ws")
		c102, s102 := newPipeCarrierPair(102, 202, "ws")
		detachedAt := atomic.Int64{}
		client.AttachCarrier(c101, func(_ carrier.Conn, _ error) {
			detachedAt.Store(time.Now().UnixNano())
		})
		server.AttachCarrier(s101, nil)
		client.AttachCarrier(c102, nil)
		server.AttachCarrier(s102, nil)

		client.retransRing.Track(1, []byte("silent-tail-drain"), false, 101)
		start := time.Now()
		client.RetireCarrier(101)

		// Poll up to 1.85s (strictly below the 2000ms MinRTO!).
		deadline := start.Add(1850 * time.Millisecond)
		for time.Now().Before(deadline) {
			client.retransRing.mu.Lock()
			e := client.retransRing.entries[1]
			done := e != nil && !e.reserved && e.retries == 1 && e.carrierID == 102
			client.retransRing.mu.Unlock()
			if done {
				elapsed := time.Since(start)
				if elapsed < 1400*time.Millisecond {
					t.Fatalf("RetireCarrier replayed prematurely during drain at %v", elapsed)
				}
				if dNs := detachedAt.Load(); dNs > 0 {
					afterDetach := time.Since(time.Unix(0, dNs))
					if afterDetach > 100*time.Millisecond {
						t.Fatalf("replay after physical detach took %v (want <= 100ms)", afterDetach)
					}
				}
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
		t.Fatalf("RetireCarrier natural drain did not replay on 102 within 1.85s (fell back to 2s+ RTO)")
	})
}

// Round 6: An ACK arriving during drain removes the frame before physical detach so zero
// spurious replay writes occur when the drained carrier finally closes.
func TestAuditR06AckDuringDrainSuppressesSpuriousReplay(t *testing.T) {
	client, server := makeV5Sessions(t, nil)
	defer client.Close()
	defer server.Close()

	c101, s101 := newPipeCarrierPair(101, 201, "ws")
	c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
	c102 := &countingWritePipeCarrier{pipeCarrier: c102Raw}

	detached := make(chan struct{})
	client.AttachCarrier(c101, func(_ carrier.Conn, _ error) {
		close(detached)
	})
	server.AttachCarrier(s101, nil)
	client.AttachCarrier(c102, nil)
	server.AttachCarrier(s102, nil)

	client.retransRing.Track(1, []byte("acked-in-drain"), false, 101)
	client.RetireCarrier(101)

	// ACK arrives while carrier 101 is still draining.
	client.retransRing.ProcessSACK(1, 0, 0, 0)

	// End drain now and wait for detach.
	_ = c101.Close()
	select {
	case <-detached:
	case <-time.After(1 * time.Second):
		t.Fatal("carrier 101 did not detach")
	}
	time.Sleep(30 * time.Millisecond)

	if got := c102.writes.Load(); got != 0 {
		t.Fatalf("expected 0 replay writes after ACK during drain, got %d", got)
	}
	assertNoStaleCarrierState(t, client, 101)
}

// Round 6: Concurrent close callbacks must finalize once, and a stale callback or draining
// attachment closing after a replacement attaches with the SAME numeric carrier ID must never
// tear down the replacement's state or active scheduling membership.
func TestAuditR06ConcurrentCloseAndSameNumericIDReplacement(t *testing.T) {
	t.Run("concurrent_removeCarrier_finalizes_once", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		c101, s101 := newPipeCarrierPair(101, 201, "ws")
		c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
		c102 := &countingWritePipeCarrier{pipeCarrier: c102Raw}
		client.AttachCarrier(c101, nil)
		server.AttachCarrier(s101, nil)
		client.AttachCarrier(c102, nil)
		server.AttachCarrier(s102, nil)

		client.retransRing.Track(1, []byte("race-tail"), false, 101)

		var wg sync.WaitGroup
		wg.Add(4)
		go func() { defer wg.Done(); client.CloseCarrier(101) }()
		go func() { defer wg.Done(); client.removeCarrier(c101) }()
		go func() { defer wg.Done(); client.removeCarrier(c101) }()
		go func() { defer wg.Done(); _ = c101.Close() }()
		wg.Wait()

		deadline := time.Now().Add(250 * time.Millisecond)
		for time.Now().Before(deadline) {
			if c102.writes.Load() >= 1 {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		time.Sleep(30 * time.Millisecond)
		if got := c102.writes.Load(); got != 1 {
			t.Fatalf("expected exactly 1 replay write under concurrent close, got %d", got)
		}
		assertNoStaleCarrierState(t, client, 101)
	})

	t.Run("same_numeric_id_replacement_protected_from_stale_teardown", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		c101Old, s101Old := newPipeCarrierPair(101, 201, "ws")
		c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
		c102 := &countingWritePipeCarrier{pipeCarrier: c102Raw}

		oldDetached := make(chan struct{})
		client.AttachCarrier(c101Old, func(_ carrier.Conn, _ error) {
			close(oldDetached)
		})
		server.AttachCarrier(s101Old, nil)
		client.AttachCarrier(c102, nil)
		server.AttachCarrier(s102, nil)

		// Track a frame on c101Old (using its attachment token) BEFORE retiring, and a frame on
		// c101New (using its own attachment token) AFTER replacement attaches.
		oldTok := client.carrierToken(c101Old)
		client.retransRing.TrackWithAttachment(1, []byte("old-101-frame"), false, 101, oldTok, 0, false)

		// Retire old 101 (enters draining state with 1.5s timer).
		client.RetireCarrier(101)

		// Attach a NEW carrier reusing numeric ID 101 BEFORE old 101 closes.
		c101New, s101New := newPipeCarrierPair(101, 203, "ws")
		client.AttachCarrier(c101New, nil)
		server.AttachCarrier(s101New, nil)

		newTok := client.carrierToken(c101New)
		client.retransRing.TrackWithAttachment(2, []byte("new-101-frame"), false, 101, newTok, 0, false)

		newPongWait := make(chan time.Duration, 1)
		client.carrierMu.Lock()
		newPacer := client.carrierPacer[101]
		client.carrierPongWait[101] = newPongWait
		client.carrierMu.Unlock()

		// Now physically close the old 101 and also fire a redundant stale removeCarrier(c101Old).
		_ = c101Old.Close()
		select {
		case <-oldDetached:
		case <-time.After(1 * time.Second):
			t.Fatal("old carrier 101 did not detach")
		}
		client.removeCarrier(c101Old)

		// Wait for old-101's frame (seq=1) to replay onto 102 while new-101's frame (seq=2) stays untouched.
		deadline := time.Now().Add(250 * time.Millisecond)
		for time.Now().Before(deadline) {
			client.retransRing.mu.Lock()
			e1 := client.retransRing.entries[1]
			done := e1 != nil && !e1.reserved && e1.retries == 1 && e1.carrierID == 102
			client.retransRing.mu.Unlock()
			if done {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)

		client.retransRing.mu.Lock()
		e1 := client.retransRing.entries[1]
		e2 := client.retransRing.entries[2]
		if e1 == nil || e1.reserved || e1.retries != 1 || e1.carrierID != 102 {
			client.retransRing.mu.Unlock()
			t.Fatalf("expected old carrier 101 frame seq=1 to replay once onto 102, got %+v", e1)
		}
		if e2 == nil || e2.reserved || e2.retries != 0 || e2.carrierID != 101 || e2.attachToken != newTok {
			client.retransRing.mu.Unlock()
			t.Fatalf("stale old carrier 101 teardown interfered with replacement frame seq=2: got %+v", e2)
		}
		client.retransRing.mu.Unlock()

		// Replacement c101New must still be active with its own intact maps and open pong waiter.
		if client.ActiveCarriers() != 2 {
			t.Fatalf("expected 2 active carriers (c101New + c102), got %d", client.ActiveCarriers())
		}
		client.carrierMu.RLock()
		gotPacer := client.carrierPacer[101]
		_, hasLastRx := client.carrierLastRx[101]
		gotPongWait := client.carrierPongWait[101]
		client.carrierMu.RUnlock()
		if gotPacer != newPacer || !hasLastRx || gotPongWait != newPongWait {
			t.Fatalf("stale old carrier 101 teardown clobbered replacement carrier 101 maps")
		}
		select {
		case <-newPongWait:
			t.Fatal("stale old carrier 101 closed replacement carrier 101 pong waiter")
		default:
		}
		if c101New.IsClosed() {
			t.Fatal("stale old carrier 101 closed replacement carrier 101 connection")
		}
	})
}

// Round 6 Finding 2: Repeated carrier rotations must leave zero accumulated map entries.
func TestAuditR06RepeatedRotationLeavesNoRetainedMapState(t *testing.T) {
	client, server := makeV5Sessions(t, nil)
	defer client.Close()
	defer server.Close()

	cCur, sCur := newPipeCarrierPair(1, 1001, "ws")
	client.AttachCarrier(cCur, nil)
	server.AttachCarrier(sCur, nil)

	for i := uint64(2); i <= 100; i++ {
		cNext, sNext := newPipeCarrierPair(i, 1000+i, "ws")
		prevDetached := make(chan struct{})
		// Attach next carrier and drain all older carriers immediately.
		client.AttachCarrier(cNext, nil)
		server.AttachCarrier(sNext, nil)
		client.DrainOldCarriers(i, 0)
		// Wait until previous pipe is closed and all carrier maps shrink back to 1.
		deadline := time.Now().Add(1 * time.Second)
		for time.Now().Before(deadline) {
			client.carrierMu.RLock()
			nPacer := len(client.carrierPacer)
			nLastRx := len(client.carrierLastRx)
			nByConn := len(client.carrierByConn)
			nOwner := len(client.carrierOwner)
			nRetired := len(client.retiredCarriers)
			client.carrierMu.RUnlock()
			if nPacer == 1 && nLastRx == 1 && nByConn == 1 && nOwner == 1 && nRetired == 0 {
				close(prevDetached)
				break
			}
			time.Sleep(1 * time.Millisecond)
		}
		select {
		case <-prevDetached:
		default:
			client.carrierMu.RLock()
			nPacer := len(client.carrierPacer)
			nLastRx := len(client.carrierLastRx)
			nByConn := len(client.carrierByConn)
			nOwner := len(client.carrierOwner)
			nRetired := len(client.retiredCarriers)
			client.carrierMu.RUnlock()
			t.Fatalf("rotation %d leaked carrier maps: pacer=%d lastRx=%d byConn=%d owner=%d retired=%d",
				i, nPacer, nLastRx, nByConn, nOwner, nRetired)
		}
	}
}

// Round 6 Finding 3: Verify TestAuditR04bTombstoneExhaustionRejectsOpenAndDataDuringShutdown
// leaves zero leaked v5MaintenanceLoop goroutines.
func countV5MaintenanceLoops() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "(*Session).v5MaintenanceLoop")
}

// Round 8: Writing a reliable V5 frame onto a carrier that closed right after carrier selection
// must seamlessly fail over to a surviving carrier without returning ErrNoCarriers to Stream.Write
// (which previously caused server echo handlers to abort and emit spurious FrameStreamRst).
func TestAuditR08V5ClosedCarrierWriteFailsOverWithoutError(t *testing.T) {
	client, server := makeV5Sessions(t, nil)
	defer client.Close()
	defer server.Close()

	c101, s101 := newPipeCarrierPair(101, 201, "ws")
	c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
	c102 := &countingWritePipeCarrier{pipeCarrier: c102Raw}
	client.AttachCarrier(c101, nil)
	server.AttachCarrier(s101, nil)
	client.AttachCarrier(c102, nil)
	server.AttachCarrier(s102, nil)

	// Close c101 directly BEFORE calling sendOnCarrierV5(c101, ...), simulating the exact race
	// between Stream.selectCarrierForWrite(seq) and peer/kill closing the selected carrier.
	_ = c101.Close()

	frame := &proto.Frame{
		Type:     proto.FrameStreamData,
		StreamID: 1,
		Seq:      1,
		Payload:  []byte("hello-failover"),
	}
	if err := client.sendOnCarrierV5(c101, frame, 0, false); err != nil {
		t.Fatalf("sendOnCarrierV5 returned error despite healthy survivor c102: %v", err)
	}
	if got := c102.writes.Load(); got != 1 {
		t.Fatalf("expected reliable frame to fail over onto c102 with 1 write, got %d", got)
	}

	// Also exercise sealAndWriteV5PayloadCore directly when a carrier closes AFTER TrackWithAttachmentAttempt.
	c103, s103 := newPipeCarrierPair(103, 203, "ws")
	client.AttachCarrier(c103, nil)
	server.AttachCarrier(s103, nil)
	tok103 := client.carrierToken(c103)
	attempt99, ok := client.retransRing.TrackWithAttachmentAttempt(99, []byte("tracked-payload"), false, 103, tok103, 0, false)
	if !ok {
		t.Fatal("TrackWithAttachmentAttempt failed")
	}
	_ = c103.Close()
	if err := client.sealAndWriteV5PayloadCore(c103, tok103, attempt99, acrypto.V5ClassNormal|acrypto.V5FlagReliable, 99, []byte("tracked-payload"), false, false, false, false); err != nil {
		t.Fatalf("sealAndWriteV5PayloadCore returned error despite healthy survivor c102: %v", err)
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) && c102.writes.Load() < 2 {
		time.Sleep(1 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if got := c102.writes.Load(); got != 2 {
		t.Fatalf("expected exactly 2 total writes on c102 (zero duplicate failover), got %d", got)
	}
	client.retransRing.mu.Lock()
	e99 := client.retransRing.entries[99]
	if e99 == nil || e99.carrierID != 102 {
		client.retransRing.mu.Unlock()
		t.Fatalf("expected tracked entry 99 to be reassigned to carrier 102, got %+v", e99)
	}
	client.retransRing.mu.Unlock()
}

// Round 9: Original sender paused between TrackWithAttachment and sealAndWriteV5Payload MUST NOT
// send a duplicate frame onto carrier 102 if failover already committed, is currently reserved,
// or the entry was already ACKed.
func TestAuditR09V5OriginalSenderResumeNeverDuplicatesCommittedFailover(t *testing.T) {
	t.Run("resume_after_completed_failover_writes_once", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		c101, s101 := newPipeCarrierPair(101, 201, "ws")
		c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
		c102 := &countingWritePipeCarrier{pipeCarrier: c102Raw}
		client.AttachCarrier(c101, nil)
		server.AttachCarrier(s101, nil)
		client.AttachCarrier(c102, nil)
		server.AttachCarrier(s102, nil)

		tok101 := client.carrierToken(c101)
		if tok101 == 0 {
			t.Fatal("expected nonzero attachment token for c101")
		}

		// Step 1: Track reliable seq 99 on c101's actual token, pausing before sealAndWrite.
		client.retransRing.TrackWithAttachment(99, []byte("seq-99-payload"), false, 101, tok101, 0, false)

		// Step 2: Close 101 and wait until failover commits onto 102 and clears reservation.
		_ = c101.Close()
		deadline := time.Now().Add(500 * time.Millisecond)
		committed := false
		for time.Now().Before(deadline) {
			client.retransRing.mu.Lock()
			e := client.retransRing.entries[99]
			if e != nil && e.carrierID == 102 && e.retries == 1 && !e.reserved {
				committed = true
			}
			client.retransRing.mu.Unlock()
			if committed {
				break
			}
			time.Sleep(1 * time.Millisecond)
		}
		if !committed {
			t.Fatal("failover did not commit seq 99 onto carrier 102")
		}
		if got := c102.writes.Load(); got != 1 {
			t.Fatalf("expected 1 failover write before resume, got %d", got)
		}

		// Step 3: Original sender resumes sealAndWrite on now-closed c101 for seq 99.
		if err := client.sealAndWriteV5Payload(c101, acrypto.V5ClassNormal|acrypto.V5FlagReliable, 99, []byte("seq-99-payload"), false, false, false); err != nil {
			t.Fatalf("unexpected error on stale original resume: %v", err)
		}
		if got := c102.writes.Load(); got != 1 {
			t.Fatalf("original sender sent duplicate write after completed failover: got %d writes on 102, want 1", got)
		}
	})

	t.Run("resume_during_reserved_failover_writes_zero_extra", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		c101, s101 := newPipeCarrierPair(101, 201, "ws")
		c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
		c102 := &countingWritePipeCarrier{pipeCarrier: c102Raw}
		client.AttachCarrier(c101, nil)
		server.AttachCarrier(s101, nil)
		client.AttachCarrier(c102, nil)
		server.AttachCarrier(s102, nil)

		tok101 := client.carrierToken(c101)
		client.retransRing.TrackWithAttachment(100, []byte("seq-100"), false, 101, tok101, 0, false)
		res := client.retransRing.ReserveForDeadAttachment(101, tok101, true, false)
		if len(res) != 1 {
			t.Fatalf("expected 1 reserved entry, got %d", len(res))
		}
		_ = c101.Close()

		if err := client.sealAndWriteV5Payload(c101, acrypto.V5ClassNormal|acrypto.V5FlagReliable, 100, []byte("seq-100"), false, false, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := c102.writes.Load(); got != 0 {
			t.Fatalf("original sender wrote while entry was reserved by replay worker: got %d writes", got)
		}
		client.retransRing.ReleaseRetransmit(100)
	})

	t.Run("resume_after_ack_removal_writes_zero", func(t *testing.T) {
		client, server := makeV5Sessions(t, nil)
		defer client.Close()
		defer server.Close()

		c101, s101 := newPipeCarrierPair(101, 201, "ws")
		c102Raw, s102 := newPipeCarrierPair(102, 202, "ws")
		c102 := &countingWritePipeCarrier{pipeCarrier: c102Raw}
		client.AttachCarrier(c101, nil)
		server.AttachCarrier(s101, nil)
		client.AttachCarrier(c102, nil)
		server.AttachCarrier(s102, nil)

		tok101 := client.carrierToken(c101)
		client.retransRing.TrackWithAttachment(101, []byte("seq-101"), false, 101, tok101, 0, false)
		client.retransRing.ProcessSACK(101, 0, 0, 0)
		_ = c101.Close()

		if err := client.sealAndWriteV5Payload(c101, acrypto.V5ClassNormal|acrypto.V5FlagReliable, 101, []byte("seq-101"), false, false, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := c102.writes.Load(); got != 0 {
			t.Fatalf("original sender wrote already-ACKed entry: got %d writes", got)
		}
	})
}

func makeV3Sessions(t *testing.T, onOpen StreamOpenHandler) (*Session, *Session) {
	t.Helper()
	var sid [16]byte
	copy(sid[:], []byte("v3-rot-session!!"))
	psk := []byte("v3-rot-test-psk-0123456789abcdef")
	cKP, err := acrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sKP, err := acrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cCipher, err := acrypto.DeriveSessionCipher(psk, cKP.Private, sKP.Public, sid, false)
	if err != nil {
		t.Fatal(err)
	}
	sCipher, err := acrypto.DeriveSessionCipher(psk, sKP.Private, cKP.Public, sid, true)
	if err != nil {
		t.Fatal(err)
	}
	client := New(sid, cCipher, false, nil, nil)
	server := New(sid, sCipher, true, onOpen, nil)
	return client, server
}

// R10: On v3 sessions with a persistent stream open, 100 optional rotation requests through the
// automatic pool must coalesce to at most 1 outstanding drain batch, keep byte-exact transfer,
// exempt dead-link failure recovery, and clean up promptly once idle or closed.
func TestAuditR10V3OptionalRotationCoalescesUnderPersistentStreamAndRecoversOnDeadLink(t *testing.T) {
	var server *Session
	client, server := makeV3Sessions(t, func(ctx context.Context, st *Stream, addr proto.Address) error {
		server.ConfirmStreamOpen(st)
		_, _ = io.Copy(st, st)
		return st.CloseWrite()
	})
	defer client.Close()
	defer server.Close()

	ep := carrier.Endpoint{Name: "v3-opt-rot", URL: "ws://127.0.0.1:1/ws/sync", Transport: "ws"}
	mgr, err := NewClientManager(ClientConfig{
		PSK:       "v3-rot-test-psk-0123456789abcdef",
		Carriers:  1,
		Endpoints: []carrier.Endpoint{ep},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	var nextCID atomic.Uint64
	nextCID.Store(1)
	var attachMu sync.Mutex
	activeConns := make(map[uint64]carrier.Conn)

	attachPair := func() uint64 {
		cid := nextCID.Add(1)
		cConn, sConn := newPipeCarrierPair(cid, cid+10000, "ws")
		attachMu.Lock()
		activeConns[cid] = cConn
		attachMu.Unlock()
		server.AttachCarrier(sConn, nil)
		client.AttachCarrier(cConn, mgr.onCarrierDetach(client, ep))
		return cid
	}

	mgr.dialExtraCarrierFn = func(s *Session, _ carrier.Endpoint) (uint64, error) {
		return attachPair(), nil
	}
	mgr.mu.Lock()
	mgr.sess = client
	mgr.mu.Unlock()

	firstCID := attachPair()

	// Open a persistent stream that stays alive across all 100 optional rotation requests.
	octx, ocancel := context.WithTimeout(context.Background(), 5*time.Second)
	st, err := client.OpenStream(octx, "echo.local", 443)
	ocancel()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	echoCheck := func(msg string) {
		t.Helper()
		b := []byte(msg)
		if _, werr := st.Write(b); werr != nil {
			t.Fatalf("stream write %q: %v", msg, werr)
		}
		got := make([]byte, len(b))
		if _, rerr := io.ReadFull(st, got); rerr != nil {
			t.Fatalf("stream read %q: %v", msg, rerr)
		}
		if !bytes.Equal(got, b) {
			t.Fatalf("stream echo mismatch: got %q want %q", got, msg)
		}
	}
	echoCheck("before-100-rotations")

	// Fire 100 optional rotation requests rapidly while the persistent stream remains open.
	for i := 0; i < 100; i++ {
		mgr.requestOptionalRotation(optionalRotationReq{
			kind:      optRotateSingle,
			sess:      client,
			ep:        ep,
			retireCID: firstCID,
		})
	}

	// Wait until the single allowed optional batch has attached its replacement and retired firstCID.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		active, draining, opening := client.CarrierAttachmentCounts()
		if active == 1 && draining == 1 && opening == 0 && !client.HasActiveCarrier(firstCID) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	active, draining, opening := client.CarrierAttachmentCounts()
	if active != 1 || draining != 1 || opening != 0 {
		t.Fatalf("expected 1 active, 1 draining, 0 opening after 100 optional requests; got active=%d draining=%d opening=%d", active, draining, opening)
	}
	if started := mgr.optRotBatchesStarted.Load(); started != 1 {
		t.Fatalf("expected at most 1 optional batch started while v3 drain outstanding, got %d (coalesced=%d)", started, mgr.optRotCoalesced.Load())
	}
	client.carrierMu.RLock()
	retained := len(client.carrierByConn)
	var liveCID uint64
	if len(client.carriers) > 0 {
		liveCID = client.carriers[0].CarrierID()
	}
	client.carrierMu.RUnlock()
	if retained > 2 {
		t.Fatalf("carrierByConn grew unboundedly under 100 optional rotations: got %d want <= 2", retained)
	}
	echoCheck("during-v3-drain-after-100-rotations")

	// Failure recovery MUST be exempt while v3 drain batch is still outstanding:
	// kill the active carrier and verify onCarrierDetach attaches a replacement immediately.
	attachMu.Lock()
	deadActive := activeConns[liveCID]
	attachMu.Unlock()
	if deadActive == nil {
		t.Fatalf("missing active conn for cid=%d", liveCID)
	}
	_ = deadActive.Close()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if client.ActiveCarriers() >= 1 && !client.HasActiveCarrier(liveCID) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if client.ActiveCarriers() < 1 || client.HasActiveCarrier(liveCID) {
		t.Fatalf("dead-link failure recovery stalled while v3 drain was outstanding (active=%d, deadCIDStillActive=%v)",
			client.ActiveCarriers(), client.HasActiveCarrier(liveCID))
	}

	// Verify a fresh stream succeeds on the recovered link, then close the persistent stream
	// and assert prompt cleanup of the draining carrier.
	octx2, ocancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	st2, err := client.OpenStream(octx2, "recovered.local", 443)
	ocancel2()
	if err != nil {
		t.Fatalf("OpenStream on recovered link: %v", err)
	}
	msg2 := []byte("recovered-after-active-link-death")
	if _, err := st2.Write(msg2); err != nil {
		t.Fatalf("st2 write: %v", err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(st2, got2); err != nil || !bytes.Equal(got2, msg2) {
		t.Fatalf("st2 echo mismatch: err=%v got=%q", err, got2)
	}
	_ = st2.Close()
	_ = st.CloseWrite()
	_, _ = io.ReadAll(st)
	_ = st.Close()

	// Once all streams are idle, the draining v3 carrier must finalize and clear carrierByConn promptly.
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		a, d, o := client.CarrierAttachmentCounts()
		client.carrierMu.RLock()
		mapLen := len(client.carrierByConn)
		client.carrierMu.RUnlock()
		if a == 1 && d == 0 && o == 0 && mapLen == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	a, d, o := client.CarrierAttachmentCounts()
	client.carrierMu.RLock()
	mapLen := len(client.carrierByConn)
	client.carrierMu.RUnlock()
	if d != 0 || o != 0 || mapLen != a {
		t.Fatalf("expected prompt drain cleanup on idle: active=%d draining=%d opening=%d carrierByConn=%d", a, d, o, mapLen)
	}
}

func countProcessFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

// R10: Real loopback WebSocket socket test verifying FD and goroutine counts stay strictly
// bounded under 50 optional rotation requests with a persistent v3 stream, then clean up on close.
func TestAuditR10V3OptionalRotationLoopbackFDAndGoroutineBounded(t *testing.T) {
	const psk = "r10-v3-loopback-fd-check-psk-0123456"
	srv, _, killSrv := startReplayGuardedMockServer(t, psk)
	defer killSrv()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/sync"

	baseFDs := countProcessFDs()
	baseGoroutines := runtime.NumGoroutine()

	ep := carrier.Endpoint{Name: "loopback-v3", URL: wsURL, Transport: "ws"}
	mgr, err := NewClientManager(ClientConfig{
		PSK:       psk,
		Carriers:  1,
		Endpoints: []carrier.Endpoint{ep},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	sctx, scancel := context.WithTimeout(context.Background(), 8*time.Second)
	if err := mgr.Start(sctx); err != nil {
		scancel()
		t.Fatalf("mgr.Start: %v", err)
	}
	scancel()

	mgr.mu.RLock()
	sess := mgr.sess
	mgr.mu.RUnlock()
	if sess == nil {
		t.Fatal("expected active v3 session")
	}
	if sess.useV5Wire() {
		t.Fatal("expected v3 wire session from startReplayGuardedMockServer")
	}

	// Open a persistent stream over the real loopback WebSocket session.
	octx, ocancel := context.WithTimeout(context.Background(), 5*time.Second)
	st, err := mgr.OpenStream(octx, "loopback-persist.local", 443)
	ocancel()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Fire 50 optional batch rotation requests while the persistent stream stays open.
	for i := 0; i < 50; i++ {
		mgr.requestOptionalRotation(optionalRotationReq{
			kind:        optRotateBatch,
			sess:        sess,
			ep:          ep,
			targetCount: 1,
			drainWait:   1500 * time.Millisecond,
		})
	}

	// Wait until the single allowed rotation completes its Make-Before-Break attach + drain start.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		a, d, o := sess.CarrierAttachmentCounts()
		if a == 1 && d == 1 && o == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	a, d, o := sess.CarrierAttachmentCounts()
	if d > 1 || o != 0 {
		t.Fatalf("unbounded v3 loopback rotation state: active=%d draining=%d opening=%d started=%d coalesced=%d",
			a, d, o, mgr.optRotBatchesStarted.Load(), mgr.optRotCoalesced.Load())
	}
	if started := mgr.optRotBatchesStarted.Load(); started != 1 {
		t.Fatalf("expected 1 optional batch started on loopback, got %d", started)
	}

	// Verify byte-exact transfer on the persistent stream across the rotated real loopback sockets.
	payload := bytes.Repeat([]byte("LOOPBACK-V3-PERSIST-"), 1024)
	wErrCh := make(chan error, 1)
	go func() {
		if _, werr := st.Write(payload); werr != nil {
			wErrCh <- werr
			return
		}
		wErrCh <- st.CloseWrite()
	}()
	got, rerr := io.ReadAll(st)
	_ = st.Close()
	if werr := <-wErrCh; werr != nil || rerr != nil || !bytes.Equal(got, payload) {
		t.Fatalf("loopback persistent stream mismatch: werr=%v rerr=%v got=%d want=%d", werr, rerr, len(got), len(payload))
	}

	midFDs := countProcessFDs()
	if baseFDs > 0 && midFDs > baseFDs+24 {
		t.Fatalf("FD growth during 50 coalesced v3 rotations exceeded bound: base=%d mid=%d", baseFDs, midFDs)
	}

	// Close manager and verify FDs and goroutines return cleanly to baseline.
	_ = mgr.Close()
	killSrv()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if countProcessFDs() <= baseFDs+4 && runtime.NumGoroutine() <= baseGoroutines+8 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	endFDs := countProcessFDs()
	endG := runtime.NumGoroutine()
	t.Logf("loopback v3 50x optional rotations: FDs base=%d mid=%d end=%d | goroutines base=%d end=%d | batches=%d coalesced=%d",
		baseFDs, midFDs, endFDs, baseGoroutines, endG, mgr.optRotBatchesStarted.Load(), mgr.optRotCoalesced.Load())
	if baseFDs > 0 && endFDs > baseFDs+6 {
		t.Fatalf("FD leak after v3 rotation cleanup: base=%d end=%d", baseFDs, endFDs)
	}
	if endG > baseGoroutines+12 {
		t.Fatalf("goroutine leak after v3 rotation cleanup: base=%d end=%d", baseGoroutines, endG)
	}
}
