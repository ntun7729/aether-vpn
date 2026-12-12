package session

import (
	"bytes"
	"encoding/binary"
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
