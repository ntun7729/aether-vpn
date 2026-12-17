package carrier

import (
	"testing"
)

func TestHelixRound19LargeHighPriorityUsesBulkStrand(t *testing.T) {
	hc := &HelixCarrier{
		id:            nextCarrierID.Add(1),
		expressCh:     make(chan []byte, 16),
		expressReadCh: make(chan []byte, 16),
		bulkReadCh:    make(chan []byte, 16),
		closeCh:       make(chan struct{}),
	}
	for i := 0; i < helixMaxBulkStrands; i++ {
		hc.bWriteCh[i] = make(chan []byte, 12)
	}
	// Install live placeholder Strand A (so expressMax expands to 6144 when Strand A is idle,
	// matching production behavior) and Strand B0 (so pickBulkSlot returns slot 0).
	hc.strandA = &helixStrand{}
	st0 := &helixStrand{}
	hc.bSlots[0].Store(st0)

	// 1. Small high-priority control/interactive frame (<= 8 KB) MUST route to Strand A (laneTag 0).
	tagSmallHi, err := hc.WritePacketLane(make([]byte, 4096), true)
	if err != nil {
		t.Fatalf("small high write failed: %v", err)
	}
	if tagSmallHi != 0 {
		t.Fatalf("expected small high-priority packet on Strand A (laneTag 0), got laneTag %d", tagSmallHi)
	}

	// 2. Large high-priority frame (e.g. 24 KB from opening 256 KB SeekExpress budget) MUST NOT
	// pollute Strand A — it must route onto a bulk strand (laneTag >= 1)!
	tagLargeHi, err := hc.WritePacketLane(make([]byte, 24*1024), true)
	if err != nil {
		t.Fatalf("large high write failed: %v", err)
	}
	if tagLargeHi == 0 {
		t.Fatalf("large 24 KB high-priority packet polluted Strand A (laneTag 0); must use bulk strand")
	}

	// 3. Normal-priority frame exceeding idle expressMax (> 6144 B) MUST use bulk strand.
	tagMedBulk, err := hc.WritePacketLane(make([]byte, 8*1024), false)
	if err != nil {
		t.Fatalf("medium bulk write failed: %v", err)
	}
	if tagMedBulk == 0 {
		t.Fatalf("medium 8 KB bulk packet routed to Strand A; expected bulk strand")
	}
}
