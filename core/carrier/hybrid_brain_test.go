package carrier

import (
	"testing"
	"time"
)

func TestHybridTransportBrainGenerationFencing(t *testing.T) {
	b := NewHybridTransportBrain()
	if b.Generation() != 0 {
		t.Fatalf("expected initial generation 0, got %d", b.Generation())
	}

	// Simulate H3 errors on generation 0 (e.g. UDP-blocked Wi-Fi).
	b.RecordErrorForGen(0, true)
	b.RecordErrorForGen(0, true)
	if b.PickTransport("auto", true, true, 1, 0, 0) {
		t.Fatal("expected H2 on generation 0 while H3 is in error cooldown")
	}

	// Switch to generation 1 (e.g. 5G): old network's failure cooldown MUST NOT carry over.
	b.ResetForGeneration(1)
	if b.Generation() != 1 {
		t.Fatalf("expected generation 1 after reset, got %d", b.Generation())
	}

	// Late error / TTFB / throughput from generation 0 MUST be ignored.
	b.RecordErrorForGen(0, true)
	b.RecordErrorForGen(0, true)
	b.RecordTTFBForGen(0, true, 900*time.Millisecond)
	b.RecordThroughputForGen(0, true, 1<<20, time.Second)

	// On fresh generation 1 with zero errors, H3 must be eligible again.
	if !b.PickTransport("auto", true, true, 1, 0, 0) {
		t.Fatal("stale generation 0 error poisoned fresh generation 1 transport pick")
	}

	// Explicit outer_policy require_h3 / require_h2 must be respected by PickTransport.
	if b.PickTransport("require_h2", true, true, 1, 0, 0) {
		t.Fatal("require_h2 must never pick H3")
	}
	if !b.PickTransport("require_h3", true, true, 1, 0, 0) {
		t.Fatal("require_h3 must pick H3 when H3 is available")
	}
}
