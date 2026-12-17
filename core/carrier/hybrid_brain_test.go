package carrier

import (
	"testing"
	"time"
)

func TestHybridTransportBrainPreferH3(t *testing.T) {
	b := NewHybridTransportBrain()
	// Seed H2 with higher throughput than H3 — under adaptive H2 would win,
	// under prefer_h3 H3 MUST still be chosen while healthy.
	b.RecordThroughput(false, 40*1024*1024, time.Second)
	b.RecordThroughput(true, 10*1024*1024, time.Second)

	if got := b.PickTransport("prefer_h3", true, true, 0, 0, 0); !got {
		t.Fatalf("prefer_h3 with healthy H3: got useH3=%v, want true", got)
	}
	if got := b.PickTransport("prefer_h3", false, true, 0, 0, 0); got {
		t.Fatalf("prefer_h3 with H3 unavailable: got useH3=%v, want false", got)
	}

	// Recording 2 H3 errors puts H3 into 15s cooldown -> prefer_h3 should temporarily fall back to H2.
	b.RecordError(true)
	b.RecordError(true)
	if got := b.PickTransport("prefer_h3", true, true, 0, 0, 0); got {
		t.Fatalf("prefer_h3 during H3 error cooldown: got useH3=%v, want false", got)
	}

	// Advancing network generation must clear prior-network error cooldown immediately.
	b.ResetForGeneration(1)
	if got := b.PickTransport("prefer_h3", true, true, 0, 0, 0); !got {
		t.Fatalf("prefer_h3 after ResetForGeneration(1): got useH3=%v, want true", got)
	}
}
