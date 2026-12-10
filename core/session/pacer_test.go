package session

import (
	"testing"
	"time"
)

func TestCarrierPacerNoSelfThrottleWhenUncongested(t *testing.T) {
	p := newCarrierPacer()
	// Even with deep multi-stream queue (queueLen >= 6) and zero prior rate sample,
	// uncongested links (bloatMs <= targetBloatMs) must NEVER sleep-throttle bulk traffic.
	for i := 0; i < 64; i++ {
		if wait := p.PaceBulkCopa(60*1024, 0, 16, 0, 75, 0); wait != 0 {
			t.Fatalf("iter %d: expected 0 sleep when uncongested (bloat=0, target=75), got %v", i, wait)
		}
	}
	// Also verify no sleep when bloat is below Gaming target (25ms) even with measured rate.
	for i := 0; i < 64; i++ {
		if wait := p.PaceBulkCopa(60*1024, 12*1024*1024, 12, 10, 25, 120*1024); wait != 0 {
			t.Fatalf("iter %d: expected 0 sleep when bloat=10ms <= target=25ms, got %v", i, wait)
		}
	}
}

func TestCarrierPacerEngagesOnlyOnRealBloatWithMeasuredRate(t *testing.T) {
	p := newCarrierPacer()
	// Without a real measured delivery rate, do not invent a tiny 4 MB/s cap.
	if wait := p.PaceBulkCopa(60*1024, 0, 12, 90, 75, 0); wait != 0 {
		t.Fatalf("expected 0 sleep before first rate sample, got %v", wait)
	}
	// With real measured bandwidth (10 MB/s) and bloat above target (90ms > 75ms),
	// draining the burst budget must engage smooth bounded Copa pacing (<= pacerMaxSleep).
	var sawWait time.Duration
	for i := 0; i < 20; i++ {
		if w := p.PaceBulkCopa(64*1024, 10*1024*1024, 12, 90, 75, 256*1024); w > 0 {
			sawWait = w
			if w > pacerMaxSleep {
				t.Fatalf("pacing sleep %v exceeded max %v", w, pacerMaxSleep)
			}
		}
	}
	if sawWait <= 0 {
		t.Fatalf("expected positive Copa pacing sleep when bloat=90ms > target=75ms")
	}
}
