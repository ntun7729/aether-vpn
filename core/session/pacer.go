package session

import (
	"sync"
	"time"
)

const (
	pacerMinRateBps   = 256 * 1024      // 256 KB/s (2 Mbps) floor
	pacerFallbackRate = 4 * 1024 * 1024 // 4 MB/s (32 Mbps) conservative prior before first delivery sample
	pacerMinBurst     = 64 * 1024       // 64 KB minimum pacing burst
	pacerMaxBurst     = 512 * 1024      // 512 KB max pacing burst
	pacerMaxSleep     = 20 * time.Millisecond
	pacerPeakWindow   = 8 * time.Second // BBR-style windowed-max bottleneck bandwidth memory
)

// carrierPacer implements a BBR/Copa windowed-max bottleneck bandwidth pacer per carrier.
// Interactive Tier 0/1 frames bypass pacing completely; only bulk Tier 3 transfers are smoothly paced
// against the windowed-max bottleneck rate (never feeding back on its own throttled EWMA!), eliminating
// the 15->10 Mbps exponential decay spiral while keeping loaded ping shallow.
type carrierPacer struct {
	mu       sync.Mutex
	tokens   float64
	lastRef  time.Time
	peakRate float64
	peakAt   time.Time
}

func newCarrierPacer() *carrierPacer {
	now := time.Now()
	return &carrierPacer{
		tokens:  pacerMinBurst * 2,
		lastRef: now,
		peakAt:  now,
	}
}

// PaceBulk preserves the legacy 3-arg signature for callers/tests without live bloat metrics.
func (p *carrierPacer) PaceBulk(bytes int, deliveryRateBps int64, queueLen int) time.Duration {
	return p.PaceBulkCopa(bytes, deliveryRateBps, queueLen, 0, 75, 0)
}

// PaceBulkCopa consumes bytes from the carrier token bucket using windowed-max bottleneck bandwidth:
//   - WindowProfile="max" (targetBloatMs >= 150): bypasses pacing completely for raw line speed.
//   - bloatMs <= targetBloatMs: gain = 1.25x (probes smoothly up to 100% of link capacity; no 1.0x ratchet lock!)
//   - bloatMs > targetBloatMs:  gain = 0.88x against windowed-max BtlBw (drains standing queue without decay spiral!)
func (p *carrierPacer) PaceBulkCopa(bytes int, deliveryRateBps int64, queueLen int, bloatMs, targetBloatMs, carrierBDP int64) time.Duration {
	if bytes <= 0 {
		return 0
	}
	if targetBloatMs >= 150 {
		return 0
	}
	if targetBloatMs <= 0 {
		targetBloatMs = 75
	}

	now := time.Now()
	p.mu.Lock()
	// Always track windowed-max bottleneck bandwidth from real non-idle delivery samples
	if deliveryRateBps > 0 {
		d := float64(deliveryRateBps)
		if d >= p.peakRate || p.peakRate <= 0 {
			p.peakRate = d
			p.peakAt = now
		} else if now.Sub(p.peakAt) > pacerPeakWindow {
			decayed := p.peakRate * 0.88
			if d > decayed {
				decayed = d
			}
			p.peakRate = decayed
			p.peakAt = now
		}
	}
	effectiveBw := p.peakRate
	if float64(deliveryRateBps) > effectiveBw {
		effectiveBw = float64(deliveryRateBps)
	}

	gain := 1.25
	if bloatMs > targetBloatMs*3 {
		gain = 0.65
	} else if bloatMs > targetBloatMs {
		gain = 0.82
	}

	var rate float64
	if effectiveBw > 0 {
		rate = effectiveBw * gain
		if rate < pacerMinRateBps {
			rate = pacerMinRateBps
		}
	} else {
		rate = pacerFallbackRate * gain
	}

	maxBurst := float64(pacerMaxBurst)
	if carrierBDP > 0 {
		b := float64(carrierBDP)
		if b < pacerMinBurst {
			b = pacerMinBurst
		} else if b > pacerMaxBurst {
			b = pacerMaxBurst
		}
		maxBurst = b
	}

	// Refill tokens smoothly even on the uncongested fast-path so crossing queueLen>=6 never starts with a stale deficit!
	elapsed := now.Sub(p.lastRef).Seconds()
	if elapsed > 0 {
		p.tokens += elapsed * rate
		if p.tokens > maxBurst {
			p.tokens = maxBurst
		}
		p.lastRef = now
	}

	// When standing bufferbloat is within budget (bloatMs <= targetBloatMs), NEVER artificially
	// sleep-throttle healthy bulk streams just because queueLen >= 6 (underlying TCP/QUIC BBR/CUBIC
	// already paces the wire; sleeping here on uncongested multi-stream bursts caused a 32 Mbps
	// self-throttling cap and delivery-rate decay spiral!).
	if bloatMs <= targetBloatMs {
		p.mu.Unlock()
		return 0
	}
	// Even when bloat exceeds target, wait for a real measured delivery rate instead of inventing
	// a tiny 4 MB/s prior on a brand-new carrier.
	if effectiveBw <= 0 {
		p.mu.Unlock()
		return 0
	}

	p.tokens -= float64(bytes)
	if p.tokens < -maxBurst {
		p.tokens = -maxBurst
	}
	deficit := -p.tokens
	p.mu.Unlock()

	if deficit <= 0 {
		return 0
	}
	wait := time.Duration((deficit / rate) * float64(time.Second))
	if wait > pacerMaxSleep {
		return pacerMaxSleep
	}
	return wait
}
