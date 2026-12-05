package session

import (
	"sync"
	"time"
)

const (
	pacerMinRateBps   = 2 * 1024 * 1024  // 2 MB/s floor (16 Mbps) when rate is known, so mobile links get smooth pacing
	pacerFallbackRate = 16 * 1024 * 1024 // 16 MB/s default before first delivery rate sample
	pacerMaxBurst     = 512 * 1024       // 512 KB max single pacing burst
	pacerMaxSleep     = 6 * time.Millisecond
)

// carrierPacer implements a lightweight BBR-inspired delivery-rate token bucket per carrier.
// Interactive Tier 0/1 packets bypass pacing completely; only bulk Tier 3 transfers are smoothly paced
// at 1.25x measured delivery rate when the carrier socket begins queueing.
type carrierPacer struct {
	mu      sync.Mutex
	tokens  float64
	lastRef time.Time
}

func newCarrierPacer() *carrierPacer {
	return &carrierPacer{
		tokens:  pacerMaxBurst,
		lastRef: time.Now(),
	}
}

// PaceBulk consumes bytes from the carrier token bucket and returns an optional brief sleep duration
// (capped at pacerMaxSleep) only when the carrier bulk queue begins building up (queueLen >= 10).
func (p *carrierPacer) PaceBulk(bytes int, deliveryRateBps int64, queueLen int) time.Duration {
	if queueLen < 10 || bytes <= 0 {
		return 0
	}
	var rate float64
	if deliveryRateBps > 0 {
		rate = float64(deliveryRateBps) * 1.25
		if rate < pacerMinRateBps {
			rate = pacerMinRateBps
		}
	} else {
		rate = pacerFallbackRate
	}
	now := time.Now()
	p.mu.Lock()
	elapsed := now.Sub(p.lastRef).Seconds()
	if elapsed > 0 {
		p.tokens += elapsed * rate
		if p.tokens > pacerMaxBurst {
			p.tokens = pacerMaxBurst
		}
		p.lastRef = now
	}
	p.tokens -= float64(bytes)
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
