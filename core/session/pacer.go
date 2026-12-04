package session

import (
	"sync"
	"time"
)

const (
	pacerMinRateBps = 16 * 1024 * 1024 // 16 MB/s floor (128 Mbps) so pacer never caps clean high-speed links
	pacerMaxBurst   = 512 * 1024       // 512 KB max single pacing burst
	pacerMaxSleep   = 8 * time.Millisecond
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
// (capped at pacerMaxSleep) only when the carrier is genuinely queueing (queueLen >= 16).
func (p *carrierPacer) PaceBulk(bytes int, deliveryRateBps int64, queueLen int) time.Duration {
	if queueLen < 16 || bytes <= 0 {
		return 0
	}
	rate := float64(deliveryRateBps) * 1.25
	if rate < pacerMinRateBps {
		rate = pacerMinRateBps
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
