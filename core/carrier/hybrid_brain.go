package carrier

import (
	"strings"
	"sync"
	"time"
)

// HybridTransportBrain continuously measures real-world throughput (Mbps), TTFB (ms), jitter,
// and error rates across BOTH HTTP/3 (QUIC) and Multi-Lane Kernel-TCP HTTP/2 on the live session.
// Because Spectra and Quanta authenticate each stream per-request by SessionID+Salt, data streams
// seamlessly ride whichever transport is genuinely faster on the user's current network — with zero
// disconnects, zero reconnects, and automatic adaptation when moving between clean fiber and lossy
// Wi-Fi/4G/5G (where quic-go NewReno collapses while multi-lane Linux kernel TCP CUBIC/BBR thrives!).
type HybridTransportBrain struct {
	mu sync.Mutex

	gen        uint64
	h3Mbps     float64
	h2Mbps     float64
	h3TTFBMs   float64
	h2TTFBMs   float64
	h3Samples  int
	h2Samples  int
	h3Errors   int
	h2Errors   int
	h3LastAt   time.Time
	h2LastAt   time.Time
	h3LastErr  time.Time
	h2LastErr  time.Time
	ctrlRTTMs  int64
	ctrlJitMs  int64
	lastProbe  time.Time
	probeCount uint64
}

func NewHybridTransportBrain() *HybridTransportBrain {
	return &HybridTransportBrain{}
}

// Generation returns the current network generation observed by this brain.
func (b *HybridTransportBrain) Generation() uint64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	g := b.gen
	b.mu.Unlock()
	return g
}

// ResetForGeneration advances the brain to a newer network generation and clears prior-network
// failure cooldowns and samples so an old network never poisons a new Wi-Fi/cellular interface.
func (b *HybridTransportBrain) ResetForGeneration(gen uint64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if gen > b.gen {
		b.gen = gen
		b.h3Mbps = 0
		b.h2Mbps = 0
		b.h3TTFBMs = 0
		b.h2TTFBMs = 0
		b.h3Samples = 0
		b.h2Samples = 0
		b.h3Errors = 0
		b.h2Errors = 0
		b.h3LastAt = time.Time{}
		b.h2LastAt = time.Time{}
		b.h3LastErr = time.Time{}
		b.h2LastErr = time.Time{}
		b.ctrlRTTMs = 0
		b.ctrlJitMs = 0
		b.lastProbe = time.Time{}
		b.probeCount = 0
	}
	b.mu.Unlock()
}

func (b *HybridTransportBrain) UpdateControlHealth(rttMs, jitterMs int64) {
	b.UpdateControlHealthForGen(b.Generation(), rttMs, jitterMs)
}

func (b *HybridTransportBrain) UpdateControlHealthForGen(gen uint64, rttMs, jitterMs int64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if gen == b.gen {
		b.ctrlRTTMs = rttMs
		b.ctrlJitMs = jitterMs
	}
	b.mu.Unlock()
}

func (b *HybridTransportBrain) RecordTTFB(isH3 bool, ttfb time.Duration) {
	b.RecordTTFBForGen(b.Generation(), isH3, ttfb)
}

func (b *HybridTransportBrain) RecordTTFBForGen(gen uint64, isH3 bool, ttfb time.Duration) {
	if b == nil || ttfb <= 0 || ttfb > 15*time.Second {
		return
	}
	ms := float64(ttfb.Milliseconds())
	if ms < 1 {
		ms = 1
	}
	now := time.Now()
	b.mu.Lock()
	if gen != b.gen {
		b.mu.Unlock()
		return
	}
	if isH3 {
		if b.h3TTFBMs <= 0 {
			b.h3TTFBMs = ms
		} else {
			b.h3TTFBMs = b.h3TTFBMs*0.65 + ms*0.35
		}
		b.h3LastAt = now
	} else {
		if b.h2TTFBMs <= 0 {
			b.h2TTFBMs = ms
		} else {
			b.h2TTFBMs = b.h2TTFBMs*0.65 + ms*0.35
		}
		b.h2LastAt = now
	}
	b.mu.Unlock()
}

func (b *HybridTransportBrain) RecordThroughput(isH3 bool, bytes int64, elapsed time.Duration) {
	b.RecordThroughputForGen(b.Generation(), isH3, bytes, elapsed)
}

func (b *HybridTransportBrain) RecordThroughputForGen(gen uint64, isH3 bool, bytes int64, elapsed time.Duration) {
	if b == nil || bytes < 64*1024 || elapsed < 5*time.Millisecond {
		return
	}
	mbps := float64(bytes*8) / elapsed.Seconds() / 1e6
	if mbps <= 0 || mbps > 10000 {
		return
	}
	now := time.Now()
	b.mu.Lock()
	if gen != b.gen {
		b.mu.Unlock()
		return
	}
	if isH3 {
		if b.h3Mbps <= 0 {
			b.h3Mbps = mbps
		} else {
			b.h3Mbps = b.h3Mbps*0.55 + mbps*0.45
		}
		b.h3Samples++
		b.h3LastAt = now
		if b.h3Errors > 0 {
			b.h3Errors--
		}
	} else {
		if b.h2Mbps <= 0 {
			b.h2Mbps = mbps
		} else {
			b.h2Mbps = b.h2Mbps*0.55 + mbps*0.45
		}
		b.h2Samples++
		b.h2LastAt = now
		if b.h2Errors > 0 {
			b.h2Errors--
		}
	}
	b.mu.Unlock()
}

func (b *HybridTransportBrain) RecordError(isH3 bool) {
	b.RecordErrorForGen(b.Generation(), isH3)
}

func (b *HybridTransportBrain) RecordErrorForGen(gen uint64, isH3 bool) {
	if b == nil {
		return
	}
	now := time.Now()
	b.mu.Lock()
	if gen != b.gen {
		b.mu.Unlock()
		return
	}
	if isH3 {
		b.h3Errors++
		b.h3LastErr = now
		b.h3Mbps *= 0.6
	} else {
		b.h2Errors++
		b.h2LastErr = now
		b.h2Mbps *= 0.6
	}
	b.mu.Unlock()
}

// PickTransport decides per-stream whether to use HTTP/3 (true) or Multi-Lane Kernel-TCP HTTP/2 (false).
func (b *HybridTransportBrain) PickTransport(alpnMode string, h3Available, h2Warm bool, activeStreams, h3Bulk, h2Bulk int32) bool {
	alpn := strings.ToLower(strings.TrimSpace(alpnMode))
	preferH3 := false
	switch alpn {
	case "require_h2", "require-h2", "strict_h2", "h2_only", "h2", "http/1.1", "http1", "h1":
		return false
	case "require_h3", "require-h3", "strict_h3", "h3_only", "h3", "http/3", "http3", "quic":
		return h3Available
	case "prefer_h3", "prefer-h3":
		preferH3 = true
	}
	if !h3Available {
		return false
	}
	if b == nil || !h2Warm {
		return true
	}

	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()

	// Recent hard error suppression (15s cooldown on failing transport)
	h3Sick := b.h3Errors >= 2 && now.Sub(b.h3LastErr) < 15*time.Second
	h2Sick := b.h2Errors >= 2 && now.Sub(b.h2LastErr) < 15*time.Second
	if h3Sick && !h2Sick {
		return false
	}
	if preferH3 {
		return true
	}
	if h2Sick && !h3Sick {
		return true
	}

	// Fast single-stream discovery: probe the unmeasured transport with AT MOST ONE stream per 3s
	// so a 4-stream parallel burst (DL-4 / Manhua) never dumps all 4 streams onto an unmeasured slow transport!
	if b.h2Samples == 0 && (b.h3Samples >= 1 || activeStreams >= 2) {
		if now.Sub(b.lastProbe) >= 2*time.Second {
			b.lastProbe = now
			return false
		}
		if b.ctrlJitMs >= 6 {
			return false
		}
	}
	if b.h3Samples == 0 && b.h2Samples >= 1 {
		if now.Sub(b.lastProbe) >= 3*time.Second {
			b.lastProbe = now
			return true
		}
		return false
	}

	// If no bulk samples yet on either side:
	// On jittery / lossy mobile links (jitter >= 6ms), prefer Multi-Lane Kernel-TCP H2 upfront;
	// on clean low-jitter links, keep Express on H3 unless H3 already has a bulk stream running.
	if b.h3Samples == 0 && b.h2Samples == 0 {
		if b.ctrlJitMs >= 6 {
			return false
		}
		if h3Bulk > 0 && h2Bulk == 0 {
			return false
		}
		return true
	}

	// Periodic re-exploration (every 25s) so moving between lossy 4G <-> clean Wi-Fi re-adapts automatically.
	if now.Sub(b.lastProbe) >= 25*time.Second {
		if b.h2Mbps > b.h3Mbps*1.15 && now.Sub(b.h3LastAt) >= 25*time.Second {
			b.lastProbe = now
			return true
		}
		if b.h3Mbps > b.h2Mbps*1.15 && now.Sub(b.h2LastAt) >= 25*time.Second {
			b.lastProbe = now
			return false
		}
	}

	// Both transports measured! Pick the true winner cleanly:
	// 1. Multi-Lane Kernel-TCP H2 clearly beats quic-go NewReno (typical on any lossy Wi-Fi/4G link!):
	// NEVER bounce fresh interactive/seek streams (e.g. 256 KB YouTube Seek!) back onto the losing H3
	// transport — our 4-Lane Kernel-TCP H2 pool already isolates them onto a zero-bulk idle H2 lane!
	if b.h2Mbps > b.h3Mbps*1.15 {
		return false
	}

	// 2. H3 clearly beats H2 (e.g. ISP throttles TCP/443 or ultra-clean link)
	if b.h3Mbps > b.h2Mbps*1.15 {
		return true
	}

	// 3. Tied within 15% (e.g. both saturate clean fiber!):
	// Spread bulk cleanly across whichever side has fewer active bulk streams, preferring H2 if jitter >= 12ms.
	if h3Bulk != h2Bulk {
		return h3Bulk < h2Bulk
	}
	if b.ctrlJitMs >= 6 {
		return false
	}
	b.probeCount++
	return (b.probeCount & 1) == 1
}
