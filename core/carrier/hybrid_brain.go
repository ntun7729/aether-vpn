package carrier

import (
	"os"
	"strings"
	"sync"
	"sync/atomic"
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

	gen                 uint64
	h3Mbps              float64
	h2Mbps              float64
	h3TTFBMs            float64
	h2TTFBMs            float64
	h3Samples           int
	h2Samples           int
	h3Errors            int
	h2Errors            int
	h3LastAt            time.Time
	h2LastAt            time.Time
	h3LastErr           time.Time
	h2LastErr           time.Time
	ctrlRTTMs           int64
	ctrlJitMs           int64
	lastProbe           time.Time
	probeCount          uint64
	shadowProbeInFlight bool
	h3LossStreak        int
	h2LossStreak        int
	h3PeakMbps          float64
	h2PeakMbps          float64
	routeKey            string
	h3EarlyLoss         bool
	warmH2UnknownMode   int32 // 0=inherit package flag, 1=force off, 2=force on
	nowFn               func() time.Time
}

var warmH2UnknownPathEnabled atomic.Bool

func init() {
	warmH2UnknownPathEnabled.Store(true)
	v := strings.ToLower(strings.TrimSpace(os.Getenv("AETHER_WARM_H2_UNKNOWN_FIRST")))
	if v == "0" || v == "false" || v == "no" || v == "off" {
		warmH2UnknownPathEnabled.Store(false)
	}
}

// SetWarmH2UnknownPathEnabled toggles warm-H2-first adaptive unknown-path selection
// (with bounded concurrent H3 shadow sampling). Enabled by default; set
// AETHER_WARM_H2_UNKNOWN_FIRST=0 to revert to legacy H3-first unknown-path selection.
func SetWarmH2UnknownPathEnabled(enabled bool) {
	warmH2UnknownPathEnabled.Store(enabled)
}

// WarmH2UnknownPathEnabled reports whether warm-H2-first unknown-path selection is enabled.
func WarmH2UnknownPathEnabled() bool {
	return warmH2UnknownPathEnabled.Load()
}

// SetWarmH2UnknownFirst sets a per-brain override (nil inherits package/env setting).
func (b *HybridTransportBrain) SetWarmH2UnknownFirst(enabled *bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if enabled == nil {
		b.warmH2UnknownMode = 0
	} else if *enabled {
		b.warmH2UnknownMode = 2
	} else {
		b.warmH2UnknownMode = 1
	}
	b.mu.Unlock()
}

func (b *HybridTransportBrain) warmH2UnknownFirstLocked() bool {
	switch b.warmH2UnknownMode {
	case 1:
		return false
	case 2:
		return true
	default:
		return warmH2UnknownPathEnabled.Load()
	}
}

const (
	recentWinnerTTL     = 5 * time.Minute
	recentWinnerMaxKeys = 64
	earlyQUICMinSent    = 20
	earlyQUICMinLost    = 2
	earlyQUICLossRatio  = 0.008
	earlyQUICClearSent  = 200
	earlyQUICClearRatio = 0.003
)

type recentWinnerEntry struct {
	useH3     bool
	updatedAt time.Time
}

var (
	recentWinnerMu sync.Mutex
	recentWinners  = make(map[string]recentWinnerEntry)
)

// InvalidateRecentTransportWinners clears all cached cross-reconnect transport hints.
// Call on network roaming so an old Wi-Fi/cellular link never biases a new network.
func InvalidateRecentTransportWinners() {
	recentWinnerMu.Lock()
	clear(recentWinners)
	recentWinnerMu.Unlock()
}

// TransportDecision describes which outer transport a live data stream should use and
// whether the caller should launch a single bounded internal background probe on the
// alternate transport (only when the opt-in shadow-probe experiment is enabled).
type TransportDecision struct {
	UseH3                 bool
	ShadowProbe           bool
	ShadowProbeH3         bool
	ShadowProbeConcurrent bool
}

func (b *HybridTransportBrain) now() time.Time {
	if b != nil && b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

func NewHybridTransportBrain() *HybridTransportBrain {
	return &HybridTransportBrain{}
}

// SetRouteKey enables TTL-bounded cross-reconnect recent-winner hints keyed by a non-secret
// endpoint identifier (e.g. "spectra|host:port|sni|resolveIP|iface"). Leave empty to disable.
func (b *HybridTransportBrain) SetRouteKey(key string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.routeKey = strings.TrimSpace(key)
	b.mu.Unlock()
}

func (b *HybridTransportBrain) recordRecentWinnerLocked(now time.Time, useH3 bool) {
	if b.routeKey == "" {
		return
	}
	recentWinnerMu.Lock()
	if len(recentWinners) >= recentWinnerMaxKeys {
		for k, v := range recentWinners {
			if now.Sub(v.updatedAt) > recentWinnerTTL || v.updatedAt.After(now.Add(time.Minute)) {
				delete(recentWinners, k)
			}
		}
		if len(recentWinners) >= recentWinnerMaxKeys {
			var oldestKey string
			var oldestAt time.Time
			for k, v := range recentWinners {
				if oldestKey == "" || v.updatedAt.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.updatedAt
				}
			}
			if oldestKey != "" {
				delete(recentWinners, oldestKey)
			}
		}
	}
	recentWinners[b.routeKey] = recentWinnerEntry{useH3: useH3, updatedAt: now}
	recentWinnerMu.Unlock()
}

func (b *HybridTransportBrain) lookupRecentWinnerLocked(now time.Time) (bool, bool) {
	if b.routeKey == "" {
		return false, false
	}
	recentWinnerMu.Lock()
	e, ok := recentWinners[b.routeKey]
	if ok && (now.Sub(e.updatedAt) > recentWinnerTTL || e.updatedAt.After(now.Add(time.Minute))) {
		delete(recentWinners, b.routeKey)
		ok = false
	}
	recentWinnerMu.Unlock()
	if !ok {
		return false, false
	}
	return e.useH3, true
}

func (b *HybridTransportBrain) maybeUpdateRecentWinnerLocked(now time.Time) {
	if b.routeKey == "" || b.h2Samples == 0 || b.h3Samples == 0 {
		return
	}
	if b.h2Mbps > b.h3Mbps*1.35 {
		b.recordRecentWinnerLocked(now, false)
	} else if b.h3Mbps > b.h2Mbps*1.35 {
		b.recordRecentWinnerLocked(now, true)
	}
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

// ShadowProbeInFlight reports whether a single-flight shadow probe reservation is currently active.
func (b *HybridTransportBrain) ShadowProbeInFlight() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	v := b.shadowProbeInFlight
	b.mu.Unlock()
	return v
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
		b.shadowProbeInFlight = false
		b.h3LossStreak = 0
		b.h2LossStreak = 0
		b.h3PeakMbps = 0
		b.h2PeakMbps = 0
		b.h3EarlyLoss = false
		if b.routeKey != "" {
			recentWinnerMu.Lock()
			delete(recentWinners, b.routeKey)
			recentWinnerMu.Unlock()
		}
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

// UpdateQUICLossForGen ingests cumulative lock-free QUIC packet counters (e.g. from
// quic.ConnectionStats) for gen so cold-start selection can prefer warm H2 on UDP-lossy links
// before sacrificing the first bulk download.
func (b *HybridTransportBrain) UpdateQUICLossForGen(gen, packetsSent, packetsLost uint64) {
	if b == nil || packetsSent < earlyQUICMinSent {
		return
	}
	ratio := float64(packetsLost) / float64(packetsSent)
	b.mu.Lock()
	if gen == b.gen {
		if packetsLost >= earlyQUICMinLost && ratio >= earlyQUICLossRatio {
			b.h3EarlyLoss = true
		} else if b.h3EarlyLoss && packetsSent >= earlyQUICClearSent && ratio < earlyQUICClearRatio {
			b.h3EarlyLoss = false
		}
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
	now := b.now()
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

func reprobeBackoff(streak int) time.Duration {
	switch {
	case streak <= 1:
		return 25 * time.Second
	case streak == 2:
		return 60 * time.Second
	case streak == 3:
		return 180 * time.Second
	default:
		return 300 * time.Second
	}
}

func (b *HybridTransportBrain) maybeWakeAlternateLocked(now time.Time, degradedIsH3 bool) {
	if degradedIsH3 {
		b.h2LossStreak = 0
		if !b.h2LastAt.IsZero() && now.Sub(b.h2LastAt) >= 5*time.Second && now.Sub(b.h2LastAt) < 25*time.Second {
			b.h2LastAt = now.Add(-25 * time.Second)
		}
	} else {
		b.h3LossStreak = 0
		if !b.h3LastAt.IsZero() && now.Sub(b.h3LastAt) >= 5*time.Second && now.Sub(b.h3LastAt) < 25*time.Second {
			b.h3LastAt = now.Add(-25 * time.Second)
		}
	}
	// Allow re-probing the alternate transport soon (respecting a 5s minimum spacing)
	// when the current winner suffers a sharp throughput drop or transport error.
	if now.Sub(b.lastProbe) >= 5*time.Second && now.Sub(b.lastProbe) < 25*time.Second {
		b.lastProbe = now.Add(-25 * time.Second)
	}
}

func (b *HybridTransportBrain) RecordThroughputForGen(gen uint64, isH3 bool, bytes int64, elapsed time.Duration) {
	if b == nil || bytes < 64*1024 || elapsed < 5*time.Millisecond {
		return
	}
	mbps := float64(bytes*8) / elapsed.Seconds() / 1e6
	if mbps <= 0 || mbps > 10000 {
		return
	}
	now := b.now()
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
		if b.h3Mbps > b.h3PeakMbps {
			b.h3PeakMbps = b.h3Mbps
		}
		b.h3Samples++
		b.h3LastAt = now
		if b.h3Errors > 0 {
			b.h3Errors--
		}
		// Winner throughput dropped >40% from peak -> reset alternate backoff so we re-test promptly.
		if b.h2Samples > 0 && b.h3PeakMbps > 0 && b.h3Mbps < b.h3PeakMbps*0.60 && b.h3Mbps >= b.h2Mbps {
			b.maybeWakeAlternateLocked(now, true)
		}
	} else {
		if b.h2Mbps <= 0 {
			b.h2Mbps = mbps
		} else {
			b.h2Mbps = b.h2Mbps*0.55 + mbps*0.45
		}
		if b.h2Mbps > b.h2PeakMbps {
			b.h2PeakMbps = b.h2Mbps
		}
		b.h2Samples++
		b.h2LastAt = now
		if b.h2Errors > 0 {
			b.h2Errors--
		}
		if b.h3Samples > 0 && b.h2PeakMbps > 0 && b.h2Mbps < b.h2PeakMbps*0.60 && b.h2Mbps >= b.h3Mbps {
			b.maybeWakeAlternateLocked(now, false)
		}
	}
	b.maybeUpdateRecentWinnerLocked(now)
	b.mu.Unlock()
}

// RecordProbeThroughputForGen records a bounded internal shadow-probe throughput sample for gen.
// When the prior sample is absent or stale (>=25s old), the fresh probe replaces the stale estimate
// directly so recovery after a transient outage is not dragged down by an old collapse.
func (b *HybridTransportBrain) RecordProbeThroughputForGen(gen uint64, isH3 bool, bytes int64, elapsed time.Duration) {
	if b == nil || bytes < 64*1024 || elapsed < 5*time.Millisecond {
		return
	}
	mbps := float64(bytes*8) / elapsed.Seconds() / 1e6
	b.RecordProbeMbpsForGen(gen, isH3, mbps, false)
}

// RecordProbeMbpsForGen records a measured shadow-probe throughput (Mbps) along with whether
// chunk-pacing observed a stall/loss signature. Updates consecutive loser backoff cleanly.
func (b *HybridTransportBrain) RecordProbeMbpsForGen(gen uint64, isH3 bool, mbps float64, stalled bool) {
	if b == nil || mbps <= 0 || mbps > 10000 {
		return
	}
	now := b.now()
	b.mu.Lock()
	if gen != b.gen {
		b.mu.Unlock()
		return
	}
	if isH3 {
		if b.h3Samples == 0 || b.h3Mbps <= 0 || b.h3LastAt.IsZero() || now.Sub(b.h3LastAt) >= 25*time.Second || stalled {
			b.h3Mbps = mbps
		} else {
			b.h3Mbps = b.h3Mbps*0.55 + mbps*0.45
		}
		if b.h3Mbps > b.h3PeakMbps && !stalled {
			b.h3PeakMbps = b.h3Mbps
		}
		b.h3Samples++
		b.h3LastAt = now
		if b.h3Errors > 0 && !stalled {
			b.h3Errors--
		}
		if b.h2Samples > 0 && b.h2Mbps > b.h3Mbps*1.15 {
			if b.h3LossStreak < 4 {
				b.h3LossStreak++
			}
		} else {
			b.h3LossStreak = 0
			if !stalled && b.h2Samples > 0 && b.h3Mbps > b.h2Mbps*1.15 {
				b.h3EarlyLoss = false
			}
		}
	} else {
		if b.h2Samples == 0 || b.h2Mbps <= 0 || b.h2LastAt.IsZero() || now.Sub(b.h2LastAt) >= 25*time.Second || stalled {
			b.h2Mbps = mbps
		} else {
			b.h2Mbps = b.h2Mbps*0.55 + mbps*0.45
		}
		if b.h2Mbps > b.h2PeakMbps && !stalled {
			b.h2PeakMbps = b.h2Mbps
		}
		b.h2Samples++
		b.h2LastAt = now
		if b.h2Errors > 0 && !stalled {
			b.h2Errors--
		}
		if b.h3Samples > 0 && b.h3Mbps > b.h2Mbps*1.15 {
			if b.h2LossStreak < 4 {
				b.h2LossStreak++
			}
		} else {
			b.h2LossStreak = 0
		}
	}
	b.maybeUpdateRecentWinnerLocked(now)
	b.mu.Unlock()
}

// RecordProbeTimeoutForGen records a bounded internal shadow probe that stalled or failed before
// completing. It marks the probed transport as measured with its degraded effective rate and
// advances its re-probe backoff streak so adaptive selection does not waste battery/data re-probing.
func (b *HybridTransportBrain) RecordProbeTimeoutForGen(gen uint64, isH3 bool, bytesRead int64, elapsed time.Duration) {
	if b == nil {
		return
	}
	mbps := 0.1
	if bytesRead > 0 && elapsed > 0 {
		if est := float64(bytesRead*8) / elapsed.Seconds() / 1e6; est > 0.1 && est < 10000 {
			mbps = est
		}
	}
	now := b.now()
	b.mu.Lock()
	if gen != b.gen {
		b.mu.Unlock()
		return
	}
	if isH3 {
		b.h3Errors++
		b.h3LastErr = now
		if b.h3Samples == 0 || mbps < b.h3Mbps {
			b.h3Mbps = mbps
		} else {
			b.h3Mbps *= 0.6
		}
		b.h3Samples++
		b.h3LastAt = now
		if b.h3LossStreak < 4 {
			b.h3LossStreak++
		}
	} else {
		b.h2Errors++
		b.h2LastErr = now
		if b.h2Samples == 0 || mbps < b.h2Mbps {
			b.h2Mbps = mbps
		} else {
			b.h2Mbps *= 0.6
		}
		b.h2Samples++
		b.h2LastAt = now
		if b.h2LossStreak < 4 {
			b.h2LossStreak++
		}
	}
	b.maybeUpdateRecentWinnerLocked(now)
	b.mu.Unlock()
}

// FinishShadowProbeForGen clears the single-flight shadow-probe guard for gen.
func (b *HybridTransportBrain) FinishShadowProbeForGen(gen uint64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if gen == b.gen {
		b.shadowProbeInFlight = false
	}
	b.mu.Unlock()
}

// LastMbpsForGen returns the most recent smoothed throughput (Mbps) recorded for isH3 in gen.
func (b *HybridTransportBrain) LastMbpsForGen(gen uint64, isH3 bool) (float64, bool) {
	if b == nil {
		return 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if gen != b.gen {
		return 0, false
	}
	if isH3 {
		return b.h3Mbps, b.h3Samples > 0
	}
	return b.h2Mbps, b.h2Samples > 0
}

func (b *HybridTransportBrain) RecordError(isH3 bool) {
	b.RecordErrorForGen(b.Generation(), isH3)
}

func (b *HybridTransportBrain) RecordErrorForGen(gen uint64, isH3 bool) {
	if b == nil {
		return
	}
	now := b.now()
	b.mu.Lock()
	if gen != b.gen {
		b.mu.Unlock()
		return
	}
	if isH3 {
		b.h3Errors++
		b.h3LastErr = now
		b.h3Mbps *= 0.6
		if b.h2Samples > 0 {
			b.maybeWakeAlternateLocked(now, true)
		}
	} else {
		b.h2Errors++
		b.h2LastErr = now
		b.h2Mbps *= 0.6
		if b.h3Samples > 0 {
			b.maybeWakeAlternateLocked(now, false)
		}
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
	if b == nil {
		return true
	}

	now := b.now()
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
	// Only defer to H3 while H2 is cold on a brand-new session with zero samples on either path.
	// Never let an expired pre-dial socket (sharedH2PreDialTTL) permanently lock traffic onto a
	// measured slow H3 path or block switching back to a proven-faster H2 winner.
	if !h2Warm && b.h3Samples == 0 && b.h2Samples == 0 {
		if winH3, ok := b.lookupRecentWinnerLocked(now); ok && !winH3 {
			return false
		}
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
		if b.ctrlJitMs >= 6 || b.h3EarlyLoss {
			return false
		}
		if winH3, ok := b.lookupRecentWinnerLocked(now); ok && !winH3 {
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

// PickTransportWithProbe decides the outer transport for a live stream and, when shadowProbeEnabled
// is true under adaptive policy, keeps user traffic on a known-good path while scheduling a single
// bounded internal background probe on the unmeasured or stale alternate transport.
// When shadowProbeEnabled is false, behavior is identical to PickTransport.
func (b *HybridTransportBrain) PickTransportWithProbe(alpnMode string, h3Available, h2Warm bool, activeStreams, h3Bulk, h2Bulk int32, shadowProbeEnabled bool) TransportDecision {
	if !shadowProbeEnabled {
		return TransportDecision{UseH3: b.PickTransport(alpnMode, h3Available, h2Warm, activeStreams, h3Bulk, h2Bulk)}
	}

	alpn := strings.ToLower(strings.TrimSpace(alpnMode))
	preferH3 := false
	switch alpn {
	case "require_h2", "require-h2", "strict_h2", "h2_only", "h2", "http/1.1", "http1", "h1":
		return TransportDecision{UseH3: false}
	case "require_h3", "require-h3", "strict_h3", "h3_only", "h3", "http/3", "http3", "quic":
		return TransportDecision{UseH3: h3Available}
	case "prefer_h3", "prefer-h3":
		preferH3 = true
	}
	if !h3Available {
		return TransportDecision{UseH3: false}
	}
	if b == nil {
		return TransportDecision{UseH3: true}
	}

	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()

	h3Sick := b.h3Errors >= 2 && now.Sub(b.h3LastErr) < 15*time.Second
	h2Sick := b.h2Errors >= 2 && now.Sub(b.h2LastErr) < 15*time.Second
	if h3Sick && !h2Sick {
		return TransportDecision{UseH3: false}
	}
	if preferH3 {
		return TransportDecision{UseH3: true}
	}
	if h2Sick && !h3Sick {
		return TransportDecision{UseH3: true}
	}
	// When H2 is cold on a fresh session (no samples yet on either side), keep the first stream
	// on H3 so it never blocks on a cold TCP dial, and schedule a deferred H2 shadow probe.
	// Once H3 has been measured (or H2 is already proven faster), never let !h2Warm trap on H3.
	if !h2Warm && b.h3Samples == 0 && b.h2Samples == 0 {
		useH3 := true
		if winH3, ok := b.lookupRecentWinnerLocked(now); ok && !winH3 {
			useH3 = false
		}
		if !b.shadowProbeInFlight && now.Sub(b.lastProbe) >= 3*time.Second {
			b.lastProbe = now
			b.shadowProbeInFlight = true
			return TransportDecision{UseH3: useH3, ShadowProbe: true, ShadowProbeH3: !useH3}
		}
		return TransportDecision{UseH3: useH3}
	}

	// Unmeasured H2 while H3 already has samples: keep live user stream on H3 only when H3
	// has not already proven degraded/slow (or high jitter); otherwise serve on H2.
	if b.h2Samples == 0 && (b.h3Samples >= 1 || activeStreams >= 2) {
		if b.ctrlJitMs >= 6 || b.h3EarlyLoss || (b.h3Samples >= 1 && b.h3Mbps < 8.0) {
			return TransportDecision{UseH3: false}
		}
		if !b.shadowProbeInFlight && now.Sub(b.lastProbe) >= 2*time.Second {
			b.lastProbe = now
			b.shadowProbeInFlight = true
			return TransportDecision{UseH3: true, ShadowProbe: true, ShadowProbeH3: false}
		}
		return TransportDecision{UseH3: true}
	}

	// Unmeasured H3 while H2 already has samples: keep live user stream on H2 and schedule
	// one bounded internal shadow probe on H3 instead of risking a real user download.
	if b.h3Samples == 0 && b.h2Samples >= 1 {
		if !b.shadowProbeInFlight && now.Sub(b.lastProbe) >= 3*time.Second {
			b.lastProbe = now
			b.shadowProbeInFlight = true
			return TransportDecision{UseH3: false, ShadowProbe: true, ShadowProbeH3: true}
		}
		return TransportDecision{UseH3: false}
	}

	// Cold start with both H3 available and H2 warm:
	// - Honor known-good recent winner history on this route first.
	// - On jittery/lossy mobile links (ctrlJitMs >= 6ms or early QUIC loss), serve on warm H2.
	// - When warm-H2-first unknown-path selection is enabled (default), serve unknown
	//   paths on warm kernel-TCP H2 with bounded concurrent H3 sampling so a lossy UDP first
	//   download never stalls while fast H3 links are still discovered immediately for subsequent streams.
	if b.h3Samples == 0 && b.h2Samples == 0 {
		useH3 := true
		concurrentProbe := false
		if b.ctrlJitMs >= 6 || b.h3EarlyLoss || (h3Bulk > 0 && h2Bulk == 0) {
			useH3 = false
		} else if winH3, ok := b.lookupRecentWinnerLocked(now); ok {
			useH3 = winH3
		} else if b.warmH2UnknownFirstLocked() {
			useH3 = false
			concurrentProbe = true
		}
		if !b.shadowProbeInFlight && now.Sub(b.lastProbe) >= 3*time.Second {
			b.lastProbe = now
			b.shadowProbeInFlight = true
			return TransportDecision{
				UseH3:                 useH3,
				ShadowProbe:           true,
				ShadowProbeH3:         !useH3,
				ShadowProbeConcurrent: concurrentProbe,
			}
		}
		return TransportDecision{UseH3: useH3}
	}

	// Periodic re-exploration with exponential backoff on consecutive losing probes
	// (25s -> 60s -> 180s -> 300s cap), immediately reset on roam or >40% winner drop.
	if !b.shadowProbeInFlight {
		if b.h2Mbps > b.h3Mbps*1.15 {
			wait := reprobeBackoff(b.h3LossStreak)
			if now.Sub(b.lastProbe) >= wait && now.Sub(b.h3LastAt) >= wait {
				b.lastProbe = now
				b.shadowProbeInFlight = true
				return TransportDecision{UseH3: false, ShadowProbe: true, ShadowProbeH3: true}
			}
		}
		if b.h3Mbps > b.h2Mbps*1.15 {
			wait := reprobeBackoff(b.h2LossStreak)
			if now.Sub(b.lastProbe) >= wait && now.Sub(b.h2LastAt) >= wait {
				b.lastProbe = now
				b.shadowProbeInFlight = true
				return TransportDecision{UseH3: true, ShadowProbe: true, ShadowProbeH3: false}
			}
		}
	}

	if b.h2Mbps > b.h3Mbps*1.15 {
		return TransportDecision{UseH3: false}
	}
	if b.h3Mbps > b.h2Mbps*1.15 {
		return TransportDecision{UseH3: true}
	}
	if h3Bulk != h2Bulk {
		return TransportDecision{UseH3: h3Bulk < h2Bulk}
	}
	if b.ctrlJitMs >= 6 {
		return TransportDecision{UseH3: false}
	}
	b.probeCount++
	return TransportDecision{UseH3: (b.probeCount & 1) == 1}
}
