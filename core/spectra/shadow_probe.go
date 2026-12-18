package spectra

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
)

const (
	shadowProbeTimeout       = 2500 * time.Millisecond
	shadowProbeDeferFallback = 2500 * time.Millisecond
	shadowProbeDeferMax      = 10 * time.Second
	shadowProbeFastMbps      = 8.0
	shadowProbeWarmupBytes   = 128 * 1024
	shadowProbeMidBytes      = 256 * 1024
	h2CWNDReuseTTL           = 10 * time.Second
)

var (
	shadowProbeEnabled atomic.Bool
	shadowProbeBytes   atomic.Int32
	h2CWNDReuseEnabled atomic.Bool
)

func parseEnvBool(raw string) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func init() {
	shadowProbeBytes.Store(DefaultShadowProbeBytes)
	if parseEnvBool(os.Getenv("AETHER_SPECTRA_SHADOW_PROBE")) || parseEnvBool(os.Getenv("AETHER_SHADOW_PROBE")) {
		shadowProbeEnabled.Store(true)
	}
	if parseEnvBool(os.Getenv("AETHER_H2_CWND_REUSE")) {
		h2CWNDReuseEnabled.Store(true)
	}
}

// SetH2CWNDReuseEnabled toggles the opt-in idle clean-EOF H2 CWND reuse experiment (disabled by default).
func SetH2CWNDReuseEnabled(enabled bool) {
	h2CWNDReuseEnabled.Store(enabled)
}

// H2CWNDReuseEnabled reports whether opt-in idle clean-EOF H2 CWND reuse is enabled.
func H2CWNDReuseEnabled() bool {
	return h2CWNDReuseEnabled.Load()
}

// SetShadowProbeEnabled toggles the opt-in bounded internal shadow-probe experiment (disabled by default).
func SetShadowProbeEnabled(enabled bool) {
	shadowProbeEnabled.Store(enabled)
}

// ShadowProbeEnabled reports whether the opt-in bounded internal shadow-probe experiment is enabled.
func ShadowProbeEnabled() bool {
	return shadowProbeEnabled.Load()
}

// SetShadowProbeBytes configures the bounded probe payload size (clamped to [64 KiB, 512 KiB]).
func SetShadowProbeBytes(n int) {
	if n < MinShadowProbeBytes {
		n = MinShadowProbeBytes
	} else if n > MaxShadowProbeBytes {
		n = MaxShadowProbeBytes
	}
	shadowProbeBytes.Store(int32(n))
}

// Per-session override encoding: 0 = inherit package/env default, 1 = force off, 2 = force on.
const (
	flagInherit int32 = 0
	flagOff     int32 = 1
	flagOn      int32 = 2
)

func encodeFlagOverride(v *bool) int32 {
	if v == nil {
		return flagInherit
	}
	if *v {
		return flagOn
	}
	return flagOff
}

// SetShadowProbeOverride sets a per-session override (nil inherits package/env default).
// Disabling invalidates the probe epoch, stops/detaches any pending timer, releases the
// single-flight reservation, and cancels any running probe outside probeMu.
func (s *ClientSession) SetShadowProbeOverride(enabled *bool) {
	if s == nil {
		return
	}
	s.probeMu.Lock()
	s.shadowProbeMode.Store(encodeFlagOverride(enabled))
	if s.shadowProbeActive() {
		s.probeMu.Unlock()
		return
	}
	cancel, tmr, pending, pendingGen := s.invalidateShadowProbeLocked()
	s.probeMu.Unlock()
	s.finishInvalidatedShadowProbe(cancel, tmr, pending, pendingGen)
}

// SetH2CWNDReuseOverride sets a per-session override (nil inherits package/env default).
func (s *ClientSession) SetH2CWNDReuseOverride(enabled *bool) {
	if s == nil {
		return
	}
	s.h2CWNDReuseMode.Store(encodeFlagOverride(enabled))
}

// ShadowProbeActive reports whether shadow probing is currently active on this session.
func (s *ClientSession) ShadowProbeActive() bool {
	return s.shadowProbeActive()
}

// H2CWNDReuseActive reports whether H2 CWND reuse is currently active on this session.
func (s *ClientSession) H2CWNDReuseActive() bool {
	return s.h2CWNDReuseActive()
}

func (s *ClientSession) shadowProbeActive() bool {
	if s != nil {
		switch s.shadowProbeMode.Load() {
		case flagOff:
			return false
		case flagOn:
			return true
		}
	}
	return shadowProbeEnabled.Load()
}

func (s *ClientSession) h2CWNDReuseActive() bool {
	if s != nil {
		switch s.h2CWNDReuseMode.Load() {
		case flagOff:
			return false
		case flagOn:
			return true
		}
	}
	return h2CWNDReuseEnabled.Load()
}

func (s *ClientSession) activeBulkCount() int32 {
	return s.laneBulk[0].Load() + s.laneBulk[1].Load() + s.laneBulk[2].Load() +
		s.h2LaneBulk[0].Load() + s.h2LaneBulk[1].Load() + s.h2LaneBulk[2].Load() + s.h2LaneBulk[3].Load()
}

func (s *ClientSession) invalidateShadowProbeLocked() (context.CancelFunc, *time.Timer, bool, uint64) {
	s.probeEpoch++
	cancel := s.probeCancel
	s.probeCancel = nil
	pending := s.probePending
	pendingGen := s.probePendingGen
	s.probePending = false
	s.probePendingEpoch = 0
	tmr := s.probePendingTimer
	s.probePendingTimer = nil
	return cancel, tmr, pending, pendingGen
}

func (s *ClientSession) finishInvalidatedShadowProbe(cancel context.CancelFunc, tmr *time.Timer, pending bool, pendingGen uint64) {
	if tmr != nil {
		tmr.Stop()
	}
	if cancel != nil {
		cancel()
	}
	if pending && s.hybridBrain != nil {
		s.hybridBrain.FinishShadowProbeForGen(pendingGen)
	}
}

func (s *ClientSession) cancelShadowProbe() {
	s.probeMu.Lock()
	cancel, tmr, pending, pendingGen := s.invalidateShadowProbeLocked()
	s.probeMu.Unlock()
	s.finishInvalidatedShadowProbe(cancel, tmr, pending, pendingGen)
}

// startShadowProbe schedules at most one bounded internal EnvKindProbe transfer on the unmeasured
// or stale outer transport while live user traffic continues uninterrupted on the known-good path.
// If another bulk download is actively saturating the shared radio/bottleneck, the probe is
// deferred to the next idle gap (detachLane) with a bounded fallback timer.
func (s *ClientSession) shadowProbeTarget() (carrier.Endpoint, string, string, bool, string) {
	if s.splitDomain {
		_, dlEp := s.currentSplitEndpoints()
		return dlEp, s.dlHost, s.dlPort, s.dlCleartext, s.nextEdgeURLFor(s.dlBaseURL, dlEp)
	}
	ep := s.currentEndpoint()
	return ep, s.host, s.port, s.isCleartext, s.nextEdgeURL()
}

func (s *ClientSession) startShadowProbe(gen uint64, probeH3 bool) {
	s.startShadowProbeWithMode(gen, probeH3, false)
}

func (s *ClientSession) startShadowProbeWithMode(gen uint64, probeH3 bool, allowConcurrent bool) {
	if s.closed.Load() || s.directMode || !s.shadowProbeActive() || s.probeUnsupported.Load() || s.netGen.Load() != gen {
		if s.hybridBrain != nil {
			s.hybridBrain.FinishShadowProbeForGen(gen)
		}
		return
	}
	ep, host, _, isClear, _ := s.shadowProbeTarget()
	plan := s.effectivePolicy()
	if s.splitDomain {
		plan = resolveSpectraLegPlan(plan, ep, host, isClear)
	}
	if (probeH3 && (!plan.AllowsH3Probe() || !s.useH3.Load() || isClear)) || (!probeH3 && !plan.AllowH2) {
		if s.hybridBrain != nil {
			s.hybridBrain.FinishShadowProbeForGen(gen)
		}
		return
	}

	s.probeMu.Lock()
	if s.closed.Load() || !s.shadowProbeActive() || s.probeUnsupported.Load() || s.netGen.Load() != gen {
		s.probeMu.Unlock()
		if s.hybridBrain != nil {
			s.hybridBrain.FinishShadowProbeForGen(gen)
		}
		return
	}
	if !allowConcurrent && (s.activeStreams.Load() > 0 || s.activeBulkCount() > 0) {
		oldTmr := s.probePendingTimer
		s.probeEpoch++
		reqEpoch := s.probeEpoch
		s.probePending = true
		s.probePendingEpoch = reqEpoch
		s.probePendingGen = gen
		s.probePendingH3 = probeH3
		s.probePendingSince = time.Now()
		s.probePendingTimer = time.AfterFunc(shadowProbeDeferFallback, func() {
			s.flushPendingShadowProbeForEpoch(true, reqEpoch)
		})
		s.probeMu.Unlock()
		if oldTmr != nil {
			oldTmr.Stop()
		}
		return
	}
	oldTmr := s.probePendingTimer
	s.probePending = false
	s.probePendingEpoch = 0
	s.probePendingTimer = nil
	reqEpoch := s.probeEpoch
	pctx, pcancel, prevCancel, myID, ok := s.armShadowProbeLaunchLocked(gen, reqEpoch)
	s.probeMu.Unlock()
	if oldTmr != nil {
		oldTmr.Stop()
	}
	if !ok {
		if s.hybridBrain != nil {
			s.hybridBrain.FinishShadowProbeForGen(gen)
		}
		return
	}
	s.spawnShadowProbeGoroutine(pctx, pcancel, prevCancel, myID, gen, probeH3)
}

func (s *ClientSession) maybeFlushPendingShadowProbe() {
	s.flushPendingShadowProbe(false)
}

func (s *ClientSession) flushPendingShadowProbe(force bool) {
	s.flushPendingShadowProbeInternal(force, false, 0)
}

func (s *ClientSession) flushPendingShadowProbeForEpoch(force bool, reqEpoch uint64) {
	s.flushPendingShadowProbeInternal(force, true, reqEpoch)
}

func (s *ClientSession) flushPendingShadowProbeInternal(force bool, checkEpoch bool, reqEpoch uint64) {
	if s == nil {
		return
	}
	if !force && (s.activeStreams.Load() > 0 || s.activeBulkCount() > 0) {
		return
	}
	s.probeMu.Lock()
	if !s.probePending {
		s.probeMu.Unlock()
		return
	}
	if checkEpoch && (s.probeEpoch != reqEpoch || s.probePendingEpoch != reqEpoch) {
		s.probeMu.Unlock()
		return
	}
	gen := s.probePendingGen
	probeH3 := s.probePendingH3
	if s.closed.Load() || !s.shadowProbeActive() || s.netGen.Load() != gen || s.probeUnsupported.Load() {
		s.probePending = false
		s.probePendingEpoch = 0
		tmr := s.probePendingTimer
		s.probePendingTimer = nil
		s.probeMu.Unlock()
		if tmr != nil {
			tmr.Stop()
		}
		if s.hybridBrain != nil {
			s.hybridBrain.FinishShadowProbeForGen(gen)
		}
		return
	}
	// When the fallback timer fires while a stream is still actively cruising fast (>=8 Mbps),
	// keep deferring up to shadowProbeDeferMax (10s) so healthy multi-second downloads finish
	// without radio contention. Slow/stalled transfers (<8 Mbps) still trigger at 2.5s.
	if force && (s.activeStreams.Load() > 0 || s.activeBulkCount() > 0) && time.Since(s.probePendingSince) < shadowProbeDeferMax {
		if s.hybridBrain != nil {
			if mbps, ok := s.hybridBrain.LastMbpsForGen(gen, !probeH3); ok && mbps >= shadowProbeFastMbps {
				nextEpoch := s.probeEpoch
				s.probePendingEpoch = nextEpoch
				s.probePendingTimer = time.AfterFunc(shadowProbeDeferFallback, func() {
					s.flushPendingShadowProbeForEpoch(true, nextEpoch)
				})
				s.probeMu.Unlock()
				return
			}
		}
	}
	s.probePending = false
	s.probePendingEpoch = 0
	tmr := s.probePendingTimer
	s.probePendingTimer = nil
	launchEpoch := s.probeEpoch
	pctx, pcancel, prevCancel, myID, ok := s.armShadowProbeLaunchLocked(gen, launchEpoch)
	s.probeMu.Unlock()
	if tmr != nil {
		tmr.Stop()
	}
	if !ok {
		if s.hybridBrain != nil {
			s.hybridBrain.FinishShadowProbeForGen(gen)
		}
		return
	}
	s.spawnShadowProbeGoroutine(pctx, pcancel, prevCancel, myID, gen, probeH3)
}

func (s *ClientSession) armShadowProbeLaunchLocked(gen, reqEpoch uint64) (context.Context, context.CancelFunc, context.CancelFunc, uint64, bool) {
	if s.closed.Load() || !s.shadowProbeActive() || s.probeUnsupported.Load() || s.netGen.Load() != gen || s.probeEpoch != reqEpoch {
		return nil, nil, nil, 0, false
	}
	pctx, pcancel := context.WithTimeout(s.ctx, shadowProbeTimeout)
	prevCancel := s.probeCancel
	s.probeID++
	myID := s.probeID
	s.probeCancel = pcancel
	return pctx, pcancel, prevCancel, myID, true
}

func (s *ClientSession) spawnShadowProbeGoroutine(pctx context.Context, pcancel, prevCancel context.CancelFunc, myID, gen uint64, probeH3 bool) {
	if prevCancel != nil {
		prevCancel()
	}

	go func() {
		defer func() {
			pcancel()
			s.probeMu.Lock()
			if s.probeID == myID {
				s.probeCancel = nil
			}
			s.probeMu.Unlock()
			if s.hybridBrain != nil {
				s.hybridBrain.FinishShadowProbeForGen(gen)
			}
		}()

		s.runShadowProbe(pctx, gen, probeH3)
	}()
}

func (s *ClientSession) runShadowProbe(ctx context.Context, gen uint64, probeH3 bool) {
	if s.closed.Load() || s.netGen.Load() != gen || ctx.Err() != nil {
		return
	}
	reqBytes := int(shadowProbeBytes.Load())
	if reqBytes < MinShadowProbeBytes {
		reqBytes = DefaultShadowProbeBytes
	} else if reqBytes > MaxShadowProbeBytes {
		reqBytes = MaxShadowProbeBytes
	}

	s.epochMu.RLock()
	epNum := s.curEpoch
	epKey := s.epochs[epNum]
	s.epochMu.RUnlock()

	var salt [12]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return
	}
	var sizePayload [4]byte
	binary.BigEndian.PutUint32(sizePayload[:], uint32(reqBytes))
	envWire, err := BuildStreamOpenEnvelope(s.psk, EnvKindProbe, s.sid, epNum, salt, false, Address{}, sizePayload[:])
	if err != nil {
		return
	}
	sc, err := NewStreamCipher(epKey, salt[:], s.cipherID, false, "probe")
	if err != nil {
		return
	}

	ep, host, port, isClear, targetURL := s.shadowProbeTarget()
	var rt http.RoundTripper
	var h3Lease *carrier.SharedH3Lease
	var h2Lease *carrier.SharedH2Lease
	var h3ProbeLane int
	var h3RecoveryProbe bool
	var prevH3Mbps float64
	if probeH3 {
		lane := 0
		if p, ok := s.hybridBrain.LastMbpsForGen(gen, true); ok {
			prevH3Mbps = p
			if p < 20.0 {
				h3RecoveryProbe = true
			}
		}
		if !h3RecoveryProbe {
			if st0, ok := carrier.SharedH3LaneConnStats(ep, host, port, 0); ok && st0.PacketsLost >= 2 {
				h3RecoveryProbe = true
			}
		}
		if h3RecoveryProbe {
			// Evict any idle loss-scarred lane 1 so recovery probing gets a fresh quic-go
			// NewReno ssthresh/CWND instead of crawling on the old control lane 0.
			carrier.EvictIdleSharedH3Lane(ep, host, port, 1)
			lane = 1
		} else if carrier.IsSharedH3LaneWarm(ep, host, port, MaxStreamsPerSharedConn, 1) {
			lane = 1
		}
		h3ProbeLane = lane
		l, lerr := carrier.AcquireSharedH3Lane(ctx, ep, host, port, s.dialTimeout, MaxStreamsPerSharedConn, lane)
		if lerr != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return
			}
			if s.netGen.Load() == gen && !s.closed.Load() {
				s.edgeMetrics.recordShadowProbeStart(true)
				s.edgeMetrics.recordShadowProbeTimeout(0)
				s.hybridBrain.RecordProbeTimeoutForGen(gen, true, 0, 0)
			}
			return
		}
		h3Lease = l
		rt = l
	} else {
		h2Lane := s.pickAdaptiveH2LaneFor(ep, host, port, isClear)
		l := carrier.AcquireSharedH2Lane(ep, host, port, isClear, s.dialTimeout, MaxStreamsPerSharedConn, h2Lane)
		h2Lease = l
		rt = l
	}
	defer func() {
		if h3Lease != nil {
			h3Lease.Release()
		}
		if h2Lease != nil {
			h2Lease.Release()
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(envWire))
	if err != nil {
		return
	}
	carrier.ApplyHostHeader(req, ep)
	carrier.ApplyStealthHeaders(req.Header, ep)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")
	req.ContentLength = int64(len(envWire))

	s.edgeMetrics.recordShadowProbeStart(probeH3)
	tStart := time.Now()
	resp, err := rt.RoundTrip(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		if s.netGen.Load() != gen || s.closed.Load() {
			s.edgeMetrics.recordStaleGenDrop()
			return
		}
		if h3Lease != nil {
			h3Lease.MarkBroken()
		}
		if h2Lease != nil {
			h2Lease.MarkBroken()
		}
		s.edgeMetrics.recordShadowProbeTimeout(0)
		s.hybridBrain.RecordProbeTimeoutForGen(gen, probeH3, 0, time.Since(tStart))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		if carrier.IsHTMLDecoyResponse(resp) {
			// Backward compatibility: older servers without EnvKindProbe return the decoy HTML.
			// Disable shadow probes for this session without penalizing the transport.
			s.probeUnsupported.Store(true)
			s.edgeMetrics.recordShadowProbeUnsupported()
		}
		return
	}

	ttfb := time.Since(tStart)
	if s.netGen.Load() != gen || s.closed.Load() {
		s.edgeMetrics.recordStaleGenDrop()
		return
	}
	s.hybridBrain.RecordTTFBForGen(gen, probeH3, ttfb)

	scratch := make([]byte, MaxChunkPayload+MaxChunkPad+64)
	maxAllowed := int64(reqBytes) + 64*1024
	var totalPayload int64
	var firstPayloadAt time.Time
	var prevChunkAt time.Time
	var maxChunkGap time.Duration
	var tailStartAt time.Time
	var tailStartBytes int64
	var midAt time.Time
	var midBytes int64
	var readErr error

	for totalPayload < maxAllowed {
		flags, payload, rerr := sc.ReadChunk(resp.Body, scratch)
		if rerr != nil {
			if rerr != io.EOF {
				readErr = rerr
			}
			break
		}
		if len(payload) > 0 {
			now := time.Now()
			if firstPayloadAt.IsZero() {
				firstPayloadAt = now
			} else if !prevChunkAt.IsZero() {
				if gap := now.Sub(prevChunkAt); gap > maxChunkGap {
					maxChunkGap = gap
				}
			}
			prevChunkAt = now
			totalPayload += int64(len(payload))
			s.rxBytes.Add(uint64(len(payload)))
			if tailStartAt.IsZero() && totalPayload >= shadowProbeWarmupBytes {
				tailStartAt = now
				tailStartBytes = totalPayload
			}
			if midAt.IsZero() && totalPayload >= shadowProbeMidBytes {
				midAt = now
				midBytes = totalPayload
			}
		}
		if flags&FlagFIN != 0 {
			break
		}
	}

	if s.netGen.Load() != gen || s.closed.Load() {
		s.edgeMetrics.recordStaleGenDrop()
		return
	}

	if readErr != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		s.edgeMetrics.recordShadowProbeTimeout(uint64(totalPayload))
		s.hybridBrain.RecordProbeTimeoutForGen(gen, probeH3, totalPayload, time.Since(tStart))
		return
	}

	if totalPayload == 0 {
		// Server rate-limited the probe (0-byte FlagFIN): do not penalize the transport.
		return
	}

	doneAt := time.Now()
	s.edgeMetrics.recordShadowProbeSuccess(uint64(totalPayload))

	rttMs := s.rttMs.Load()
	if rttMs < 20 {
		rttMs = 20
	}
	stallThresh := 3 * time.Duration(rttMs) * time.Millisecond
	if stallThresh < 150*time.Millisecond {
		stallThresh = 150 * time.Millisecond
	}
	stalled := maxChunkGap > stallThresh

	if !tailStartAt.IsZero() {
		tailBytes := totalPayload - tailStartBytes
		tailElapsed := doneAt.Sub(tailStartAt)
		if tailBytes >= 128*1024 {
			if tailElapsed < 5*time.Millisecond {
				tailElapsed = 5 * time.Millisecond
			}
			tailMbps := float64(tailBytes*8) / tailElapsed.Seconds() / 1e6
			effectiveMbps := tailMbps

			// If chunk pacing is stall-free and still accelerating across the final quarter
			// (typical of clean QUIC slow-start ramping toward high BDP), use the bounded
			// final-quarter rate so a 384 KiB probe can still discover clean H3 wins over
			// moderately throttled H2 links (e.g. 40 Mbps TCP vs 100 Mbps clean H3).
			if !stalled && !midAt.IsZero() {
				firstHalfBytes := midBytes - tailStartBytes
				firstHalfElapsed := midAt.Sub(tailStartAt)
				secondHalfBytes := totalPayload - midBytes
				secondHalfElapsed := doneAt.Sub(midAt)
				if firstHalfBytes >= 64*1024 && secondHalfBytes >= 64*1024 && firstHalfElapsed >= 2*time.Millisecond && secondHalfElapsed >= 2*time.Millisecond {
					firstHalfMbps := float64(firstHalfBytes*8) / firstHalfElapsed.Seconds() / 1e6
					secondHalfMbps := float64(secondHalfBytes*8) / secondHalfElapsed.Seconds() / 1e6
					if secondHalfMbps > firstHalfMbps*1.10 && secondHalfMbps > tailMbps {
						capped := secondHalfMbps
						if maxBoost := tailMbps * 2.2; capped > maxBoost {
							capped = maxBoost
						}
						effectiveMbps = capped
					}
				}
			}
			if probeH3 && h3RecoveryProbe && h3ProbeLane == 1 && !stalled && effectiveMbps > prevH3Mbps*1.15 {
				s.h3PreferLane1UntilNs.Store(doneAt.Add(45 * time.Second).UnixNano())
			}
			s.hybridBrain.RecordProbeMbpsForGen(gen, probeH3, effectiveMbps, stalled)
			return
		}
	}
	if !firstPayloadAt.IsZero() && totalPayload >= 64*1024 {
		elapsed := doneAt.Sub(firstPayloadAt)
		if elapsed < 5*time.Millisecond {
			elapsed = 5 * time.Millisecond
		}
		mbps := float64(totalPayload*8) / elapsed.Seconds() / 1e6
		s.hybridBrain.RecordProbeMbpsForGen(gen, probeH3, mbps, stalled)
	}
}
