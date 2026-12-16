package session

import (
	"encoding/binary"
	"math/bits"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/proto"
)

const (
	MaxRetransmitBytes    = 16 << 20 // 16 MiB ring matching InitialStreamWindow (zero clean-link stalls!)
	MaxRetransmitFrames   = 2048     // Max concurrent unacked reliable frames
	MaxRetransmitTries    = 6
	MaxRetransmitsPerTick = 32 // Prevent transient latency spikes from causing retransmit storms
	MinRTO                = 2000 * time.Millisecond
	MaxRTO                = 6000 * time.Millisecond
	SACKAckBatchCount     = 16
	SACKAckMaxDelay       = 25 * time.Millisecond
	SACKPayloadSize       = 28 // cumAck(8) + sackLo(8) + sackHi(8) + rxRateBps(4)
)

// IsReliableFrameType reports whether a frame type participates in PHANTOM v5 session-layer SACK
// and zero-drop retransmission. Unreliable frames (UDP, Ping/Pong, Chaff, SACK, FEC) bypass the ring.
func IsReliableFrameType(t byte) bool {
	switch t {
	case proto.FrameStreamOpen,
		proto.FrameStreamOpenAck,
		proto.FrameStreamData,
		proto.FrameStreamFin,
		proto.FrameStreamRst,
		proto.FrameWindowUpdate,
		proto.FrameConfigSync,
		proto.FrameTicket,
		proto.FrameRatchetInit,
		proto.FrameRatchetAck,
		proto.FrameRatchetCommit,
		proto.FramePathHint:
		return true
	default:
		return false
	}
}

type carrierLaneKey struct {
	carrierID uint64
	lane      uint8 // 0 = bulk lane, 1 = express lane
}

type sentReliableEntry struct {
	relSeq      uint64
	rawFrame    []byte // encoded inner proto.Frame (or FrameBundle) without the 8B relSeq prefix
	bundled     bool
	carrierID   uint64
	attachToken uint64 // immutable carrier attachment token (0 for direct unit-test Track calls)
	attempt     uint64 // monotonic send-attempt version (guards original-sender failover handoff)
	lane        uint8
	sentAt      time.Time
	retries     int
	sackSkips   int
	reserved    bool
}

// retransmitRing is a bounded, concurrency-safe SACK retransmission buffer.
// On clean links, cumAck advances rapidly so occupancy stays tiny; if all carriers stall,
// senders softly block on cond rather than evicting unacked frames (preserving zero-drop failover).
type retransmitRing struct {
	mu                    sync.Mutex
	cond                  *sync.Cond
	entries               map[uint64]*sentReliableEntry
	maxAckedByLane        map[carrierLaneKey]uint64
	maxAckedSentAtByLane  map[carrierLaneKey]time.Time
	lastProgressByLane    map[carrierLaneKey]time.Time
	lastProgressByCarrier map[uint64]time.Time
	totalBytes            int
	closed                bool
	highestAck            uint64
	srttNs                int64
	rttVarNs              int64
	retransmits           atomic.Uint64
	totalSent             atomic.Uint64
	pendingCount          atomic.Int32
	recentLoss            [100]uint8 // 1 = retransmitted, 0 = clean ack
	recentPos             int
	recentLossSum         atomic.Int32
	peerRxBps             atomic.Uint32
}

func newRetransmitRing() *retransmitRing {
	r := &retransmitRing{
		entries:               make(map[uint64]*sentReliableEntry, 128),
		maxAckedByLane:        make(map[carrierLaneKey]uint64, 32),
		maxAckedSentAtByLane:  make(map[carrierLaneKey]time.Time, 32),
		lastProgressByLane:    make(map[carrierLaneKey]time.Time, 32),
		lastProgressByCarrier: make(map[uint64]time.Time, 16),
		srttNs:                int64(120 * time.Millisecond),
		rttVarNs:              int64(40 * time.Millisecond),
	}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *retransmitRing) Close() {
	r.mu.Lock()
	r.closed = true
	r.entries = nil
	r.totalBytes = 0
	r.pendingCount.Store(0)
	r.cond.Broadcast()
	r.mu.Unlock()
}

func (r *retransmitRing) HasPending() bool {
	return r.pendingCount.Load() > 0
}

func (r *retransmitRing) SRTTMs() int64 {
	r.mu.Lock()
	ms := r.srttNs / int64(time.Millisecond)
	r.mu.Unlock()
	return ms
}

// Track inserts an outbound reliable packet into the ring (default bulk lane 0).
func (r *retransmitRing) Track(relSeq uint64, rawFrame []byte, bundled bool, carrierID uint64) bool {
	return r.TrackWithLanePriority(relSeq, rawFrame, bundled, carrierID, 0, false)
}

// TrackWithLane inserts an outbound reliable packet tagged by (carrierID, lane) so Express frames
// overtaking queued Bulk frames on multi-strand/multi-ALPN carriers NEVER trigger false fast-retransmits.
func (r *retransmitRing) TrackWithLane(relSeq uint64, rawFrame []byte, bundled bool, carrierID uint64, lane uint8) bool {
	return r.TrackWithLanePriority(relSeq, rawFrame, bundled, carrierID, lane, false)
}

// TrackWithLanePriority inserts a reliable frame into the ring. Critical control frames (RST, WindowUpdate,
// RatchetCommit/Init/Ack, StreamOpen) set critical=true so they bypass backpressure wait and NEVER deadlock readLoop!
func (r *retransmitRing) TrackWithLanePriority(relSeq uint64, rawFrame []byte, bundled bool, carrierID uint64, lane uint8, critical bool) bool {
	return r.TrackWithAttachment(relSeq, rawFrame, bundled, carrierID, 0, lane, critical)
}

// TrackWithAttachment inserts a reliable frame tagged with both carrierID and its immutable attachment token.
func (r *retransmitRing) TrackWithAttachment(relSeq uint64, rawFrame []byte, bundled bool, carrierID, attachToken uint64, lane uint8, critical bool) bool {
	_, ok := r.TrackWithAttachmentAttempt(relSeq, rawFrame, bundled, carrierID, attachToken, lane, critical)
	return ok
}

// TrackWithAttachmentAttempt inserts a reliable frame and returns its initial send-attempt version (1).
func (r *retransmitRing) TrackWithAttachmentAttempt(relSeq uint64, rawFrame []byte, bundled bool, carrierID, attachToken uint64, lane uint8, critical bool) (uint64, bool) {
	cp := make([]byte, len(rawFrame))
	copy(cp, rawFrame)

	r.mu.Lock()
	if !critical {
		for !r.closed && (r.totalBytes+len(cp) > MaxRetransmitBytes || len(r.entries) >= MaxRetransmitFrames) {
			r.cond.Wait()
		}
	}
	if r.closed {
		r.mu.Unlock()
		return 0, false
	}
	now := time.Now()
	const initAttempt uint64 = 1
	r.entries[relSeq] = &sentReliableEntry{
		relSeq:      relSeq,
		rawFrame:    cp,
		bundled:     bundled,
		carrierID:   carrierID,
		attachToken: attachToken,
		attempt:     initAttempt,
		lane:        lane,
		sentAt:      now,
	}
	if carrierID != 0 {
		lk := carrierLaneKey{carrierID: carrierID, lane: lane}
		if _, ok := r.lastProgressByLane[lk]; !ok {
			r.lastProgressByLane[lk] = now
		}
		if _, ok := r.lastProgressByCarrier[carrierID]; !ok {
			r.lastProgressByCarrier[carrierID] = now
		}
	}
	r.totalBytes += len(cp)
	r.pendingCount.Store(int32(len(r.entries)))
	r.totalSent.Add(1)
	r.mu.Unlock()
	return initAttempt, true
}

// Remove deletes an unacked entry (used to roll back when WritePacket fails with 0 surviving carriers).
func (r *retransmitRing) Remove(relSeq uint64) {
	if relSeq == 0 {
		return
	}
	r.mu.Lock()
	if e, ok := r.entries[relSeq]; ok {
		r.totalBytes -= len(e.rawFrame)
		if r.totalBytes < 0 {
			r.totalBytes = 0
		}
		delete(r.entries, relSeq)
		r.pendingCount.Store(int32(len(r.entries)))
		r.cond.Broadcast()
	}
	r.mu.Unlock()
}

// SetLane updates the physical sub-lane tag for an in-flight reliable packet right after a
// LaneAwareConn (Helix v2 multi-strand / Prism multi-ALPN) dispatches it onto a specific plane.
func (r *retransmitRing) SetLane(relSeq uint64, lane uint8) {
	if relSeq == 0 {
		return
	}
	r.mu.Lock()
	if ent, ok := r.entries[relSeq]; ok {
		ent.lane = lane
	}
	r.mu.Unlock()
}

func (r *retransmitRing) recordLossSampleLocked(lost uint8) {
	old := r.recentLoss[r.recentPos]
	r.recentLoss[r.recentPos] = lost
	r.recentPos = (r.recentPos + 1) % len(r.recentLoss)
	if old != lost {
		r.recentLossSum.Add(int32(lost) - int32(old))
	}
}

// LossRate returns the rolling loss/retransmit ratio in [0.0, 1.0] in O(1) without lock contention.
func (r *retransmitRing) LossRate() float64 {
	sum := r.recentLossSum.Load()
	if sum < 0 {
		sum = 0
	}
	return float64(sum) / float64(len(r.recentLoss))
}

// RTO returns the adaptive RFC 6298 retransmission timeout clamped to [MinRTO, MaxRTO].
func (r *retransmitRing) RTO() time.Duration {
	r.mu.Lock()
	rto := time.Duration(3*r.srttNs + 4*r.rttVarNs)
	r.mu.Unlock()
	if rto < MinRTO {
		return MinRTO
	}
	if rto > MaxRTO {
		return MaxRTO
	}
	return rto
}

func (r *retransmitRing) updateRTTLocked(sample time.Duration) {
	if sample <= 0 || sample > 10*time.Second {
		return
	}
	s := sample.Nanoseconds()
	diff := s - r.srttNs
	if diff < 0 {
		diff = -diff
	}
	r.rttVarNs = (r.rttVarNs*3 + diff) / 4
	r.srttNs = (r.srttNs*7 + s) / 8
}

// ProcessSACK processes an incoming FrameSessionAck, freeing acked entries and returning any
// entries eligible for immediate SACK-driven fast retransmit (skipped by >= 3 higher SACKed packets).
func (r *retransmitRing) ProcessSACK(cumAck, sackLo, sackHi uint64, rxRateBps uint32) []*sentReliableEntry {
	if rxRateBps > 0 {
		r.peerRxBps.Store(rxRateBps)
	}
	now := time.Now()
	var fastRetrans []*sentReliableEntry

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	if cumAck > r.highestAck {
		r.highestAck = cumAck
	}

	// Pass 1: remove all cumulatively or selectively acknowledged entries and track
	// the highest acked relSeq PER CARRIER (prevents cross-carrier latency skew from
	// triggering false fast-retransmits on slower heterogeneous carriers!).
	freedAny := false
	for seq, e := range r.entries {
		acked := false
		if seq <= cumAck {
			acked = true
		} else {
			d := seq - cumAck
			if d >= 1 && d <= 64 && (sackLo&(1<<(d-1))) != 0 {
				acked = true
			} else if d >= 65 && d <= 128 && (sackHi&(1<<(d-65))) != 0 {
				acked = true
			}
		}
		if acked {
			if e.carrierID != 0 {
				lk := carrierLaneKey{carrierID: e.carrierID, lane: e.lane}
				if seq > r.maxAckedByLane[lk] {
					r.maxAckedByLane[lk] = seq
				}
				if e.sentAt.After(r.maxAckedSentAtByLane[lk]) {
					r.maxAckedSentAtByLane[lk] = e.sentAt
				}
				r.lastProgressByLane[lk] = now
				r.lastProgressByCarrier[e.carrierID] = now
			}
			if e.retries == 0 {
				r.updateRTTLocked(now.Sub(e.sentAt))
				r.recordLossSampleLocked(0)
			}
			r.totalBytes -= len(e.rawFrame)
			if r.totalBytes < 0 {
				r.totalBytes = 0
			}
			delete(r.entries, seq)
			freedAny = true
		}
	}
	if freedAny {
		r.pendingCount.Store(int32(len(r.entries)))
	}

	// Dynamic RACK-style reorder window: max(srtt/2, 120ms) capped at 400ms.
	reorderWin := time.Duration(r.srttNs / 2)
	if reorderWin < 120*time.Millisecond {
		reorderWin = 120 * time.Millisecond
	} else if reorderWin > 400*time.Millisecond {
		reorderWin = 400 * time.Millisecond
	}

	// Pass 2: RACK-style fast-retransmit ONLY when a packet SENT LATER on the EXACT SAME (CARRIER, LANE)
	// was already acknowledged AND e exceeded reorderWin AND was skipped >= 3 SACKs (zero Express-vs-Bulk or
	// cross-goroutine relSeq ordering false storms!).
	// Skips entries already reserved by another recovery worker and reserves selected candidates without
	// advancing retries/sentAt until an actual wire write succeeds (R05).
	for seq, e := range r.entries {
		if e.carrierID == 0 || e.reserved || e.retries >= MaxRetransmitTries {
			continue
		}
		lk := carrierLaneKey{carrierID: e.carrierID, lane: e.lane}
		maxSentAt := r.maxAckedSentAtByLane[lk]
		if r.maxAckedByLane[lk] > seq && !maxSentAt.IsZero() && e.sentAt.Before(maxSentAt) && now.Sub(e.sentAt) >= reorderWin {
			e.sackSkips++
			if e.sackSkips >= 3 {
				e.sackSkips = 0
				e.reserved = true
				cp := *e
				fastRetrans = append(fastRetrans, &cp)
				if len(fastRetrans) >= MaxRetransmitsPerTick {
					break
				}
			}
		}
	}
	// Pass 2b: Cross-carrier Head-of-Line stall rescue (for TCP/H2/WS/Vortex/Helix/Strata!).
	// On reliable TCP carriers, a single lost packet stalls that carrier in-order so same-carrier
	// maxAckedByLane never advances — while DIFFERENT sibling carriers keep delivering higher packets.
	// Only fires when >= 4 higher packets have been SACKed AND a DIFFERENT carrier has already acked
	// past seq (so same-carrier Express-vs-Bulk lane overtaking NEVER triggers a false retransmit!)
	// AND the head-blocking entry (cumAck+1..cumAck+4) has waited >= max(150ms, 1.8*SRTT) (zero
	// spurious retransmits under normal <=120ms cross-carrier latency skew!).
	ackedAbove := bits.OnesCount64(sackLo) + bits.OnesCount64(sackHi)
	if ackedAbove >= 4 && len(fastRetrans) < MaxRetransmitsPerTick {
		crossWin := time.Duration(r.srttNs * 18 / 10)
		if crossWin < 150*time.Millisecond {
			crossWin = 150 * time.Millisecond
		} else if crossWin > 280*time.Millisecond {
			crossWin = 280 * time.Millisecond
		}
		for seq := cumAck + 1; seq <= cumAck+4 && len(fastRetrans) < MaxRetransmitsPerTick; seq++ {
			e, exists := r.entries[seq]
			if !exists || e.carrierID == 0 || e.reserved || e.retries > 0 {
				continue
			}
			if now.Sub(e.sentAt) < crossWin {
				continue
			}
			// Do not trigger HoL-stall rescue on a carrier that is actively making forward
			// progress (healthy congested TCP queue draining in-order, not HoL-stalled).
			if lastProg, ok := r.lastProgressByCarrier[e.carrierID]; ok && now.Sub(lastProg) < crossWin {
				continue
			}
			// Require proof that a DIFFERENT carrier has delivered a packet beyond seq.
			hasOtherCarrierAhead := false
			for lk, mseq := range r.maxAckedByLane {
				if lk.carrierID != e.carrierID && mseq > seq {
					hasOtherCarrierAhead = true
					break
				}
			}
			if !hasOtherCarrierAhead {
				continue
			}
			e.sackSkips = 0
			e.reserved = true
			cp := *e
			fastRetrans = append(fastRetrans, &cp)
		}
	}

	if freedAny {
		r.cond.Broadcast()
	}
	r.mu.Unlock()
	return fastRetrans
}

// CollectForDeadCarrier immediately returns all unacked frames that were last sent on deadCarrierID
// so they can be replayed onto a surviving carrier in <1ms without waiting for RTO!
// When intentional is true (planned rotation/scale-down), loss telemetry is NOT poisoned.
func (r *retransmitRing) CollectForDeadCarrier(deadCarrierID uint64, intentional ...bool) []*sentReliableEntry {
	return r.collectForDeadCarrier(deadCarrierID, 0, true, false, intentional...)
}

// ReserveForDeadCarrier reserves unacked, unreserved frames from deadCarrierID without advancing
// retries or carrierID until a surviving carrier actually writes each frame (R05).
func (r *retransmitRing) ReserveForDeadCarrier(deadCarrierID uint64, intentional ...bool) []*sentReliableEntry {
	return r.collectForDeadCarrier(deadCarrierID, 0, true, true, intentional...)
}

// ReserveForDeadAttachment reserves unacked frames belonging to a specific carrier attachment token.
// When ownsCID is false (a replacement attachment already reused deadCarrierID), only entries tagged
// with deadToken are reserved and per-carrier progress maps for deadCarrierID are preserved.
func (r *retransmitRing) ReserveForDeadAttachment(deadCarrierID, deadToken uint64, ownsCID bool, intentional bool) []*sentReliableEntry {
	return r.collectForDeadCarrier(deadCarrierID, deadToken, ownsCID, true, intentional)
}

func (r *retransmitRing) collectForDeadCarrier(deadCarrierID, deadToken uint64, ownsCID bool, reserveOnly bool, intentional ...bool) []*sentReliableEntry {
	isPlanned := len(intentional) > 0 && intentional[0]
	now := time.Now()
	var replay []*sentReliableEntry
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	for _, e := range r.entries {
		if e.carrierID != deadCarrierID || e.reserved || e.retries >= MaxRetransmitTries {
			continue
		}
		if deadToken != 0 {
			if e.attachToken != 0 {
				if e.attachToken != deadToken {
					continue
				}
			} else if !ownsCID {
				continue
			}
		}
		if reserveOnly {
			e.reserved = true
		} else {
			e.retries++
			e.sentAt = now
			e.carrierID = 0
			e.attachToken = 0
			if !isPlanned {
				r.recordLossSampleLocked(1)
			}
			r.retransmits.Add(1)
		}
		cp := *e
		replay = append(replay, &cp)
	}
	if ownsCID {
		for lk := range r.maxAckedByLane {
			if lk.carrierID == deadCarrierID {
				delete(r.maxAckedByLane, lk)
			}
		}
		for lk := range r.maxAckedSentAtByLane {
			if lk.carrierID == deadCarrierID {
				delete(r.maxAckedSentAtByLane, lk)
			}
		}
		for lk := range r.lastProgressByLane {
			if lk.carrierID == deadCarrierID {
				delete(r.lastProgressByLane, lk)
			}
		}
		delete(r.lastProgressByCarrier, deadCarrierID)
	}
	r.mu.Unlock()
	if len(replay) > 1 {
		sort.Slice(replay, func(i, j int) bool { return replay[i].relSeq < replay[j].relSeq })
	}
	return replay
}

// CollectTimedOut returns unacked entries that exceeded rto (oldest relSeq first, and drops entries exceeding MaxRetransmitTries).
func (r *retransmitRing) CollectTimedOut(now time.Time, rto time.Duration) []*sentReliableEntry {
	return r.collectTimedOut(now, rto, false)
}

// ReserveTimedOut selects timed-out candidates and marks them reserved without consuming retries
// or updating sentAt. Callers MUST finish every returned entry with either CommitRetransmit
// (after a successful wire write) or ReleaseRetransmit (when no carrier was available or write failed).
func (r *retransmitRing) ReserveTimedOut(now time.Time, rto time.Duration) []*sentReliableEntry {
	return r.collectTimedOut(now, rto, true)
}

func (r *retransmitRing) collectTimedOut(now time.Time, rto time.Duration, reserveOnly bool) []*sentReliableEntry {
	var candidates []*sentReliableEntry
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	freed := false
	maxDefer := rto * 2
	for seq, e := range r.entries {
		if e.reserved {
			continue
		}
		age := now.Sub(e.sentAt)
		if age < rto {
			continue
		}
		// Progress-aware RTO per (carrier, lane), bounded by maxDefer (2*rto) so a single lost frame
		// behind progressing newer frames on the same carrier can NEVER stall indefinitely!
		if e.carrierID != 0 && age < maxDefer {
			lk := carrierLaneKey{carrierID: e.carrierID, lane: e.lane}
			if lastProg, ok := r.lastProgressByLane[lk]; ok && now.Sub(lastProg) < rto {
				continue
			}
		}
		if e.retries >= MaxRetransmitTries {
			r.totalBytes -= len(e.rawFrame)
			if r.totalBytes < 0 {
				r.totalBytes = 0
			}
			delete(r.entries, seq)
			freed = true
			continue
		}
		candidates = append(candidates, e)
	}
	if len(candidates) > 1 {
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].relSeq < candidates[j].relSeq })
	}
	if len(candidates) > MaxRetransmitsPerTick {
		candidates = candidates[:MaxRetransmitsPerTick]
	}
	var out []*sentReliableEntry
	if len(candidates) > 0 {
		out = make([]*sentReliableEntry, 0, len(candidates))
		for _, e := range candidates {
			if reserveOnly {
				e.reserved = true
			} else {
				e.retries++
				e.sentAt = now
				r.recordLossSampleLocked(1)
				r.retransmits.Add(1)
			}
			cp := *e
			out = append(out, &cp)
		}
	}
	if freed {
		r.pendingCount.Store(int32(len(r.entries)))
		r.cond.Broadcast()
	}
	r.mu.Unlock()
	return out
}

// CommitRetransmit commits retry accounting for a reserved entry after it was actually written.
func (r *retransmitRing) CommitRetransmit(relSeq, carrierID uint64, now time.Time, recordLoss bool) {
	r.CommitRetransmitWithToken(relSeq, carrierID, 0, now, recordLoss)
}

// CommitRetransmitWithToken commits retry accounting and updates the entry's attachment token and attempt version.
func (r *retransmitRing) CommitRetransmitWithToken(relSeq, carrierID, attachToken uint64, now time.Time, recordLoss bool) {
	r.mu.Lock()
	if e, ok := r.entries[relSeq]; ok {
		e.reserved = false
		e.retries++
		e.attempt++
		e.carrierID = carrierID
		e.attachToken = attachToken
		e.sentAt = now
		if recordLoss {
			r.recordLossSampleLocked(1)
		}
		r.retransmits.Add(1)
	}
	r.mu.Unlock()
}

// ReleaseRetransmit clears a pending reservation without advancing retries or sentAt when dispatch failed.
func (r *retransmitRing) ReleaseRetransmit(relSeq uint64) {
	r.mu.Lock()
	if e, ok := r.entries[relSeq]; ok {
		e.reserved = false
	}
	r.mu.Unlock()
}

// UpdateCarrier records the carrier ID used for a retransmitted entry.
func (r *retransmitRing) UpdateCarrier(relSeq, carrierID uint64) {
	r.mu.Lock()
	if e, ok := r.entries[relSeq]; ok {
		e.carrierID = carrierID
		e.sentAt = time.Now()
	}
	r.mu.Unlock()
}

// ClaimOriginalWriteFailover atomically reassigns an untouched, unreserved original send from its
// dead attachment (expectedCID, expectedToken, expectedAttempt) onto (newCarrierID, newAttachToken).
// Returns false if the entry was ACKed, is currently reserved by replay, already committed a retry,
// or no longer belongs to that exact attachment/attempt (eliminating duplicate carrier writes).
func (r *retransmitRing) ClaimOriginalWriteFailover(relSeq, expectedCID, expectedToken, expectedAttempt, newCarrierID, newAttachToken uint64) bool {
	r.mu.Lock()
	e, ok := r.entries[relSeq]
	if !ok || e.reserved || e.retries > 0 || e.carrierID != expectedCID {
		r.mu.Unlock()
		return false
	}
	if expectedToken != 0 && e.attachToken != expectedToken {
		r.mu.Unlock()
		return false
	}
	if expectedAttempt != 0 && e.attempt != expectedAttempt {
		r.mu.Unlock()
		return false
	}
	e.carrierID = newCarrierID
	e.attachToken = newAttachToken
	e.attempt++
	e.sentAt = time.Now()
	r.mu.Unlock()
	return true
}

// reliableRxState tracks incoming session reliable sequence numbers, builds 128-bit SACKs,
// deduplicates retransmitted frames across a 2048-packet horizon, and measures rx delivery rate.
type reliableRxState struct {
	mu           sync.Mutex
	cumAck       uint64
	outOfOrder   map[uint64]struct{}
	unackedCount int
	hasUnacked   atomic.Bool
	lastAckAt    time.Time
	winBytes     uint64
	winStart     time.Time
	rxRateBps    uint32
}

func (rx *reliableRxState) HasUnacked() bool {
	return rx.hasUnacked.Load()
}

func newReliableRxState() *reliableRxState {
	now := time.Now()
	return &reliableRxState{
		outOfOrder: make(map[uint64]struct{}, 64),
		lastAckAt:  now,
		winStart:   now,
	}
}

// ShouldSkipBeforeDispatch reports whether relSeq is either already received (duplicate)
// or beyond the 2048-packet receive tracking horizon, without mutating receive accounting.
func (rx *reliableRxState) ShouldSkipBeforeDispatch(relSeq uint64) bool {
	if relSeq == 0 {
		return false
	}
	rx.mu.Lock()
	defer rx.mu.Unlock()
	if relSeq <= rx.cumAck {
		return true
	}
	if _, dup := rx.outOfOrder[relSeq]; dup {
		return true
	}
	return relSeq-rx.cumAck > 2048
}

// MarkReceived records relSeq and returns (isDuplicate, shouldSendAckNow).
func (rx *reliableRxState) MarkReceived(relSeq uint64, wireBytes int) (isDup bool, sendAckNow bool) {
	if relSeq == 0 {
		return false, false
	}
	rx.mu.Lock()
	defer rx.mu.Unlock()

	rx.winBytes += uint64(wireBytes)
	now := time.Now()
	if dt := now.Sub(rx.winStart); dt >= 250*time.Millisecond {
		// Only sample active non-idle bursts so idle/ping gaps never poison peerRxBps!
		if dt <= 1500*time.Millisecond && rx.winBytes >= 16*1024 {
			bps := uint64(float64(rx.winBytes) / dt.Seconds())
			if bps > 0xFFFFFFFF {
				bps = 0xFFFFFFFF
			}
			if rx.rxRateBps == 0 {
				rx.rxRateBps = uint32(bps)
			} else {
				rx.rxRateBps = uint32((uint64(rx.rxRateBps)*2 + bps) / 3)
			}
		}
		rx.winBytes = 0
		rx.winStart = now
	}

	if relSeq <= rx.cumAck {
		// Duplicate of an already cumulatively-acked frame; rate-limit duplicate ACKs
		return true, now.Sub(rx.lastAckAt) >= SACKAckMaxDelay
	}
	if _, dup := rx.outOfOrder[relSeq]; dup {
		return true, now.Sub(rx.lastAckAt) >= SACKAckMaxDelay
	}

	if relSeq == rx.cumAck+1 {
		rx.cumAck++
		for len(rx.outOfOrder) > 0 {
			if _, ok := rx.outOfOrder[rx.cumAck+1]; !ok {
				break
			}
			delete(rx.outOfOrder, rx.cumAck+1)
			rx.cumAck++
		}
	} else if relSeq-rx.cumAck <= 2048 {
		rx.outOfOrder[relSeq] = struct{}{}
	} else {
		// Beyond the 2048-packet receive tracking horizon: NEVER advance cumAck across a gap!
		// Drop without acknowledging so the sender keeps both the missing gap (cumAck+1) and this
		// far-ahead frame in retransmitRing, and immediately nudge a SACK reporting the real cumAck.
		rx.hasUnacked.Store(true)
		return true, now.Sub(rx.lastAckAt) >= SACKAckMaxDelay || rx.unackedCount == 0
	}

	rx.unackedCount++
	rx.hasUnacked.Store(true)
	// Batch ACKs every SACKAckBatchCount packets or SACKAckMaxDelay (never unthrottled per-packet!)
	if rx.unackedCount >= SACKAckBatchCount || now.Sub(rx.lastAckAt) >= SACKAckMaxDelay {
		sendAckNow = true
	}
	return false, sendAckNow
}

// BuildSACK encodes a 28-byte FrameSessionAck payload and resets the pending ACK counter.
func (rx *reliableRxState) BuildSACK(force bool) ([]byte, bool) {
	rx.mu.Lock()
	defer rx.mu.Unlock()
	if !force && rx.unackedCount == 0 {
		rx.hasUnacked.Store(false)
		return nil, false
	}
	var sackLo, sackHi uint64
	for seq := range rx.outOfOrder {
		if seq <= rx.cumAck {
			delete(rx.outOfOrder, seq)
			continue
		}
		d := seq - rx.cumAck
		if d >= 1 && d <= 64 {
			sackLo |= 1 << (d - 1)
		} else if d >= 65 && d <= 128 {
			sackHi |= 1 << (d - 65)
		}
	}
	var buf [SACKPayloadSize]byte
	binary.BigEndian.PutUint64(buf[0:8], rx.cumAck)
	binary.BigEndian.PutUint64(buf[8:16], sackLo)
	binary.BigEndian.PutUint64(buf[16:24], sackHi)
	binary.BigEndian.PutUint32(buf[24:28], rx.rxRateBps)
	rx.unackedCount = 0
	rx.hasUnacked.Store(false)
	rx.lastAckAt = time.Now()
	return buf[:], true
}

func decodeSACKPayload(p []byte) (cumAck, sackLo, sackHi uint64, rxRateBps uint32, ok bool) {
	if len(p) < SACKPayloadSize {
		return 0, 0, 0, 0, false
	}
	return binary.BigEndian.Uint64(p[0:8]),
		binary.BigEndian.Uint64(p[8:16]),
		binary.BigEndian.Uint64(p[16:24]),
		binary.BigEndian.Uint32(p[24:28]),
		true
}
