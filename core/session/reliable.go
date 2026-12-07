package session

import (
	"encoding/binary"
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
	relSeq    uint64
	rawFrame  []byte // encoded inner proto.Frame (or FrameBundle) without the 8B relSeq prefix
	bundled   bool
	carrierID uint64
	lane      uint8
	sentAt    time.Time
	retries   int
	sackSkips int
}

// retransmitRing is a bounded, concurrency-safe SACK retransmission buffer.
// On clean links, cumAck advances rapidly so occupancy stays tiny; if all carriers stall,
// senders softly block on cond rather than evicting unacked frames (preserving zero-drop failover).
type retransmitRing struct {
	mu                    sync.Mutex
	cond                  *sync.Cond
	entries               map[uint64]*sentReliableEntry
	maxAckedByLane        map[carrierLaneKey]uint64
	lastProgressByCarrier map[uint64]time.Time
	totalBytes            int
	closed                bool
	highestAck            uint64
	srttNs                int64
	rttVarNs              int64
	retransmits           atomic.Uint64
	totalSent             atomic.Uint64
	recentLoss            [100]uint8 // 1 = retransmitted, 0 = clean ack
	recentPos             int
	peerRxBps             atomic.Uint32
}

func newRetransmitRing() *retransmitRing {
	r := &retransmitRing{
		entries:               make(map[uint64]*sentReliableEntry, 128),
		maxAckedByLane:        make(map[carrierLaneKey]uint64, 32),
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
	r.cond.Broadcast()
	r.mu.Unlock()
}

// Track inserts an outbound reliable packet into the ring (default bulk lane 0).
func (r *retransmitRing) Track(relSeq uint64, rawFrame []byte, bundled bool, carrierID uint64) bool {
	return r.TrackWithLane(relSeq, rawFrame, bundled, carrierID, 0)
}

// TrackWithLane inserts an outbound reliable packet tagged by (carrierID, lane) so Express frames
// overtaking queued Bulk frames on multi-strand/multi-ALPN carriers (Helix v2, Prism, H3, XHTTP)
// NEVER trigger false fast-retransmits!
func (r *retransmitRing) TrackWithLane(relSeq uint64, rawFrame []byte, bundled bool, carrierID uint64, lane uint8) bool {
	cp := make([]byte, len(rawFrame))
	copy(cp, rawFrame)

	r.mu.Lock()
	for !r.closed && (r.totalBytes+len(cp) > MaxRetransmitBytes || len(r.entries) >= MaxRetransmitFrames) {
		r.cond.Wait()
	}
	if r.closed {
		r.mu.Unlock()
		return false
	}
	now := time.Now()
	r.entries[relSeq] = &sentReliableEntry{
		relSeq:    relSeq,
		rawFrame:  cp,
		bundled:   bundled,
		carrierID: carrierID,
		lane:      lane,
		sentAt:    now,
	}
	if carrierID != 0 {
		if _, ok := r.lastProgressByCarrier[carrierID]; !ok {
			r.lastProgressByCarrier[carrierID] = now
		}
	}
	r.totalBytes += len(cp)
	r.totalSent.Add(1)
	r.mu.Unlock()
	return true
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
	r.recentLoss[r.recentPos] = lost
	r.recentPos = (r.recentPos + 1) % len(r.recentLoss)
}

// LossRate returns the rolling loss/retransmit ratio in [0.0, 1.0].
func (r *retransmitRing) LossRate() float64 {
	r.mu.Lock()
	var sum int
	for _, v := range r.recentLoss {
		sum += int(v)
	}
	r.mu.Unlock()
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
				r.lastProgressByCarrier[e.carrierID] = now
			}
			if e.retries == 0 {
				r.updateRTTLocked(now.Sub(e.sentAt))
				r.recordLossSampleLocked(0)
			}
			r.totalBytes -= len(e.rawFrame)
			delete(r.entries, seq)
			freedAny = true
		}
	}

	// Pass 2: fast-retransmit ONLY when >= 3 later packets on the EXACT SAME (CARRIER, LANE)
	// were already acknowledged ahead of e (true same-lane packet loss, zero Express-vs-Bulk false storms!).
	for seq, e := range r.entries {
		if e.carrierID == 0 || e.retries >= MaxRetransmitTries {
			continue
		}
		lk := carrierLaneKey{carrierID: e.carrierID, lane: e.lane}
		if r.maxAckedByLane[lk] > seq && now.Sub(e.sentAt) >= 120*time.Millisecond {
			e.sackSkips++
			if e.sackSkips >= 3 {
				e.sackSkips = 0
				e.retries++
				e.sentAt = now
				r.recordLossSampleLocked(1)
				r.retransmits.Add(1)
				cp := *e
				fastRetrans = append(fastRetrans, &cp)
				if len(fastRetrans) >= MaxRetransmitsPerTick {
					break
				}
			}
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
func (r *retransmitRing) CollectForDeadCarrier(deadCarrierID uint64) []*sentReliableEntry {
	now := time.Now()
	var replay []*sentReliableEntry
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	for _, e := range r.entries {
		if e.carrierID == deadCarrierID && e.retries < MaxRetransmitTries {
			e.retries++
			e.sentAt = now
			e.carrierID = 0
			r.recordLossSampleLocked(1)
			r.retransmits.Add(1)
			cp := *e
			replay = append(replay, &cp)
		}
	}
	delete(r.maxAckedByLane, carrierLaneKey{carrierID: deadCarrierID, lane: 0})
	delete(r.maxAckedByLane, carrierLaneKey{carrierID: deadCarrierID, lane: 1})
	delete(r.lastProgressByCarrier, deadCarrierID)
	r.mu.Unlock()
	return replay
}

// CollectTimedOut returns unacked entries that exceeded rto (and drops entries exceeding MaxRetransmitTries).
func (r *retransmitRing) CollectTimedOut(now time.Time, rto time.Duration) []*sentReliableEntry {
	var out []*sentReliableEntry
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	freed := false
	for seq, e := range r.entries {
		if now.Sub(e.sentAt) < rto {
			continue
		}
		// Progress-aware RTO: if this carrier is actively delivering and ACKing packets
		// (e.g., draining a deep Envoy/CDN TCP buffer over a slower link), its FIFO queue
		// is healthy — do NOT falsely retransmit frames still smoothly draining in order!
		// Only trigger RTO when the carrier itself has stalled with ZERO ACK progress for >= rto.
		if e.carrierID != 0 {
			if lastProg, ok := r.lastProgressByCarrier[e.carrierID]; ok && now.Sub(lastProg) < rto {
				continue
			}
		}
		if e.retries >= MaxRetransmitTries {
			r.totalBytes -= len(e.rawFrame)
			delete(r.entries, seq)
			freed = true
			continue
		}
		e.retries++
		e.sentAt = now
		r.recordLossSampleLocked(1)
		r.retransmits.Add(1)
		cp := *e
		out = append(out, &cp)
		if len(out) >= MaxRetransmitsPerTick {
			break
		}
	}
	if freed {
		r.cond.Broadcast()
	}
	r.mu.Unlock()
	return out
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

// reliableRxState tracks incoming session reliable sequence numbers, builds 128-bit SACKs,
// deduplicates retransmitted frames across a 2048-packet horizon, and measures rx delivery rate.
type reliableRxState struct {
	mu           sync.Mutex
	cumAck       uint64
	outOfOrder   map[uint64]struct{}
	unackedCount int
	lastAckAt    time.Time
	winBytes     uint64
	winStart     time.Time
	rxRateBps    uint32
}

func newReliableRxState() *reliableRxState {
	now := time.Now()
	return &reliableRxState{
		outOfOrder: make(map[uint64]struct{}, 64),
		lastAckAt:  now,
		winStart:   now,
	}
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
		// Far jump (>2048 ahead): advance cumAck floor safely so map stays bounded
		rx.cumAck = relSeq
		clear(rx.outOfOrder)
	}

	rx.unackedCount++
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
