package carrier

import (
	"sync/atomic"
	"time"
)

var monoAnchor = time.Now()

// MonotonicNowNs returns monotonic nanoseconds elapsed since process startup.
// Immune to wall-clock adjustments (NTP/DST) and safe for cross-goroutine queue-age diffs.
func MonotonicNowNs() int64 {
	return time.Since(monoAnchor).Nanoseconds()
}

// HistogramBucketBoundsUs defines 16 logarithmic upper bounds in microseconds (last bucket is +Inf).
var HistogramBucketBoundsUs = [16]int64{
	100,       // <= 0.1 ms
	250,       // <= 0.25 ms
	500,       // <= 0.5 ms
	1_000,     // <= 1 ms
	2_000,     // <= 2 ms
	5_000,     // <= 5 ms
	10_000,    // <= 10 ms
	25_000,    // <= 25 ms
	50_000,    // <= 50 ms
	100_000,   // <= 100 ms
	250_000,   // <= 250 ms
	500_000,   // <= 500 ms
	1_000_000, // <= 1 s
	2_000_000, // <= 2 s
	5_000_000, // <= 5 s
	1 << 62,   // > 5 s
}

// QueueStage identifies an individual telemetry boundary so snapshots can distinguish
// "stage instrumented with zero samples so far" from "stage not available on this path".
type QueueStage uint32

const (
	StageEnqueueToWriterHigh QueueStage = 1 << iota
	StageEnqueueToWriterBulk
	StageClientAdmission
	StageFirstUsefulReply
	StageCancelToRelease
	StageTUNBacklog
	StageServerConnect
	StageUpstreamReply
	StageSocketWriteHigh
	StageSocketWriteBulk
	StageTUNInboundInject
	StageTUNOutboundWrite
)

// HistogramSnapshot is a bounded, aggregate-only duration distribution (no PII, hosts, or payloads).
type HistogramSnapshot struct {
	Available bool       `json:"available"`
	Count     uint64     `json:"count"`
	MinUs     int64      `json:"min_us"`
	MaxUs     int64      `json:"max_us"`
	LastUs    int64      `json:"last_us"`
	P50Us     int64      `json:"p50_us"`
	P95Us     int64      `json:"p95_us"`
	Buckets   [16]uint64 `json:"buckets"`
}

// BoundedHistogram records monotonic microsecond durations in fixed O(1) memory with zero allocations.
type BoundedHistogram struct {
	count   atomic.Uint64
	minUs   atomic.Int64
	maxUs   atomic.Int64
	lastUs  atomic.Int64
	buckets [16]atomic.Uint64
}

// Record adds one monotonic duration sample.
func (h *BoundedHistogram) Record(d time.Duration) {
	h.RecordUs(d.Microseconds())
}

// RecordUs adds one microsecond sample (clamped to >= 1 us).
func (h *BoundedHistogram) RecordUs(us int64) {
	if h == nil {
		return
	}
	if us < 1 {
		us = 1
	}
	idx := 15
	for i := 0; i < 15; i++ {
		if us <= HistogramBucketBoundsUs[i] {
			idx = i
			break
		}
	}
	for {
		cur := h.minUs.Load()
		if cur > 0 && us >= cur {
			break
		}
		if h.minUs.CompareAndSwap(cur, us) {
			break
		}
	}
	for {
		cur := h.maxUs.Load()
		if us <= cur {
			break
		}
		if h.maxUs.CompareAndSwap(cur, us) {
			break
		}
	}
	h.lastUs.Store(us)
	h.buckets[idx].Add(1)
	h.count.Add(1)
}

// Snapshot returns an aggregate summary with bucket-estimated p50/p95 upper bounds.
func (h *BoundedHistogram) Snapshot() HistogramSnapshot {
	if h == nil {
		return HistogramSnapshot{}
	}
	var snap HistogramSnapshot
	var total uint64
	for i := 0; i < 16; i++ {
		v := h.buckets[i].Load()
		snap.Buckets[i] = v
		total += v
	}
	snap.Count = total
	if total == 0 {
		return snap
	}
	snap.MinUs = h.minUs.Load()
	snap.MaxUs = h.maxUs.Load()
	snap.LastUs = h.lastUs.Load()
	snap.P50Us = histogramQuantile(snap.Buckets, total, 50, snap.MaxUs)
	snap.P95Us = histogramQuantile(snap.Buckets, total, 95, snap.MaxUs)
	return snap
}

func histogramQuantile(buckets [16]uint64, total uint64, pct uint64, maxUs int64) int64 {
	if total == 0 {
		return 0
	}
	target := (total*pct + 99) / 100
	if target == 0 {
		target = 1
	}
	var cum uint64
	for i := 0; i < 16; i++ {
		cum += buckets[i]
		if cum >= target {
			if i == 15 {
				return maxUs
			}
			b := HistogramBucketBoundsUs[i]
			if maxUs > 0 && b > maxUs {
				return maxUs
			}
			return b
		}
	}
	return maxUs
}

type queueGenWindow struct {
	gen                  uint64
	enqueueToWriterHigh  BoundedHistogram
	enqueueToWriterBulk  BoundedHistogram
	clientAdmission      BoundedHistogram
	firstUsefulReply     BoundedHistogram
	cancelToRelease      BoundedHistogram
	tunBacklog           BoundedHistogram
	serverConnect        BoundedHistogram
	upstreamReply        BoundedHistogram
	socketWriteHigh      BoundedHistogram
	socketWriteBulk      BoundedHistogram
	tunInboundInject     BoundedHistogram
	tunOutboundWrite     BoundedHistogram
	peakOutstandingBytes atomic.Int64
	retransmittedBytes   atomic.Uint64
	pathChanges          atomic.Uint64
}

// QueueTelemetrySnapshot is a single-generation, privacy-safe snapshot of queue-age and path metrics.
type QueueTelemetrySnapshot struct {
	WindowGeneration     uint64            `json:"window_generation"`
	EnqueueToWriterHigh  HistogramSnapshot `json:"enqueue_to_writer_high_us"`
	EnqueueToWriterBulk  HistogramSnapshot `json:"enqueue_to_writer_bulk_us"`
	ClientAdmission      HistogramSnapshot `json:"client_admission_us"`
	FirstUsefulReply     HistogramSnapshot `json:"first_useful_reply_us"`
	CancelToRelease      HistogramSnapshot `json:"cancel_to_release_us"`
	TUNBacklog           HistogramSnapshot `json:"tun_backlog_us"`
	ServerConnect        HistogramSnapshot `json:"server_connect_us"`
	UpstreamReply        HistogramSnapshot `json:"upstream_reply_us"`
	SocketWriteHigh      HistogramSnapshot `json:"socket_write_high_us"`
	SocketWriteBulk      HistogramSnapshot `json:"socket_write_bulk_us"`
	TUNInboundInject     HistogramSnapshot `json:"tun_inbound_inject_us"`
	TUNOutboundWrite     HistogramSnapshot `json:"tun_outbound_write_us"`
	OutstandingBytes     int64             `json:"outstanding_bytes"`
	PeakOutstandingBytes int64             `json:"peak_outstanding_bytes"`
	RetransmittedBytes   uint64            `json:"retransmitted_bytes"`
	PathChanges          uint64            `json:"path_changes"`
	StaleGenDrops        uint64            `json:"stale_gen_drops"`
}

// QueueTelemetry collects passive, monotonic, generation-scoped queue-age and path metrics.
// It never alters scheduling and never stores payloads, hostnames, or user identifiers.
type QueueTelemetry struct {
	curWindow        atomic.Pointer[queueGenWindow]
	outstandingBytes atomic.Int64
	staleGenDrops    atomic.Uint64
	availableStages  atomic.Uint32
}

// MarkStageAvailable records that the given stage boundary is actively instrumented on this tracker.
func (qt *QueueTelemetry) MarkStageAvailable(stage QueueStage) {
	if qt == nil || stage == 0 {
		return
	}
	for {
		cur := qt.availableStages.Load()
		next := cur | uint32(stage)
		if next == cur || qt.availableStages.CompareAndSwap(cur, next) {
			return
		}
	}
}

// AdvanceGeneration atomically increments the active network generation by 1 and publishes a fresh window.
func (qt *QueueTelemetry) AdvanceGeneration() uint64 {
	if qt == nil {
		return 0
	}
	for {
		cur := qt.activeWindow()
		nextGen := cur.gen + 1
		next := &queueGenWindow{gen: nextGen}
		if curOut := qt.outstandingBytes.Load(); curOut > 0 {
			next.peakOutstandingBytes.Store(curOut)
		}
		if qt.curWindow.CompareAndSwap(cur, next) {
			return nextGen
		}
	}
}

// NewQueueTelemetry initializes a passive QueueTelemetry tracker at generation 0.
func NewQueueTelemetry() *QueueTelemetry {
	qt := &QueueTelemetry{}
	qt.curWindow.Store(&queueGenWindow{gen: 0})
	return qt
}

func (qt *QueueTelemetry) activeWindow() *queueGenWindow {
	if w := qt.curWindow.Load(); w != nil {
		return w
	}
	initW := &queueGenWindow{gen: 0}
	if qt.curWindow.CompareAndSwap(nil, initW) {
		return initW
	}
	return qt.curWindow.Load()
}

// Generation returns the active network generation label.
func (qt *QueueTelemetry) Generation() uint64 {
	if qt == nil {
		return 0
	}
	return qt.activeWindow().gen
}

// ResetForGeneration atomically publishes a fresh per-generation window so snapshots never mix generations.
func (qt *QueueTelemetry) ResetForGeneration(gen uint64) {
	if qt == nil {
		return
	}
	for {
		cur := qt.activeWindow()
		if gen <= cur.gen {
			return
		}
		next := &queueGenWindow{gen: gen}
		if curOut := qt.outstandingBytes.Load(); curOut > 0 {
			next.peakOutstandingBytes.Store(curOut)
		}
		if qt.curWindow.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (qt *QueueTelemetry) windowForGen(gen uint64) *queueGenWindow {
	if qt == nil {
		return nil
	}
	w := qt.activeWindow()
	if w.gen != gen {
		qt.staleGenDrops.Add(1)
		return nil
	}
	return w
}

func (qt *QueueTelemetry) RecordEnqueueToWriter(gen uint64, high bool, d time.Duration) {
	if high {
		qt.MarkStageAvailable(StageEnqueueToWriterHigh)
	} else {
		qt.MarkStageAvailable(StageEnqueueToWriterBulk)
	}
	w := qt.windowForGen(gen)
	if w == nil {
		return
	}
	if high {
		w.enqueueToWriterHigh.Record(d)
	} else {
		w.enqueueToWriterBulk.Record(d)
	}
}

func (qt *QueueTelemetry) RecordClientAdmission(gen uint64, d time.Duration) {
	qt.MarkStageAvailable(StageClientAdmission)
	if w := qt.windowForGen(gen); w != nil {
		w.clientAdmission.Record(d)
	}
}

func (qt *QueueTelemetry) RecordFirstUsefulReply(gen uint64, d time.Duration) {
	qt.MarkStageAvailable(StageFirstUsefulReply)
	if w := qt.windowForGen(gen); w != nil {
		w.firstUsefulReply.Record(d)
	}
}

func (qt *QueueTelemetry) RecordCancelToRelease(gen uint64, d time.Duration) {
	qt.MarkStageAvailable(StageCancelToRelease)
	if w := qt.windowForGen(gen); w != nil {
		w.cancelToRelease.Record(d)
	}
}

func (qt *QueueTelemetry) RecordTUNBacklog(gen uint64, d time.Duration) {
	qt.MarkStageAvailable(StageTUNBacklog)
	if w := qt.windowForGen(gen); w != nil {
		w.tunBacklog.Record(d)
	}
}

// RecordTUNInboundInject records packet construction and gVisor InjectInbound duration.
// Callers must capture gen at operation start before beginning packet construction.
func (qt *QueueTelemetry) RecordTUNInboundInject(gen uint64, d time.Duration) {
	qt.MarkStageAvailable(StageTUNInboundInject)
	if w := qt.windowForGen(gen); w != nil {
		w.tunInboundInject.Record(d)
	}
}

// RecordTUNOutboundWrite records copy, lock wait, and TUN fd write duration.
// Callers must capture gen at operation start before copying or acquiring the TUN write lock.
func (qt *QueueTelemetry) RecordTUNOutboundWrite(gen uint64, d time.Duration) {
	qt.MarkStageAvailable(StageTUNOutboundWrite)
	if w := qt.windowForGen(gen); w != nil {
		w.tunOutboundWrite.Record(d)
	}
}

func (qt *QueueTelemetry) RecordServerConnect(gen uint64, d time.Duration) {
	qt.MarkStageAvailable(StageServerConnect)
	if w := qt.windowForGen(gen); w != nil {
		w.serverConnect.Record(d)
	}
}

func (qt *QueueTelemetry) RecordUpstreamReply(gen uint64, d time.Duration) {
	qt.MarkStageAvailable(StageUpstreamReply)
	if w := qt.windowForGen(gen); w != nil {
		w.upstreamReply.Record(d)
	}
}

// RecordSocketWrite records time spent blocked inside the underlying transport socket write
// separately from EnqueueToWriter (time waiting for the writer goroutine).
func (qt *QueueTelemetry) RecordSocketWrite(gen uint64, high bool, d time.Duration) {
	if high {
		qt.MarkStageAvailable(StageSocketWriteHigh)
	} else {
		qt.MarkStageAvailable(StageSocketWriteBulk)
	}
	w := qt.windowForGen(gen)
	if w == nil {
		return
	}
	if high {
		w.socketWriteHigh.Record(d)
	} else {
		w.socketWriteBulk.Record(d)
	}
}

// AddOutstandingBytes adjusts the exact in-flight byte total across attached carriers.
// Callers must reserve bytes before publishing an item and subtract the exact same count
// upon dequeue, failed admission, or carrier shutdown reconciliation.
func (qt *QueueTelemetry) AddOutstandingBytes(delta int64) {
	if qt == nil || delta == 0 {
		return
	}
	cur := qt.outstandingBytes.Add(delta)
	if cur <= 0 {
		return
	}
	w := qt.activeWindow()
	for {
		peak := w.peakOutstandingBytes.Load()
		if cur <= peak || w.peakOutstandingBytes.CompareAndSwap(peak, cur) {
			break
		}
	}
}

func (qt *QueueTelemetry) RecordRetransmittedBytes(gen uint64, n uint64) {
	if w := qt.windowForGen(gen); w != nil && n > 0 {
		w.retransmittedBytes.Add(n)
	}
}

func (qt *QueueTelemetry) RecordPathChange(gen uint64) {
	if w := qt.windowForGen(gen); w != nil {
		w.pathChanges.Add(1)
	}
}

func (qt *QueueTelemetry) Snapshot() QueueTelemetrySnapshot {
	if qt == nil {
		return QueueTelemetrySnapshot{}
	}
	w := qt.activeWindow()
	mask := QueueStage(qt.availableStages.Load())
	withAvail := func(s HistogramSnapshot, st QueueStage) HistogramSnapshot {
		s.Available = (mask & st) != 0
		return s
	}
	return QueueTelemetrySnapshot{
		WindowGeneration:     w.gen,
		EnqueueToWriterHigh:  withAvail(w.enqueueToWriterHigh.Snapshot(), StageEnqueueToWriterHigh),
		EnqueueToWriterBulk:  withAvail(w.enqueueToWriterBulk.Snapshot(), StageEnqueueToWriterBulk),
		ClientAdmission:      withAvail(w.clientAdmission.Snapshot(), StageClientAdmission),
		FirstUsefulReply:     withAvail(w.firstUsefulReply.Snapshot(), StageFirstUsefulReply),
		CancelToRelease:      withAvail(w.cancelToRelease.Snapshot(), StageCancelToRelease),
		TUNBacklog:           withAvail(w.tunBacklog.Snapshot(), StageTUNBacklog),
		ServerConnect:        withAvail(w.serverConnect.Snapshot(), StageServerConnect),
		UpstreamReply:        withAvail(w.upstreamReply.Snapshot(), StageUpstreamReply),
		SocketWriteHigh:      withAvail(w.socketWriteHigh.Snapshot(), StageSocketWriteHigh),
		SocketWriteBulk:      withAvail(w.socketWriteBulk.Snapshot(), StageSocketWriteBulk),
		TUNInboundInject:     withAvail(w.tunInboundInject.Snapshot(), StageTUNInboundInject),
		TUNOutboundWrite:     withAvail(w.tunOutboundWrite.Snapshot(), StageTUNOutboundWrite),
		OutstandingBytes:     qt.outstandingBytes.Load(),
		PeakOutstandingBytes: w.peakOutstandingBytes.Load(),
		RetransmittedBytes:   w.retransmittedBytes.Load(),
		PathChanges:          w.pathChanges.Load(),
		StaleGenDrops:        qt.staleGenDrops.Load(),
	}
}

// H3DatagramSnapshot separates negotiated RFC 9221 datagram capability from local send acceptance,
// peer-received datagrams, and stream fallbacks (distinguishing unavailable support vs send errors).
type H3DatagramSnapshot struct {
	NegotiatedSupport    bool   `json:"negotiated_support"`
	SendAttempts         uint64 `json:"send_attempts"`
	SendAccepted         uint64 `json:"send_accepted"`
	SendErrors           uint64 `json:"send_errors"`
	ReceiveDelivered     uint64 `json:"receive_delivered"`
	FallbacksToStream    uint64 `json:"fallbacks_to_stream"`
	FallbacksUnavailable uint64 `json:"fallbacks_unavailable"`
	FallbacksSendError   uint64 `json:"fallbacks_send_error"`
}

// H3DatagramMetrics tracks RFC 9221 datagram negotiation vs actual send acceptance, receive delivery,
// and explicit stream fallback reasons independently of application UDP.
type H3DatagramMetrics struct {
	negotiated           atomic.Bool
	sendAttempts         atomic.Uint64
	sendAccepted         atomic.Uint64
	sendErrors           atomic.Uint64
	receiveDelivered     atomic.Uint64
	fallbacksToStream    atomic.Uint64
	fallbacksUnavailable atomic.Uint64
	fallbacksSendError   atomic.Uint64
}

func (m *H3DatagramMetrics) SetNegotiated(ok bool) {
	if m != nil {
		m.negotiated.Store(ok)
	}
}

func (m *H3DatagramMetrics) RecordSend(err error) {
	if m == nil {
		return
	}
	m.sendAttempts.Add(1)
	if err == nil {
		m.sendAccepted.Add(1)
	} else {
		m.sendErrors.Add(1)
	}
}

func (m *H3DatagramMetrics) RecordReceive() {
	if m != nil {
		m.receiveDelivered.Add(1)
	}
}

func (m *H3DatagramMetrics) RecordFallbackUnavailable() {
	if m != nil {
		m.fallbacksUnavailable.Add(1)
		m.fallbacksToStream.Add(1)
	}
}

func (m *H3DatagramMetrics) RecordFallbackSendError() {
	if m != nil {
		m.fallbacksSendError.Add(1)
		m.fallbacksToStream.Add(1)
	}
}

func (m *H3DatagramMetrics) Snapshot() H3DatagramSnapshot {
	if m == nil {
		return H3DatagramSnapshot{}
	}
	return H3DatagramSnapshot{
		NegotiatedSupport:    m.negotiated.Load(),
		SendAttempts:         m.sendAttempts.Load(),
		SendAccepted:         m.sendAccepted.Load(),
		SendErrors:           m.sendErrors.Load(),
		ReceiveDelivered:     m.receiveDelivered.Load(),
		FallbacksToStream:    m.fallbacksToStream.Load(),
		FallbacksUnavailable: m.fallbacksUnavailable.Load(),
		FallbacksSendError:   m.fallbacksSendError.Load(),
	}
}
