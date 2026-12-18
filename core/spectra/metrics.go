package spectra

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const durationRingSize = 128

// DurationSummary aggregates monotonic microsecond durations over the active network generation's
// bounded rolling window without storing destinations, URLs, or payloads.
type DurationSummary struct {
	WindowSize    int    `json:"window_size"`
	WindowSamples int    `json:"window_samples"`
	TotalCount    uint64 `json:"total_count"`
	LastUs        int64  `json:"last_us"`
	P50Us         int64  `json:"p50_us"`
	P95Us         int64  `json:"p95_us"`
	MaxUs         int64  `json:"max_us"`
}

type durationRing struct {
	mu      sync.Mutex
	samples [durationRingSize]int64
	pos     int
	filled  int
	count   uint64
	lastUs  int64
}

func (r *durationRing) record(d time.Duration) {
	us := d.Microseconds()
	if us < 1 {
		us = 1
	}
	r.mu.Lock()
	r.samples[r.pos] = us
	r.pos = (r.pos + 1) % durationRingSize
	if r.filled < durationRingSize {
		r.filled++
	}
	r.count++
	r.lastUs = us
	r.mu.Unlock()
}

func (r *durationRing) snapshot() DurationSummary {
	r.mu.Lock()
	n := r.filled
	cnt := r.count
	last := r.lastUs
	var cp [durationRingSize]int64
	if n > 0 {
		copy(cp[:n], r.samples[:n])
	}
	r.mu.Unlock()

	if n == 0 {
		return DurationSummary{WindowSize: durationRingSize}
	}
	s := cp[:n]
	slices.Sort(s)
	p50 := s[(n-1)*50/100]
	p95 := s[(n-1)*95/100]
	mx := s[n-1]
	return DurationSummary{
		WindowSize:    durationRingSize,
		WindowSamples: n,
		TotalCount:    cnt,
		LastUs:        last,
		P50Us:         p50,
		P95Us:         p95,
		MaxUs:         mx,
	}
}

// metricsGenWindow bundles one generation label with all its rolling duration rings so Snapshot
// and sample recorders always observe a single consistent generation atomically.
type metricsGenWindow struct {
	gen               uint64
	controlHandshake  durationRing
	dataRespHeaders   durationRing
	dataFirstPayload  durationRing
	splitRespHeaders  durationRing
	splitFirstPayload durationRing
	abortRelease      durationRing
}

// EdgeMetrics holds passive timing and transport-decision counters for Spectra Edge sessions.
// It never alters scheduling behavior and never records URLs, destinations, or credentials.
type EdgeMetrics struct {
	curWindow atomic.Pointer[metricsGenWindow]

	// Lifetime event counters
	controlDialsH3          atomic.Uint64
	controlDialsH2          atomic.Uint64
	controlResumesH3        atomic.Uint64
	controlResumesH2        atomic.Uint64
	dataOpensH3             atomic.Uint64
	dataOpensH2             atomic.Uint64
	dataFallbacksToH2       atomic.Uint64
	dataErrorsH3            atomic.Uint64
	dataErrorsH2            atomic.Uint64
	splitOpensH3            atomic.Uint64
	splitOpensH2            atomic.Uint64
	splitErrorsH3           atomic.Uint64
	splitErrorsH2           atomic.Uint64
	splitPairAborts         atomic.Uint64
	staleGenDrops           atomic.Uint64
	streamsCleanEOF         atomic.Uint64
	streamsClosedPreOpen    atomic.Uint64
	streamsAbortedWithLease atomic.Uint64
	streamsOpenFailed       atomic.Uint64

	// Opt-in bounded shadow probe counters (zero when experiment disabled)
	shadowProbesStartedH3   atomic.Uint64
	shadowProbesStartedH2   atomic.Uint64
	shadowProbesSucceeded   atomic.Uint64
	shadowProbesTimedOut    atomic.Uint64
	shadowProbesUnsupported atomic.Uint64
	shadowProbeBytesRx      atomic.Uint64
}

func (m *EdgeMetrics) activeWindow() *metricsGenWindow {
	if w := m.curWindow.Load(); w != nil {
		return w
	}
	initW := &metricsGenWindow{gen: 0}
	if m.curWindow.CompareAndSwap(nil, initW) {
		return initW
	}
	return m.curWindow.Load()
}

// ResetForGeneration atomically publishes a fresh generation window object containing all
// rolling duration rings so snapshots can never mix generations.
func (m *EdgeMetrics) ResetForGeneration(gen uint64) {
	if m == nil {
		return
	}
	for {
		cur := m.activeWindow()
		if gen <= cur.gen {
			return
		}
		next := &metricsGenWindow{gen: gen}
		if m.curWindow.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (m *EdgeMetrics) recordControlHandshake(gen uint64, tryH3 bool, isResume bool, d time.Duration) {
	if m == nil {
		return
	}
	if isResume {
		if tryH3 {
			m.controlResumesH3.Add(1)
		} else {
			m.controlResumesH2.Add(1)
		}
	} else {
		if tryH3 {
			m.controlDialsH3.Add(1)
		} else {
			m.controlDialsH2.Add(1)
		}
	}
	w := m.activeWindow()
	if w.gen != gen {
		m.staleGenDrops.Add(1)
		return
	}
	w.controlHandshake.record(d)
}

func (m *EdgeMetrics) recordDataOpen(usedH3 bool) {
	if m == nil {
		return
	}
	if usedH3 {
		m.dataOpensH3.Add(1)
	} else {
		m.dataOpensH2.Add(1)
	}
}

func (m *EdgeMetrics) recordDataFallbackToH2() {
	if m != nil {
		m.dataFallbacksToH2.Add(1)
	}
}

func (m *EdgeMetrics) recordDataError(usedH3 bool) {
	if m == nil {
		return
	}
	if usedH3 {
		m.dataErrorsH3.Add(1)
	} else {
		m.dataErrorsH2.Add(1)
	}
}

func (m *EdgeMetrics) recordSplitOpen(usedH3 bool) {
	if m == nil {
		return
	}
	if usedH3 {
		m.splitOpensH3.Add(1)
	} else {
		m.splitOpensH2.Add(1)
	}
}

func (m *EdgeMetrics) recordSplitError(usedH3 bool) {
	if m == nil {
		return
	}
	if usedH3 {
		m.splitErrorsH3.Add(1)
	} else {
		m.splitErrorsH2.Add(1)
	}
}

func (m *EdgeMetrics) recordDataRespHeaders(gen uint64, d time.Duration) {
	if m == nil {
		return
	}
	w := m.activeWindow()
	if w.gen != gen {
		m.staleGenDrops.Add(1)
		return
	}
	w.dataRespHeaders.record(d)
}

func (m *EdgeMetrics) recordFirstPayload(gen uint64, d time.Duration) {
	if m == nil {
		return
	}
	w := m.activeWindow()
	if w.gen != gen {
		m.staleGenDrops.Add(1)
		return
	}
	w.dataFirstPayload.record(d)
}

func (m *EdgeMetrics) recordSplitRespHeaders(gen uint64, d time.Duration) {
	if m == nil {
		return
	}
	w := m.activeWindow()
	if w.gen != gen {
		m.staleGenDrops.Add(1)
		return
	}
	w.splitRespHeaders.record(d)
}

func (m *EdgeMetrics) recordSplitFirstPayload(gen uint64, d time.Duration) {
	if m == nil {
		return
	}
	w := m.activeWindow()
	if w.gen != gen {
		m.staleGenDrops.Add(1)
		return
	}
	w.splitFirstPayload.record(d)
}

func (m *EdgeMetrics) recordSplitPairAbort() {
	if m != nil {
		m.splitPairAborts.Add(1)
	}
}

func (m *EdgeMetrics) recordStaleGenDrop() {
	if m != nil {
		m.staleGenDrops.Add(1)
	}
}

func (m *EdgeMetrics) recordStreamCleanEOF() {
	if m != nil {
		m.streamsCleanEOF.Add(1)
	}
}

func (m *EdgeMetrics) recordStreamClosedPreOpen() {
	if m != nil {
		m.streamsClosedPreOpen.Add(1)
	}
}

func (m *EdgeMetrics) recordStreamOpenFailed() {
	if m != nil {
		m.streamsOpenFailed.Add(1)
	}
}

func (m *EdgeMetrics) recordAbortLeaseRelease(gen uint64, d time.Duration) {
	if m == nil {
		return
	}
	m.streamsAbortedWithLease.Add(1)
	w := m.activeWindow()
	if w.gen != gen {
		m.staleGenDrops.Add(1)
		return
	}
	w.abortRelease.record(d)
}

func (m *EdgeMetrics) recordShadowProbeStart(isH3 bool) {
	if m == nil {
		return
	}
	if isH3 {
		m.shadowProbesStartedH3.Add(1)
	} else {
		m.shadowProbesStartedH2.Add(1)
	}
}

func (m *EdgeMetrics) recordShadowProbeSuccess(bytesRx uint64) {
	if m == nil {
		return
	}
	m.shadowProbesSucceeded.Add(1)
	m.shadowProbeBytesRx.Add(bytesRx)
}

func (m *EdgeMetrics) recordShadowProbeTimeout(bytesRx uint64) {
	if m == nil {
		return
	}
	m.shadowProbesTimedOut.Add(1)
	m.shadowProbeBytesRx.Add(bytesRx)
}

func (m *EdgeMetrics) recordShadowProbeUnsupported() {
	if m != nil {
		m.shadowProbesUnsupported.Add(1)
	}
}

// EdgeMetricsSnapshot is an aggregate-only telemetry snapshot for baseline measurement.
// Event counts are session-lifetime totals; all DurationSummary windows come atomically
// from the single metricsGenWindow identified by WindowGeneration.
type EdgeMetricsSnapshot struct {
	NetworkGeneration uint64 `json:"network_generation"`
	WindowGeneration  uint64 `json:"window_generation"`

	ControlDialsH3          uint64 `json:"control_dials_h3"`
	ControlDialsH2          uint64 `json:"control_dials_h2"`
	ControlResumesH3        uint64 `json:"control_resumes_h3"`
	ControlResumesH2        uint64 `json:"control_resumes_h2"`
	DataOpensH3             uint64 `json:"data_opens_h3"`
	DataOpensH2             uint64 `json:"data_opens_h2"`
	DataFallbacksToH2       uint64 `json:"data_fallbacks_to_h2"`
	DataErrorsH3            uint64 `json:"data_errors_h3"`
	DataErrorsH2            uint64 `json:"data_errors_h2"`
	SplitOpensH3            uint64 `json:"split_opens_h3"`
	SplitOpensH2            uint64 `json:"split_opens_h2"`
	SplitErrorsH3           uint64 `json:"split_errors_h3"`
	SplitErrorsH2           uint64 `json:"split_errors_h2"`
	SplitPairAborts         uint64 `json:"split_pair_aborts"`
	StaleGenDrops           uint64 `json:"stale_gen_drops"`
	StreamsCleanEOF         uint64 `json:"streams_clean_eof"`
	StreamsClosedPreOpen    uint64 `json:"streams_closed_pre_open"`
	StreamsAbortedWithLease uint64 `json:"streams_aborted_with_lease"`
	StreamsOpenFailed       uint64 `json:"streams_open_failed"`

	ShadowProbesStartedH3   uint64 `json:"shadow_probes_started_h3,omitempty"`
	ShadowProbesStartedH2   uint64 `json:"shadow_probes_started_h2,omitempty"`
	ShadowProbesSucceeded   uint64 `json:"shadow_probes_succeeded,omitempty"`
	ShadowProbesTimedOut    uint64 `json:"shadow_probes_timed_out,omitempty"`
	ShadowProbesUnsupported uint64 `json:"shadow_probes_unsupported,omitempty"`
	ShadowProbeBytesRx      uint64 `json:"shadow_probe_bytes_rx,omitempty"`

	ControlHandshakeUs    DurationSummary `json:"control_handshake_us"`
	DataRespHeadersUs     DurationSummary `json:"data_resp_headers_us"`
	DataFirstPayloadUs    DurationSummary `json:"data_first_payload_us"`
	SplitRespHeadersUs    DurationSummary `json:"split_resp_headers_us"`
	SplitFirstPayloadUs   DurationSummary `json:"split_first_payload_us"`
	AbortToLeaseReleaseUs DurationSummary `json:"abort_to_lease_release_us"`

	ActiveH3LaneStreams [3]int32 `json:"active_h3_lane_streams"`
	ActiveH3LaneBulk    [3]int32 `json:"active_h3_lane_bulk"`
	ActiveH2LaneStreams [4]int32 `json:"active_h2_lane_streams"`
	ActiveH2LaneBulk    [4]int32 `json:"active_h2_lane_bulk"`
}

func (m *EdgeMetrics) Snapshot(
	netGen uint64,
	h3Streams, h3Bulk [3]int32,
	h2Streams, h2Bulk [4]int32,
) EdgeMetricsSnapshot {
	if m == nil {
		return EdgeMetricsSnapshot{NetworkGeneration: netGen}
	}
	w := m.activeWindow()
	return EdgeMetricsSnapshot{
		NetworkGeneration:       netGen,
		WindowGeneration:        w.gen,
		ControlDialsH3:          m.controlDialsH3.Load(),
		ControlDialsH2:          m.controlDialsH2.Load(),
		ControlResumesH3:        m.controlResumesH3.Load(),
		ControlResumesH2:        m.controlResumesH2.Load(),
		DataOpensH3:             m.dataOpensH3.Load(),
		DataOpensH2:             m.dataOpensH2.Load(),
		DataFallbacksToH2:       m.dataFallbacksToH2.Load(),
		DataErrorsH3:            m.dataErrorsH3.Load(),
		DataErrorsH2:            m.dataErrorsH2.Load(),
		SplitOpensH3:            m.splitOpensH3.Load(),
		SplitOpensH2:            m.splitOpensH2.Load(),
		SplitErrorsH3:           m.splitErrorsH3.Load(),
		SplitErrorsH2:           m.splitErrorsH2.Load(),
		SplitPairAborts:         m.splitPairAborts.Load(),
		StaleGenDrops:           m.staleGenDrops.Load(),
		StreamsCleanEOF:         m.streamsCleanEOF.Load(),
		StreamsClosedPreOpen:    m.streamsClosedPreOpen.Load(),
		StreamsAbortedWithLease: m.streamsAbortedWithLease.Load(),
		StreamsOpenFailed:       m.streamsOpenFailed.Load(),
		ShadowProbesStartedH3:   m.shadowProbesStartedH3.Load(),
		ShadowProbesStartedH2:   m.shadowProbesStartedH2.Load(),
		ShadowProbesSucceeded:   m.shadowProbesSucceeded.Load(),
		ShadowProbesTimedOut:    m.shadowProbesTimedOut.Load(),
		ShadowProbesUnsupported: m.shadowProbesUnsupported.Load(),
		ShadowProbeBytesRx:      m.shadowProbeBytesRx.Load(),
		ControlHandshakeUs:      w.controlHandshake.snapshot(),
		DataRespHeadersUs:       w.dataRespHeaders.snapshot(),
		DataFirstPayloadUs:      w.dataFirstPayload.snapshot(),
		SplitRespHeadersUs:      w.splitRespHeaders.snapshot(),
		SplitFirstPayloadUs:     w.splitFirstPayload.snapshot(),
		AbortToLeaseReleaseUs:   w.abortRelease.snapshot(),
		ActiveH3LaneStreams:     h3Streams,
		ActiveH3LaneBulk:        h3Bulk,
		ActiveH2LaneStreams:     h2Streams,
		ActiveH2LaneBulk:        h2Bulk,
	}
}
