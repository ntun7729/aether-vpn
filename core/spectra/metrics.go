package spectra

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const durationRingSize = 128

// DurationSummary aggregates monotonic microsecond durations without storing destinations or payloads.
type DurationSummary struct {
	Count  uint64 `json:"count"`
	LastUs int64  `json:"last_us"`
	P50Us  int64  `json:"p50_us"`
	P95Us  int64  `json:"p95_us"`
	MaxUs  int64  `json:"max_us"`
}

type durationRing struct {
	mu      sync.Mutex
	samples [durationRingSize]int64
	pos     int
	filled  int
	count   uint64
	lastUs  int64
	maxUs   int64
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
	if us > r.maxUs {
		r.maxUs = us
	}
	r.mu.Unlock()
}

func (r *durationRing) snapshot() DurationSummary {
	r.mu.Lock()
	n := r.filled
	cnt := r.count
	last := r.lastUs
	mx := r.maxUs
	var cp [durationRingSize]int64
	if n > 0 {
		copy(cp[:n], r.samples[:n])
	}
	r.mu.Unlock()

	if n == 0 {
		return DurationSummary{}
	}
	s := cp[:n]
	slices.Sort(s)
	p50 := s[(n-1)*50/100]
	p95 := s[(n-1)*95/100]
	return DurationSummary{
		Count:  cnt,
		LastUs: last,
		P50Us:  p50,
		P95Us:  p95,
		MaxUs:  mx,
	}
}

// EdgeMetrics holds passive timing and transport-decision counters for Spectra Edge sessions.
// It never alters scheduling behavior and never records URLs, destinations, or credentials.
type EdgeMetrics struct {
	controlDialsH3    atomic.Uint64
	controlDialsH2    atomic.Uint64
	controlResumesH3  atomic.Uint64
	controlResumesH2  atomic.Uint64
	dataOpensH3       atomic.Uint64
	dataOpensH2       atomic.Uint64
	dataFallbacksToH2 atomic.Uint64
	dataErrorsH3      atomic.Uint64
	dataErrorsH2      atomic.Uint64
	splitPairAborts   atomic.Uint64
	staleGenDrops     atomic.Uint64
	streamAborts      atomic.Uint64

	controlHandshake durationRing
	dataFirstResp    durationRing
	abortRelease     durationRing
}

func (m *EdgeMetrics) recordControlHandshake(tryH3 bool, isResume bool, d time.Duration) {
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
	m.controlHandshake.record(d)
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

func (m *EdgeMetrics) recordDataFirstResp(d time.Duration) {
	if m != nil {
		m.dataFirstResp.record(d)
	}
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

func (m *EdgeMetrics) recordAbortRelease(d time.Duration) {
	if m == nil {
		return
	}
	m.streamAborts.Add(1)
	m.abortRelease.record(d)
}

// EdgeMetricsSnapshot is an aggregate-only telemetry snapshot for baseline measurement.
type EdgeMetricsSnapshot struct {
	NetworkGeneration uint64 `json:"network_generation"`

	ControlDialsH3    uint64 `json:"control_dials_h3"`
	ControlDialsH2    uint64 `json:"control_dials_h2"`
	ControlResumesH3  uint64 `json:"control_resumes_h3"`
	ControlResumesH2  uint64 `json:"control_resumes_h2"`
	DataOpensH3       uint64 `json:"data_opens_h3"`
	DataOpensH2       uint64 `json:"data_opens_h2"`
	DataFallbacksToH2 uint64 `json:"data_fallbacks_to_h2"`
	DataErrorsH3      uint64 `json:"data_errors_h3"`
	DataErrorsH2      uint64 `json:"data_errors_h2"`
	SplitPairAborts   uint64 `json:"split_pair_aborts"`
	StaleGenDrops     uint64 `json:"stale_gen_drops"`
	StreamAborts      uint64 `json:"stream_aborts"`

	ControlHandshakeUs    DurationSummary `json:"control_handshake_us"`
	DataFirstRespUs       DurationSummary `json:"data_first_resp_us"`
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
	return EdgeMetricsSnapshot{
		NetworkGeneration:     netGen,
		ControlDialsH3:        m.controlDialsH3.Load(),
		ControlDialsH2:        m.controlDialsH2.Load(),
		ControlResumesH3:      m.controlResumesH3.Load(),
		ControlResumesH2:      m.controlResumesH2.Load(),
		DataOpensH3:           m.dataOpensH3.Load(),
		DataOpensH2:           m.dataOpensH2.Load(),
		DataFallbacksToH2:     m.dataFallbacksToH2.Load(),
		DataErrorsH3:          m.dataErrorsH3.Load(),
		DataErrorsH2:          m.dataErrorsH2.Load(),
		SplitPairAborts:       m.splitPairAborts.Load(),
		StaleGenDrops:         m.staleGenDrops.Load(),
		StreamAborts:          m.streamAborts.Load(),
		ControlHandshakeUs:    m.controlHandshake.snapshot(),
		DataFirstRespUs:       m.dataFirstResp.snapshot(),
		AbortToLeaseReleaseUs: m.abortRelease.snapshot(),
		ActiveH3LaneStreams:   h3Streams,
		ActiveH3LaneBulk:      h3Bulk,
		ActiveH2LaneStreams:   h2Streams,
		ActiveH2LaneBulk:      h2Bulk,
	}
}
