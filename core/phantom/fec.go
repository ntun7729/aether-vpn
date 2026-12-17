package phantom

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	phantomPacerMinRate    = 256 * 1024      // 256 KB/s (2 Mbps) per-lane floor
	phantomPacerFallback   = 4 * 1024 * 1024 // 4 MB/s prior before first rate sample
	phantomPacerMinBurst   = 64 * 1024
	phantomPacerMaxBurst   = 512 * 1024
	phantomPacerMaxSleep   = 20 * time.Millisecond
	phantomPacerPeakWindow = 8 * time.Second
	phantomFECMaxPayload   = 32 * 1024
	phantomFECMaxRxGroups  = 16
)

// lanePacer implements BBR/Copa windowed-max bottleneck bandwidth pacing per PHANTOM lane.
// P0/P1 express cells bypass pacing completely; only bulk P2 cells are paced against windowed-max BtlBw
// so standing queues stay shallow without self-throttling decay spirals.
type lanePacer struct {
	mu       sync.Mutex
	tokens   float64
	lastRef  time.Time
	peakRate float64
	peakAt   time.Time
}

func newLanePacer() *lanePacer {
	now := time.Now()
	return &lanePacer{
		tokens:  phantomPacerMinBurst * 2,
		lastRef: now,
		peakAt:  now,
	}
}

func (p *lanePacer) PaceBulk(bytes int, rateBps int64, queueLen int, bloatMs, targetBloatMs, laneBDP int64) time.Duration {
	if bytes <= 0 {
		return 0
	}
	if targetBloatMs >= 150 {
		return 0
	}
	if targetBloatMs <= 0 {
		targetBloatMs = 75
	}

	now := time.Now()
	p.mu.Lock()
	if rateBps > 0 {
		d := float64(rateBps)
		if d >= p.peakRate || p.peakRate <= 0 {
			p.peakRate = d
			p.peakAt = now
		} else if now.Sub(p.peakAt) > phantomPacerPeakWindow {
			decayed := p.peakRate * 0.88
			if d > decayed {
				decayed = d
			}
			p.peakRate = decayed
			p.peakAt = now
		}
	}
	effectiveBw := p.peakRate
	if float64(rateBps) > effectiveBw {
		effectiveBw = float64(rateBps)
	}

	// Never sleep-throttle healthy uncongested lanes (bloatMs <= targetBloatMs); underlying
	// TCP/QUIC congestion control already paces the wire, and artificial sleeps on queueLen >= 6
	// caused multi-stream/upload self-throttling down to 24-40 Mbps!
	if bloatMs <= targetBloatMs || effectiveBw <= 0 {
		p.lastRef = now
		p.mu.Unlock()
		return 0
	}

	gain := 0.88
	rate := effectiveBw * gain
	if rate < phantomPacerMinRate {
		rate = phantomPacerMinRate
	}
	maxBurst := float64(phantomPacerMaxBurst)
	if laneBDP > 0 {
		b := float64(laneBDP)
		if b < phantomPacerMinBurst {
			b = phantomPacerMinBurst
		} else if b > phantomPacerMaxBurst {
			b = phantomPacerMaxBurst
		}
		maxBurst = b
	}

	elapsed := now.Sub(p.lastRef).Seconds()
	if elapsed > 0 {
		p.tokens += elapsed * rate
		if p.tokens > maxBurst {
			p.tokens = maxBurst
		}
		p.lastRef = now
	}
	p.tokens -= float64(bytes)
	if p.tokens < -maxBurst {
		p.tokens = -maxBurst
	}
	deficit := -p.tokens
	p.mu.Unlock()

	if deficit <= 0 {
		return 0
	}
	wait := time.Duration((deficit / rate) * float64(time.Second))
	if wait > phantomPacerMaxSleep {
		return phantomPacerMaxSleep
	}
	return wait
}

// phantomFECEncoder implements cross-lane Block XOR-FEC over PHANTOM cells (CellFEC = 0x0C).
type phantomFECEncoder struct {
	mu      sync.Mutex
	mode    string // "auto" | "off" | "always"
	lastK   atomic.Int32
	groupID uint32
	k       int
	count   int
	maxLen  int
	xorBuf  []byte
}

func newPhantomFECEncoder(mode string) *phantomFECEncoder {
	if mode == "" {
		mode = "auto"
	}
	return &phantomFECEncoder{mode: mode, groupID: 1}
}

func (e *phantomFECEncoder) SetMode(mode string) {
	e.mu.Lock()
	switch mode {
	case "off", "always", "auto":
		e.mode = mode
	default:
		e.mode = "auto"
	}
	if e.mode == "off" {
		e.lastK.Store(0)
	}
	e.mu.Unlock()
}

func (e *phantomFECEncoder) CurrentK() int {
	return int(e.lastK.Load())
}

func (e *phantomFECEncoder) ActiveK(degradedLanes int, maxJitterMs int64) int {
	return e.ActiveKAdaptive(degradedLanes, maxJitterMs, 0, 2)
}

// ActiveKAdaptive returns the adaptive XOR-FEC block size K (0 = disabled / 0% overhead on clean links).
// Under real multi-lane packet loss or sustained reorder stalls (degradedLanes >= 1, reorderStalls >= 12,
// or maxJitterMs >= 120ms), engages lightweight K=8 (or K=4 under severe degradation) parity on a sibling lane.
func (e *phantomFECEncoder) ActiveKAdaptive(degradedLanes int, maxJitterMs int64, reorderStalls int, laneCount int) int {
	e.mu.Lock()
	mode := e.mode
	e.mu.Unlock()
	if laneCount < 2 && mode != "always" {
		e.lastK.Store(0)
		return 0
	}
	var k int
	switch mode {
	case "off":
		k = 0
	case "always":
		if maxJitterMs >= 60 || degradedLanes >= 2 {
			k = 4
		} else {
			k = 8
		}
	default: // "auto": 0% overhead on clean & mild-loss links (aligned with core/session FEC; never triggers on router queue sawtooth jitter alone!)
		if degradedLanes >= 2 || (degradedLanes >= 1 && maxJitterMs >= 80) {
			k = 4
		} else if degradedLanes >= 1 || reorderStalls >= 12 || maxJitterMs >= 120 {
			k = 8
		} else {
			k = 0
		}
	}
	e.lastK.Store(int32(k))
	return k
}

// AddCell feeds an encoded [Type(1)|Flags(1)|StreamID(4)|Payload] data cell into the XOR block.
// Returns (groupID, idx, parityPayloadOrNil) where parityPayload is ready for CellFEC(0x0C).
func (e *phantomFECEncoder) AddCell(k int, cellBytes []byte) (groupID uint32, idx uint8, parity []byte) {
	if k < 2 || len(cellBytes) == 0 || len(cellBytes) > phantomFECMaxPayload {
		return 0, 0, nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.count == 0 || e.k != k {
		e.groupID++
		if e.groupID == 0 {
			e.groupID = 1
		}
		e.k = k
		e.count = 0
		e.maxLen = 0
		need := 2 + len(cellBytes)
		if cap(e.xorBuf) < need {
			e.xorBuf = make([]byte, need)
		} else {
			e.xorBuf = e.xorBuf[:need]
			clear(e.xorBuf)
		}
	}
	need := 2 + len(cellBytes)
	if need > len(e.xorBuf) {
		grown := make([]byte, need)
		copy(grown, e.xorBuf)
		e.xorBuf = grown
	}
	var lenB [2]byte
	binary.BigEndian.PutUint16(lenB[:], uint16(len(cellBytes)))
	e.xorBuf[0] ^= lenB[0]
	e.xorBuf[1] ^= lenB[1]
	for i := 0; i < len(cellBytes); i++ {
		e.xorBuf[2+i] ^= cellBytes[i]
	}
	if len(cellBytes) > e.maxLen {
		e.maxLen = len(cellBytes)
	}

	groupID = e.groupID
	idx = uint8(e.count)
	e.count++
	if e.count >= e.k {
		// Parity wire: [groupID(4)|k(1)|reserved(1)|maxLen(2)|xorBuf(2+maxLen)]
		out := make([]byte, 8+2+e.maxLen)
		binary.BigEndian.PutUint32(out[0:4], groupID)
		out[4] = byte(e.k)
		out[5] = 0
		binary.BigEndian.PutUint16(out[6:8], uint16(e.maxLen))
		copy(out[8:], e.xorBuf[:2+e.maxLen])
		e.count = 0
		return groupID, idx, out
	}
	return groupID, idx, nil
}

type phantomFECRxGroup struct {
	groupID   uint32
	k         int
	received  map[uint8][]byte
	hasParity bool
	parityXor []byte
	recovered bool
}

type phantomFECDecoder struct {
	mu        sync.Mutex
	groups    map[uint32]*phantomFECRxGroup
	order     []uint32
	recovered atomic.Uint64
}

func newPhantomFECDecoder() *phantomFECDecoder {
	return &phantomFECDecoder{
		groups: make(map[uint32]*phantomFECRxGroup, phantomFECMaxRxGroups),
	}
}

func (d *phantomFECDecoder) RecoveredCount() uint64 {
	return d.recovered.Load()
}

func (d *phantomFECDecoder) getOrCreateLocked(gid uint32, k int) *phantomFECRxGroup {
	if g, ok := d.groups[gid]; ok {
		return g
	}
	for len(d.order) >= phantomFECMaxRxGroups {
		evict := d.order[0]
		d.order = d.order[1:]
		delete(d.groups, evict)
	}
	g := &phantomFECRxGroup{
		groupID:  gid,
		k:        k,
		received: make(map[uint8][]byte, k),
	}
	d.groups[gid] = g
	d.order = append(d.order, gid)
	return g
}

func (d *phantomFECDecoder) RecordData(gid uint32, k int, idx uint8, cellBytes []byte) ([]byte, bool) {
	if gid == 0 || k < 2 || int(idx) >= k || len(cellBytes) > phantomFECMaxPayload {
		return nil, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	g := d.getOrCreateLocked(gid, k)
	if g.recovered {
		return nil, false
	}
	if _, dup := g.received[idx]; !dup {
		entry := make([]byte, 2+len(cellBytes))
		binary.BigEndian.PutUint16(entry[0:2], uint16(len(cellBytes)))
		copy(entry[2:], cellBytes)
		g.received[idx] = entry
	}
	return d.tryRecoverLocked(g)
}

func (d *phantomFECDecoder) RecordParity(parity []byte) ([]byte, bool) {
	if len(parity) < 10 {
		return nil, false
	}
	gid := binary.BigEndian.Uint32(parity[0:4])
	k := int(parity[4])
	maxLen := int(binary.BigEndian.Uint16(parity[6:8]))
	if gid == 0 || k < 2 || maxLen > phantomFECMaxPayload || len(parity) < 10+maxLen {
		return nil, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	g := d.getOrCreateLocked(gid, k)
	if g.recovered {
		return nil, false
	}
	g.hasParity = true
	g.parityXor = make([]byte, 2+maxLen)
	copy(g.parityXor, parity[8:10+maxLen])
	return d.tryRecoverLocked(g)
}

func (d *phantomFECDecoder) tryRecoverLocked(g *phantomFECRxGroup) ([]byte, bool) {
	if g.recovered || !g.hasParity || len(g.received) != g.k-1 {
		return nil, false
	}
	rec := make([]byte, len(g.parityXor))
	copy(rec, g.parityXor)
	for _, entry := range g.received {
		for i := 0; i < len(entry) && i < len(rec); i++ {
			rec[i] ^= entry[i]
		}
	}
	if len(rec) < 2 {
		return nil, false
	}
	origLen := int(binary.BigEndian.Uint16(rec[0:2]))
	if origLen == 0 || 2+origLen > len(rec) {
		return nil, false
	}
	g.recovered = true
	d.recovered.Add(1)
	out := make([]byte, origLen)
	copy(out, rec[2:2+origLen])
	return out, true
}
