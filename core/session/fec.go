package session

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
)

const (
	FECMaxPayloadSize = 32 * 1024 // Cap FEC-protected payload at 32 KB so FrameFECParity stays well under 65535B
	FECMaxRxGroups    = 16        // Bounded receiver group cache (~1 MB max RAM)
	FECHeaderSize     = 10        // groupID(4) + k(1) + idx(1) + flags(1) + origLen(2) + reserved(1)
	FECParityHdrSize  = 8         // groupID(4) + k(1) + flags(1) + maxLen(2)
)

// fecEncoder implements adaptive cross-carrier Block XOR-FEC:
//   - "off":    disabled (0% overhead)
//   - "auto":   0% overhead on clean links; automatically enables K=8 (12.5%) when loss>=1.5% or jitter>=35ms,
//     and K=4 (25%) when loss>=5% or jitter>=80ms
//   - "always": always active at K=8 (or K=4 under heavy loss)
type fecEncoder struct {
	mu       sync.Mutex
	mode     string // "auto" | "off" | "always"
	lastK    atomic.Int32
	groupID  uint32
	k        int
	count    int
	maxLen   int
	xorBuf   []byte
	flagsXor byte
}

func newFECEncoder(mode string) *fecEncoder {
	if mode == "" {
		mode = "auto"
	}
	return &fecEncoder{mode: mode, groupID: 1}
}

func (e *fecEncoder) SetMode(mode string) {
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

func (e *fecEncoder) Mode() string {
	e.mu.Lock()
	m := e.mode
	e.mu.Unlock()
	return m
}

func (e *fecEncoder) CurrentK() int {
	return int(e.lastK.Load())
}

// ActiveK returns the current FEC block size K (0 = FEC disabled / 0% overhead).
func (e *fecEncoder) ActiveK(lossRate float64, jitterMs int64) int {
	e.mu.Lock()
	mode := e.mode
	e.mu.Unlock()
	var k int
	switch mode {
	case "off":
		k = 0
	case "always":
		if lossRate >= 0.05 || jitterMs >= 80 {
			k = 4
		} else {
			k = 8
		}
	default: // "auto": 0% overhead on clean & mild-loss links; engages K=8 at >=3% loss (or any loss with >=80ms severe jitter) and K=4 at >=6% loss (or >=3% loss with >=80ms jitter)
		if lossRate >= 0.06 || (lossRate >= 0.03 && jitterMs >= 80) {
			k = 4
		} else if lossRate >= 0.03 || (lossRate > 0 && jitterMs >= 80) {
			k = 8
		} else {
			k = 0
		}
	}
	e.lastK.Store(int32(k))
	return k
}

// AddDataPacket feeds a plaintext payload into the current XOR-FEC block.
// Returns (groupID, k, idx, parityFramePayloadOrNil).
// When idx == k-1, parityFramePayload is non-nil and should be sent as FrameFECParity on a sibling carrier!
func (e *fecEncoder) AddDataPacket(k int, innerFlags byte, payload []byte) (groupID uint32, idx uint8, parityPayload []byte) {
	if k < 2 || len(payload) == 0 || len(payload) > FECMaxPayloadSize {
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
		e.flagsXor = 0
		if cap(e.xorBuf) < len(payload)+2 {
			e.xorBuf = make([]byte, len(payload)+2)
		} else {
			e.xorBuf = e.xorBuf[:len(payload)+2]
			clear(e.xorBuf)
		}
	}

	// Each member contributes [uint16(origLen)][payload] so recovery restores exact original length!
	need := 2 + len(payload)
	if need > len(e.xorBuf) {
		grown := make([]byte, need)
		copy(grown, e.xorBuf)
		e.xorBuf = grown
	}
	var lenB [2]byte
	binary.BigEndian.PutUint16(lenB[:], uint16(len(payload)))
	e.xorBuf[0] ^= lenB[0]
	e.xorBuf[1] ^= lenB[1]
	for i := 0; i < len(payload); i++ {
		e.xorBuf[2+i] ^= payload[i]
	}
	e.flagsXor ^= innerFlags
	if len(payload) > e.maxLen {
		e.maxLen = len(payload)
	}

	groupID = e.groupID
	idx = uint8(e.count)
	e.count++

	if e.count >= e.k {
		out := make([]byte, FECParityHdrSize+2+e.maxLen)
		binary.BigEndian.PutUint32(out[0:4], groupID)
		out[4] = byte(e.k)
		out[5] = e.flagsXor
		binary.BigEndian.PutUint16(out[6:8], uint16(e.maxLen))
		copy(out[8:], e.xorBuf[:2+e.maxLen])
		e.count = 0
		return groupID, idx, out
	}
	return groupID, idx, nil
}

type fecRxGroup struct {
	groupID     uint32
	k           int
	received    map[uint8][]byte // idx -> [2B origLen || payload]
	flagsByIdx  map[uint8]byte
	hasParity   bool
	parityFlags byte
	parityXor   []byte // [2B lenXor || payloadXor]
	recovered   bool
}

// fecDecoder tracks recent FEC groups and performs 0-RTT XOR erasure recovery when 1 packet is lost.
type fecDecoder struct {
	mu        sync.Mutex
	groups    map[uint32]*fecRxGroup
	order     []uint32
	recovered atomic.Uint64
}

func newFECDecoder() *fecDecoder {
	return &fecDecoder{
		groups: make(map[uint32]*fecRxGroup, FECMaxRxGroups),
	}
}

func (d *fecDecoder) RecoveredCount() uint64 {
	return d.recovered.Load()
}

func (d *fecDecoder) getOrCreateLocked(groupID uint32, k int) *fecRxGroup {
	if g, ok := d.groups[groupID]; ok {
		return g
	}
	for len(d.order) >= FECMaxRxGroups {
		evict := d.order[0]
		d.order = d.order[1:]
		delete(d.groups, evict)
	}
	g := &fecRxGroup{
		groupID:    groupID,
		k:          k,
		received:   make(map[uint8][]byte, k),
		flagsByIdx: make(map[uint8]byte, k),
	}
	d.groups[groupID] = g
	d.order = append(d.order, groupID)
	return g
}

// RecordData stores an incoming FEC-tagged data payload and checks if it completes a 1-erasure recovery.
func (d *fecDecoder) RecordData(groupID uint32, k int, idx uint8, innerFlags byte, payload []byte) (recoveredFlags byte, recoveredPayload []byte, ok bool) {
	if groupID == 0 || k < 2 || int(idx) >= k || len(payload) > FECMaxPayloadSize {
		return 0, nil, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	g := d.getOrCreateLocked(groupID, k)
	if g.recovered {
		return 0, nil, false
	}
	if _, dup := g.received[idx]; !dup {
		entry := make([]byte, 2+len(payload))
		binary.BigEndian.PutUint16(entry[0:2], uint16(len(payload)))
		copy(entry[2:], payload)
		g.received[idx] = entry
		g.flagsByIdx[idx] = innerFlags
	}
	// If all K data packets arrived cleanly, release buffers immediately (0 wasted RAM).
	if len(g.received) >= g.k {
		g.recovered = true
		g.received = nil
		g.flagsByIdx = nil
		g.parityXor = nil
		return 0, nil, false
	}
	return d.tryRecoverLocked(g)
}

// RecordParity stores an incoming FrameFECParity payload and immediately recovers any 1 missing packet in 0-RTT!
func (d *fecDecoder) RecordParity(parityFrame []byte) (recoveredFlags byte, recoveredPayload []byte, ok bool) {
	if len(parityFrame) < FECParityHdrSize+2 {
		return 0, nil, false
	}
	groupID := binary.BigEndian.Uint32(parityFrame[0:4])
	k := int(parityFrame[4])
	flagsXor := parityFrame[5]
	maxLen := int(binary.BigEndian.Uint16(parityFrame[6:8]))
	if groupID == 0 || k < 2 || maxLen > FECMaxPayloadSize || len(parityFrame) < FECParityHdrSize+2+maxLen {
		return 0, nil, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	g := d.getOrCreateLocked(groupID, k)
	if g.recovered {
		return 0, nil, false
	}
	g.hasParity = true
	g.parityFlags = flagsXor
	g.parityXor = make([]byte, 2+maxLen)
	copy(g.parityXor, parityFrame[8:8+2+maxLen])
	return d.tryRecoverLocked(g)
}

func (d *fecDecoder) tryRecoverLocked(g *fecRxGroup) (byte, []byte, bool) {
	if g.recovered || !g.hasParity || len(g.received) != g.k-1 {
		return 0, nil, false
	}
	rec := make([]byte, len(g.parityXor))
	copy(rec, g.parityXor)
	recFlags := g.parityFlags
	for idx, entry := range g.received {
		recFlags ^= g.flagsByIdx[idx]
		for i := 0; i < len(entry) && i < len(rec); i++ {
			rec[i] ^= entry[i]
		}
	}
	if len(rec) < 2 {
		return 0, nil, false
	}
	origLen := int(binary.BigEndian.Uint16(rec[0:2]))
	if origLen == 0 || 2+origLen > len(rec) {
		return 0, nil, false
	}
	g.recovered = true
	g.received = nil
	g.flagsByIdx = nil
	g.parityXor = nil
	d.recovered.Add(1)
	out := make([]byte, origLen)
	copy(out, rec[2:2+origLen])
	return recFlags, out, true
}
