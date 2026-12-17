package phantom

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/hkdf"

	"github.com/aether-vpn/aether/core/carrier"
)

const (
	defaultStreamWindow = 16 * 1024 * 1024
	defaultChunkSize    = 60 * 1024
	interactiveMaxBytes = 2048
	maxRecentConns      = 64
)

// LaneStats exposes per-lane live telemetry (feeds Android, Desktop, CLI, and Dashboard).
type LaneStats struct {
	ID       uint64 `json:"id"`
	Kind     string `json:"transport"`
	RTTMs    int64  `json:"rtt_ms"`
	JitterMs int64  `json:"jitter_ms"`
	QueueLen int    `json:"queue_len"`
	Degraded bool   `json:"degraded"`
	TxBytes  uint64 `json:"tx_bytes"`
	RxBytes  uint64 `json:"rx_bytes"`
}

// ConnRecord records recent proxied connections for Diagnostics Live Inspector.
type ConnRecord struct {
	ID        uint32 `json:"id"`
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
	Transport string `json:"transport"`
	Status    string `json:"status"`
	StartedAt int64  `json:"started_at"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxBytes   uint64 `json:"rx_bytes"`
}

// EngineStats is the live telemetry snapshot returned by a PHANTOM Session/Client.
type EngineStats struct {
	Endpoint       string      `json:"endpoint"`
	Transport      string      `json:"active_transport"`
	Cipher         string      `json:"cipher"`
	PQActive       bool        `json:"pq_active"`
	PQLevel        string      `json:"pq_level"`
	ZeroRTTUsed    bool        `json:"zero_rtt_used"`
	RatchetEpoch   uint32      `json:"ratchet_epoch"`
	HandshakeMs    int64       `json:"handshake_ms"`
	ActiveLanes    int         `json:"carriers"`
	ActiveStreams  int         `json:"streams"`
	RTTMs          int64       `json:"rtt_ms"`
	TxBytes        uint64      `json:"tx_bytes"`
	RxBytes        uint64      `json:"rx_bytes"`
	Failovers      uint64      `json:"failovers"`
	FECRecovered   uint64      `json:"fec_recovered"`
	FECActiveK     int         `json:"fec_active_k"`
	WindowProfile  string      `json:"window_profile,omitempty"`
	WindowBDPBytes int64       `json:"window_bdp_bytes,omitempty"`
	Lanes          []LaneStats `json:"carrier_list"`
}

// ---------------------------------------------------------------------------
// PRIORITY-QUEUED PER-LANE ENGINE
// ---------------------------------------------------------------------------

type outboundCell struct {
	cell          Cell
	padLen        int
	rekey         []byte  // Optional: rotate lane sendCipher right after sealing this cell!
	pooledPayload *[]byte // Optional: cellBufPool buffer backing cell.Payload, returned after sealing
}

type laneConn struct {
	id             uint64
	laneID         uint32
	raw            RawLane
	sendCipher     *CellCipher
	recvCipher     *CellCipher
	isClient       bool
	ratchetRoot    [32]byte
	pendingDH      *ecdh.PrivateKey
	pendingPQ768   *mlkem.DecapsulationKey768
	pendingPQ1024  *mlkem.DecapsulationKey1024
	pendingRecvKey [32]byte
	pendingRecvEp  uint32
	ratchetMu      sync.Mutex

	p0Ch chan outboundCell // Realtime: Open, Ack, Flow, Reset, UDP, Ping, Rekey, Ticket, Sync
	p1Ch chan outboundCell // Interactive: Data <= 2KB
	p2Ch chan outboundCell // Bulk: Data > 2KB & FIN

	pacer         *lanePacer
	rttNs         atomic.Int64
	baseRTTNs     atomic.Int64
	jitterNs      atomic.Int64
	rateBps       atomic.Int64
	winBytes      atomic.Uint64
	winStartNs    atomic.Int64
	activeStreams atomic.Int32
	txBytes       atomic.Uint64
	rxBytes       atomic.Uint64
	sessTx        *atomic.Uint64
	degraded      atomic.Bool
	outlierStreak atomic.Int32
	closed        atomic.Bool
	closeOnce     sync.Once
	closeCh       chan struct{}
	writerDone    chan struct{}
	onClose       func(*laneConn)
}

func deriveLaneCiphers(keys SessionKeys, laneID uint32, isClient bool) (sendC, recvC *CellCipher, laneRoot [32]byte, err error) {
	var idBuf [4]byte
	binary.BigEndian.PutUint32(idBuf[:], laneID)

	derive := func(base [32]byte, dir string) ([32]byte, error) {
		var out [32]byte
		r := hkdf.New(sha256.New, base[:], idBuf[:], []byte("phantom-v2-lane:"+dir))
		_, e := io.ReadFull(r, out[:])
		return out, e
	}
	c2sSec, err := derive(keys.C2SSecret, "c2s")
	if err != nil {
		return nil, nil, laneRoot, err
	}
	s2cSec, err := derive(keys.S2CSecret, "s2c")
	if err != nil {
		return nil, nil, laneRoot, err
	}
	laneRoot, err = derive(keys.RatchetRoot, "root")
	if err != nil {
		return nil, nil, laneRoot, err
	}
	c2sC, err := NewCellCipher(keys.CipherID, c2sSec[:], "c2s")
	if err != nil {
		return nil, nil, laneRoot, err
	}
	s2cC, err := NewCellCipher(keys.CipherID, s2cSec[:], "s2c")
	if err != nil {
		return nil, nil, laneRoot, err
	}
	if isClient {
		return c2sC, s2cC, laneRoot, nil
	}
	return s2cC, c2sC, laneRoot, nil
}

var nextLaneGlobalID atomic.Uint64

func newLaneConn(laneID uint32, raw RawLane, sendC, recvC *CellCipher, laneRoot [32]byte, isClient bool, sessTx *atomic.Uint64, onClose func(*laneConn)) *laneConn {
	lc := &laneConn{
		id:          nextLaneGlobalID.Add(1),
		laneID:      laneID,
		raw:         raw,
		sendCipher:  sendC,
		recvCipher:  recvC,
		isClient:    isClient,
		ratchetRoot: laneRoot,
		p0Ch:        make(chan outboundCell, 256),
		p1Ch:        make(chan outboundCell, 128),
		p2Ch:        make(chan outboundCell, 8),
		pacer:       newLanePacer(),
		sessTx:      sessTx,
		closeCh:     make(chan struct{}),
		writerDone:  make(chan struct{}),
		onClose:     onClose,
	}
	lc.winStartNs.Store(time.Now().UnixNano())
	go lc.writerLoop()
	return lc
}

func (lc *laneConn) queueLen() int {
	return len(lc.p1Ch) + len(lc.p2Ch)
}

func (lc *laneConn) enqueue(prio int, oc outboundCell) error {
	if lc.closed.Load() {
		if oc.pooledPayload != nil {
			returnBuf(oc.pooledPayload)
		}
		return net.ErrClosed
	}
	switch prio {
	case 0:
		select {
		case lc.p0Ch <- oc:
			return nil
		case <-lc.closeCh:
			if oc.pooledPayload != nil {
				returnBuf(oc.pooledPayload)
			}
			return net.ErrClosed
		}
	case 1:
		select {
		case lc.p1Ch <- oc:
			return nil
		case <-lc.closeCh:
			if oc.pooledPayload != nil {
				returnBuf(oc.pooledPayload)
			}
			return net.ErrClosed
		}
	default:
		select {
		case lc.p2Ch <- oc:
			return nil
		case <-lc.closeCh:
			if oc.pooledPayload != nil {
				returnBuf(oc.pooledPayload)
			}
			return net.ErrClosed
		}
	}
}

func (lc *laneConn) drainPooled() {
	for {
		select {
		case oc := <-lc.p0Ch:
			if oc.pooledPayload != nil {
				returnBuf(oc.pooledPayload)
			}
		case oc := <-lc.p1Ch:
			if oc.pooledPayload != nil {
				returnBuf(oc.pooledPayload)
			}
		case oc := <-lc.p2Ch:
			if oc.pooledPayload != nil {
				returnBuf(oc.pooledPayload)
			}
		default:
			return
		}
	}
}

func (lc *laneConn) writerLoop() {
	defer func() {
		lc.drainPooled()
		close(lc.writerDone)
	}()
	sendOne := func(oc outboundCell) bool {
		t0 := time.Now()
		frame, frameBuf, err := lc.sendCipher.SealCellPooled(oc.cell, oc.padLen)
		if oc.pooledPayload != nil {
			returnBuf(oc.pooledPayload)
		}
		if err != nil {
			lc.close()
			return false
		}
		err = lc.raw.WriteFrame(frame)
		frameLen := len(frame)
		returnBuf(frameBuf)
		if err != nil {
			lc.close()
			return false
		}
		lc.txBytes.Add(uint64(frameLen))
		if lc.sessTx != nil {
			lc.sessTx.Add(uint64(frameLen))
		}
		wb := lc.winBytes.Add(uint64(frameLen))
		nowNs := time.Now().UnixNano()
		prevStart := lc.winStartNs.Load()
		if elapsed := nowNs - prevStart; elapsed >= int64(300*time.Millisecond) && lc.winStartNs.CompareAndSwap(prevStart, nowNs) {
			lc.winBytes.Store(0)
			if elapsed <= int64(1500*time.Millisecond) && wb >= 16*1024 {
				instBps := int64(float64(wb) * 1e9 / float64(elapsed))
				if prev := lc.rateBps.Load(); prev <= 0 {
					lc.rateBps.Store(instBps)
				} else {
					lc.rateBps.Store((prev*2 + instBps) / 3)
				}
			}
		}
		lc.degraded.Store(time.Since(t0) > 600*time.Millisecond)
		if len(oc.rekey) > 0 {
			dir := "s2c"
			if lc.isClient {
				dir = "c2s"
			}
			_ = lc.sendCipher.Rekey(oc.rekey, dir)
		}
		return true
	}

	for {
		// Strict 3-tier priority drain: P0 -> P1 -> P2
		select {
		case <-lc.closeCh:
			return
		case oc := <-lc.p0Ch:
			if !sendOne(oc) {
				return
			}
			continue
		default:
		}

		select {
		case <-lc.closeCh:
			return
		case oc := <-lc.p0Ch:
			if !sendOne(oc) {
				return
			}
			continue
		case oc := <-lc.p1Ch:
			if !sendOne(oc) {
				return
			}
			continue
		default:
		}

		select {
		case <-lc.closeCh:
			return
		case oc := <-lc.p0Ch:
			if !sendOne(oc) {
				return
			}
		case oc := <-lc.p1Ch:
			if !sendOne(oc) {
				return
			}
		case oc := <-lc.p2Ch:
			if !sendOne(oc) {
				return
			}
		}
	}
}

func (lc *laneConn) close() {
	lc.closeOnce.Do(func() {
		lc.closed.Store(true)
		close(lc.closeCh)
		if dw, ok := lc.raw.(interface{ DetachWriter() }); ok {
			dw.DetachWriter()
		} else {
			_ = lc.raw.Close()
		}
		if lc.onClose != nil {
			go func() {
				<-lc.writerDone
				lc.onClose(lc)
			}()
		}
	})
}

// ---------------------------------------------------------------------------
// MULTIPLEXED STREAM (implements net.Conn + CloseWrite() error)
// ---------------------------------------------------------------------------

type Stream struct {
	id       uint32
	sess     *Session
	pinned   atomic.Pointer[laneConn]
	txCells  atomic.Uint32
	bulkMode atomic.Bool
	host     string
	port     uint16
	txBytes  atomic.Uint64
	rxBytes  atomic.Uint64

	readMu       sync.Mutex
	readCond     *sync.Cond
	readBuf      bytes.Buffer
	nextRecvSeq  uint32
	finSeq       uint32
	reorderBuf         map[uint32][]byte
	reorderBytes       int
	reorderGapSinceNs  int64
	reorderLastStallNs int64
	reorderTimer       *time.Timer
	reorderWaitSeq uint32
	remoteEOF      bool
	resetErr     error
	consumed         int
	recvWindow       int
	rxRateWinStartNs int64
	rxRateWinBytes   int64
	readDead         time.Time
	readTimer    *time.Timer

	writeMu           sync.Mutex
	writeCond         *sync.Cond
	sendWindow        int
	nextSendSeq       uint32
	seqDecided        bool
	seqEnabled        atomic.Bool
	stripedActive     atomic.Bool
	activeLane        atomic.Pointer[laneConn]
	burstCells        int
	localFinAttempted bool
	localFinSent      bool
	writeClosed       bool
	writeDead         time.Time
	writeTimer        *time.Timer

	// True 0-RTT CellOpen.InitialData piggybacking (first Write within 3ms coalesces with CellOpen!)
	openMu          sync.Mutex
	openSent        atomic.Bool
	openAcked       atomic.Bool
	pendingOpenAddr []byte
	openTimer       *time.Timer

	closed    atomic.Bool
	closeOnce sync.Once
}

func newStream(id uint32, sess *Session, lane *laneConn, recvWin, sendWin int, host string, port uint16) *Stream {
	st := &Stream{
		id:          id,
		sess:        sess,
		host:        host,
		port:        port,
		recvWindow:  recvWin,
		sendWindow:  sendWin,
		nextRecvSeq: 1,
	}
	if lane != nil {
		st.pinned.Store(lane)
		st.activeLane.Store(lane)
		lane.activeStreams.Add(1)
	}
	st.readCond = sync.NewCond(&st.readMu)
	st.writeCond = sync.NewCond(&st.writeMu)
	return st
}

const maxPhantomStreamBuf = 16 * 1024 * 1024 // 16 MiB OOM cap per stream

func (s *Stream) deliverData(data []byte, fin bool) {
	s.readMu.Lock()
	if len(data) > 0 {
		if s.readBuf.Len()+len(data) > maxPhantomStreamBuf {
			s.resetErr = errors.New("phantom: stream receive buffer overflow")
			s.remoteEOF = true
			s.readCond.Broadcast()
			s.readMu.Unlock()
			return
		}
		s.readBuf.Write(data)
		s.rxBytes.Add(uint64(len(data)))
	}
	if fin {
		s.remoteEOF = true
	}
	s.readCond.Broadcast()
	s.readMu.Unlock()
}

// deliverSeqData reorders multi-lane FlagSeq data cells cleanly into strict FIFO order.
func (s *Stream) deliverSeqData(seq uint32, data []byte, fin bool) {
	if seq == 0 {
		s.deliverData(data, fin)
		return
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.resetErr != nil || s.remoteEOF {
		return
	}
	if seq < s.nextRecvSeq {
		return
	}
	if seq == s.nextRecvSeq {
		if len(data) > 0 {
			if s.readBuf.Len()+len(data) > maxPhantomStreamBuf {
				s.resetErr = errors.New("phantom: stream receive buffer overflow")
				s.remoteEOF = true
				s.readCond.Broadcast()
				return
			}
			s.readBuf.Write(data)
			s.rxBytes.Add(uint64(len(data)))
		}
		s.nextRecvSeq++
		if fin {
			s.finSeq = seq
		}
		for len(s.reorderBuf) > 0 {
			next, ok := s.reorderBuf[s.nextRecvSeq]
			if !ok {
				break
			}
			delete(s.reorderBuf, s.nextRecvSeq)
			s.reorderBytes -= len(next)
			if len(next) > 0 {
				if s.readBuf.Len()+len(next) > maxPhantomStreamBuf {
					s.resetErr = errors.New("phantom: stream receive buffer overflow")
					s.remoteEOF = true
					s.readCond.Broadcast()
					return
				}
				s.readBuf.Write(next)
				s.rxBytes.Add(uint64(len(next)))
			}
			s.nextRecvSeq++
		}
		if len(s.reorderBuf) == 0 {
			s.reorderGapSinceNs = 0
		} else {
			// nextRecvSeq advanced; reset gap start for the new missing sequence
			s.reorderGapSinceNs = time.Now().UnixNano()
		}
		if len(s.reorderBuf) == 0 && (s.finSeq == 0 || s.nextRecvSeq > s.finSeq) {
			s.stopReorderTimerLocked()
		}
		if s.finSeq > 0 && s.nextRecvSeq > s.finSeq {
			s.remoteEOF = true
		}
		s.readCond.Broadcast()
		return
	}
	if s.readBuf.Len()+s.reorderBytes+len(data) > maxPhantomStreamBuf {
		s.resetErr = errors.New("phantom: stream reorder buffer overflow")
		s.remoteEOF = true
		s.stopReorderTimerLocked()
		s.readCond.Broadcast()
		return
	}
	if s.reorderBuf == nil {
		s.reorderBuf = make(map[uint32][]byte, 8)
	}
	if _, dup := s.reorderBuf[seq]; !dup {
		cp := make([]byte, len(data))
		copy(cp, data)
		s.reorderBuf[seq] = cp
		s.reorderBytes += len(cp)
		nowNs := time.Now().UnixNano()
		if s.reorderGapSinceNs == 0 {
			s.reorderGapSinceNs = nowNs
		}
		if len(s.reorderBuf) >= 8 && s.sess != nil {
			stallThreshNs := int64(150 * time.Millisecond)
			if rttMs := s.sess.bestRTTMs(); rttMs > 0 {
				if twice := rttMs * 2 * int64(time.Millisecond); twice > stallThreshNs {
					stallThreshNs = twice
				}
			}
			if nowNs-s.reorderGapSinceNs >= stallThreshNs && nowNs-s.reorderLastStallNs >= int64(150*time.Millisecond) {
				s.reorderLastStallNs = nowNs
				s.sess.recordReorderStall()
			}
		}
	}
	if fin {
		s.finSeq = seq
	}
	s.armReorderTimerLocked()
}

const phantomReorderStallTimeout = 4 * time.Second

func (s *Stream) armReorderTimerLocked() {
	if s.reorderTimer != nil {
		return
	}
	waitSeq := s.nextRecvSeq
	s.reorderWaitSeq = waitSeq
	s.reorderTimer = time.AfterFunc(phantomReorderStallTimeout, func() {
		s.checkReorderStall(waitSeq)
	})
}

func (s *Stream) stopReorderTimerLocked() {
	if s.reorderTimer != nil {
		s.reorderTimer.Stop()
		s.reorderTimer = nil
	}
}

func (s *Stream) checkReorderStall(expectedSeq uint32) {
	s.readMu.Lock()
	s.reorderTimer = nil
	if s.remoteEOF || s.resetErr != nil {
		s.readMu.Unlock()
		return
	}
	hasGap := len(s.reorderBuf) > 0 || (s.finSeq > 0 && s.nextRecvSeq <= s.finSeq)
	if hasGap && s.nextRecvSeq == expectedSeq {
		s.resetErr = errors.New("phantom: stream reorder stall")
		s.remoteEOF = true
		s.readBuf.Reset()
		s.reorderBuf = nil
		s.reorderBytes = 0
		s.readCond.Broadcast()
		s.readMu.Unlock()
		s.writeMu.Lock()
		s.writeClosed = true
		s.writeCond.Broadcast()
		s.writeMu.Unlock()
		_ = s.sess.sendOnStreamLane(s, 0, Cell{Type: CellReset, StreamID: s.id}, 0)
		return
	}
	if hasGap {
		s.armReorderTimerLocked()
	}
	s.readMu.Unlock()
}

func (s *Stream) addSendCredit(delta int) {
	if delta <= 0 {
		return
	}
	s.writeMu.Lock()
	s.sendWindow += delta
	s.writeCond.Broadcast()
	s.writeMu.Unlock()
}

func (s *Stream) abort(err error) {
	if err == nil {
		err = net.ErrClosed
	}
	s.readMu.Lock()
	if s.resetErr == nil {
		s.resetErr = err
	}
	s.remoteEOF = true
	s.stopReorderTimerLocked()
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	s.readBuf.Reset()
	s.reorderBuf = nil
	s.reorderBytes = 0
	s.readCond.Broadcast()
	s.readMu.Unlock()

	s.writeMu.Lock()
	s.writeClosed = true
	if s.writeTimer != nil {
		s.writeTimer.Stop()
		s.writeTimer = nil
	}
	s.writeCond.Broadcast()
	s.writeMu.Unlock()
}

func (s *Stream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	for s.readBuf.Len() == 0 {
		if s.resetErr != nil {
			err := s.resetErr
			s.readMu.Unlock()
			return 0, err
		}
		if s.remoteEOF {
			s.readMu.Unlock()
			return 0, io.EOF
		}
		if !s.readDead.IsZero() && !time.Now().Before(s.readDead) {
			s.readMu.Unlock()
			return 0, osTimeoutErr{}
		}
		s.readCond.Wait()
	}

	n, _ := s.readBuf.Read(p)
	s.consumed += n
	growthDelta := 0
	wp, _ := s.sess.windowProfile.Load().(string)
	wpNorm := strings.ToLower(strings.TrimSpace(wp))
	if wpNorm == "auto" || wpNorm == "adaptive" {
		nowNs := time.Now().UnixNano()
		if s.rxRateWinStartNs == 0 {
			s.rxRateWinStartNs = nowNs
		}
		s.rxRateWinBytes += int64(n)
		if elapsed := nowNs - s.rxRateWinStartNs; elapsed >= int64(200*time.Millisecond) {
			if elapsed <= int64(2*time.Second) && s.rxRateWinBytes >= 64*1024 {
				rxBps := (s.rxRateWinBytes * int64(time.Second)) / elapsed
				rttMs := s.sess.bestRTTMs()
				if rttMs < 40 {
					rttMs = 40
				}
				targetWin64 := (rxBps * rttMs / 1000) * 105 / 100
				if targetWin64 > 4<<20 {
					targetWin64 = 4 << 20
				}
				targetWin := int(targetWin64)
				if targetWin > s.recvWindow+64*1024 {
					step := targetWin - s.recvWindow
					if step > 512*1024 {
						step = 512 * 1024
					}
					s.recvWindow += step
					growthDelta = step
				}
			}
			s.rxRateWinBytes = 0
			s.rxRateWinStartNs = nowNs
		}
	}
	sendCredit := 0
	thresh := s.recvWindow / 12
	if thresh < 32*1024 {
		thresh = 32 * 1024
	} else if thresh > 96*1024 {
		thresh = 96 * 1024
	}
	if (s.consumed >= thresh || growthDelta > 0) && !s.remoteEOF && s.resetErr == nil {
		sendCredit = s.consumed + growthDelta
		s.consumed = 0
	}
	s.readMu.Unlock()

	if sendCredit > 0 {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(sendCredit))
		_ = s.sess.sendOnStreamLane(s, 0, Cell{Type: CellFlow, StreamID: s.id, Payload: buf[:]}, 0)
	}
	return n, nil
}

// flushOpen emits CellOpen (optionally piggybacking 0-RTT initialData in the same encrypted cell).
// Holding openMu across sendOnStreamLane guarantees CellOpen is strictly enqueued into p0Ch before
// any concurrent Write or CloseWrite can enqueue CellData on p1Ch/p2Ch.
// Returns (true, err) if this call sent CellOpen, or (false, nil) if CellOpen was already transmitted.
func (s *Stream) flushOpen(initialData []byte) (bool, error) {
	if s.openSent.Load() {
		return false, nil
	}
	s.openMu.Lock()
	defer s.openMu.Unlock()
	if s.openSent.Load() {
		return false, nil
	}
	if s.openTimer != nil {
		s.openTimer.Stop()
		s.openTimer = nil
	}
	addrBytes := s.pendingOpenAddr
	s.pendingOpenAddr = nil
	if len(addrBytes) == 0 {
		s.openSent.Store(true)
		return false, nil
	}
	payload := addrBytes
	if len(initialData) > 0 {
		payload = make([]byte, len(addrBytes)+len(initialData))
		copy(payload, addrBytes)
		copy(payload[len(addrBytes):], initialData)
	}
	err := s.sess.sendOnStreamLane(s, 0, Cell{
		Type:     CellOpen,
		StreamID: s.id,
		Payload:  payload,
	}, s.sess.getShaper().PadForOpen(len(payload)))
	s.openSent.Store(true)
	return true, err
}

func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if s.closed.Load() {
		return 0, net.ErrClosed
	}

	shaper := s.sess.getShaper()
	maxChunk := s.sess.adaptiveChunkSize(s.txBytes.Load())
	if s.sess.activeFECK() >= 2 && maxChunk > phantomFECMaxPayload-16 {
		maxChunk = phantomFECMaxPayload - 16
	}
	written := 0

	chunks, pads := shaper.PlanChunks(p, s.txCells.Load(), maxChunk)
	for i, chunk := range chunks {
		if len(chunk) == 0 {
			continue
		}
		// Wait for send window credit
		s.writeMu.Lock()
		for s.sendWindow <= 0 && !s.writeClosed {
			if !s.writeDead.IsZero() && !time.Now().Before(s.writeDead) {
				s.writeMu.Unlock()
				return written, osTimeoutErr{}
			}
			s.writeCond.Wait()
		}
		if s.writeClosed {
			s.writeMu.Unlock()
			return written, net.ErrClosed
		}
		s.sendWindow -= len(chunk)
		s.writeMu.Unlock()

		// True 0-RTT CellOpen.InitialData piggybacking on first Write!
		if i == 0 && !s.openSent.Load() {
			if len(chunk) <= 16*1024 {
				piggy, perr := s.flushOpen(chunk)
				if perr != nil {
					return written, perr
				}
				if piggy {
					s.txCells.Add(1)
					s.txBytes.Add(uint64(len(chunk)))
					written += len(chunk)
					continue
				}
			} else {
				if _, perr := s.flushOpen(nil); perr != nil {
					return written, perr
				}
			}
		}

		// Keep per-stream strict FIFO ordering: priority can only monotonically step down (P0 -> P1 -> P2).
		prio := 2
		if !s.bulkMode.Load() && len(chunk) <= 64*1024 && s.txBytes.Load() < 64*1024 {
			prio = 1
		} else {
			s.bulkMode.Store(true)
		}

		// Assign contiguous FlagSeq from CellData #1 whenever stripedMode != "pinned" so transitioning
		// from pinned -> multi-lane mid-stream NEVER has sequence gaps or out-of-order byte corruption!
		s.writeMu.Lock()
		if s.writeClosed {
			s.writeMu.Unlock()
			return written, net.ErrClosed
		}
		if !s.seqDecided {
			mode, _ := s.sess.stripedMode.Load().(string)
			s.seqEnabled.Store(mode != "pinned")
			s.seqDecided = true
		}
		useSeq := s.seqEnabled.Load()
		var cellSeq uint32
		if useSeq {
			s.nextSendSeq++
			cellSeq = s.nextSendSeq
		}
		s.writeMu.Unlock()

		multiLane := useSeq && s.shouldUseMultiLaneStripe()
		var cellFlags byte
		var payloadCopy []byte
		var payloadBuf *[]byte
		if useSeq {
			cellFlags |= FlagSeq
			payloadBuf = borrowBuf(4 + len(chunk))
			payloadCopy = (*payloadBuf)[:4+len(chunk)]
			binary.BigEndian.PutUint32(payloadCopy[:4], cellSeq)
			copy(payloadCopy[4:], chunk)
		} else {
			payloadBuf = borrowBuf(len(chunk))
			payloadCopy = (*payloadBuf)[:len(chunk)]
			copy(payloadCopy, chunk)
		}

		err := s.sess.sendDataCell(s, prio, Cell{
			Type:     CellData,
			Flags:    cellFlags,
			StreamID: s.id,
			Payload:  payloadCopy,
		}, pads[i], multiLane, payloadBuf)
		if err != nil {
			return written, err
		}
		s.txCells.Add(1)
		s.txBytes.Add(uint64(len(chunk)))
		written += len(chunk)
	}
	return written, nil
}

func (s *Stream) CloseWrite() error {
	if _, err := s.flushOpen(nil); err != nil {
		return err
	}
	s.writeMu.Lock()
	if s.localFinAttempted || s.writeClosed {
		s.writeMu.Unlock()
		return nil
	}
	s.localFinAttempted = true
	s.writeClosed = true
	if s.writeTimer != nil {
		s.writeTimer.Stop()
		s.writeTimer = nil
	}
	useSeq := s.seqEnabled.Load()
	var finSeq uint32
	if useSeq {
		s.nextSendSeq++
		finSeq = s.nextSendSeq
	}
	s.writeCond.Broadcast()
	s.writeMu.Unlock()

	var err error
	if useSeq {
		var seqB [4]byte
		binary.BigEndian.PutUint32(seqB[:], finSeq)
		err = s.sess.sendOnStreamLane(s, 2, Cell{Type: CellData, Flags: FlagFIN | FlagSeq, StreamID: s.id, Payload: seqB[:]}, 0)
	} else {
		// Enqueue FIN on P2 so it ALWAYS drains strictly after all queued P1/P2 CellData of this stream!
		err = s.sess.sendOnStreamLane(s, 2, Cell{Type: CellData, Flags: FlagFIN, StreamID: s.id}, 0)
	}
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	s.localFinSent = true
	s.writeMu.Unlock()
	return nil
}

func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.openMu.Lock()
		wasOpened := s.openSent.Swap(true)
		if s.openTimer != nil {
			s.openTimer.Stop()
			s.openTimer = nil
		}
		s.pendingOpenAddr = nil
		s.openMu.Unlock()

		s.writeMu.Lock()
		finAlready := s.localFinSent
		s.writeClosed = true
		if s.writeTimer != nil {
			s.writeTimer.Stop()
			s.writeTimer = nil
		}
		s.writeCond.Broadcast()
		s.writeMu.Unlock()

		s.readMu.Lock()
		remoteDone := s.remoteEOF
		if s.resetErr == nil {
			s.resetErr = net.ErrClosed
		}
		s.stopReorderTimerLocked()
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		s.readBuf.Reset()
		s.reorderBuf = nil
		s.reorderBytes = 0
		s.readCond.Broadcast()
		s.readMu.Unlock()

		if wasOpened && (!finAlready || !remoteDone) {
			_ = s.sess.sendOnStreamLane(s, 0, Cell{Type: CellReset, StreamID: s.id}, 0)
		}
		if prev := s.pinned.Swap(nil); prev != nil {
			prev.activeStreams.Add(-1)
		}
		s.sess.removeStream(s.id, s.txBytes.Load(), s.rxBytes.Load())
	})
	return nil
}

func (s *Stream) LocalAddr() net.Addr  { return dummyAddr("phantom-local") }
func (s *Stream) RemoteAddr() net.Addr { return dummyAddr(fmt.Sprintf("%s:%d", s.host, s.port)) }

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	_ = s.SetWriteDeadline(t)
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.readMu.Lock()
	s.readDead = t
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	if !t.IsZero() && !s.remoteEOF && s.resetErr == nil {
		if d := time.Until(t); d > 0 {
			s.readTimer = time.AfterFunc(d, func() {
				s.readMu.Lock()
				s.readCond.Broadcast()
				s.readMu.Unlock()
			})
		}
	}
	s.readCond.Broadcast()
	s.readMu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.writeMu.Lock()
	s.writeDead = t
	if s.writeTimer != nil {
		s.writeTimer.Stop()
		s.writeTimer = nil
	}
	if !t.IsZero() && !s.writeClosed && !s.closed.Load() {
		if d := time.Until(t); d > 0 {
			s.writeTimer = time.AfterFunc(d, func() {
				s.writeMu.Lock()
				s.writeCond.Broadcast()
				s.writeMu.Unlock()
			})
		}
	}
	s.writeCond.Broadcast()
	s.writeMu.Unlock()
	return nil
}

type dummyAddr string

func (d dummyAddr) Network() string { return "phantom" }
func (d dummyAddr) String() string  { return string(d) }

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "phantom: i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

// ---------------------------------------------------------------------------
// STANDALONE PHANTOM SESSION (Client or Server Side)
// ---------------------------------------------------------------------------

// StreamHandler handles an inbound opened TCP stream on the server side.
type StreamHandler func(ctx context.Context, st *Stream, addr Address, initialData []byte)

// UDPHandler handles an inbound UDP datagram.
type UDPHandler func(flowID uint32, addr Address, payload []byte)

// SyncHandler handles an inbound live JSON config sync payload.
type SyncHandler func(payload []byte)

type Session struct {
	id        [16]byte
	isClient  bool
	keys      SessionKeys
	endpoint  string
	hsMs      int64
	createdAt time.Time

	lanesMu    sync.RWMutex
	lanes      []*laneConn
	lanePickRR atomic.Uint64

	streamsMu sync.RWMutex
	streams   map[uint32]*Stream
	nextSID   atomic.Uint32

	// Runtime live-tunable knobs (100% compatible with every AetherVPN setting!)
	paddingMode     atomic.Value // string
	morphMode       atomic.Value // string
	windowProfile   atomic.Value // string
	stripedMode     atomic.Value // string
	redundantCtrl   atomic.Bool
	asymmetricSwarm atomic.Bool
	hasClientTuning atomic.Bool
	fecMode         atomic.Value // string
	fecEnc          *phantomFECEncoder
	fecDec          *phantomFECDecoder
	reorderStalls   atomic.Int32
	lastStallNs     atomic.Int64

	// Forward-secret ratchet state
	ratchetMu   sync.Mutex
	ratchetRoot [32]byte
	ratchetEp   atomic.Uint32
	pendingDH   *ecdh.PrivateKey

	// Latest 0-RTT ticket received from server (client-side)
	ticketMu     sync.RWMutex
	latestTicket []byte

	// Callbacks (guarded by cbMu so handlers can be installed after DialSession starts readLaneLoop)
	cbMu     sync.RWMutex
	onStream StreamHandler
	onUDP    UDPHandler
	onSync   SyncHandler
	onTicket func(ticket []byte, root [32]byte)

	// Telemetry & synchronous lane ping waiters (for Make-Before-Break roaming!)
	pingWaitMu   sync.Mutex
	pingWaiters  map[int64]chan time.Duration
	txBytes      atomic.Uint64
	rxBytes      atomic.Uint64
	lastActiveNs atomic.Int64
	echAccepted  atomic.Bool
	echOuterSNI  atomic.Value // string
	recentMu         sync.Mutex
	recent           []ConnRecord
	unknownRstMu     sync.Mutex
	unknownRstLast   map[uint32]int64

	// Receiver-side DNS/UDP deduplication ring (prevents redundant_ctrl from duplicating UDP packets!)
	udpDedupMu   sync.Mutex
	udpDedupMap  map[[16]byte]int64
	udpDedupRing [256][16]byte
	udpDedupPos  int

	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	closeOnce sync.Once
}

func NewSession(
	id [16]byte,
	isClient bool,
	keys SessionKeys,
	endpoint string,
	hsMs int64,
) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		id:          id,
		isClient:    isClient,
		keys:        keys,
		endpoint:    endpoint,
		hsMs:        hsMs,
		createdAt:   time.Now(),
		streams:     make(map[uint32]*Stream, 32),
		ratchetRoot: keys.RatchetRoot,
		fecEnc:      newPhantomFECEncoder("auto"),
		fecDec:      newPhantomFECDecoder(),
		ctx:         ctx,
		cancel:      cancel,
	}
	s.paddingMode.Store("balanced")
	s.morphMode.Store("phantom")
	s.windowProfile.Store("auto")
	s.stripedMode.Store("smart")
	s.fecMode.Store("auto")
	s.asymmetricSwarm.Store(true)
	s.echOuterSNI.Store("")
	s.udpDedupMap = make(map[[16]byte]int64, 64)
	s.lastActiveNs.Store(time.Now().UnixNano())
	if isClient {
		s.nextSID.Store(1) // odd stream IDs for client
	} else {
		s.nextSID.Store(2)
		go s.serverPingLoop()
	}
	return s
}

// serverPingLoop measures live lane RTT & BDP from the server side (750ms active, 15s idle)
// so server-side Copa pacing and BDP window sizing are never blind (rttNs == 0).
func (s *Session) serverPingLoop() {
	initTimer := time.NewTimer(20 * time.Millisecond)
	select {
	case <-initTimer.C:
	case <-s.ctx.Done():
		initTimer.Stop()
		return
	}
	s.PingAllLanes()
	lastPing := time.Now()
	ticker := time.NewTicker(750 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			s.streamsMu.RLock()
			hasStreams := len(s.streams) > 0
			s.streamsMu.RUnlock()
			if hasStreams || now.Sub(lastPing) >= 15*time.Second {
				s.PingAllLanes()
				lastPing = now
			}
		}
	}
}

func (s *Session) SetHandlers(onStream StreamHandler, onUDP UDPHandler, onSync SyncHandler) {
	s.cbMu.Lock()
	s.onStream = onStream
	s.onUDP = onUDP
	s.onSync = onSync
	s.cbMu.Unlock()
}

func (s *Session) SetOnTicket(fn func(ticket []byte, root [32]byte)) {
	s.cbMu.Lock()
	s.onTicket = fn
	s.cbMu.Unlock()
	if fn != nil {
		s.ticketMu.RLock()
		t := append([]byte(nil), s.latestTicket...)
		s.ticketMu.RUnlock()
		if len(t) > 0 {
			s.ratchetMu.Lock()
			root := s.ratchetRoot
			s.ratchetMu.Unlock()
			fn(t, root)
		}
	}
}
func (s *Session) SetPaddingMode(m string)   { s.paddingMode.Store(m) }
func (s *Session) SetMorphMode(m string)     { s.morphMode.Store(m) }
func (s *Session) SetWindowProfile(m string) { s.windowProfile.Store(m) }
func (s *Session) SetStripedMode(m string)   { s.stripedMode.Store(m) }
func (s *Session) SetRedundantCtrl(v bool)   { s.redundantCtrl.Store(v) }
func (s *Session) SetAsymmetricSwarm(v bool) { s.asymmetricSwarm.Store(v) }
func (s *Session) SetFECMode(m string) {
	s.fecMode.Store(m)
	if s.fecEnc != nil {
		s.fecEnc.SetMode(strings.ToLower(strings.TrimSpace(m)))
	}
}

// ApplyRuntimeTuning applies authenticated per-session handshake tuning knobs immediately on connect.
func (s *Session) ApplyRuntimeTuning(rt carrier.RuntimeTuning) {
	if !rt.Present {
		return
	}
	s.hasClientTuning.Store(true)
	if rt.PaddingMode != "" {
		s.SetPaddingMode(rt.PaddingMode)
	}
	if rt.MorphMode != "" {
		s.SetMorphMode(rt.MorphMode)
	}
	if rt.WindowProfile != "" {
		s.SetWindowProfile(rt.WindowProfile)
	}
	if rt.StripedMode != "" {
		s.SetStripedMode(rt.StripedMode)
	}
	if rt.FECMode != "" {
		s.SetFECMode(rt.FECMode)
	}
	s.SetRedundantCtrl(rt.RedundantCtrl)
	s.SetAsymmetricSwarm(rt.AsymmetricSwarm)
}

// HasClientTuning reports whether the client supplied authenticated per-session handshake tuning.
func (s *Session) HasClientTuning() bool {
	return s.hasClientTuning.Load()
}

func (s *Session) recordReorderStall() {
	now := time.Now().UnixNano()
	prev := s.lastStallNs.Swap(now)
	if now-prev > int64(10*time.Second) {
		s.reorderStalls.Store(1)
		return
	}
	if s.reorderStalls.Load() < 32 {
		s.reorderStalls.Add(1)
	}
}

func (s *Session) activeFECK() int {
	if s.fecEnc == nil {
		return 0
	}
	s.lanesMu.RLock()
	degraded := 0
	activeLanes := 0
	var maxJ int64
	for _, lc := range s.lanes {
		if lc.closed.Load() {
			continue
		}
		activeLanes++
		if lc.degraded.Load() {
			degraded++
		}
		if j := lc.jitterNs.Load() / int64(time.Millisecond); j > maxJ {
			maxJ = j
		}
	}
	s.lanesMu.RUnlock()
	stalls := int(s.reorderStalls.Load())
	if last := s.lastStallNs.Load(); last > 0 && time.Now().UnixNano()-last > int64(10*time.Second) {
		stalls = 0
		s.reorderStalls.Store(0)
	}
	return s.fecEnc.ActiveKAdaptive(degraded, maxJ, stalls, activeLanes)
}

func (s *Session) targetBloatMs() int64 {
	wp, _ := s.windowProfile.Load().(string)
	switch strings.ToLower(strings.TrimSpace(wp)) {
	case "gaming", "low_latency":
		return 20
	case "balanced":
		return 85
	case "max":
		return 200 // Bypasses pacing for raw line rate
	default:
		if s.LaneCount() <= 1 {
			return 25
		}
		return 75
	}
}

func (s *Session) measureSessionBDP() (bdpBytes int64, totalBps int64, minRTTMs int64) {
	s.lanesMu.RLock()
	for _, lc := range s.lanes {
		if lc.closed.Load() {
			continue
		}
		if bps := lc.rateBps.Load(); bps > 0 {
			totalBps += bps
		}
		br := lc.baseRTTNs.Load()
		if br <= 0 {
			br = lc.rttNs.Load()
		}
		if br > 0 {
			ms := br / int64(time.Millisecond)
			if ms > 0 && (minRTTMs == 0 || ms < minRTTMs) {
				minRTTMs = ms
			}
		}
	}
	s.lanesMu.RUnlock()
	if totalBps > 0 && minRTTMs > 0 {
		bdpBytes = (totalBps * minRTTMs) / 1000
	}
	return bdpBytes, totalBps, minRTTMs
}

func (s *Session) getShaper() PaddingShaper {
	pm, _ := s.paddingMode.Load().(string)
	mm, _ := s.morphMode.Load().(string)
	return PaddingShaper{PaddingMode: pm, MorphMode: mm}
}

func (s *Session) SetECHInfo(accepted bool, outerSNI string) {
	s.echAccepted.Store(accepted)
	if outerSNI != "" {
		s.echOuterSNI.Store(outerSNI)
	}
}

func (s *Session) ECHInfo() (bool, string) {
	outer, _ := s.echOuterSNI.Load().(string)
	return s.echAccepted.Load(), outer
}

func (s *Session) windowSizes() (recvWin, chunk int) {
	wp, _ := s.windowProfile.Load().(string)
	switch strings.ToLower(strings.TrimSpace(wp)) {
	case "gaming", "low_latency":
		return 256 * 1024, 16 * 1024
	case "balanced":
		return 1 * 1024 * 1024, 32 * 1024
	case "auto", "adaptive":
		bdp, totalBps, rtt := s.measureSessionBDP()
		jit := s.maxJitterMs()
		win := 768 * 1024
		if bdp > 0 {
			w := int(bdp * 4)
			if w < 768*1024 {
				w = 768 * 1024 // 768 KB floor: >34 Mbps even at 180ms CF Tunnel RTT while keeping loaded ping crisp!
			} else if w > 16*1024*1024 {
				w = 16 * 1024 * 1024
			}
			win = w
		}
		switch {
		case rtt > 180 || jit > 38:
			return win, 16 * 1024
		case rtt > 120 || jit > 22:
			return win, 24 * 1024
		case totalBps >= 5*1024*1024:
			return win, 60 * 1024
		case totalBps >= 3*1024*1024:
			return win, 44 * 1024
		default:
			return win, 32 * 1024
		}
	default: // "max"
		return defaultStreamWindow, defaultChunkSize
	}
}

// adaptiveChunkSize dynamically scales per-cell chunk size based on stream lifecycle,
// active stream concurrency (manhua/web burst interleaving!), and live BDP/RTT/jitter.
func (s *Session) adaptiveChunkSize(streamTxBytes uint64) int {
	wp, _ := s.windowProfile.Load().(string)
	norm := strings.ToLower(strings.TrimSpace(wp))
	_, base := s.windowSizes()
	if norm != "auto" && norm != "adaptive" {
		return base
	}
	s.streamsMu.RLock()
	activeStreams := len(s.streams)
	s.streamsMu.RUnlock()

	if streamTxBytes < 64*1024 {
		if activeStreams >= 6 {
			return 12 * 1024
		}
		return 16 * 1024
	}
	if streamTxBytes < 256*1024 {
		if base > 32*1024 {
			return 32 * 1024
		}
		return base
	}
	if activeStreams >= 10 && base > 32*1024 {
		return 32 * 1024
	}
	return base
}

// MaxJitterMs returns the highest live EWMA jitter (ms) across active PHANTOM lanes.
func (s *Session) MaxJitterMs() int64 { return s.maxJitterMs() }

func (s *Session) maxJitterMs() int64 {
	s.lanesMu.RLock()
	var maxJ int64
	for _, lc := range s.lanes {
		if !lc.closed.Load() {
			if j := lc.jitterNs.Load() / int64(time.Millisecond); j > maxJ {
				maxJ = j
			}
		}
	}
	s.lanesMu.RUnlock()
	return maxJ
}

func (s *Session) chunkSize() int {
	_, c := s.windowSizes()
	return c
}

// AddLane attaches a newly authenticated RawLane to this PHANTOM session and starts its reader loop.
func (s *Session) AddLane(laneID uint32, raw RawLane, onLaneClosed func()) error {
	if s.closed.Load() {
		_ = raw.Close()
		return net.ErrClosed
	}
	sendC, recvC, laneRoot, err := deriveLaneCiphers(s.keys, laneID, s.isClient)
	if err != nil {
		_ = raw.Close()
		return err
	}
	lc := newLaneConn(laneID, raw, sendC, recvC, laneRoot, s.isClient, &s.txBytes, func(closedLane *laneConn) {
		s.lanesMu.Lock()
		for i, item := range s.lanes {
			if item == closedLane {
				s.lanes = append(s.lanes[:i], s.lanes[i+1:]...)
				break
			}
		}
		s.lanesMu.Unlock()
		if onLaneClosed != nil {
			onLaneClosed()
		}
	})

	s.lanesMu.Lock()
	if s.closed.Load() {
		s.lanesMu.Unlock()
		lc.close()
		return net.ErrClosed
	}
	s.lanes = append(s.lanes, lc)
	s.lanesMu.Unlock()

	go s.readLaneLoop(lc)
	return nil
}

func (s *Session) LaneCount() int {
	s.lanesMu.RLock()
	n := len(s.lanes)
	s.lanesMu.RUnlock()
	return n
}

// HasSplitLanes reports whether active non-closed PHANTOM lanes cover both split roles
// (odd lane IDs are dialed on UploadURL, even lane IDs on DownloadURL).
func (s *Session) HasSplitLanes() (ul, dl bool) {
	s.lanesMu.RLock()
	for _, lc := range s.lanes {
		if lc.closed.Load() {
			continue
		}
		if lc.id%2 == 1 {
			ul = true
		} else {
			dl = true
		}
	}
	s.lanesMu.RUnlock()
	return ul, dl
}

func (s *Session) snapshotLaneStreamLoads() (bulkLoads, interactiveLoads map[uint64]int) {
	s.streamsMu.RLock()
	if len(s.streams) > 0 {
		bulkLoads = make(map[uint64]int, 4)
		interactiveLoads = make(map[uint64]int, 4)
		for _, st := range s.streams {
			if st.closed.Load() {
				continue
			}
			lc := st.activeLane.Load()
			if lc == nil {
				lc = st.pinned.Load()
			}
			if lc == nil {
				continue
			}
			if st.bulkMode.Load() || st.stripedActive.Load() {
				bulkLoads[lc.id]++
			} else {
				interactiveLoads[lc.id]++
			}
		}
	}
	s.streamsMu.RUnlock()
	return bulkLoads, interactiveLoads
}

// selectExpressLaneLocked chooses a deterministic Express lane (prefers the first healthy
// lane if its RTT is within 15 ms of the fastest lane so client and server agree on Lane 0
// instead of oscillating on 1 ms RTT jitter).
func (s *Session) selectExpressLaneLocked() (express *laneConn, healthyCount int) {
	var bestHealthy *laneConn
	bestScore := int64(1 << 60)
	var firstHealthy *laneConn
	firstScore := int64(1 << 60)
	for _, lc := range s.lanes {
		if lc.closed.Load() {
			continue
		}
		if lc.degraded.Load() {
			continue
		}
		healthyCount++
		sc := lc.rttNs.Load() + lc.jitterNs.Load()*2
		if lc.raw.LaneKind() != "p-ws" && lc.raw.LaneKind() != "p-h2" {
			sc += 35_000_000
		}
		if firstHealthy == nil {
			firstHealthy = lc
			firstScore = sc
		}
		if sc < bestScore {
			bestScore = sc
			bestHealthy = lc
		}
	}
	if firstHealthy != nil && (bestHealthy == nil || firstScore <= bestScore+15_000_000) {
		return firstHealthy, healthyCount
	}
	if bestHealthy != nil {
		return bestHealthy, healthyCount
	}
	for _, lc := range s.lanes {
		if !lc.closed.Load() {
			return lc, 0
		}
	}
	return nil, 0
}

// Stratum v13 Multi-Path Lane Scheduler:
//   - Deterministically reserves a clean Express Lane whenever >= 2 healthy lanes exist.
//   - Control/DNS/Ping/Sync (forControl=true) routes to the Express Lane.
//   - New interactive streams prefer a clean Express Lane when stripedMode != "pinned" (and
//     evacuate onto bulk lanes if they cross 64 KB) while strictly avoiding lanes running bulk!
func (s *Session) pickLane(preferFullDuplex bool, forControl bool) (*laneConn, *laneConn) {
	bulkLoads, interactiveLoads := s.snapshotLaneStreamLoads()

	s.lanesMu.RLock()
	defer s.lanesMu.RUnlock()
	if len(s.lanes) == 0 {
		return nil, nil
	}

	expressLane, healthyCount := s.selectExpressLaneLocked()

	var best *laneConn
	var second *laneConn
	bestScore := int64(1 << 60)

	start := int(s.lanePickRR.Add(1) % uint64(len(s.lanes)))
	mode, _ := s.stripedMode.Load().(string)
	for i := 0; i < len(s.lanes); i++ {
		lc := s.lanes[(start+i)%len(s.lanes)]
		if lc.closed.Load() {
			continue
		}
		score := int64(lc.queueLen())*10_000_000 + lc.rttNs.Load() + lc.jitterNs.Load()*2
		bLoad := bulkLoads[lc.id]
		iLoad := interactiveLoads[lc.id]
		if !forControl {
			if bLoad > 0 {
				score += int64(bLoad) * 250_000_000
			}
			if acts := lc.activeStreams.Load(); acts > 0 {
				score += int64(acts) * 18_000_000
			}
			if healthyCount >= 2 && lc == expressLane {
				if mode != "pinned" && bLoad == 0 && lc.queueLen() <= 1 && iLoad < 8 {
					score -= 90_000_000
				} else {
					score += 80_000_000
				}
			}
		} else {
			if bLoad > 0 {
				score += int64(bLoad) * 250_000_000
			}
			if lc == expressLane && bLoad == 0 {
				score -= 80_000_000
			}
			if acts := lc.activeStreams.Load(); acts > 0 {
				score += int64(acts) * 6_000_000
			}
		}
		if lc.degraded.Load() {
			score += 250_000_000
		}
		if preferFullDuplex && lc.raw.LaneKind() != "p-ws" && lc.raw.LaneKind() != "p-h2" {
			score += 60_000_000
		}
		// Asymmetric UL/DL lane separation when >= 2 healthy lanes exist (auto-enabled in Split 2-Domain mode):
		// Client biases odd laneIDs (UploadURL) for UL-heavy flows, server biases even laneIDs (DownloadURL) for DL-heavy flows!
		if !forControl && s.asymmetricSwarm.Load() && healthyCount >= 2 {
			if s.isClient && (lc.laneID%2 == 0) {
				score += 45_000_000
			} else if !s.isClient && (lc.laneID%2 == 1) {
				score += 45_000_000
			}
		}
		if mode == "pinned" && !forControl && i > 0 {
			score += 4_000_000
		}
		if score < bestScore {
			second = best
			best = lc
			bestScore = score
		} else if second == nil {
			second = lc
		}
	}
	return best, second
}

func (st *Stream) shouldUseMultiLaneStripe() bool {
	if st.stripedActive.Load() {
		return true
	}
	if !st.openAcked.Load() {
		// Never stripe CellData onto a sibling lane before the peer has registered the stream
		// (prevents CellData arriving ahead of CellOpen on Lane 0 and triggering CellReset!).
		return false
	}
	mode, _ := st.sess.stripedMode.Load().(string)
	if mode == "pinned" || st.sess.LaneCount() < 2 {
		return false
	}
	if mode == "striped" {
		if st.txBytes.Load() >= 32*1024 {
			st.stripedActive.Store(true)
			return true
		}
		return false
	}
	// "smart": graduate bulk streams off the Express lane at 64 KB so interactive flows never
	// sit behind bulk downloads, and engage multi-lane bonding for sustained streams.
	if st.txBytes.Load() >= 64*1024 {
		st.stripedActive.Store(true)
		return true
	}
	return false
}

func (s *Session) pickStripedLane(cur *laneConn, smart bool) *laneConn {
	_, interactiveLoads := s.snapshotLaneStreamLoads()

	s.lanesMu.RLock()
	defer s.lanesMu.RUnlock()
	if len(s.lanes) <= 1 {
		return cur
	}
	expressLane, healthyCount := s.selectExpressLaneLocked()
	wpRaw, _ := s.windowProfile.Load().(string)
	wp := strings.ToLower(strings.TrimSpace(wpRaw))
	var best *laneConn
	bestScore := int64(1 << 60)
	for _, lc := range s.lanes {
		if lc.closed.Load() || lc.degraded.Load() {
			continue
		}
		rttMs := lc.rttNs.Load() / int64(time.Millisecond)
		if rttMs <= 0 {
			rttMs = 50
		}
		frameMs := int64(10)
		if bps := lc.rateBps.Load(); bps >= 64*1024 {
			frameMs = (32 * 1024 * 1000) / bps
			if frameMs < 2 {
				frameMs = 2
			} else if frameMs > 120 {
				frameMs = 120
			}
		}
		// EDT estimated arrival time in ms
		sc := rttMs + int64(lc.queueLen()+1)*frameMs
		// Hard-protect the Express Lane from bulk striping in smart mode (>= 2 healthy lanes),
		// and in explicit striped mode whenever >= 3 healthy lanes or an interactive stream shares Express
		// (only falls back to Express if all non-Express lanes die/degrade, or under windowProfile="max").
		if healthyCount >= 2 && lc == expressLane && wp != "max" && (smart || healthyCount >= 3 || interactiveLoads[lc.id] > 0) {
			sc += 100000
		}
		if iLoad := interactiveLoads[lc.id]; iLoad > 0 && wp != "max" {
			sc += 50000 + int64(iLoad)*1000
		}
		if cur != nil && lc == cur {
			if !smart {
				sc += 8
			} else {
				sc += 6 // Smooth contiguous-burst bonding across equally fast bulk lanes
			}
		}
		if sc < bestScore {
			bestScore = sc
			best = lc
		}
	}
	if best != nil {
		return best
	}
	return cur
}

func (s *Session) pickBackupLane(primaryID uint64) *laneConn {
	s.lanesMu.RLock()
	defer s.lanesMu.RUnlock()
	expressLane, healthyCount := s.selectExpressLaneLocked()
	var best *laneConn
	bestQ := 1 << 30
	for _, lc := range s.lanes {
		if lc.closed.Load() || lc.id == primaryID || lc.degraded.Load() {
			continue
		}
		if healthyCount >= 3 && lc == expressLane {
			continue
		}
		if q := lc.queueLen(); q < bestQ {
			bestQ = q
			best = lc
		}
	}
	return best
}

func (s *Session) isExpressLane(lc *laneConn) bool {
	if lc == nil {
		return false
	}
	s.lanesMu.RLock()
	express, healthyCount := s.selectExpressLaneLocked()
	s.lanesMu.RUnlock()
	return healthyCount >= 2 && lc == express
}

func (s *Session) paceLaneBulk(lc *laneConn, payloadLen int) error {
	if lc == nil || lc.pacer == nil || payloadLen <= 0 {
		return nil
	}
	rttNs := lc.rttNs.Load()
	baseNs := lc.baseRTTNs.Load()
	var bloatMs int64
	if rttNs > 0 && baseNs > 0 && rttNs > baseNs {
		bloatMs = (rttNs - baseNs) / int64(time.Millisecond)
	}
	rateBps := lc.rateBps.Load()
	var laneBDP int64
	if rateBps > 0 && baseNs > 0 {
		laneBDP = (rateBps * baseNs) / int64(time.Second)
	}
	if wait := lc.pacer.PaceBulk(payloadLen, rateBps, lc.queueLen(), bloatMs, s.targetBloatMs(), laneBDP); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-s.ctx.Done():
			t.Stop()
			return net.ErrClosed
		}
	}
	return nil
}

// sendDataCell paces bulk writes via Copa, optionally stripes across healthy lanes (FlagSeq),
// and optionally attaches cross-lane XOR-FEC parity (CellFEC = 0x0C) when fec_mode is active.
func (s *Session) sendDataCell(st *Stream, prio int, cell Cell, padLen int, striped bool, payloadBuf *[]byte) error {
	s.lastActiveNs.Store(time.Now().UnixNano())
	var lc *laneConn
	if striped {
		cur := st.activeLane.Load()
		if cur == nil || cur.closed.Load() {
			cur = st.pinned.Load()
		}
		mode, _ := s.stripedMode.Load().(string)
		smart := mode != "striped"
		wpRaw, _ := s.windowProfile.Load().(string)
		wp := strings.ToLower(strings.TrimSpace(wpRaw))
		burstLim := 4
		if smart {
			burstLim = 8
		}
		if cur == nil || cur.closed.Load() || cur.degraded.Load() || st.burstCells >= burstLim || cur.queueLen() >= 4 || (wp != "max" && smart && s.isExpressLane(cur)) {
			next := s.pickStripedLane(cur, smart)
			if next != nil {
				cur = next
				st.activeLane.Store(cur)
				st.burstCells = 0
			}
		}
		st.burstCells++
		lc = cur
	}
	if lc == nil || lc.closed.Load() {
		return s.sendOnStreamLanePooled(st, prio, cell, padLen, payloadBuf)
	}
	if prio >= 2 {
		if err := s.paceLaneBulk(lc, len(cell.Payload)); err != nil {
			if payloadBuf != nil {
				returnBuf(payloadBuf)
			}
			return err
		}
	}

	// Optional cross-lane XOR-FEC on multi-lane striped bulk flows (0% overhead on clean links in "auto" mode!)
	if striped && s.fecEnc != nil && len(cell.Payload)+6 <= phantomFECMaxPayload {
		if k := s.activeFECK(); k >= 2 {
			rawRec := make([]byte, 6+len(cell.Payload))
			rawRec[0] = cell.Type
			rawRec[1] = cell.Flags
			binary.BigEndian.PutUint32(rawRec[2:6], cell.StreamID)
			copy(rawRec[6:], cell.Payload)
			if gid, idx, parity := s.fecEnc.AddCell(k, rawRec); gid > 0 {
				tagged := make([]byte, 6+len(cell.Payload))
				binary.BigEndian.PutUint32(tagged[0:4], gid)
				tagged[4] = byte(k)
				tagged[5] = idx
				copy(tagged[6:], cell.Payload)
				if payloadBuf != nil {
					returnBuf(payloadBuf)
					payloadBuf = nil
				}
				cell.Flags |= FlagFEC
				cell.Payload = tagged
				if err := lc.enqueue(prio, outboundCell{cell: cell, padLen: padLen}); err != nil {
					return err
				}
				if len(parity) > 0 {
					backup := s.pickBackupLane(lc.id)
					if backup == nil {
						backup = lc
					}
					_ = backup.enqueue(2, outboundCell{cell: Cell{Type: CellFEC, Payload: parity}})
				}
				return nil
			}
		}
	}
	return lc.enqueue(prio, outboundCell{cell: cell, padLen: padLen, pooledPayload: payloadBuf})
}

func (s *Session) sendOnStreamLane(st *Stream, prio int, cell Cell, padLen int) error {
	return s.sendOnStreamLanePooled(st, prio, cell, padLen, nil)
}

func (s *Session) sendOnStreamLanePooled(st *Stream, prio int, cell Cell, padLen int, payloadBuf *[]byte) error {
	s.lastActiveNs.Store(time.Now().UnixNano())
	lc := st.pinned.Load()
	// Evacuate off a closed lane, OR off a degraded lane ONLY before CellOpen has been emitted on the wire
	// (switching lanes mid-stream while the old lane is still alive could deliver cells out of order!).
	if lc == nil || lc.closed.Load() || (lc.degraded.Load() && !st.openSent.Load()) {
		next, _ := s.pickLane(true, prio == 0)
		if next == nil {
			if lc == nil || lc.closed.Load() {
				if payloadBuf != nil {
					returnBuf(payloadBuf)
				}
				return net.ErrClosed
			}
			next = lc
		}
		if next != lc {
			if prev := st.pinned.Swap(next); prev != nil {
				prev.activeStreams.Add(-1)
			}
			next.activeStreams.Add(1)
			st.activeLane.Store(next)
			lc = next
		}
	}
	if prio >= 2 && cell.Type == CellData && len(cell.Payload) > 0 {
		if err := s.paceLaneBulk(lc, len(cell.Payload)); err != nil {
			if payloadBuf != nil {
				returnBuf(payloadBuf)
			}
			return err
		}
	}
	return lc.enqueue(prio, outboundCell{cell: cell, padLen: padLen, pooledPayload: payloadBuf})
}

func (s *Session) sendControl(cell Cell, allowRedundant bool) error {
	s.lastActiveNs.Store(time.Now().UnixNano())
	primary, secondary := s.pickLane(false, true)
	if primary == nil {
		return net.ErrClosed
	}
	err := primary.enqueue(0, outboundCell{cell: cell, padLen: 0})
	// Optional redundant control mirroring (strictly restricted to Ping & small DNS queries with receiver dedup!)
	if err == nil && allowRedundant && s.redundantCtrl.Load() && secondary != nil && secondary != primary {
		_ = secondary.enqueue(0, outboundCell{cell: cell, padLen: 0})
	}
	return err
}

// OpenStream opens a true 0-RTT multiplexed TCP stream whose first Write (within 3ms)
// piggybacks directly inside CellOpen.InitialData (zero extra cell / RTT!).
func (s *Session) OpenStream(ctx context.Context, host string, port uint16) (*Stream, error) {
	if s.closed.Load() {
		return nil, net.ErrClosed
	}
	lc, _ := s.pickLane(true, false)
	if lc == nil {
		return nil, net.ErrClosed
	}
	sid := s.nextSID.Add(2)
	recvWin, _ := s.windowSizes()
	st := newStream(sid, s, lc, recvWin, recvWin, host, port)
	st.pendingOpenAddr = EncodeAddress(host, port)

	s.streamsMu.Lock()
	s.streams[sid] = st
	s.streamsMu.Unlock()

	s.recordConn(ConnRecord{
		ID:        sid,
		Host:      host,
		Port:      port,
		Transport: lc.raw.LaneKind(),
		Status:    "open",
		StartedAt: time.Now().Unix(),
	})

	// Flush bare CellOpen after 3ms if caller doesn't Write immediately (supports server-speaks-first protocols like SSH/SMTP!)
	st.openMu.Lock()
	if !st.openSent.Load() {
		st.openTimer = time.AfterFunc(3*time.Millisecond, func() {
			_, _ = st.flushOpen(nil)
		})
	}
	st.openMu.Unlock()
	return st, nil
}

// SendUDP sends a prioritized multiplexed UDP datagram (DNS / QUIC / gaming).
func (s *Session) SendUDP(flowID uint32, host string, port uint16, payload []byte) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	addrBytes := EncodeAddress(host, port)
	buf := make([]byte, 4+len(addrBytes)+len(payload))
	binary.BigEndian.PutUint32(buf[:4], flowID)
	copy(buf[4:], addrBytes)
	copy(buf[4+len(addrBytes):], payload)
	// DNS (port 53) rides P0 control with optional mirroring; small gaming/VoIP UDP rides P1;
	// bulk UDP/443 QUIC video (YouTube/Instagram) rides P2 bulk so it never starves DNS, web, or images!
	if port == 53 {
		allowRedundant := len(payload) <= 512
		return s.sendControl(Cell{Type: CellUDP, Payload: buf}, allowRedundant)
	}
	prio := 2
	if port != 443 && len(payload) <= 600 {
		prio = 1
	}
	lc, _ := s.pickLane(prio < 2, false)
	if lc == nil {
		return net.ErrClosed
	}
	return lc.enqueue(prio, outboundCell{cell: Cell{Type: CellUDP, Payload: buf}})
}

// SendConfigSync sends a live bidirectional JSON config update over CellSync.
func (s *Session) SendConfigSync(payload []byte) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	return s.sendControl(Cell{Type: CellSync, Payload: cp}, false)
}

// SendChaff injects a decoy encrypted CellChaff frame across an active lane.
func (s *Session) SendChaff(minLen, maxLen int) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	lc, _ := s.pickLane(false, false)
	if lc == nil {
		return nil
	}
	n := minLen
	if maxLen > minLen {
		var r [2]byte
		_, _ = rand.Read(r[:])
		n = minLen + int(binary.BigEndian.Uint16(r[:]))%(maxLen-minLen+1)
	}
	return lc.enqueue(2, outboundCell{cell: Cell{Type: CellChaff}, padLen: n})
}

// PingLane sends a synchronous encrypted ping on laneID and waits up to timeout for its Pong.
// Used by Make-Before-Break Wi-Fi<->5G roaming to verify a freshly dialed lane before retiring dead sockets.
func (s *Session) PingLane(laneID uint32, timeout time.Duration) (time.Duration, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	s.lanesMu.RLock()
	var target *laneConn
	for _, lc := range s.lanes {
		if lc.laneID == laneID && !lc.closed.Load() {
			target = lc
			break
		}
	}
	s.lanesMu.RUnlock()
	if target == nil {
		return 0, net.ErrClosed
	}
	sentNs := time.Now().UnixNano()
	ch := make(chan time.Duration, 1)
	s.pingWaitMu.Lock()
	if s.pingWaiters == nil {
		s.pingWaiters = make(map[int64]chan time.Duration, 4)
	}
	for {
		if _, exists := s.pingWaiters[sentNs]; !exists {
			s.pingWaiters[sentNs] = ch
			break
		}
		sentNs++
	}
	s.pingWaitMu.Unlock()
	defer func() {
		s.pingWaitMu.Lock()
		delete(s.pingWaiters, sentNs)
		s.pingWaitMu.Unlock()
	}()

	p := make([]byte, 9)
	binary.BigEndian.PutUint64(p[:8], uint64(sentNs))
	p[8] = 0
	if err := target.enqueue(0, outboundCell{cell: Cell{Type: CellPing, Payload: p}}); err != nil {
		return 0, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rtt := <-ch:
		return rtt, nil
	case <-timer.C:
		return 0, context.DeadlineExceeded
	case <-s.ctx.Done():
		return 0, net.ErrClosed
	}
}

// ReplaceOldLanes immediately evicts all lanes other than keepLaneID (used on Wi-Fi<->5G roaming
// once keepLaneID is verified alive, eliminating 90s blackholes on dead OS interfaces!).
func (s *Session) ReplaceOldLanes(keepLaneID uint32) {
	s.lanesMu.Lock()
	var kept []*laneConn
	var stale []*laneConn
	for _, lc := range s.lanes {
		if lc.laneID == keepLaneID && !lc.closed.Load() {
			kept = append(kept, lc)
		} else {
			stale = append(stale, lc)
		}
	}
	if len(kept) == 0 {
		s.lanesMu.Unlock()
		return
	}
	s.lanes = kept
	s.lanesMu.Unlock()
	for _, lc := range stale {
		lc.close()
	}
}

// Context returns the session's cancellation context (closed when the session closes).
func (s *Session) Context() context.Context { return s.ctx }

// PingAllLanes probes live RTT & jitter across every attached lane.
func (s *Session) PingAllLanes() {
	s.lanesMu.RLock()
	lanes := append([]*laneConn(nil), s.lanes...)
	s.lanesMu.RUnlock()
	var buf [9]byte
	binary.BigEndian.PutUint64(buf[:8], uint64(time.Now().UnixNano()))
	buf[8] = 0 // request
	for _, lc := range lanes {
		if !lc.closed.Load() {
			p := make([]byte, 9)
			copy(p, buf[:])
			_ = lc.enqueue(0, outboundCell{cell: Cell{Type: CellPing, Payload: p}})
		}
	}
}

// TriggerRekey initiates a Hybrid Post-Quantum (X25519 + ML-KEM-768/1024) forward-secret ratchet
// on every active lane (falls back cleanly to classical X25519 when PQ is off or peer is legacy v13).
func (s *Session) TriggerRekey() error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	nextEp := s.ratchetEp.Load() + 1

	s.lanesMu.RLock()
	lanes := append([]*laneConn(nil), s.lanes...)
	s.lanesMu.RUnlock()
	for _, lc := range lanes {
		if lc.closed.Load() {
			continue
		}
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		var pqEncap []byte
		var dk768 *mlkem.DecapsulationKey768
		var dk1024 *mlkem.DecapsulationKey1024
		if s.keys.PQActive {
			if s.keys.PQLevel == "1024" {
				if dk, perr := mlkem.GenerateKey1024(); perr == nil {
					dk1024 = dk
					pqEncap = dk.EncapsulationKey().Bytes()
				}
			} else {
				if dk, perr := mlkem.GenerateKey768(); perr == nil {
					dk768 = dk
					pqEncap = dk.EncapsulationKey().Bytes()
				}
			}
		}

		lc.ratchetMu.Lock()
		lc.pendingDH = priv
		lc.pendingPQ768 = dk768
		lc.pendingPQ1024 = dk1024
		lc.ratchetMu.Unlock()

		payload := make([]byte, 4+32+len(pqEncap))
		binary.BigEndian.PutUint32(payload[:4], nextEp)
		copy(payload[4:36], priv.PublicKey().Bytes())
		copy(payload[36:], pqEncap)
		_ = lc.enqueue(0, outboundCell{cell: Cell{Type: CellRekey, Flags: 0x00, Payload: payload}})
	}
	return nil
}

// SendTicket pushes a server-issued encrypted 0-RTT resumption ticket to the client.
func (s *Session) SendTicket(ticket []byte) {
	if len(ticket) == 0 || s.closed.Load() {
		return
	}
	cp := make([]byte, len(ticket))
	copy(cp, ticket)
	_ = s.sendControl(Cell{Type: CellTicket, Payload: cp}, false)
}

func (s *Session) readLaneLoop(lc *laneConn) {
	defer lc.close()
	for {
		frame, err := lc.raw.ReadFrame()
		if err != nil {
			return
		}
		lc.rxBytes.Add(uint64(len(frame)))
		s.rxBytes.Add(uint64(len(frame)))
		cell, err := lc.recvCipher.OpenCellInPlace(frame)
		if err != nil {
			return
		}
		s.lastActiveNs.Store(time.Now().UnixNano())
		s.handleCell(lc, cell)
	}
}

func (s *Session) handleCell(lc *laneConn, cell Cell) {
	switch cell.Type {
	case CellOpen:
		s.cbMu.RLock()
		onStream := s.onStream
		s.cbMu.RUnlock()
		if s.isClient || onStream == nil {
			return
		}
		addr, initData, err := DecodeAddress(cell.Payload)
		if err != nil {
			_ = lc.enqueue(0, outboundCell{cell: Cell{Type: CellOpenAck, StreamID: cell.StreamID, Payload: []byte{1}}})
			return
		}
		recvWin, _ := s.windowSizes()
		st := newStream(cell.StreamID, s, lc, recvWin, recvWin, addr.Host, addr.Port)
		st.openSent.Store(true)
		st.openAcked.Store(true)
		s.streamsMu.Lock()
		if _, dup := s.streams[cell.StreamID]; dup {
			s.streamsMu.Unlock()
			return
		}
		s.streams[cell.StreamID] = st
		s.streamsMu.Unlock()
		_ = lc.enqueue(0, outboundCell{cell: Cell{Type: CellOpenAck, StreamID: cell.StreamID, Payload: []byte{0}}})
		go onStream(s.ctx, st, addr, initData)

	case CellOpenAck:
		s.streamsMu.RLock()
		st := s.streams[cell.StreamID]
		s.streamsMu.RUnlock()
		if st != nil {
			if len(cell.Payload) > 0 && cell.Payload[0] != 0 {
				st.abort(errors.New("phantom: remote destination refused"))
			} else {
				st.openAcked.Store(true)
			}
		}

	case CellData:
		payload := cell.Payload
		flags := cell.Flags
		if (flags&FlagFEC) != 0 && len(payload) >= 6 {
			gid := binary.BigEndian.Uint32(payload[0:4])
			k := int(payload[4])
			idx := payload[5]
			inner := payload[6:]
			origFlags := flags &^ FlagFEC
			if s.fecDec != nil {
				recBuf := make([]byte, 6+len(inner))
				recBuf[0] = CellData
				recBuf[1] = origFlags
				binary.BigEndian.PutUint32(recBuf[2:6], cell.StreamID)
				copy(recBuf[6:], inner)
				if rec, ok := s.fecDec.RecordData(gid, k, idx, recBuf); ok {
					s.dispatchRecoveredFECCell(lc, rec)
				}
			}
			payload = inner
			flags = origFlags
		}
		s.streamsMu.RLock()
		st := s.streams[cell.StreamID]
		s.streamsMu.RUnlock()
		if st != nil {
			st.openAcked.Store(true)
			fin := (flags & FlagFIN) != 0
			if (flags&FlagSeq) != 0 && len(payload) >= 4 {
				seq := binary.BigEndian.Uint32(payload[:4])
				st.deliverSeqData(seq, payload[4:], fin)
			} else {
				st.deliverData(payload, fin)
			}
		} else if cell.StreamID != 0 {
			// Stream already closed locally: send rate-limited CellReset back to stop zombie downloads!
			now := time.Now().UnixNano()
			shouldRst := false
			s.unknownRstMu.Lock()
			if s.unknownRstLast == nil {
				s.unknownRstLast = make(map[uint32]int64, 32)
			}
			if len(s.unknownRstLast) > 256 {
				clear(s.unknownRstLast)
			}
			if prev := s.unknownRstLast[cell.StreamID]; now-prev >= int64(250*time.Millisecond) {
				s.unknownRstLast[cell.StreamID] = now
				shouldRst = true
			}
			s.unknownRstMu.Unlock()
			if shouldRst {
				_ = lc.enqueue(0, outboundCell{cell: Cell{Type: CellReset, StreamID: cell.StreamID}})
			}
		}

	case CellFlow:
		if len(cell.Payload) >= 4 {
			delta := int(binary.BigEndian.Uint32(cell.Payload[:4]))
			s.streamsMu.RLock()
			st := s.streams[cell.StreamID]
			s.streamsMu.RUnlock()
			if st != nil {
				st.openAcked.Store(true)
				st.addSendCredit(delta)
			}
		}

	case CellReset:
		s.streamsMu.Lock()
		st := s.streams[cell.StreamID]
		delete(s.streams, cell.StreamID)
		s.streamsMu.Unlock()
		if st != nil {
			st.abort(net.ErrClosed)
		}

	case CellUDP:
		s.cbMu.RLock()
		onUDP := s.onUDP
		s.cbMu.RUnlock()
		if onUDP == nil || len(cell.Payload) < 8 {
			return
		}
		flowID := binary.BigEndian.Uint32(cell.Payload[:4])
		addr, data, err := DecodeAddress(cell.Payload[4:])
		if err != nil {
			return
		}
		// Deduplicate mirrored DNS queries (when redundant_ctrl=true) within a 2s window
		if addr.Port == 53 && len(data) <= 512 && s.isDuplicateUDP(cell.Payload) {
			return
		}
		onUDP(flowID, addr, data)

	case CellPing:
		if len(cell.Payload) < 9 {
			return
		}
		if cell.Payload[8] == 0 {
			// Reply Pong on the exact same lane so RTT measurement is per-lane accurate!
			pong := make([]byte, 9)
			copy(pong[:8], cell.Payload[:8])
			pong[8] = 1
			_ = lc.enqueue(0, outboundCell{cell: Cell{Type: CellPing, Payload: pong}})
		} else {
			sentNs := int64(binary.BigEndian.Uint64(cell.Payload[:8]))
			rtt := time.Now().UnixNano() - sentNs
			if rtt > 0 && rtt < int64(30*time.Second) {
				if base := lc.baseRTTNs.Load(); base <= 0 || rtt < base {
					lc.baseRTTNs.Store(rtt)
				} else {
					// Gently decay minRTT upward over time so network path shifts adapt smoothly
					lc.baseRTTNs.Store(base + (rtt-base)/64)
				}
				prev := lc.rttNs.Load()
				if prev > 0 {
					diff := rtt - prev
					if diff < 0 {
						diff = -diff
					}
					prevJ := lc.jitterNs.Load()
					lc.jitterNs.Store((prevJ*3 + diff) / 4)
					lc.rttNs.Store((prev*3 + rtt) / 4)
				} else {
					lc.rttNs.Store(rtt)
				}
			}
			s.pingWaitMu.Lock()
			if ch, ok := s.pingWaiters[sentNs]; ok {
				delete(s.pingWaiters, sentNs)
				select {
				case ch <- time.Duration(rtt):
				default:
				}
			}
			s.pingWaitMu.Unlock()
		}

	case CellRekey:
		if len(cell.Payload) < 4 {
			return
		}
		epoch := binary.BigEndian.Uint32(cell.Payload[:4])
		if !s.isClient && cell.Flags == 0x00 && len(cell.Payload) >= 36 {
			peerPub, err := ecdh.X25519().NewPublicKey(cell.Payload[4:36])
			if err != nil {
				return
			}
			srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return
			}
			dh, err := srvPriv.ECDH(peerPub)
			if err != nil {
				return
			}
			defer clear(dh)

			var pqShared, pqCT []byte
			pqEncap := cell.Payload[36:]
			switch len(pqEncap) {
			case mlkem.EncapsulationKeySize1024:
				if ek, perr := mlkem.NewEncapsulationKey1024(pqEncap); perr == nil {
					pqShared, pqCT = ek.Encapsulate()
				}
			case mlkem.EncapsulationKeySize768:
				if ek, perr := mlkem.NewEncapsulationKey768(pqEncap); perr == nil {
					pqShared, pqCT = ek.Encapsulate()
				}
			}
			defer clear(pqShared)

			lc.ratchetMu.Lock()
			laneC2S, laneS2C, nextRoot := DerivePQRatchetStep(lc.ratchetRoot, dh, pqShared, epoch)
			lc.ratchetRoot = nextRoot
			lc.pendingRecvKey = laneC2S
			lc.pendingRecvEp = epoch
			lc.ratchetMu.Unlock()
			s.ratchetEp.Store(epoch)

			// Reply with Flags=0x01 + optional PQ ciphertext and atomically rotate server sendCipher
			resp := make([]byte, 36+len(pqCT))
			binary.BigEndian.PutUint32(resp[:4], epoch)
			copy(resp[4:36], srvPriv.PublicKey().Bytes())
			copy(resp[36:], pqCT)
			_ = lc.enqueue(0, outboundCell{
				cell:  Cell{Type: CellRekey, Flags: 0x01, Payload: resp},
				rekey: laneS2C[:],
			})
		} else if !s.isClient && cell.Flags == 0x02 {
			// Exact boundary commit from client: rotate server recvCipher in lockstep!
			lc.ratchetMu.Lock()
			ok := lc.pendingRecvEp == epoch && epoch > 0
			rk := lc.pendingRecvKey
			if ok {
				lc.pendingRecvEp = 0
				clear(lc.pendingRecvKey[:])
			}
			lc.ratchetMu.Unlock()
			if ok {
				_ = lc.recvCipher.Rekey(rk[:], "c2s")
				clear(rk[:])
			}
		} else if s.isClient && cell.Flags == 0x01 && len(cell.Payload) >= 36 {
			peerPub, err := ecdh.X25519().NewPublicKey(cell.Payload[4:36])
			if err != nil {
				return
			}
			lc.ratchetMu.Lock()
			priv := lc.pendingDH
			dk768 := lc.pendingPQ768
			dk1024 := lc.pendingPQ1024
			lc.pendingDH = nil
			lc.pendingPQ768 = nil
			lc.pendingPQ1024 = nil
			if priv == nil {
				lc.ratchetMu.Unlock()
				return
			}
			dh, err := priv.ECDH(peerPub)
			if err != nil {
				lc.ratchetMu.Unlock()
				return
			}
			defer clear(dh)

			var pqShared []byte
			pqCT := cell.Payload[36:]
			if dk1024 != nil && len(pqCT) == mlkem.CiphertextSize1024 {
				if ss, perr := dk1024.Decapsulate(pqCT); perr == nil {
					pqShared = ss
				}
			} else if dk768 != nil && len(pqCT) == mlkem.CiphertextSize768 {
				if ss, perr := dk768.Decapsulate(pqCT); perr == nil {
					pqShared = ss
				}
			}
			defer clear(pqShared)

			laneC2S, laneS2C, nextRoot := DerivePQRatchetStep(lc.ratchetRoot, dh, pqShared, epoch)
			lc.ratchetRoot = nextRoot
			lc.ratchetMu.Unlock()
			s.ratchetEp.Store(epoch)

			// Server switched sendCipher right after Flags=0x01 -> rotate client recvCipher immediately
			_ = lc.recvCipher.Rekey(laneS2C[:], "s2c")
			// Send Flags=0x02 commit under OLD c2s key, then atomically switch client sendCipher to NEW laneC2S!
			var commit [4]byte
			binary.BigEndian.PutUint32(commit[:], epoch)
			_ = lc.enqueue(0, outboundCell{
				cell:  Cell{Type: CellRekey, Flags: 0x02, Payload: commit[:]},
				rekey: laneC2S[:],
			})
		}

	case CellTicket:
		if s.isClient && len(cell.Payload) > 0 {
			cp := make([]byte, len(cell.Payload))
			copy(cp, cell.Payload)
			s.ticketMu.Lock()
			s.latestTicket = cp
			s.ticketMu.Unlock()
			s.cbMu.RLock()
			onTicket := s.onTicket
			s.cbMu.RUnlock()
			if onTicket != nil {
				s.ratchetMu.Lock()
				root := s.ratchetRoot
				s.ratchetMu.Unlock()
				onTicket(cp, root)
			}
		}

	case CellSync:
		s.cbMu.RLock()
		onSync := s.onSync
		s.cbMu.RUnlock()
		if onSync != nil && len(cell.Payload) > 0 {
			onSync(cell.Payload)
		}

	case CellFEC:
		if s.fecDec != nil && len(cell.Payload) >= 10 {
			if rec, ok := s.fecDec.RecordParity(cell.Payload); ok {
				s.dispatchRecoveredFECCell(lc, rec)
			}
		}

	case CellChaff:
		// Cover traffic silently absorbed
	}
}

func (s *Session) dispatchRecoveredFECCell(lc *laneConn, raw []byte) {
	if len(raw) < 6 {
		return
	}
	cType := raw[0]
	cFlags := raw[1] &^ FlagFEC
	sid := binary.BigEndian.Uint32(raw[2:6])
	if cType == CellData {
		s.handleCell(lc, Cell{Type: cType, Flags: cFlags, StreamID: sid, Payload: raw[6:]})
	}
}

// isDuplicateUDP suppresses duplicate mirrored DNS queries arriving within 2 seconds.
func (s *Session) isDuplicateUDP(raw []byte) bool {
	sum := sha256.Sum256(raw)
	var key [16]byte
	copy(key[:], sum[:16])
	now := time.Now().UnixNano()
	s.udpDedupMu.Lock()
	defer s.udpDedupMu.Unlock()
	if s.udpDedupMap == nil {
		s.udpDedupMap = make(map[[16]byte]int64, 64)
	}
	if prev, ok := s.udpDedupMap[key]; ok && now-prev < int64(2*time.Second) {
		return true
	}
	old := s.udpDedupRing[s.udpDedupPos]
	var zero [16]byte
	if old != zero {
		delete(s.udpDedupMap, old)
	}
	s.udpDedupRing[s.udpDedupPos] = key
	s.udpDedupPos = (s.udpDedupPos + 1) % len(s.udpDedupRing)
	s.udpDedupMap[key] = now
	return false
}

// RetireOldestLane gracefully drains & retires the oldest lane other than keepLaneID
// (used by conn_rotate_sec Make-Before-Break rotation so PHANTOM never leaks lanes!).
func (s *Session) RetireOldestLane(keepLaneID uint32) {
	s.lanesMu.RLock()
	var oldestID uint32
	found := false
	for _, lc := range s.lanes {
		if lc.laneID != keepLaneID && !lc.closed.Load() {
			oldestID = lc.laneID
			found = true
			break
		}
	}
	s.lanesMu.RUnlock()
	if found {
		s.RetireLane(oldestID)
	}
}

// LanesNeedingRotation returns lane IDs whose underlying RawLane requests proactive Make-Before-Break rollover
// (e.g. Cloudflare Free 64 MB upload cap on full-duplex p-h3 / p-h2 streams).
func (s *Session) LanesNeedingRotation() []uint32 {
	s.lanesMu.RLock()
	defer s.lanesMu.RUnlock()
	var out []uint32
	for _, lc := range s.lanes {
		if lc.closed.Load() {
			continue
		}
		if rn, ok := lc.raw.(carrier.RotationNotifier); ok && rn.NeedsRotation() {
			out = append(out, lc.laneID)
		}
	}
	return out
}

func (s *Session) removeStream(sid uint32, tx, rx uint64) {
	s.streamsMu.Lock()
	delete(s.streams, sid)
	s.streamsMu.Unlock()

	s.recentMu.Lock()
	for i := len(s.recent) - 1; i >= 0; i-- {
		if s.recent[i].ID == sid {
			s.recent[i].Status = "closed"
			s.recent[i].TxBytes = tx
			s.recent[i].RxBytes = rx
			break
		}
	}
	s.recentMu.Unlock()
}

func (s *Session) recordConn(rec ConnRecord) {
	s.recentMu.Lock()
	if len(s.recent) >= maxRecentConns {
		copy(s.recent, s.recent[1:])
		s.recent[len(s.recent)-1] = rec
	} else {
		s.recent = append(s.recent, rec)
	}
	s.recentMu.Unlock()
}

func (s *Session) RecordBlockedConn(host string, port uint16) {
	s.recordConn(ConnRecord{
		ID:        s.nextSID.Add(1),
		Host:      host,
		Port:      port,
		Transport: "phantom",
		Status:    "BLOCKED",
		StartedAt: time.Now().Unix(),
	})
}

func (s *Session) RecentConns() []ConnRecord {
	s.recentMu.Lock()
	out := make([]ConnRecord, len(s.recent))
	copy(out, s.recent)
	s.recentMu.Unlock()
	return out
}

func (s *Session) bestRTTMs() int64 {
	s.lanesMu.RLock()
	defer s.lanesMu.RUnlock()
	var best int64
	for _, lc := range s.lanes {
		r := lc.rttNs.Load() / int64(time.Millisecond)
		if r > 0 && (best == 0 || r < best) {
			best = r
		}
	}
	return best
}

func (s *Session) Stats(failovers uint64) EngineStats {
	s.lanesMu.RLock()
	laneList := make([]LaneStats, 0, len(s.lanes))
	var txSum, rxSum uint64
	var bestRTT int64
	for _, lc := range s.lanes {
		rMs := lc.rttNs.Load() / int64(time.Millisecond)
		if rMs > 0 && (bestRTT == 0 || rMs < bestRTT) {
			bestRTT = rMs
		}
		tx := lc.txBytes.Load()
		rx := lc.rxBytes.Load()
		txSum += tx
		rxSum += rx
		laneList = append(laneList, LaneStats{
			ID:       lc.id,
			Kind:     lc.raw.LaneKind(),
			RTTMs:    rMs,
			JitterMs: lc.jitterNs.Load() / int64(time.Millisecond),
			QueueLen: lc.queueLen(),
			Degraded: lc.degraded.Load(),
			TxBytes:  tx,
			RxBytes:  rx,
		})
	}
	s.lanesMu.RUnlock()

	s.streamsMu.RLock()
	activeStreams := len(s.streams)
	s.streamsMu.RUnlock()

	var fecRec uint64
	if s.fecDec != nil {
		fecRec = s.fecDec.RecoveredCount()
	}
	fecK := 0
	if s.fecEnc != nil {
		fecK = s.fecEnc.CurrentK()
	}
	wp, _ := s.windowProfile.Load().(string)
	winBytes, _ := s.windowSizes()

	return EngineStats{
		Endpoint:       s.endpoint,
		Transport:      "phantom",
		Cipher:         CipherName(s.keys.CipherID),
		PQActive:       s.keys.PQActive,
		PQLevel:        s.keys.PQLevel,
		ZeroRTTUsed:    s.keys.ZeroRTTUsed,
		RatchetEpoch:   s.ratchetEp.Load(),
		HandshakeMs:    s.hsMs,
		ActiveLanes:    len(laneList),
		ActiveStreams:  activeStreams,
		RTTMs:          bestRTT,
		TxBytes:        s.txBytes.Load(),
		RxBytes:        s.rxBytes.Load(),
		Failovers:      failovers,
		FECRecovered:   fecRec,
		FECActiveK:     fecK,
		WindowProfile:  wp,
		WindowBDPBytes: int64(winBytes),
		Lanes:          laneList,
	}
}

func (s *Session) LastActive() time.Time {
	return time.Unix(0, s.lastActiveNs.Load())
}

func (s *Session) ID() [16]byte {
	return s.id
}

func (s *Session) CreatedAt() time.Time {
	return s.createdAt
}

// ScaleDownLanes trims excess parallel lanes down to `keep` (used by Idle Power Mode).
func (s *Session) ScaleDownLanes(keep int) {
	if keep < 1 {
		keep = 1
	}
	s.lanesMu.Lock()
	if len(s.lanes) <= keep {
		s.lanesMu.Unlock()
		return
	}
	toClose := append([]*laneConn(nil), s.lanes[keep:]...)
	s.lanes = s.lanes[:keep]
	s.lanesMu.Unlock()
	for _, lc := range toClose {
		lc.close()
	}
}

// FindOutlierLane detects a persistently degraded or high-RTT/jitter outlier lane when >= 2 lanes are active
// so Shadow-Heal can proactively dial a fresh replacement lane before retiring the sluggish edge socket.
func (s *Session) FindOutlierLane() (uint32, bool) {
	s.lanesMu.RLock()
	defer s.lanesMu.RUnlock()
	if len(s.lanes) < 2 {
		return 0, false
	}
	var bestRTT int64
	for _, lc := range s.lanes {
		if lc.closed.Load() || lc.degraded.Load() {
			continue
		}
		if r := lc.rttNs.Load(); r > 0 && (bestRTT == 0 || r < bestRTT) {
			bestRTT = r
		}
	}
	var worst *laneConn
	var worstScore int64
	threshold := int64(850 * time.Millisecond)
	if bestRTT > 0 {
		if dyn := bestRTT*4 + int64(300*time.Millisecond); dyn > threshold {
			threshold = dyn
		}
	}
	for _, lc := range s.lanes {
		if lc.closed.Load() {
			continue
		}
		eff := lc.rttNs.Load() + lc.jitterNs.Load()*2
		isOutlier := (eff > threshold && bestRTT > 0) || (lc.degraded.Load() && eff > threshold)
		if isOutlier {
			if lc.outlierStreak.Add(1) >= 3 && (eff > worstScore || worst == nil) {
				worst = lc
				worstScore = eff
			}
		} else {
			lc.outlierStreak.Store(0)
		}
	}
	if worst != nil {
		return worst.laneID, true
	}
	return 0, false
}

// RetireLane gracefully removes a sluggish lane from scheduling and closes it after a brief drain window.
func (s *Session) RetireLane(laneID uint32) {
	s.lanesMu.Lock()
	if len(s.lanes) <= 1 {
		s.lanesMu.Unlock()
		return
	}
	var target *laneConn
	for i, lc := range s.lanes {
		if lc.laneID == laneID {
			target = lc
			s.lanes = append(s.lanes[:i], s.lanes[i+1:]...)
			break
		}
	}
	s.lanesMu.Unlock()
	if target != nil {
		go func(lc *laneConn) {
			t := time.NewTimer(1500 * time.Millisecond)
			select {
			case <-t.C:
			case <-s.ctx.Done():
				t.Stop()
			}
			lc.close()
		}(target)
	}
}

func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.cancel()

		s.streamsMu.Lock()
		for _, st := range s.streams {
			st.abort(net.ErrClosed)
		}
		s.streams = make(map[uint32]*Stream)
		s.streamsMu.Unlock()

		s.lanesMu.Lock()
		lanes := s.lanes
		s.lanes = nil
		s.lanesMu.Unlock()
		for _, lc := range lanes {
			lc.close()
		}
	})
	return nil
}

// ---------------------------------------------------------------------------
// STANDALONE PHANTOM SERVER (Mounts directly onto Railway HTTP/2 / HTTP/1.1)
// ---------------------------------------------------------------------------

type Server struct {
	psk            []byte
	replay         *ReplayCache
	tickets        *TicketVault
	upgrader       websocket.Upgrader
	serveDecoy     func(http.ResponseWriter, *http.Request)
	onStream       func(ctx context.Context, sess *Session, st *Stream, addr Address, initialData []byte)
	onUDP          func(sess *Session, flowID uint32, addr Address, payload []byte)
	onSync         func(sess *Session, payload []byte)
	onSessionStart func(sess *Session)
	sessionTTL     func() time.Duration

	mu             sync.RWMutex
	sessions       map[[16]byte]*Session
	h3Lanes        map[string]*h3ServerLane
	activeOneLanes atomic.Int32

	archivedTx atomic.Uint64
	archivedRx atomic.Uint64
	stopCh     chan struct{}
	stopOnce   sync.Once
	gcDone     chan struct{}
}

func NewServer(
	psk []byte,
	serveDecoy func(http.ResponseWriter, *http.Request),
	onStream func(ctx context.Context, sess *Session, st *Stream, addr Address, initialData []byte),
	onUDP func(sess *Session, flowID uint32, addr Address, payload []byte),
	onSync func(sess *Session, payload []byte),
	sessionTTL func() time.Duration,
) *Server {
	sv := &Server{
		psk:        append([]byte(nil), psk...),
		replay:     NewReplayCache(),
		tickets:    NewTicketVault(psk),
		serveDecoy: serveDecoy,
		onStream:   onStream,
		onUDP:      onUDP,
		onSync:     onSync,
		sessionTTL: sessionTTL,
		sessions:   make(map[[16]byte]*Session, 64),
		h3Lanes:    make(map[string]*h3ServerLane, 128),
		stopCh:     make(chan struct{}),
		gcDone:     make(chan struct{}),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  256 * 1024,
			WriteBufferSize: 256 * 1024,
			WriteBufferPool: &sync.Pool{},
			CheckOrigin:     func(*http.Request) bool { return true },
		},
	}
	go sv.gcLoop()
	return sv
}

func (sv *Server) gcLoop() {
	defer close(sv.gcDone)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-sv.stopCh:
			return
		case <-ticker.C:
		}
		ttl := 90 * time.Second
		if sv.sessionTTL != nil {
			if t := sv.sessionTTL(); t > 0 {
				ttl = t
			}
		}
		now := time.Now()
		sv.mu.Lock()
		for sid, sess := range sv.sessions {
			if sess.LaneCount() == 0 && now.Sub(sess.LastActive()) > ttl {
				delete(sv.sessions, sid)
				st := sess.Stats(0)
				sv.archivedTx.Add(st.TxBytes)
				sv.archivedRx.Add(st.RxBytes)
				go sess.Close()
			}
		}
		sv.mu.Unlock()
	}
}

// CloseAll cleanly terminates every active PHANTOM session, H3 lane, and the GC loop on server shutdown.
func (sv *Server) CloseAll() {
	sv.stopOnce.Do(func() {
		if sv.stopCh != nil {
			close(sv.stopCh)
		}
	})
	if sv.gcDone != nil {
		<-sv.gcDone
	}
	sv.mu.Lock()
	sessions := make([]*Session, 0, len(sv.sessions))
	for sid, sess := range sv.sessions {
		sessions = append(sessions, sess)
		delete(sv.sessions, sid)
	}
	h3Lanes := make([]*h3ServerLane, 0, len(sv.h3Lanes))
	for k, hl := range sv.h3Lanes {
		h3Lanes = append(h3Lanes, hl)
		delete(sv.h3Lanes, k)
	}
	sv.mu.Unlock()
	for _, hl := range h3Lanes {
		_ = hl.Close()
	}
	for _, sess := range sessions {
		_ = sess.Close()
	}
}

// SetOnSessionStart registers a callback invoked right after a new server-side PHANTOM session attaches
// (applies server runtime shaping knobs and pushes initial SyncConfig when modified).
func (sv *Server) SetOnSessionStart(fn func(sess *Session)) {
	sv.mu.Lock()
	sv.onSessionStart = fn
	sv.mu.Unlock()
}

// ApplyRuntimeConfig updates downlink shaping/window/striping knobs across all active server PHANTOM sessions.
func (sv *Server) ApplyRuntimeConfig(padding, morph, window, striped, fec string, redundant, asym bool) {
	sv.mu.RLock()
	targets := make([]*Session, 0, len(sv.sessions))
	for _, sess := range sv.sessions {
		targets = append(targets, sess)
	}
	sv.mu.RUnlock()
	for _, sess := range targets {
		if padding != "" {
			sess.SetPaddingMode(padding)
		}
		if morph != "" {
			sess.SetMorphMode(morph)
		}
		if window != "" {
			sess.SetWindowProfile(window)
		}
		if striped != "" {
			sess.SetStripedMode(striped)
		}
		if fec != "" {
			sess.SetFECMode(fec)
		}
		sess.SetRedundantCtrl(redundant)
		sess.SetAsymmetricSwarm(asym)
	}
}

// BroadcastSync pushes a live config sync JSON payload to every active PHANTOM session.
func (sv *Server) BroadcastSync(payload []byte, excludeID [16]byte, hasExclude bool) {
	sv.mu.RLock()
	targets := make([]*Session, 0, len(sv.sessions))
	for sid, sess := range sv.sessions {
		if hasExclude && sid == excludeID {
			continue
		}
		targets = append(targets, sess)
	}
	sv.mu.RUnlock()
	for _, sess := range targets {
		_ = sess.SendConfigSync(payload)
	}
}

// ActiveSessionCount returns the number of live standalone PHANTOM sessions on the server.
func (sv *Server) ActiveSessionCount() int {
	sv.mu.RLock()
	n := len(sv.sessions)
	sv.mu.RUnlock()
	return n
}

// ServerSessionSnapshot captures live telemetry for a standalone PHANTOM session on the server.
type ServerSessionSnapshot struct {
	ID        [16]byte
	CreatedAt time.Time
	Stats     EngineStats
	Recent    []ConnRecord
}

// SessionSnapshots returns snapshots of all active standalone PHANTOM sessions for dashboard telemetry.
func (sv *Server) SessionSnapshots() []ServerSessionSnapshot {
	sv.mu.RLock()
	out := make([]ServerSessionSnapshot, 0, len(sv.sessions))
	for sid, sess := range sv.sessions {
		out = append(out, ServerSessionSnapshot{
			ID:        sid,
			CreatedAt: sess.CreatedAt(),
			Stats:     sess.Stats(0),
			Recent:    sess.RecentConns(),
		})
	}
	sv.mu.RUnlock()
	return out
}

// KickSession forcibly closes a standalone PHANTOM session matching the 12-hex short ID.
func (sv *Server) KickSession(shortID string) bool {
	var target *Session
	sv.mu.Lock()
	for sid, sess := range sv.sessions {
		if fmt.Sprintf("%x", sid[:6]) == shortID {
			target = sess
			delete(sv.sessions, sid)
			break
		}
	}
	sv.mu.Unlock()
	if target == nil {
		return false
	}
	st := target.Stats(0)
	sv.archivedTx.Add(st.TxBytes)
	sv.archivedRx.Add(st.RxBytes)
	_ = target.Close()
	return true
}

// ArchivedBytes returns cumulative bytes transferred by closed standalone PHANTOM sessions.
func (sv *Server) ArchivedBytes() (uint64, uint64) {
	return sv.archivedTx.Load(), sv.archivedRx.Load()
}

// ServeHTTP handles full-duplex WebSocket (/p), HTTP/2 stream-one (/p?s=<token>&m=one),
// and HTTP/3/H2 split-stream (/p?s=<token>) PHANTOM lanes.
func (sv *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		xm := strings.TrimSpace(r.URL.Query().Get("xm"))
		var respHdr http.Header
		if len(xm) >= 12 && len(xm) <= 64 {
			respHdr = http.Header{"X-Wire-Mask": []string{"1"}}
		}
		conn, err := sv.upgrader.Upgrade(w, r, respHdr)
		if err != nil {
			return
		}
		var lane RawLane
		if respHdr != nil {
			lane = wrapBinaryLaneWithMask(conn, sv.psk, xm, false)
		} else {
			lane = wrapBinaryLane(conn)
		}
		sv.handleRawLane(lane, r.RemoteAddr)
		return
	}

	token := strings.TrimSpace(r.URL.Query().Get("s"))
	if len(token) < 16 || len(token) > 64 {
		if sv.serveDecoy != nil {
			sv.serveDecoy(w, r)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		lane, err := newH3ServerLane(token, sv.psk, w, flusher)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		const maxActivePhantomLanes = 512
		sv.mu.Lock()
		if _, dup := sv.h3Lanes[token]; !dup && len(sv.h3Lanes) >= maxActivePhantomLanes {
			sv.mu.Unlock()
			_ = lane.Close()
			if sv.serveDecoy != nil {
				sv.serveDecoy(w, r)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		prev := sv.h3Lanes[token]
		sv.h3Lanes[token] = lane
		sv.mu.Unlock()
		if prev != nil {
			_ = prev.Close()
		}
		defer func() {
			sv.mu.Lock()
			if sv.h3Lanes[token] == lane {
				delete(sv.h3Lanes, token)
			}
			sv.mu.Unlock()
			lane.DetachWriter()
		}()

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store, no-transform")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		if r.URL.Query().Get("v") == "2" {
			_, _ = w.Write([]byte("PH2\x02"))
		}
		flusher.Flush()

		done := make(chan struct{})
		go func() {
			sv.handleRawLane(lane, r.RemoteAddr)
			close(done)
		}()
		select {
		case <-done:
		case <-r.Context().Done():
			_ = lane.Close()
			<-done
		}

	case http.MethodPost:
		if r.URL.Query().Get("m") == "one" {
			const maxActivePhantomOneLanes = 512
			if sv.activeOneLanes.Add(1) > maxActivePhantomOneLanes {
				sv.activeOneLanes.Add(-1)
				if sv.serveDecoy != nil {
					sv.serveDecoy(w, r)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
				return
			}
			defer sv.activeOneLanes.Add(-1)

			flusher, ok := w.(http.Flusher)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			lane, err := newH3ServerLane(token, sv.psk, w, flusher)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			defer lane.DetachWriter()
			// Keep application/octet-stream response MIME so Cloudflare's H2 proxy streams raw binary PHANTOM cells
			// immediately without enforcing 5-byte gRPC protobuf response framing.
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "no-store, no-transform")
			w.Header().Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
			if r.URL.Query().Get("v") == "2" {
				_, _ = w.Write([]byte("PH2\x01"))
			}
			flusher.Flush()

			feedDone := make(chan struct{})
			go func() {
				defer close(feedDone)
				_ = lane.ingestPost(r.Body, 0)
				_ = lane.Close()
			}()
			sv.handleRawLane(lane, r.RemoteAddr)
			lane.DetachWriter()
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(-time.Second))
			_ = r.Body.Close()
			<-feedDone
			return
		}
		sv.mu.RLock()
		lane := sv.h3Lanes[token]
		sv.mu.RUnlock()
		if lane == nil || lane.IsClosed() {
			if sv.serveDecoy != nil {
				sv.serveDecoy(w, r)
			} else {
				w.WriteHeader(http.StatusGone)
			}
			return
		}
		seq, _ := strconv.ParseUint(r.URL.Query().Get("seq"), 10, 64)
		if err := lane.ingestPost(io.LimitReader(r.Body, maxH3PostBodyBytes), seq); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		if sv.serveDecoy != nil {
			sv.serveDecoy(w, r)
		} else {
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}
}

func (sv *Server) handleRawLane(lane RawLane, remoteAddr string) {
	// Read opaque encrypted client prologue within 10s
	type rdRes struct {
		data []byte
		err  error
	}
	ch := make(chan rdRes, 1)
	go func() {
		d, e := lane.ReadFrame()
		ch <- rdRes{d, e}
	}()
	var prologue []byte
	select {
	case res := <-ch:
		if res.err != nil {
			_ = lane.Close()
			return
		}
		prologue = res.data
	case <-time.After(10 * time.Second):
		_ = lane.Close()
		return
	}

	dp, err := ParseClientPrologue(prologue, sv.psk, sv.replay)
	if err != nil {
		// Silent close on auth/replay failure — active probers get zero protocol bytes!
		_ = lane.Close()
		return
	}

	if dp.Mode == ModeAttachLane {
		sv.mu.RLock()
		sess := sv.sessions[dp.SessionID]
		sv.mu.RUnlock()
		if sess == nil || sess.closed.Load() {
			resp, _, _ := BuildServerResponse(dp, sv.psk, HSStatusUnknownSess, nil)
			if len(resp) > 0 {
				_ = lane.WriteFrame(resp)
			}
			_ = lane.Close()
			return
		}
		resp, _, err := BuildServerResponse(dp, sv.psk, HSStatusOK, nil)
		if err != nil || lane.WriteFrame(resp) != nil {
			_ = lane.Close()
			return
		}
		done := make(chan struct{})
		if err := sess.AddLane(dp.LaneID, lane, func() { close(done) }); err != nil {
			_ = lane.Close()
			return
		}
		<-done
		return
	}

	resp, keys, err := BuildServerResponse(dp, sv.psk, HSStatusOK, sv.tickets)
	if err != nil {
		_ = lane.Close()
		return
	}

	sess := NewSession(dp.SessionID, false, keys, remoteAddr, 0)
	if dp.Tuning.Present {
		sess.ApplyRuntimeTuning(dp.Tuning)
	}
	sess.SetHandlers(
		func(ctx context.Context, st *Stream, addr Address, initData []byte) {
			if sv.onStream != nil {
				sv.onStream(ctx, sess, st, addr, initData)
			} else {
				_ = st.Close()
			}
		},
		func(flowID uint32, addr Address, payload []byte) {
			if sv.onUDP != nil {
				sv.onUDP(sess, flowID, addr, payload)
			}
		},
		func(payload []byte) {
			if sv.onSync != nil {
				sv.onSync(sess, payload)
			}
		},
	)

	// Publish session BEFORE sending handshake ACK so immediate sibling ModeAttachLane calls never race!
	sv.mu.Lock()
	old := sv.sessions[dp.SessionID]
	sv.sessions[dp.SessionID] = sess
	sv.mu.Unlock()

	if err := lane.WriteFrame(resp); err != nil {
		sv.mu.Lock()
		if cur, ok := sv.sessions[dp.SessionID]; ok && cur == sess {
			if old != nil {
				sv.sessions[dp.SessionID] = old
			} else {
				delete(sv.sessions, dp.SessionID)
			}
		}
		sv.mu.Unlock()
		_ = sess.Close()
		_ = lane.Close()
		return
	}
	if old != nil {
		go old.Close()
	}

	done := make(chan struct{})
	if err := sess.AddLane(dp.LaneID, lane, func() { close(done) }); err != nil {
		_ = lane.Close()
		return
	}
	// Issue a fresh 0-RTT resumption ticket right after handshake completes!
	if ticket := sv.tickets.Issue(keys.RatchetRoot); len(ticket) > 0 {
		sess.SendTicket(ticket)
	}
	sv.mu.RLock()
	onStart := sv.onSessionStart
	sv.mu.RUnlock()
	if onStart != nil {
		go onStart(sess)
	}
	<-done
}

// ---------------------------------------------------------------------------
// CLIENT-SIDE HANDSHAKE & MULTI-LANE DIALER
// ---------------------------------------------------------------------------

// DialSession opens a brand-new standalone PHANTOM session (Lane 0) using Noise PQ + optional 0-RTT ticket.
func DialSession(
	ctx context.Context,
	ep carrier.Endpoint,
	hsCfg HandshakeConfig,
	useH3 bool,
	timeout time.Duration,
	cachedTicket []byte,
	cachedRoot [32]byte,
	onLaneClosed func(),
) (*Session, error) {
	t0 := time.Now()
	var lane RawLane
	var err error
	alpn := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
	if useH3 {
		lane, err = DialH3Lane(ctx, ep, hsCfg.PSK, timeout)
		if err != nil {
			// Clean fallback to uTLS full-duplex binary if UDP-443 is blocked on current network
			lane, err = DialBinaryLane(ctx, ep, timeout)
		}
	} else if alpn == "h2" {
		lane, err = DialH2Lane(ctx, ep, hsCfg.PSK, timeout)
		if err != nil {
			lane, err = DialBinaryLane(ctx, ep, timeout)
		}
	} else {
		lane, err = DialBinaryLane(ctx, ep, timeout)
	}
	if err != nil {
		return nil, err
	}

	var sid [16]byte
	_, _ = rand.Read(sid[:])
	mode := ModeNewSession
	if len(cachedTicket) > 0 {
		mode = ModeZeroRTT
	}

	prologue, st, err := BuildClientPrologue(hsCfg, mode, sid, 0, cachedTicket, cachedRoot)
	if err != nil {
		_ = lane.Close()
		return nil, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = lane.Close() })
	if err := lane.WriteFrame(prologue); err != nil {
		stopClose()
		_ = lane.Close()
		return nil, err
	}
	respWire, err := lane.ReadFrame()
	if !stopClose() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = lane.Close()
		return nil, err
	}
	_, keys, err := ParseServerResponse(respWire, hsCfg.PSK, st)
	if err != nil {
		_ = lane.Close()
		return nil, err
	}

	hsMs := time.Since(t0).Milliseconds()
	sess := NewSession(sid, true, keys, ep.Name, hsMs)
	sni := carrier.EffectiveSNI(ep, "")
	if sni == "" {
		if _, h, _, perr := carrier.ParseTargetHostPort(ep.URL); perr == nil {
			sni = h
		}
	}
	if acc, pubName, _ := carrier.ActiveECHInfo(sni); acc {
		sess.SetECHInfo(true, pubName)
	}
	if err := sess.AddLane(0, lane, onLaneClosed); err != nil {
		_ = sess.Close()
		return nil, err
	}
	return sess, nil
}

// AttachLane attaches an additional parallel lane (uTLS binary or UDP-443 HTTP/3 QUIC) to an active Session.
func AttachLane(
	ctx context.Context,
	sess *Session,
	ep carrier.Endpoint,
	psk []byte,
	laneID uint32,
	useH3 bool,
	timeout time.Duration,
	onLaneClosed func(),
) error {
	var lane RawLane
	var err error
	alpn := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
	if useH3 {
		lane, err = DialH3Lane(ctx, ep, psk, timeout)
		if err != nil {
			lane, err = DialBinaryLane(ctx, ep, timeout)
		}
	} else if alpn == "h2" {
		lane, err = DialH2Lane(ctx, ep, psk, timeout)
		if err != nil {
			lane, err = DialBinaryLane(ctx, ep, timeout)
		}
	} else {
		lane, err = DialBinaryLane(ctx, ep, timeout)
	}
	if err != nil {
		return err
	}

	prologue, st, err := BuildClientPrologue(
		HandshakeConfig{PSK: psk, CipherID: sess.keys.CipherID, PQLevel: "off"},
		ModeAttachLane,
		sess.id,
		laneID,
		nil,
		[32]byte{},
	)
	if err != nil {
		_ = lane.Close()
		return err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = lane.Close() })
	if err := lane.WriteFrame(prologue); err != nil {
		stopClose()
		_ = lane.Close()
		return err
	}
	respWire, err := lane.ReadFrame()
	if !stopClose() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = lane.Close()
		return err
	}
	if _, _, err := ParseServerResponse(respWire, psk, st); err != nil {
		_ = lane.Close()
		return err
	}
	return sess.AddLane(laneID, lane, onLaneClosed)
}

// ProbeEndpoint performs a zero-orphan-session authenticated standalone PHANTOM /p handshake probe.
// It verifies PSK auth, stealth TLS/uTLS/ECH/fragmentation dial, and round-trip latency cleanly.
func ProbeEndpoint(ctx context.Context, ep carrier.Endpoint, hsCfg HandshakeConfig, timeout time.Duration) (int64, bool, error) {
	t0 := time.Now()
	lane, err := DialBinaryLane(ctx, ep, timeout)
	if err != nil {
		return -1, false, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = lane.Close() })
	defer func() {
		stopClose()
		_ = lane.Close()
	}()

	var sid [16]byte
	_, _ = rand.Read(sid[:])
	prologue, st, err := BuildClientPrologue(hsCfg, ModeAttachLane, sid, 0, nil, [32]byte{})
	if err != nil {
		return -1, false, err
	}
	if err := lane.WriteFrame(prologue); err != nil {
		return -1, false, err
	}
	respWire, err := lane.ReadFrame()
	if err != nil {
		return -1, false, err
	}
	status, _, err := ParseServerResponse(respWire, hsCfg.PSK, st)
	if err != nil && !errors.Is(err, ErrUnknownSession) {
		return -1, false, err
	}
	if status != HSStatusOK && status != HSStatusUnknownSess {
		return -1, false, ErrAuthFailed
	}
	pqWanted := !strings.EqualFold(strings.TrimSpace(hsCfg.PQLevel), "off")
	return time.Since(t0).Milliseconds(), pqWanted, nil
}
