package spectra

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/http2"
)

// ServerSessionSnapshot is the dashboard telemetry view of one active Spectra server session.
type ServerSessionSnapshot struct {
	ID        [16]byte
	CreatedAt time.Time
	Stats     EngineStats
	Recent    []ConnRecord
}

// ServerSession represents one authenticated Aether-Spectra client session on the exit server.
type ServerSession struct {
	sid             [16]byte
	cipherID        byte
	pqActive        bool
	pqLevel         string
	directMode      bool
	zeroCopyActive  bool
	realityActive   bool
	hasClientTuning bool
	createdAt       time.Time
	remoteAddr      string
	activeProto     atomic.Value // spectra-quic | spectra-reality | spectra-h3-dgram | spectra-h3 | spectra-h2
	udpMode         atomic.Value // datagram | priority-lane | control

	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	closeOnce sync.Once

	directMu sync.RWMutex
	directQC *quic.Conn
	txFlows  *FlowTable
	rxFlows  *FlowTable

	epochMu      sync.RWMutex
	masterSecret [32]byte
	curEpoch     uint32
	epochs       map[uint32][32]byte
	epochSalts   map[uint32][32]byte
	saltReplay   *ReplayCache

	knobMu        sync.RWMutex
	paddingMode   string
	morphMode     string
	windowProfile string

	ctrlHiCh     chan ctrlMsg
	udpSendCh    [2]chan ctrlMsg
	udpTxSeq     atomic.Uint32
	rxDedup      udpDedupWindow
	gamingMode   atomic.Bool
	ctrlCancelMu sync.Mutex
	ctrlCancel   context.CancelFunc
	udpCancelMu  sync.Mutex
	udpCancels   [2]context.CancelFunc
	udpLaneGen   [2]uint64
	udpLaneUp    [2]atomic.Bool
	hasUDPLane   atomic.Bool

	lastActive    atomic.Int64
	activeStreams atomic.Int32
	txBytes       atomic.Uint64
	rxBytes       atomic.Uint64
	streamSeq     atomic.Uint32

	recMu   sync.Mutex
	records []*connRecEntry

	// Per-session rate limiter for bounded internal transport probes (EnvKindProbe)
	probeMu     sync.Mutex
	probeTokens float64
	probeLastAt time.Time
}

func (ss *ServerSession) ID() [16]byte             { return ss.sid }
func (ss *ServerSession) Context() context.Context { return ss.ctx }
func (ss *ServerSession) CreatedAt() time.Time     { return ss.createdAt }
func (ss *ServerSession) HasClientTuning() bool    { return ss.hasClientTuning }
func (ss *ServerSession) touch()                   { ss.lastActive.Store(time.Now().UnixNano()) }

func (ss *ServerSession) SetPaddingMode(m string) {
	ss.knobMu.Lock()
	if strings.TrimSpace(m) != "" {
		ss.paddingMode = strings.ToLower(strings.TrimSpace(m))
	}
	ss.knobMu.Unlock()
}

func (ss *ServerSession) SetMorphMode(m string) {
	ss.knobMu.Lock()
	if strings.TrimSpace(m) != "" {
		ss.morphMode = strings.ToLower(strings.TrimSpace(m))
	}
	ss.knobMu.Unlock()
}

func (ss *ServerSession) SetWindowProfile(w string) {
	ss.knobMu.Lock()
	if strings.TrimSpace(w) != "" {
		ss.windowProfile = strings.ToLower(strings.TrimSpace(w))
		if ss.windowProfile == "gaming" {
			ss.gamingMode.Store(true)
		}
	}
	ss.knobMu.Unlock()
}

func (ss *ServerSession) SetGamingMode(enabled bool) {
	ss.gamingMode.Store(enabled)
}

func (ss *ServerSession) DatagramActive() bool {
	ss.directMu.RLock()
	qc := ss.directQC
	ss.directMu.RUnlock()
	return qc != nil && qc.ConnectionState().SupportsDatagrams.Remote
}

func (ss *ServerSession) currentShaper() PaddingShaper {
	ss.knobMu.RLock()
	ps := PaddingShaper{PaddingMode: ss.paddingMode, MorphMode: ss.morphMode}
	ss.knobMu.RUnlock()
	return ps
}

func (ss *ServerSession) SendUDP(flowID uint32, host string, port uint16, payload []byte) error {
	if ss.closed.Load() {
		return ErrSessionClosed
	}
	addr := Address{Host: host, Port: port}

	// Fast path: Direct VPS RFC 9221 unreliable QUIC datagram!
	if len(payload) <= MaxUnreliableDatagramPayload {
		ss.directMu.RLock()
		qc := ss.directQC
		ss.directMu.RUnlock()
		if qc != nil && qc.ConnectionState().SupportsDatagrams.Remote {
			full := ss.txFlows.ShouldUseFullAddr(flowID, addr)
			wire, err := EncodeDatagram(flowID, addr, payload, full)
			if err == nil {
				if serr := qc.SendDatagram(wire); serr == nil {
					ss.txBytes.Add(uint64(len(payload)))
					return nil
				}
			}
		}
	}

	buf := make([]byte, 4, 4+32+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], flowID)
	var err error
	buf, err = encodeAddress(buf, addr)
	if err != nil {
		return err
	}
	buf = append(buf, payload...)
	if len(buf) > MaxCtrlPayload {
		return errors.New("spectra: udp reply too large")
	}
	ss.txBytes.Add(uint64(len(payload)))

	if ss.hasUDPLane.Load() {
		// In Gaming Mode, mirror tiny critical UDP packets (<= 256B, non-DNS) across both lanes
		// with sequence deduplication to eliminate packet-loss jitter over Cloudflare Edge!
		if ss.gamingMode.Load() && port != 53 && len(payload) <= 256 && ss.udpLaneUp[0].Load() && ss.udpLaneUp[1].Load() {
			seq := ss.udpTxSeq.Add(1)
			dbuf := make([]byte, 4+len(buf))
			binary.BigEndian.PutUint32(dbuf[0:4], seq)
			copy(dbuf[4:], buf)
			msg := ctrlMsg{msgType: CtrlUDPDedup, payload: dbuf}
			select {
			case ss.udpSendCh[0] <- msg:
			default:
			}
			select {
			case ss.udpSendCh[1] <- msg:
			default:
			}
			return nil
		}
		// Isolate Express Interactive UDP (DNS, Gaming, VoIP, small packets) on Slot 0
		// away from Bulk UDP/443 media (YouTube/Instagram QUIC video) on Slot 1!
		slot := 0
		if port == 443 && len(payload) > 600 {
			slot = 1
		}
		if !ss.udpLaneUp[slot].Load() && ss.udpLaneUp[1-slot].Load() {
			slot = 1 - slot
		}
		select {
		case ss.udpSendCh[slot] <- ctrlMsg{msgType: CtrlUDP, payload: buf}:
			return nil
		default:
			return nil
		}
	}
	select {
	case ss.ctrlHiCh <- ctrlMsg{msgType: CtrlUDP, payload: buf}:
		return nil
	default:
		return nil
	}
}

func (ss *ServerSession) SendConfigSync(payload []byte) error {
	if ss.closed.Load() {
		return ErrSessionClosed
	}
	cp := append([]byte(nil), payload...)
	select {
	case ss.ctrlHiCh <- ctrlMsg{msgType: CtrlSync, payload: cp}:
		return nil
	case <-ss.ctx.Done():
		return ErrSessionClosed
	default:
		return nil
	}
}

func (ss *ServerSession) RecordBlockedConn(host string, port uint16) {
	tr, _ := ss.activeProto.Load().(string)
	if tr == "" {
		tr = "spectra-h2"
	}
	rec := &connRecEntry{
		id:        ss.streamSeq.Add(1),
		host:      host,
		port:      port,
		transport: tr,
		startedAt: time.Now().Unix(),
	}
	rec.status.Store(2)
	ss.recordConn(rec)
}

func (ss *ServerSession) recordConn(rec *connRecEntry) {
	ss.recMu.Lock()
	ss.records = append(ss.records, rec)
	if len(ss.records) > 40 {
		ss.records = ss.records[len(ss.records)-40:]
	}
	ss.recMu.Unlock()
}

func (ss *ServerSession) RecentConns() []ConnRecord {
	ss.recMu.Lock()
	out := make([]ConnRecord, 0, len(ss.records))
	for i := len(ss.records) - 1; i >= 0; i-- {
		r := ss.records[i]
		st := "open"
		switch r.status.Load() {
		case 1:
			st = "closed"
		case 2:
			st = "BLOCKED"
		}
		tr, ctrlTr, ulTr, dlTr := r.snapshotTransports()
		out = append(out, ConnRecord{
			ID:                r.id,
			Host:              r.host,
			Port:              r.port,
			Transport:         tr,
			ControlTransport:  ctrlTr,
			UploadTransport:   ulTr,
			DownloadTransport: dlTr,
			Status:            st,
			StartedAt:         r.startedAt,
			TxBytes:           r.txBytes.Load(),
			RxBytes:           r.rxBytes.Load(),
		})
	}
	ss.recMu.Unlock()
	return out
}

func (ss *ServerSession) Stats() EngineStats {
	ss.epochMu.RLock()
	ep := ss.curEpoch
	ss.epochMu.RUnlock()
	ss.knobMu.RLock()
	wp := ss.windowProfile
	ss.knobMu.RUnlock()
	tr, _ := ss.activeProto.Load().(string)
	if tr == "" {
		tr = "spectra-h2"
	}
	um, _ := ss.udpMode.Load().(string)
	return EngineStats{
		Endpoint:       ss.remoteAddr,
		Transport:      tr,
		UDPMode:        um,
		ZeroCopyActive: ss.zeroCopyActive,
		RealityActive:  ss.realityActive,
		Cipher:         CipherName(ss.cipherID),
		PQActive:       ss.pqActive,
		PQLevel:        ss.pqLevel,
		RatchetEpoch:   ep,
		ActiveStreams:  int(ss.activeStreams.Load()),
		TxBytes:        ss.txBytes.Load(),
		RxBytes:        ss.rxBytes.Load(),
		WindowProfile:  wp,
	}
}

func (ss *ServerSession) Close() error {
	ss.closeOnce.Do(func() {
		ss.closed.Store(true)
		ss.cancel()
		ss.ctrlCancelMu.Lock()
		if ss.ctrlCancel != nil {
			ss.ctrlCancel()
		}
		ss.ctrlCancelMu.Unlock()
		ss.udpCancelMu.Lock()
		for i := range ss.udpCancels {
			if ss.udpCancels[i] != nil {
				ss.udpCancels[i]()
				ss.udpCancels[i] = nil
			}
		}
		ss.udpCancelMu.Unlock()
		ss.directMu.Lock()
		qc := ss.directQC
		ss.directQC = nil
		ss.directMu.Unlock()
		if qc != nil {
			_ = qc.CloseWithError(0, "session-closed")
		}
	})
	return nil
}

// ServerRequestCounters tracks authenticated HTTP/2 vs HTTP/3 data, split, and shadow-probe
// requests observed by the server, allowing benchmarks to attribute data transfers without
// interference from concurrent background probes.
type ServerRequestCounters struct {
	DataH2    uint64
	DataH3    uint64
	SplitULH2 uint64
	SplitULH3 uint64
	SplitDLH2 uint64
	SplitDLH3 uint64
	ProbeH2   uint64
	ProbeH3   uint64
}

// Server terminates Aether-Spectra across BOTH Edge Mode (HTTP/3 & HTTP/2 rotating camouflage paths)
// and Direct VPS Mode (Obfuscated Raw QUIC + REALITY Borrowed TLS 1.3 splice).
type Server struct {
	psk         []byte
	serveDecoy  func(http.ResponseWriter, *http.Request)
	onStream    func(ctx context.Context, sess *ServerSession, st *Stream, addr Address)
	onUDP       func(sess *ServerSession, flowID uint32, addr Address, payload []byte)
	onSync      func(sess *ServerSession, payload []byte)
	onSessStart func(sess *ServerSession)
	ttlFn       func() time.Duration

	replay        *ReplayCache
	realityReplay *ReplayCache
	mu            sync.RWMutex
	sessions      map[[16]byte]*ServerSession
	splitMu       sync.Mutex
	splitPairs    map[splitPairKey]*splitPendingPair
	archivedTx    atomic.Uint64
	archivedRx    atomic.Uint64

	reqDataH2    atomic.Uint64
	reqDataH3    atomic.Uint64
	reqSplitULH2 atomic.Uint64
	reqSplitULH3 atomic.Uint64
	reqSplitDLH2 atomic.Uint64
	reqSplitDLH3 atomic.Uint64
	reqProbeH2   atomic.Uint64
	reqProbeH3   atomic.Uint64

	directMu      sync.Mutex
	directQTr     *quic.Transport
	directQList   *quic.Listener
	directUDPConn *net.UDPConn
	directTCPList net.Listener

	stopCh   chan struct{}
	stopOnce sync.Once
}

// RequestCounters returns a consistent snapshot of authenticated data, split, and probe counts.
func (sv *Server) RequestCounters() ServerRequestCounters {
	if sv == nil {
		return ServerRequestCounters{}
	}
	return ServerRequestCounters{
		DataH2:    sv.reqDataH2.Load(),
		DataH3:    sv.reqDataH3.Load(),
		SplitULH2: sv.reqSplitULH2.Load(),
		SplitULH3: sv.reqSplitULH3.Load(),
		SplitDLH2: sv.reqSplitDLH2.Load(),
		SplitDLH3: sv.reqSplitDLH3.Load(),
		ProbeH2:   sv.reqProbeH2.Load(),
		ProbeH3:   sv.reqProbeH3.Load(),
	}
}

func NewServer(
	psk []byte,
	serveDecoy func(http.ResponseWriter, *http.Request),
	onStream func(ctx context.Context, sess *ServerSession, st *Stream, addr Address),
	onUDP func(sess *ServerSession, flowID uint32, addr Address, payload []byte),
	onSync func(sess *ServerSession, payload []byte),
	ttlFn func() time.Duration,
) *Server {
	sv := &Server{
		psk:           append([]byte(nil), psk...),
		serveDecoy:    serveDecoy,
		onStream:      onStream,
		onUDP:         onUDP,
		onSync:        onSync,
		ttlFn:         ttlFn,
		replay:        NewReplayCache(4096, 5*time.Minute),
		realityReplay: NewReplayCache(4096, 5*time.Minute),
		sessions:      make(map[[16]byte]*ServerSession, 64),
		splitPairs:    make(map[splitPairKey]*splitPendingPair, 64),
		stopCh:        make(chan struct{}),
	}
	go sv.gcLoop()
	return sv
}

func (sv *Server) SetOnSessionStart(fn func(sess *ServerSession)) {
	sv.mu.Lock()
	sv.onSessStart = fn
	sv.mu.Unlock()
}

func (sv *Server) decoy(w http.ResponseWriter, r *http.Request) {
	if sv.serveDecoy != nil {
		sv.serveDecoy(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><body>OK</body></html>"))
}

// ServeHTTP handles Edge Mode Spectra requests with ZERO query parameters and ZERO plaintext magic bytes!
// Unauthenticated, non-POST, or malformed requests immediately receive the normal decoy HTML response.
func (sv *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sv.serveHTTPWithMode(w, r, false)
}

func (sv *Server) serveHTTPWithMode(w http.ResponseWriter, r *http.Request, isRealityDirect bool) {
	if r.Method != http.MethodPost {
		sv.decoy(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		sv.decoy(w, r)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))
	plain, nonce, err := ReadEnvelope(r.Body, sv.psk, "spectra-v1-open-c2s", sv.replay)
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil || len(plain) < 2 {
		sv.decoy(w, r)
		return
	}

	switch plain[0] {
	case EnvKindControl:
		sv.handleHTTPControl(w, r, flusher, plain, nonce, isRealityDirect)
	case EnvKindStream:
		sv.handleHTTPStream(w, r, flusher, plain, isRealityDirect)
	case EnvKindSplitUL:
		sv.handleHTTPSplitUL(w, r, flusher, plain)
	case EnvKindSplitDL:
		sv.handleHTTPSplitDL(w, r, flusher, plain)
	case EnvKindUDPLane:
		sv.handleHTTPUDPLane(w, r, flusher, plain)
	case EnvKindProbe:
		sv.handleHTTPProbe(w, r, flusher, plain)
	default:
		sv.decoy(w, r)
	}
}

func detectEdgeProto(r *http.Request, isRealityDirect bool) string {
	if isRealityDirect {
		return "spectra-reality"
	}
	if r.ProtoMajor >= 3 {
		return "spectra-h3"
	}
	if strings.Contains(strings.ToLower(r.Header.Get("CF-Visitor")), "https") && r.Header.Get("CF-Ray") != "" {
		return "spectra-h3"
	}
	return "spectra-h2"
}

func (sv *Server) handleHTTPControl(w http.ResponseWriter, r *http.Request, flusher http.Flusher, plain []byte, nonce [envNonceSize]byte, isRealityDirect bool) {
	req, err := ParseClientControlEnvelope(sv.psk, plain, nonce)
	if err != nil {
		sv.decoy(w, r)
		return
	}

	var sess *ServerSession
	var status byte = HSStatusOK
	var masterSecret [32]byte
	var pqActive bool

	if req.Mode == ModeResume {
		sv.mu.RLock()
		existing := sv.sessions[req.SessionID]
		sv.mu.RUnlock()
		if existing == nil || existing.closed.Load() {
			status = HSStatusUnknownSess
		} else {
			existing.epochMu.RLock()
			ms := existing.masterSecret
			existing.epochMu.RUnlock()
			if !VerifyResumeProof(ms, req.SessionID, req.ClientPub) {
				sv.decoy(w, r)
				return
			}
			sess = existing
			masterSecret = ms
		}
	}

	zeroCopyOK := isRealityDirect && req.DirectMode && req.DirectZeroCopy
	respWire, derivedMaster, pqAct, herr := BuildServerControlReply(sv.psk, req, status, false, zeroCopyOK)
	if herr != nil {
		sv.decoy(w, r)
		return
	}

	var ctrlSC *StreamCipher
	var onStart func(*ServerSession)
	installedNew := false
	if status == HSStatusOK {
		if req.Mode == ModeNewSession {
			masterSecret = derivedMaster
			pqActive = pqAct
			sess, onStart = sv.installSession(req, masterSecret, pqActive, isRealityDirect, zeroCopyOK, isRealityDirect, r.RemoteAddr, detectEdgeProto(r, isRealityDirect), "priority-lane", nil)
			installedNew = true
		}
		var cerr error
		ctrlSC, cerr = NewStreamCipher(masterSecret, req.ClientNonce[:], sess.cipherID, true, "ctrl")
		if cerr != nil {
			if installedNew {
				sv.rollbackSession(sess)
			}
			sv.decoy(w, r)
			return
		}
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, werr := w.Write(respWire); werr != nil {
		if installedNew {
			sv.rollbackSession(sess)
		}
		return
	}
	flusher.Flush()

	if status != HSStatusOK {
		return
	}
	if onStart != nil {
		onStart(sess)
	}
	sv.runControlSessionLoop(r.Context(), sess, ctrlSC, r.Body, func(wire []byte) error {
		if _, err := w.Write(wire); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	})
}

func (sv *Server) handleHTTPStream(w http.ResponseWriter, r *http.Request, flusher http.Flusher, plain []byte, isRealityDirect bool) {
	openReq, err := ParseStreamOpenEnvelope(plain)
	if err != nil {
		sv.decoy(w, r)
		return
	}
	sess, sc, ok := sv.authorizeStreamOpen(openReq)
	if !ok {
		sv.decoy(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	// CRITICAL CF TUNNEL RULE: flush a non-empty encrypted 0-byte ready chunk immediately on 200 OK
	// before dialing the remote destination, so cloudflared / Cloudflare Edge delivers 200 headers
	// without buffering or deadlocking client Read(). 100% zero-magic and backward-compatible!
	if readyWire, rerr := sc.EncodeChunk(nil, nil, 0, 0); rerr == nil {
		if _, werr := w.Write(readyWire); werr != nil {
			return
		}
	}
	flusher.Flush()

	if r.ProtoMajor >= 3 {
		sv.reqDataH3.Add(1)
	} else {
		sv.reqDataH2.Add(1)
	}
	ctrlTr, _ := sess.activeProto.Load().(string)
	rec := &connRecEntry{
		id:               sess.streamSeq.Add(1),
		host:             openReq.Addr.Host,
		port:             openReq.Addr.Port,
		transport:        detectEdgeProto(r, isRealityDirect),
		controlTransport: ctrlTr,
		startedAt:        time.Now().Unix(),
	}
	sess.recordConn(rec)
	sess.activeStreams.Add(1)

	st := newServerHTTPStream(
		r.Context(),
		r.Body,
		w,
		flusher,
		openReq.Addr,
		sc,
		isRealityDirect && sess.directMode,
		isRealityDirect && sess.zeroCopyActive && openReq.ZeroCopyReq,
		openReq.InitialData,
		sess.currentShaper,
		func(n int64) {
			sess.txBytes.Add(uint64(n))
			rec.txBytes.Add(uint64(n))
			sess.touch()
		},
		func(n int64) {
			sess.rxBytes.Add(uint64(n))
			rec.rxBytes.Add(uint64(n))
			sess.touch()
		},
		func() {
			sess.activeStreams.Add(-1)
			rec.status.Store(1)
		},
	)
	if sv.onStream != nil {
		sv.onStream(st.ctx, sess, st, openReq.Addr)
	}
	_ = st.Close()
}

type splitPairKey struct {
	sid  [16]byte
	salt [12]byte
}

type splitPendingPair struct {
	mu        sync.Mutex
	cancelMu  sync.Mutex // serializes cancelUL registration, invocation, and detach-join on handler exit (R08)
	ulPipe    *asyncPipe
	createdAt time.Time
	paired    bool
	closed    bool
	timer     *time.Timer
	cancelUL  func()
}

func (p *splitPendingPair) stopTimer() {
	p.mu.Lock()
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.mu.Unlock()
}

func (p *splitPendingPair) setUploadCancel(fn func()) {
	p.cancelMu.Lock()
	p.mu.Lock()
	alreadyClosed := p.closed
	if !alreadyClosed {
		p.cancelUL = fn
	} else {
		p.cancelUL = nil
	}
	p.mu.Unlock()
	if alreadyClosed && fn != nil {
		fn()
	}
	p.cancelMu.Unlock()
}

func (p *splitPendingPair) teardown() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.mu.Unlock()
	p.ulPipe.CloseBoth()
	p.cancelMu.Lock()
	cancelUL := p.cancelUL
	p.cancelUL = nil
	if cancelUL != nil {
		cancelUL()
	}
	p.cancelMu.Unlock()
}

func (sv *Server) getOrCreateSplitPair(sid [16]byte, salt [12]byte) *splitPendingPair {
	key := splitPairKey{sid: sid, salt: salt}
	sv.splitMu.Lock()
	if existing, ok := sv.splitPairs[key]; ok {
		existing.paired = true
		delete(sv.splitPairs, key)
		sv.splitMu.Unlock()
		existing.stopTimer()
		return existing
	}
	pair := &splitPendingPair{
		ulPipe:    newAsyncPipe(256 * 1024),
		createdAt: time.Now(),
	}
	sv.splitPairs[key] = pair
	// Sweeps any orphaned unpaired leg after 12s and interrupts its upload HTTP body reader!
	pair.mu.Lock()
	pair.timer = time.AfterFunc(12*time.Second, func() {
		sv.splitMu.Lock()
		cur, stillThere := sv.splitPairs[key]
		if stillThere && cur == pair {
			delete(sv.splitPairs, key)
		}
		sv.splitMu.Unlock()
		if stillThere && cur == pair {
			pair.teardown()
		}
	})
	pair.mu.Unlock()
	sv.splitMu.Unlock()
	return pair
}

func (sv *Server) handleHTTPSplitUL(w http.ResponseWriter, r *http.Request, flusher http.Flusher, plain []byte) {
	openReq, err := ParseStreamOpenEnvelope(plain)
	if err != nil {
		sv.decoy(w, r)
		return
	}
	sess, sc, ok := sv.authorizeStreamOpen(openReq)
	if !ok {
		sv.decoy(w, r)
		return
	}
	if r.ProtoMajor >= 3 {
		sv.reqSplitULH3.Add(1)
	} else {
		sv.reqSplitULH2.Add(1)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if readyWire, rerr := sc.EncodeChunk(nil, nil, 0, 0); rerr == nil {
		if _, werr := w.Write(readyWire); werr != nil {
			return
		}
	}
	flusher.Flush()

	pair := sv.getOrCreateSplitPair(openReq.SessionID, openReq.StreamSalt)
	pair.setUploadCancel(func() {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(-time.Second))
		_ = r.Body.Close()
	})
	defer func() {
		pair.setUploadCancel(nil)
	}()
	buf := make([]byte, 64*1024)
	for {
		n, rerr := r.Body.Read(buf)
		if n > 0 {
			sess.touch()
			if _, werr := pair.ulPipe.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				_ = pair.ulPipe.CloseWrite()
			} else {
				pair.ulPipe.CloseBoth()
			}
			return
		}
	}
}

func (sv *Server) handleHTTPSplitDL(w http.ResponseWriter, r *http.Request, flusher http.Flusher, plain []byte) {
	openReq, err := ParseStreamOpenEnvelope(plain)
	if err != nil {
		sv.decoy(w, r)
		return
	}
	sess, sc, ok := sv.authorizeStreamOpen(openReq)
	if !ok {
		sv.decoy(w, r)
		return
	}
	if r.ProtoMajor >= 3 {
		sv.reqSplitDLH3.Add(1)
	} else {
		sv.reqSplitDLH2.Add(1)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if readyWire, rerr := sc.EncodeChunk(nil, nil, 0, 0); rerr == nil {
		if _, werr := w.Write(readyWire); werr != nil {
			return
		}
	}
	flusher.Flush()

	pair := sv.getOrCreateSplitPair(openReq.SessionID, openReq.StreamSalt)
	defer pair.teardown()

	ctrlTr, _ := sess.activeProto.Load().(string)
	dlTr := detectEdgeProto(r, false)
	rec := &connRecEntry{
		id:                sess.streamSeq.Add(1),
		host:              openReq.Addr.Host,
		port:              openReq.Addr.Port,
		transport:         dlTr + "-split",
		controlTransport:  ctrlTr,
		downloadTransport: dlTr,
		startedAt:         time.Now().Unix(),
	}
	sess.recordConn(rec)
	sess.activeStreams.Add(1)

	st := newServerHTTPStream(
		r.Context(),
		pair.ulPipe,
		w,
		flusher,
		openReq.Addr,
		sc,
		false,
		false,
		nil,
		sess.currentShaper,
		func(n int64) {
			sess.txBytes.Add(uint64(n))
			rec.txBytes.Add(uint64(n))
			sess.touch()
		},
		func(n int64) {
			sess.rxBytes.Add(uint64(n))
			rec.rxBytes.Add(uint64(n))
			sess.touch()
		},
		func() {
			sess.activeStreams.Add(-1)
			rec.status.Store(1)
		},
	)
	st.cancelInput = pair.teardown
	if sv.onStream != nil {
		sv.onStream(st.ctx, sess, st, openReq.Addr)
	}
	_ = st.Close()
}

func (sv *Server) handleHTTPUDPLane(w http.ResponseWriter, r *http.Request, flusher http.Flusher, plain []byte) {
	openReq, err := ParseStreamOpenEnvelope(plain)
	if err != nil {
		sv.decoy(w, r)
		return
	}
	sess, sc, ok := sv.authorizeUDPLane(openReq)
	if !ok {
		sv.decoy(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	// Flush an encrypted 0-byte ready frame immediately so Cloudflare Tunnel delivers 200 OK
	// to openPriorityUDPLane() instead of deadlocking waiting for the first UDP reply!
	if readyWire, rerr := sc.EncodeChunk(nil, nil, 0, 0); rerr == nil {
		if _, werr := w.Write(readyWire); werr != nil {
			return
		}
	}
	flusher.Flush()

	slot := int(openReq.StreamSalt[0] & 1)
	lctx, lcancel := context.WithCancel(r.Context())
	sess.udpCancelMu.Lock()
	if sess.udpCancels[slot] != nil {
		sess.udpCancels[slot]()
	}
	sess.udpLaneGen[slot]++
	myLaneGen := sess.udpLaneGen[slot]
	sess.udpCancels[slot] = lcancel
	sess.udpLaneUp[slot].Store(true)
	sess.hasUDPLane.Store(true)
	sess.udpCancelMu.Unlock()
	sess.udpMode.Store("priority-lane")

	defer func() {
		lcancel()
		sess.udpCancelMu.Lock()
		if sess.udpLaneGen[slot] == myLaneGen {
			sess.udpCancels[slot] = nil
			sess.udpLaneUp[slot].Store(false)
			if !sess.udpLaneUp[0].Load() && !sess.udpLaneUp[1].Load() {
				sess.hasUDPLane.Store(false)
			}
		}
		sess.udpCancelMu.Unlock()
	}()

	var writeMu sync.Mutex
	doneWrite := make(chan struct{})
	go func() {
		defer close(doneWrite)
		laneCh := sess.udpSendCh[slot]
		for {
			select {
			case <-lctx.Done():
				return
			case <-sess.ctx.Done():
				return
			case msg := <-laneCh:
				frame := make([]byte, 1+len(msg.payload))
				frame[0] = msg.msgType
				copy(frame[1:], msg.payload)
				writeMu.Lock()
				wire, cerr := sc.EncodeChunk(nil, frame, 0, 0)
				if cerr == nil {
					_, werr := w.Write(wire)
					if werr == nil {
						flusher.Flush()
					} else {
						writeMu.Unlock()
						lcancel()
						return
					}
				}
				writeMu.Unlock()
			}
		}
	}()

	scratch := make([]byte, 8192)
	for {
		_, payload, rerr := sc.ReadChunk(r.Body, scratch)
		if rerr != nil {
			break
		}
		if len(payload) < 6 {
			continue
		}
		switch payload[0] {
		case CtrlUDP:
			sess.touch()
			sess.rxBytes.Add(uint64(len(payload)))
			flowID := binary.BigEndian.Uint32(payload[1:5])
			addr, n, derr := decodeAddress(payload[5:])
			if derr == nil && sv.onUDP != nil {
				sv.onUDP(sess, flowID, addr, append([]byte(nil), payload[5+n:]...))
			}
		case CtrlUDPDedup:
			if len(payload) < 10 {
				continue
			}
			seq := binary.BigEndian.Uint32(payload[1:5])
			if !sess.rxDedup.Accept(seq) {
				continue
			}
			sess.touch()
			sess.rxBytes.Add(uint64(len(payload)))
			flowID := binary.BigEndian.Uint32(payload[5:9])
			addr, n, derr := decodeAddress(payload[9:])
			if derr == nil && sv.onUDP != nil {
				sv.onUDP(sess, flowID, addr, append([]byte(nil), payload[9+n:]...))
			}
		}
	}
	lcancel()
	<-doneWrite
}

// ---------------------------------------------------------------------------
// DIRECT VPS MODE: OBFUSCATED RAW QUIC + REALITY BORROWED TLS 1.3 LISTENERS
// ---------------------------------------------------------------------------

// StartDirectQUIC starts the Direct VPS Obfuscated Raw QUIC + RFC 9221 Datagram listener.
func (sv *Server) StartDirectQUIC(ctx context.Context, udpAddr, coverSNI string) (net.Addr, error) {
	la, err := net.ResolveUDPAddr("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", la)
	if err != nil {
		return nil, err
	}
	_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)

	tlsCfg, err := generateEphemeralServerTLS(coverSNI, []string{"h3"})
	if err != nil {
		_ = udpConn.Close()
		return nil, err
	}
	maskedPC := NewMaskedPacketConn(udpConn, sv.psk)
	qtr := &quic.Transport{Conn: maskedPC}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout:           5 * time.Second,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                20 * time.Second,
		MaxIncomingStreams:             128,
		EnableDatagrams:                true,
		InitialStreamReceiveWindow:     2 * 1024 * 1024,
		MaxStreamReceiveWindow:         16 * 1024 * 1024,
		InitialConnectionReceiveWindow: 6 * 1024 * 1024,
		MaxConnectionReceiveWindow:     32 * 1024 * 1024,
	}
	ln, err := qtr.Listen(tlsCfg, quicCfg)
	if err != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, err
	}

	sv.directMu.Lock()
	sv.directUDPConn = udpConn
	sv.directQTr = qtr
	sv.directQList = ln
	sv.directMu.Unlock()

	go func() {
		for {
			qc, aerr := ln.Accept(ctx)
			if aerr != nil {
				return
			}
			go sv.serveDirectQUICConn(ctx, qc)
		}
	}()
	return udpConn.LocalAddr(), nil
}

func (sv *Server) serveDirectQUICConn(ctx context.Context, qc *quic.Conn) {
	defer func() { _ = qc.CloseWithError(0, "done") }()

	// Stream 0 MUST be the zero-magic Control Handshake stream.
	hsCtx, hsCancel := context.WithTimeout(ctx, 5*time.Second)
	ctrlStream, err := qc.AcceptStream(hsCtx)
	hsCancel()
	if err != nil {
		return
	}
	_ = ctrlStream.SetReadDeadline(time.Now().Add(5 * time.Second))
	plain, nonce, err := ReadEnvelope(ctrlStream, sv.psk, "spectra-v1-open-c2s", sv.replay)
	_ = ctrlStream.SetReadDeadline(time.Time{})
	if err != nil || len(plain) < 2 || plain[0] != EnvKindControl {
		_ = ctrlStream.Close()
		return
	}
	req, err := ParseClientControlEnvelope(sv.psk, plain, nonce)
	if err != nil {
		_ = ctrlStream.Close()
		return
	}

	dgramOK := req.DatagramCap && qc.ConnectionState().SupportsDatagrams.Remote
	zeroCopyOK := req.DirectMode && req.DirectZeroCopy
	respWire, masterSecret, pqAct, err := BuildServerControlReply(sv.psk, req, HSStatusOK, dgramOK, zeroCopyOK)
	if err != nil {
		_ = ctrlStream.Close()
		return
	}
	udpMode := "control"
	if dgramOK {
		udpMode = "datagram"
	}
	sess, onStart := sv.installSession(req, masterSecret, pqAct, true, zeroCopyOK, false, qc.RemoteAddr().String(), "spectra-quic", udpMode, qc)
	ctrlSC, err := NewStreamCipher(masterSecret, req.ClientNonce[:], sess.cipherID, true, "ctrl")
	if err != nil {
		sv.rollbackSession(sess)
		_ = ctrlStream.Close()
		return
	}
	if _, err := ctrlStream.Write(respWire); err != nil {
		sv.rollbackSession(sess)
		_ = ctrlStream.Close()
		return
	}
	defer func() {
		sv.removeSession(sess)
	}()
	if onStart != nil {
		onStart(sess)
	}

	// RFC 9221 unreliable UDP datagram receive loop!
	if dgramOK {
		go func() {
			for {
				pkt, derr := qc.ReceiveDatagram(sess.ctx)
				if derr != nil {
					return
				}
				flowID, addr, payload, decErr := DecodeDatagram(pkt, sess.rxFlows)
				if decErr != nil {
					continue
				}
				sess.touch()
				sess.rxBytes.Add(uint64(len(payload)))
				if sv.onUDP != nil {
					sv.onUDP(sess, flowID, addr, append([]byte(nil), payload...))
				}
			}
		}()
	}

	// Accept 1:1 native QUIC data streams concurrently while control loop runs!
	go func() {
		for {
			qs, aerr := qc.AcceptStream(sess.ctx)
			if aerr != nil {
				return
			}
			go sv.serveDirectQUICStream(sess, qs)
		}
	}()

	sv.runControlSessionLoop(sess.ctx, sess, ctrlSC, ctrlStream, func(wire []byte) error {
		_, werr := ctrlStream.Write(wire)
		return werr
	})
}

func (sv *Server) serveDirectQUICStream(sess *ServerSession, qs *quic.Stream) {
	_ = qs.SetReadDeadline(time.Now().Add(5 * time.Second))
	plain, _, err := ReadEnvelope(qs, sv.psk, "spectra-v1-open-c2s", sv.replay)
	_ = qs.SetReadDeadline(time.Time{})
	if err != nil || len(plain) < 2 || plain[0] != EnvKindStream {
		qs.CancelRead(0)
		qs.CancelWrite(0)
		_ = qs.Close()
		return
	}
	openReq, err := ParseStreamOpenEnvelope(plain)
	if err != nil || openReq.SessionID != sess.sid {
		qs.CancelRead(0)
		qs.CancelWrite(0)
		_ = qs.Close()
		return
	}
	_, sc, ok := sv.authorizeStreamOpen(openReq)
	if !ok {
		qs.CancelRead(0)
		qs.CancelWrite(0)
		_ = qs.Close()
		return
	}

	rec := &connRecEntry{
		id:        sess.streamSeq.Add(1),
		host:      openReq.Addr.Host,
		port:      openReq.Addr.Port,
		transport: "spectra-quic",
		startedAt: time.Now().Unix(),
	}
	sess.recordConn(rec)
	sess.activeStreams.Add(1)

	st := newServerQUICStream(
		sess.ctx,
		qs,
		openReq.Addr,
		sc,
		sess.zeroCopyActive && openReq.ZeroCopyReq,
		openReq.InitialData,
		sess.currentShaper,
		func(n int64) {
			sess.txBytes.Add(uint64(n))
			rec.txBytes.Add(uint64(n))
			sess.touch()
		},
		func(n int64) {
			sess.rxBytes.Add(uint64(n))
			rec.rxBytes.Add(uint64(n))
			sess.touch()
		},
		func() {
			sess.activeStreams.Add(-1)
			rec.status.Store(1)
		},
	)
	if sv.onStream != nil {
		sv.onStream(st.ctx, sess, st, openReq.Addr)
	}
	_ = st.Close()
}

// StartDirectReality starts the Direct VPS REALITY Borrowed TLS 1.3 TCP listener.
// Unauthorized clients and active DPI probes are spliced verbatim to realityDest!
func (sv *Server) StartDirectReality(ctx context.Context, tcpAddr, realityDest, coverSNI string) (net.Addr, error) {
	ln, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		return nil, err
	}
	if coverSNI == "" {
		if h, _, serr := net.SplitHostPort(realityDest); serr == nil && h != "" {
			coverSNI = h
		} else if realityDest != "" {
			coverSNI = realityDest
		} else {
			coverSNI = "www.microsoft.com"
		}
	}
	tlsCfg, err := generateEphemeralServerTLS(coverSNI, []string{"h2"})
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	sv.directMu.Lock()
	sv.directTCPList = ln
	sv.directMu.Unlock()

	h2Srv := &http2.Server{
		MaxConcurrentStreams: 128,
		IdleTimeout:          90 * time.Second,
	}
	h2Handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sv.serveHTTPWithMode(w, r, true)
	})

	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go HandleRealityConn(ctx, conn, sv.psk, sv.realityReplay, tlsCfg, realityDest, func(tc *tls.Conn) {
				h2Srv.ServeConn(tc, &http2.ServeConnOpts{
					Context: ctx,
					Handler: h2Handler,
				})
			})
		}
	}()
	return ln.Addr(), nil
}

func (sv *Server) installSession(
	req *DecodedClientHandshake,
	masterSecret [32]byte,
	pqActive, directMode, zeroCopyActive, realityActive bool,
	remoteAddr, activeProto, udpMode string,
	directQC *quic.Conn,
) (*ServerSession, func(*ServerSession)) {
	sctx, scancel := context.WithCancel(context.Background())
	sess := &ServerSession{
		sid:             req.SessionID,
		cipherID:        req.CipherID,
		pqActive:        pqActive,
		pqLevel:         req.PQLevel,
		directMode:      directMode,
		zeroCopyActive:  zeroCopyActive,
		realityActive:   realityActive,
		hasClientTuning: req.Tuning.Present,
		createdAt:       time.Now(),
		remoteAddr:      remoteAddr,
		ctx:             sctx,
		cancel:          scancel,
		directQC:        directQC,
		txFlows:         NewFlowTable(),
		rxFlows:         NewFlowTable(),
		masterSecret:    masterSecret,
		curEpoch:        1,
		epochs:          map[uint32][32]byte{1: masterSecret},
		saltReplay:      NewReplayCache(4096, 10*time.Minute),
		paddingMode:     "balanced",
		morphMode:       "off",
		windowProfile:   "auto",
		ctrlHiCh:        make(chan ctrlMsg, 128),
		udpSendCh:       [2]chan ctrlMsg{make(chan ctrlMsg, 1024), make(chan ctrlMsg, 1024)},
	}
	sess.activeProto.Store(activeProto)
	sess.udpMode.Store(udpMode)
	sess.touch()

	if req.Tuning.Present {
		if req.Tuning.PaddingMode != "" {
			sess.paddingMode = req.Tuning.PaddingMode
		}
		if req.Tuning.MorphMode != "" {
			sess.morphMode = req.Tuning.MorphMode
		}
		if req.Tuning.WindowProfile != "" {
			sess.windowProfile = req.Tuning.WindowProfile
		}
	}

	sv.mu.Lock()
	sv.sessions[sess.sid] = sess
	onStart := sv.onSessStart
	sv.mu.Unlock()
	return sess, onStart
}

func (sv *Server) rollbackSession(sess *ServerSession) {
	if sess == nil {
		return
	}
	sv.mu.Lock()
	if cur, ok := sv.sessions[sess.sid]; ok && cur == sess {
		delete(sv.sessions, sess.sid)
	}
	sv.mu.Unlock()
	_ = sess.Close()
}

func (sv *Server) authorizeStreamOpen(openReq *DecodedStreamOpen) (*ServerSession, *StreamCipher, bool) {
	sv.mu.RLock()
	sess := sv.sessions[openReq.SessionID]
	sv.mu.RUnlock()
	if sess == nil || sess.closed.Load() {
		return nil, nil, false
	}
	var saltKey [24]byte
	copy(saltKey[:12], openReq.StreamSalt[:])
	binary.BigEndian.PutUint32(saltKey[12:16], openReq.Epoch)
	saltKey[16] = openReq.Kind // Separate replay namespace for Split UL (0x04) vs DL (0x05) legs
	if !sess.saltReplay.CheckAndAdd(saltKey) {
		return nil, nil, false
	}
	sess.epochMu.RLock()
	epKey, ok := sess.epochs[openReq.Epoch]
	sess.epochMu.RUnlock()
	if !ok {
		return nil, nil, false
	}
	sc, err := NewStreamCipher(epKey, openReq.StreamSalt[:], sess.cipherID, true, "data")
	if err != nil {
		return nil, nil, false
	}
	sess.touch()
	return sess, sc, true
}

func (sv *Server) authorizeUDPLane(openReq *DecodedStreamOpen) (*ServerSession, *StreamCipher, bool) {
	sv.mu.RLock()
	sess := sv.sessions[openReq.SessionID]
	sv.mu.RUnlock()
	if sess == nil || sess.closed.Load() {
		return nil, nil, false
	}
	var saltKey [24]byte
	copy(saltKey[:12], openReq.StreamSalt[:])
	binary.BigEndian.PutUint32(saltKey[12:16], openReq.Epoch)
	saltKey[16] = EnvKindUDPLane
	if !sess.saltReplay.CheckAndAdd(saltKey) {
		return nil, nil, false
	}
	sess.epochMu.RLock()
	epKey, ok := sess.epochs[openReq.Epoch]
	sess.epochMu.RUnlock()
	if !ok {
		return nil, nil, false
	}
	sc, err := NewStreamCipher(epKey, openReq.StreamSalt[:], sess.cipherID, true, "udp")
	if err != nil {
		return nil, nil, false
	}
	sess.touch()
	return sess, sc, true
}

func (sv *Server) authorizeProbe(openReq *DecodedStreamOpen) (*ServerSession, *StreamCipher, bool) {
	sv.mu.RLock()
	sess := sv.sessions[openReq.SessionID]
	sv.mu.RUnlock()
	if sess == nil || sess.closed.Load() {
		return nil, nil, false
	}
	var saltKey [24]byte
	copy(saltKey[:12], openReq.StreamSalt[:])
	binary.BigEndian.PutUint32(saltKey[12:16], openReq.Epoch)
	saltKey[16] = EnvKindProbe
	if !sess.saltReplay.CheckAndAdd(saltKey) {
		return nil, nil, false
	}
	sess.epochMu.RLock()
	epKey, ok := sess.epochs[openReq.Epoch]
	sess.epochMu.RUnlock()
	if !ok {
		return nil, nil, false
	}
	sc, err := NewStreamCipher(epKey, openReq.StreamSalt[:], sess.cipherID, true, "probe")
	if err != nil {
		return nil, nil, false
	}
	sess.touch()
	return sess, sc, true
}

var probeZeroChunk [MaxChunkPayload]byte

func (ss *ServerSession) allowProbeToken(now time.Time) bool {
	ss.probeMu.Lock()
	defer ss.probeMu.Unlock()
	if ss.probeLastAt.IsZero() {
		ss.probeTokens = 2.0
		ss.probeLastAt = now
	} else {
		elapsed := now.Sub(ss.probeLastAt).Seconds()
		if elapsed > 0 {
			ss.probeTokens += elapsed / 4.0
			if ss.probeTokens > 2.0 {
				ss.probeTokens = 2.0
			}
			ss.probeLastAt = now
		}
	}
	if ss.probeTokens < 1.0 {
		return false
	}
	ss.probeTokens -= 1.0
	return true
}

func (sv *Server) handleHTTPProbe(w http.ResponseWriter, r *http.Request, flusher http.Flusher, plain []byte) {
	openReq, err := ParseStreamOpenEnvelope(plain)
	if err != nil {
		sv.decoy(w, r)
		return
	}
	sess, sc, ok := sv.authorizeProbe(openReq)
	if !ok {
		sv.decoy(w, r)
		return
	}
	if r.ProtoMajor >= 3 {
		sv.reqProbeH3.Add(1)
	} else {
		sv.reqProbeH2.Add(1)
	}

	reqBytes := DefaultShadowProbeBytes
	if len(openReq.InitialData) >= 4 {
		n := int(binary.BigEndian.Uint32(openReq.InitialData[:4]))
		if n < MinShadowProbeBytes {
			n = MinShadowProbeBytes
		} else if n > MaxShadowProbeBytes {
			n = MaxShadowProbeBytes
		}
		reqBytes = n
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if !sess.allowProbeToken(time.Now()) {
		if finWire, cerr := sc.EncodeChunk(nil, nil, FlagFIN, 0); cerr == nil {
			_, _ = w.Write(finWire)
			flusher.Flush()
		}
		return
	}

	// Flush 0-byte encrypted ready chunk immediately for Cloudflare Tunnel full-duplex compatibility.
	if readyWire, cerr := sc.EncodeChunk(nil, nil, 0, 0); cerr == nil {
		if _, werr := w.Write(readyWire); werr != nil {
			return
		}
	}
	flusher.Flush()

	ctx := r.Context()
	wireBuf := make([]byte, 0, MaxChunkPayload+64)
	remaining := reqBytes
	for remaining > 0 {
		if ctx.Err() != nil || sess.ctx.Err() != nil || sess.closed.Load() {
			return
		}
		n := MaxChunkPayload
		if remaining < n {
			n = remaining
		}
		var flags byte
		if remaining == n {
			flags = FlagFIN
		}
		wire, cerr := sc.EncodeChunk(wireBuf[:0], probeZeroChunk[:n], flags, 0)
		if cerr != nil {
			return
		}
		if _, werr := w.Write(wire); werr != nil {
			return
		}
		flusher.Flush()
		sess.txBytes.Add(uint64(n))
		sess.touch()
		remaining -= n
	}
}

func (sv *Server) runControlSessionLoop(parentCtx context.Context, sess *ServerSession, sc *StreamCipher, r io.Reader, writeWire func([]byte) error) {
	cctx, ccancel := context.WithCancel(parentCtx)
	sess.ctrlCancelMu.Lock()
	if sess.ctrlCancel != nil {
		sess.ctrlCancel()
	}
	sess.ctrlCancel = ccancel
	sess.ctrlCancelMu.Unlock()
	defer ccancel()

	var writeMu sync.Mutex
	doneWrite := make(chan struct{})
	go func() {
		defer close(doneWrite)
		for {
			select {
			case <-cctx.Done():
				return
			case <-sess.ctx.Done():
				return
			case msg := <-sess.ctrlHiCh:
				frame := make([]byte, 1+len(msg.payload))
				frame[0] = msg.msgType
				copy(frame[1:], msg.payload)
				writeMu.Lock()
				wire, err := sc.EncodeChunk(nil, frame, 0, 0)
				if err == nil {
					if werr := writeWire(wire); werr != nil {
						writeMu.Unlock()
						ccancel()
						return
					}
				}
				writeMu.Unlock()
			}
		}
	}()

	scratch := make([]byte, 8192)
	for {
		_, payload, err := sc.ReadChunk(r, scratch)
		if err != nil {
			break
		}
		if len(payload) == 0 {
			continue
		}
		sess.touch()
		msgType := payload[0]
		body := payload[1:]

		switch msgType {
		case CtrlPing:
			cp := append([]byte(nil), body...)
			select {
			case sess.ctrlHiCh <- ctrlMsg{msgType: CtrlPong, payload: cp}:
			default:
			}
		case CtrlUDP:
			if len(body) >= 5 {
				flowID := binary.BigEndian.Uint32(body[0:4])
				addr, n, derr := decodeAddress(body[4:])
				if derr == nil && sv.onUDP != nil {
					sess.rxBytes.Add(uint64(len(body[4+n:])))
					sv.onUDP(sess, flowID, addr, append([]byte(nil), body[4+n:]...))
				}
			}
		case CtrlUDPDedup:
			if len(body) >= 9 {
				seq := binary.BigEndian.Uint32(body[0:4])
				if sess.rxDedup.Accept(seq) {
					flowID := binary.BigEndian.Uint32(body[4:8])
					addr, n, derr := decodeAddress(body[8:])
					if derr == nil && sv.onUDP != nil {
						sess.rxBytes.Add(uint64(len(body[8+n:])))
						sv.onUDP(sess, flowID, addr, append([]byte(nil), body[8+n:]...))
					}
				}
			}
		case CtrlSync:
			if sv.onSync != nil && len(body) > 0 {
				sv.onSync(sess, append([]byte(nil), body...))
			}
		case CtrlRekey:
			if len(body) >= 36 {
				nextEp := binary.BigEndian.Uint32(body[0:4])
				var salt [32]byte
				copy(salt[:], body[4:36])
				shouldAck := false
				sess.epochMu.Lock()
				if nextEp == sess.curEpoch+1 {
					curKey := sess.epochs[sess.curEpoch]
					nextKey := DeriveNextEpoch(curKey, nextEp, salt)
					sess.curEpoch = nextEp
					sess.epochs[nextEp] = nextKey
					if sess.epochSalts == nil {
						sess.epochSalts = make(map[uint32][32]byte, 4)
					}
					sess.epochSalts[nextEp] = salt
					if len(sess.epochs) > 4 {
						for k := range sess.epochs {
							if k+3 < sess.curEpoch {
								delete(sess.epochs, k)
								delete(sess.epochSalts, k)
							}
						}
					}
					shouldAck = true
				} else if prevSalt, ok := sess.epochSalts[nextEp]; ok && prevSalt == salt {
					// Idempotent retry carrying the exact salt already installed for nextEp.
					shouldAck = true
				}
				sess.epochMu.Unlock()
				if shouldAck {
					var ack [4]byte
					binary.BigEndian.PutUint32(ack[:], nextEp)
					select {
					case sess.ctrlHiCh <- ctrlMsg{msgType: CtrlRekeyAck, payload: ack[:]}:
					default:
					}
				}
			}
		}
	}
	ccancel()
	<-doneWrite
}

func (sv *Server) removeSession(sess *ServerSession) {
	if sess == nil {
		return
	}
	sv.mu.Lock()
	if sv.sessions[sess.sid] == sess {
		delete(sv.sessions, sess.sid)
		sv.archivedTx.Add(sess.txBytes.Load())
		sv.archivedRx.Add(sess.rxBytes.Load())
	}
	sv.mu.Unlock()
	_ = sess.Close()
}

func (sv *Server) gcLoop() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-sv.stopCh:
			return
		case <-ticker.C:
			ttl := 90 * time.Second
			if sv.ttlFn != nil {
				if d := sv.ttlFn(); d >= 30*time.Second {
					ttl = d
				}
			}
			cutoff := time.Now().Add(-ttl).UnixNano()
			sv.mu.Lock()
			var stale []*ServerSession
			for sid, sess := range sv.sessions {
				if sess.closed.Load() || (sess.activeStreams.Load() <= 0 && sess.lastActive.Load() < cutoff) {
					delete(sv.sessions, sid)
					sv.archivedTx.Add(sess.txBytes.Load())
					sv.archivedRx.Add(sess.rxBytes.Load())
					stale = append(stale, sess)
				}
			}
			sv.mu.Unlock()
			for _, sess := range stale {
				_ = sess.Close()
			}
		}
	}
}

func (sv *Server) Snapshots() []ServerSessionSnapshot {
	sv.mu.RLock()
	out := make([]ServerSessionSnapshot, 0, len(sv.sessions))
	for _, sess := range sv.sessions {
		if sess.closed.Load() {
			continue
		}
		out = append(out, ServerSessionSnapshot{
			ID:        sess.sid,
			CreatedAt: sess.createdAt,
			Stats:     sess.Stats(),
			Recent:    sess.RecentConns(),
		})
	}
	sv.mu.RUnlock()
	return out
}

func (sv *Server) Totals() (tx, rx uint64) {
	tx = sv.archivedTx.Load()
	rx = sv.archivedRx.Load()
	sv.mu.RLock()
	for _, sess := range sv.sessions {
		tx += sess.txBytes.Load()
		rx += sess.rxBytes.Load()
	}
	sv.mu.RUnlock()
	return tx, rx
}

func (sv *Server) ArchivedBytes() (tx, rx uint64) {
	return sv.archivedTx.Load(), sv.archivedRx.Load()
}

func (sv *Server) BroadcastSync(payload []byte, excludeID [16]byte) {
	sv.mu.RLock()
	list := make([]*ServerSession, 0, len(sv.sessions))
	for id, sess := range sv.sessions {
		if excludeID != ([16]byte{}) && id == excludeID {
			continue
		}
		list = append(list, sess)
	}
	sv.mu.RUnlock()
	for _, sess := range list {
		_ = sess.SendConfigSync(payload)
	}
}

func (sv *Server) KickSession(idPrefix string) bool {
	pref := strings.ToLower(strings.TrimSpace(idPrefix))
	if pref == "" {
		return false
	}
	var kicked *ServerSession
	sv.mu.Lock()
	for sid, sess := range sv.sessions {
		if strings.HasPrefix(fmt.Sprintf("%x", sid[:6]), pref) {
			kicked = sess
			delete(sv.sessions, sid)
			sv.archivedTx.Add(sess.txBytes.Load())
			sv.archivedRx.Add(sess.rxBytes.Load())
			break
		}
	}
	sv.mu.Unlock()
	if kicked != nil {
		_ = kicked.Close()
		return true
	}
	return false
}

func (sv *Server) BroadcastConfigSync(payload []byte) {
	sv.mu.RLock()
	list := make([]*ServerSession, 0, len(sv.sessions))
	for _, sess := range sv.sessions {
		list = append(list, sess)
	}
	sv.mu.RUnlock()
	for _, sess := range list {
		_ = sess.SendConfigSync(payload)
	}
}

func (sv *Server) ApplyRuntimeSettings(paddingMode, morphMode, windowProfile string) {
	sv.mu.RLock()
	list := make([]*ServerSession, 0, len(sv.sessions))
	for _, sess := range sv.sessions {
		list = append(list, sess)
	}
	sv.mu.RUnlock()
	for _, sess := range list {
		if !sess.HasClientTuning() {
			sess.SetPaddingMode(paddingMode)
			sess.SetMorphMode(morphMode)
			sess.SetWindowProfile(windowProfile)
		}
	}
}

func (sv *Server) ApplyGamingMode(enabled bool) {
	sv.mu.RLock()
	list := make([]*ServerSession, 0, len(sv.sessions))
	for _, sess := range sv.sessions {
		list = append(list, sess)
	}
	sv.mu.RUnlock()
	for _, sess := range list {
		sess.SetGamingMode(enabled)
	}
}

func (sv *Server) Close() error {
	sv.stopOnce.Do(func() {
		close(sv.stopCh)
		sv.directMu.Lock()
		ql, qt, uc, tl := sv.directQList, sv.directQTr, sv.directUDPConn, sv.directTCPList
		sv.directQList, sv.directQTr, sv.directUDPConn, sv.directTCPList = nil, nil, nil, nil
		sv.directMu.Unlock()
		if ql != nil {
			_ = ql.Close()
		}
		if qt != nil {
			_ = qt.Close()
		}
		if uc != nil {
			_ = uc.Close()
		}
		if tl != nil {
			_ = tl.Close()
		}
		sv.mu.Lock()
		for sid, sess := range sv.sessions {
			delete(sv.sessions, sid)
			_ = sess.Close()
		}
		sv.mu.Unlock()
	})
	return nil
}
