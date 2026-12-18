package quanta

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

// ServerSessionSnapshot is the dashboard telemetry view of one active Quanta server session.
type ServerSessionSnapshot struct {
	ID        [16]byte
	CreatedAt time.Time
	Stats     EngineStats
	Recent    []ConnRecord
}

// ServerSession represents one authenticated Aether-Quanta client session on the exit server.
type ServerSession struct {
	sid             [16]byte
	cipherID        byte
	pqActive        bool
	pqLevel         string
	hasClientTuning bool
	createdAt       time.Time
	remoteAddr      string
	activeProto     atomic.Value // "quanta-h3" | "quanta-h2"

	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	closeOnce sync.Once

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

	ctrlHiCh     chan ctrlMsg // High-priority: Pong, Sync, RekeyAck, DNS (53), small gaming/VoIP UDP
	ctrlSendCh   chan ctrlMsg // Bulk UDP (e.g. YouTube QUIC UDP/443)
	ctrlCancelMu sync.Mutex
	ctrlCancel   context.CancelFunc

	lastActive    atomic.Int64
	activeStreams atomic.Int32
	txBytes       atomic.Uint64
	rxBytes       atomic.Uint64
	streamSeq     atomic.Uint32

	recMu   sync.Mutex
	records []*connRecEntry

	// Per-session rate limiter for bounded internal transport probes (m=p)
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
	}
	ss.knobMu.Unlock()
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
	buf := make([]byte, 4, 4+32+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], flowID)
	var err error
	buf, err = encodeAddress(buf, Address{Host: host, Port: port})
	if err != nil {
		return err
	}
	buf = append(buf, payload...)
	if len(buf) > MaxCtrlPayload {
		return errors.New("quanta: udp reply too large")
	}
	ss.txBytes.Add(uint64(len(payload)))
	ch := ss.ctrlSendCh
	if port == 53 || (port != 443 && len(payload) <= 600) {
		ch = ss.ctrlHiCh
	}
	select {
	case ch <- ctrlMsg{msgType: CtrlUDP, payload: buf}:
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
	tr := "quanta-h3"
	if v, ok := ss.activeProto.Load().(string); ok && v != "" {
		tr = v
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
	tr := "quanta-h3"
	if v, ok := ss.activeProto.Load().(string); ok && v != "" {
		tr = v
	}
	return EngineStats{
		Endpoint:      ss.remoteAddr,
		Transport:     tr,
		Cipher:        CipherName(ss.cipherID),
		PQActive:      ss.pqActive,
		PQLevel:       ss.pqLevel,
		RatchetEpoch:  ep,
		ActiveStreams: int(ss.activeStreams.Load()),
		TxBytes:       ss.txBytes.Load(),
		RxBytes:       ss.rxBytes.Load(),
		WindowProfile: wp,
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
	})
	return nil
}

// ServerRequestCounters tracks authenticated HTTP/2 vs HTTP/3 data, split, and shadow-probe
// requests observed by the Quanta server.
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

// Server terminates Aether-Quanta 1:1 Zero-Mux streams on /q (and TOTP /q) over HTTP/3 or HTTP/2.
type Server struct {
	psk         []byte
	serveDecoy  func(http.ResponseWriter, *http.Request)
	onStream    func(ctx context.Context, sess *ServerSession, st *Stream, addr Address)
	onUDP       func(sess *ServerSession, flowID uint32, addr Address, payload []byte)
	onSync      func(sess *ServerSession, payload []byte)
	onSessStart func(sess *ServerSession)
	ttlFn       func() time.Duration

	replay     *ReplayCache
	mu         sync.RWMutex
	sessions   map[[16]byte]*ServerSession
	splitMu    sync.Mutex
	splitPairs map[qSplitKey]*qSplitPair
	archivedTx atomic.Uint64
	archivedRx atomic.Uint64

	reqDataH2    atomic.Uint64
	reqDataH3    atomic.Uint64
	reqSplitULH2 atomic.Uint64
	reqSplitULH3 atomic.Uint64
	reqSplitDLH2 atomic.Uint64
	reqSplitDLH3 atomic.Uint64
	reqProbeH2   atomic.Uint64
	reqProbeH3   atomic.Uint64

	stopCh   chan struct{}
	stopOnce sync.Once
}

// RequestCounters returns a snapshot of authenticated Quanta data, split, and probe counts.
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

// NewServer constructs a Quanta exit server handler.
func NewServer(
	psk []byte,
	serveDecoy func(http.ResponseWriter, *http.Request),
	onStream func(ctx context.Context, sess *ServerSession, st *Stream, addr Address),
	onUDP func(sess *ServerSession, flowID uint32, addr Address, payload []byte),
	onSync func(sess *ServerSession, payload []byte),
	ttlFn func() time.Duration,
) *Server {
	sv := &Server{
		psk:        append([]byte(nil), psk...),
		serveDecoy: serveDecoy,
		onStream:   onStream,
		onUDP:      onUDP,
		onSync:     onSync,
		ttlFn:      ttlFn,
		replay:     NewReplayCache(4096, 5*time.Minute),
		sessions:   make(map[[16]byte]*ServerSession, 64),
		splitPairs: make(map[qSplitKey]*qSplitPair, 64),
		stopCh:     make(chan struct{}),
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

// ServeHTTP dispatches Aether-Quanta control (m=ctrl) and 1:1 data streams (m=s).
// Any unauthenticated, malformed, or GET request silently serves the Honey-Trap HTML decoy!
func (sv *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		sv.decoy(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		sv.decoy(w, r)
		return
	}
	switch r.URL.Query().Get("m") {
	case "ctrl":
		sv.handleControlStream(w, r, flusher)
	case "s":
		sv.handleDataStream(w, r, flusher)
	case "su":
		sv.handleSplitDataUL(w, r, flusher)
	case "sd":
		sv.handleSplitDataDL(w, r, flusher)
	case "p":
		sv.handleProbeStream(w, r, flusher)
	default:
		sv.decoy(w, r)
	}
}

func detectQuantaProto(r *http.Request) string {
	if r.ProtoMajor >= 3 {
		return "quanta-h3"
	}
	// Behind cloudflared local H2 loopback, client-to-CF leg may be H3 even when origin sees H2.
	if strings.Contains(strings.ToLower(r.Header.Get("CF-Visitor")), "https") && r.Header.Get("CF-Ray") != "" {
		return "quanta-h3"
	}
	return "quanta-h2"
}

func (sv *Server) handleControlStream(w http.ResponseWriter, r *http.Request, flusher http.Flusher) {
	// Bounded read timeout for initial ClientHandshake (prevents slowloris / scanner stalls)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))
	req, err := ReadClientHandshake(r.Body, sv.psk, sv.replay)
	_ = rc.SetReadDeadline(time.Time{})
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

	respWire, derivedMaster, pqAct, herr := BuildServerHandshake(sv.psk, req, status)
	if herr != nil {
		sv.decoy(w, r)
		return
	}

	var sc *StreamCipher
	var onStart func(*ServerSession)
	installedNew := false
	if status == HSStatusOK {
		if req.Mode == ModeNewSession {
			masterSecret = derivedMaster
			pqActive = pqAct
			sctx, scancel := context.WithCancel(context.Background())
			sess = &ServerSession{
				sid:             req.SessionID,
				cipherID:        req.CipherID,
				pqActive:        pqActive,
				pqLevel:         req.PQLevel,
				hasClientTuning: req.Tuning.Present,
				createdAt:       time.Now(),
				remoteAddr:      r.RemoteAddr,
				ctx:             sctx,
				cancel:          scancel,
				masterSecret:    masterSecret,
				curEpoch:        1,
				epochs:          map[uint32][32]byte{1: masterSecret},
				saltReplay:      NewReplayCache(4096, 10*time.Minute),
				paddingMode:     "balanced",
				morphMode:       "off",
				windowProfile:   "auto",
				ctrlHiCh:        make(chan ctrlMsg, 128),
				ctrlSendCh:      make(chan ctrlMsg, 128),
			}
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
			sess.activeProto.Store(detectQuantaProto(r))
			sess.touch()

			var cerr error
			sc, cerr = NewStreamCipher(masterSecret, req.ClientSalt[:12], acrypto.CipherXChaCha20, true, "ctrl")
			if cerr != nil {
				_ = sess.Close()
				sv.decoy(w, r)
				return
			}

			sv.mu.Lock()
			sv.sessions[sess.sid] = sess
			onStart = sv.onSessStart
			sv.mu.Unlock()
			installedNew = true
		} else {
			var cerr error
			sc, cerr = NewStreamCipher(masterSecret, req.ClientSalt[:12], acrypto.CipherXChaCha20, true, "ctrl")
			if cerr != nil {
				sv.decoy(w, r)
				return
			}
			sess.activeProto.Store(detectQuantaProto(r))
			sess.touch()
		}
	}

	// CRITICAL CF TUNNEL RULE: respond with application/octet-stream (NEVER application/grpc!)
	// and flush 4-byte CtrlPreamble + ServerHandshake immediately AFTER registering the session!
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	initOut := make([]byte, 4+len(respWire))
	copy(initOut[0:4], CtrlPreamble)
	copy(initOut[4:], respWire)
	if _, werr := w.Write(initOut); werr != nil {
		if installedNew {
			sv.mu.Lock()
			if cur, ok := sv.sessions[sess.sid]; ok && cur == sess {
				delete(sv.sessions, sess.sid)
			}
			sv.mu.Unlock()
			_ = sess.Close()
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

	// Replace any previous control stream goroutine cleanly on ModeResume
	ctrlCtx, ctrlCancel := context.WithCancel(r.Context())
	sess.ctrlCancelMu.Lock()
	if sess.ctrlCancel != nil {
		sess.ctrlCancel()
	}
	sess.ctrlCancel = ctrlCancel
	sess.ctrlCancelMu.Unlock()
	defer ctrlCancel()

	// Control write pump (owns ResponseWriter exclusively while ServeHTTP is active!)
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		writeMsg := func(msg ctrlMsg) bool {
			frame := make([]byte, 1+len(msg.payload))
			frame[0] = msg.msgType
			copy(frame[1:], msg.payload)
			wire, cerr := sc.EncodeChunk(nil, frame, 0, 0)
			if cerr != nil {
				ctrlCancel()
				return false
			}
			if _, werr := w.Write(wire); werr != nil {
				ctrlCancel()
				return false
			}
			flusher.Flush()
			return true
		}
		for {
			select {
			case <-ctrlCtx.Done():
				return
			case <-sess.ctx.Done():
				return
			case msg := <-sess.ctrlHiCh:
				if !writeMsg(msg) {
					return
				}
				continue
			default:
			}
			select {
			case <-ctrlCtx.Done():
				return
			case <-sess.ctx.Done():
				return
			case msg := <-sess.ctrlHiCh:
				if !writeMsg(msg) {
					return
				}
			case msg := <-sess.ctrlSendCh:
				if !writeMsg(msg) {
					return
				}
			}
		}
	}()

	// Control read loop
	var scratch []byte
	for {
		payload, flags, nextScratch, rerr := sc.ReadChunk(r.Body, scratch)
		scratch = nextScratch
		if rerr != nil || flags&FlagFIN != 0 {
			break
		}
		sess.touch()
		if len(payload) == 0 {
			continue
		}
		msgType := payload[0]
		body := payload[1:]
		sv.handleServerCtrlMsg(sess, msgType, body)
	}

	ctrlCancel()
	<-writeDone
}

func (sv *Server) handleServerCtrlMsg(sess *ServerSession, msgType byte, body []byte) {
	switch msgType {
	case CtrlPing:
		if len(body) == 8 {
			echo := append([]byte(nil), body...)
			select {
			case sess.ctrlHiCh <- ctrlMsg{msgType: CtrlPong, payload: echo}:
			default:
			}
		}
	case CtrlUDP:
		if len(body) < 8 || sv.onUDP == nil {
			return
		}
		flowID := binary.BigEndian.Uint32(body[0:4])
		addr, n, err := decodeAddress(body[4:])
		if err != nil {
			return
		}
		data := append([]byte(nil), body[4+n:]...)
		sess.rxBytes.Add(uint64(len(data)))
		sv.onUDP(sess, flowID, addr, data)
	case CtrlSync:
		if sv.onSync != nil && len(body) > 0 {
			cp := append([]byte(nil), body...)
			go sv.onSync(sess, cp)
		}
	case CtrlRekey:
		if len(body) == 36 {
			newEpoch := binary.BigEndian.Uint32(body[0:4])
			var salt [32]byte
			copy(salt[:], body[4:36])
			shouldAck := false
			sess.epochMu.Lock()
			if newEpoch == sess.curEpoch+1 {
				prevKey := sess.epochs[sess.curEpoch]
				sess.epochs[newEpoch] = DeriveEpochKey(prevKey, newEpoch, salt)
				sess.curEpoch = newEpoch
				if sess.epochSalts == nil {
					sess.epochSalts = make(map[uint32][32]byte, 4)
				}
				sess.epochSalts[newEpoch] = salt
				for ep := range sess.epochs {
					if ep+2 < sess.curEpoch {
						delete(sess.epochs, ep)
						delete(sess.epochSalts, ep)
					}
				}
				shouldAck = true
			} else if prevSalt, ok := sess.epochSalts[newEpoch]; ok && prevSalt == salt {
				// Idempotent retry carrying the exact salt already installed for newEpoch.
				shouldAck = true
			}
			sess.epochMu.Unlock()
			if shouldAck {
				var ack [4]byte
				binary.BigEndian.PutUint32(ack[:], newEpoch)
				select {
				case sess.ctrlHiCh <- ctrlMsg{msgType: CtrlRekeyAck, payload: ack[:]}:
				default:
				}
			}
		}
	}
}

func (sv *Server) handleDataStream(w http.ResponseWriter, r *http.Request, flusher http.Flusher) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))

	var matchedSess *ServerSession
	sid, _, salt, epochKey, addr, err := ReadStreamOpen(r.Body, sv.psk, func(sid [16]byte, epoch uint32, salt [12]byte) ([32]byte, bool) {
		sv.mu.RLock()
		sess := sv.sessions[sid]
		sv.mu.RUnlock()
		if sess == nil || sess.closed.Load() {
			return [32]byte{}, false
		}
		// Anti-replay check on 0-RTT Open Header salt
		var rk [24]byte
		copy(rk[:12], salt[:])
		if !sess.saltReplay.CheckAndAdd(rk) {
			return [32]byte{}, false
		}
		sess.epochMu.RLock()
		ek, ok := sess.epochs[epoch]
		sess.epochMu.RUnlock()
		if !ok {
			return [32]byte{}, false
		}
		matchedSess = sess
		return ek, true
	})
	_ = rc.SetReadDeadline(time.Time{})

	if err != nil || matchedSess == nil {
		sv.decoy(w, r)
		return
	}
	_ = sid
	matchedSess.touch()

	sc, serr := NewStreamCipher(epochKey, salt[:], matchedSess.cipherID, true, "data")
	if serr != nil {
		sv.decoy(w, r)
		return
	}

	// CRITICAL CF TUNNEL RULE: application/octet-stream + immediate 4-byte "QS1\x01" flush!
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, werr := w.Write([]byte(StreamPreamble)); werr != nil {
		return
	}
	flusher.Flush()

	if r.ProtoMajor >= 3 {
		sv.reqDataH3.Add(1)
	} else {
		sv.reqDataH2.Add(1)
	}
	ctrlTr, _ := matchedSess.activeProto.Load().(string)
	rec := &connRecEntry{
		id:               matchedSess.streamSeq.Add(1),
		host:             addr.Host,
		port:             addr.Port,
		transport:        detectQuantaProto(r),
		controlTransport: ctrlTr,
		startedAt:        time.Now().Unix(),
	}
	matchedSess.recordConn(rec)
	matchedSess.activeStreams.Add(1)

	st := newServerStream(
		r.Context(),
		addr,
		sc,
		r.Body,
		w,
		flusher,
		matchedSess.currentShaper,
		func(n int64) {
			matchedSess.txBytes.Add(uint64(n))
			rec.txBytes.Add(uint64(n))
			matchedSess.touch()
		},
		func(n int64) {
			matchedSess.rxBytes.Add(uint64(n))
			rec.rxBytes.Add(uint64(n))
			matchedSess.touch()
		},
		func() {
			rec.status.Store(1)
			matchedSess.activeStreams.Add(-1)
		},
	)
	defer st.Close()

	if sv.onStream != nil {
		sv.onStream(r.Context(), matchedSess, st, addr)
	}
}

var quantaProbeZeroChunk [MaxChunkPayload]byte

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

func (sv *Server) handleProbeStream(w http.ResponseWriter, r *http.Request, flusher http.Flusher) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))

	var matchedSess *ServerSession
	_, _, salt, epochKey, addr, err := ReadStreamOpen(r.Body, sv.psk, func(sid [16]byte, epoch uint32, salt [12]byte) ([32]byte, bool) {
		sv.mu.RLock()
		sess := sv.sessions[sid]
		sv.mu.RUnlock()
		if sess == nil || sess.closed.Load() {
			return [32]byte{}, false
		}
		var rk [24]byte
		copy(rk[:12], salt[:])
		binary.BigEndian.PutUint32(rk[12:16], epoch)
		rk[16] = 'p'
		if !sess.saltReplay.CheckAndAdd(rk) {
			return [32]byte{}, false
		}
		sess.epochMu.RLock()
		ek, ok := sess.epochs[epoch]
		sess.epochMu.RUnlock()
		if !ok {
			return [32]byte{}, false
		}
		matchedSess = sess
		return ek, true
	})
	_ = rc.SetReadDeadline(time.Time{})

	if err != nil || matchedSess == nil {
		sv.decoy(w, r)
		return
	}
	matchedSess.touch()

	sc, serr := NewStreamCipher(epochKey, salt[:], matchedSess.cipherID, true, "probe")
	if serr != nil {
		sv.decoy(w, r)
		return
	}
	if r.ProtoMajor >= 3 {
		sv.reqProbeH3.Add(1)
	} else {
		sv.reqProbeH2.Add(1)
	}

	reqBytes := DefaultShadowProbeBytes
	if addr.Port > 0 {
		n := int(addr.Port) * 1024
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
	if _, werr := w.Write([]byte(StreamPreamble)); werr != nil {
		return
	}
	flusher.Flush()

	if !matchedSess.allowProbeToken(time.Now()) {
		if finWire, cerr := sc.EncodeChunk(nil, nil, FlagFIN, 0); cerr == nil {
			_, _ = w.Write(finWire)
			flusher.Flush()
		}
		return
	}

	ctx := r.Context()
	wireBuf := make([]byte, 0, MaxChunkPayload+64)
	remaining := reqBytes
	for remaining > 0 {
		if ctx.Err() != nil || matchedSess.ctx.Err() != nil || matchedSess.closed.Load() {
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
		wire, cerr := sc.EncodeChunk(wireBuf[:0], quantaProbeZeroChunk[:n], flags, 0)
		if cerr != nil {
			return
		}
		if _, werr := w.Write(wire); werr != nil {
			return
		}
		flusher.Flush()
		matchedSess.txBytes.Add(uint64(n))
		matchedSess.touch()
		remaining -= n
	}
}

type qSplitKey struct {
	sid  [16]byte
	salt [12]byte
}

type qSplitPair struct {
	mu        sync.Mutex
	cancelMu  sync.Mutex // serializes cancelUL registration, invocation, and detach-join on handler exit (R08)
	ulPipe    *carrier.AsyncPipe
	createdAt time.Time
	closed    bool
	timer     *time.Timer
	cancelUL  func()
}

func (p *qSplitPair) stopTimer() {
	p.mu.Lock()
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.mu.Unlock()
}

func (p *qSplitPair) setUploadCancel(fn func()) {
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

func (p *qSplitPair) teardown() {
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

func (sv *Server) getOrCreateSplitPair(sid [16]byte, salt [12]byte) *qSplitPair {
	key := qSplitKey{sid: sid, salt: salt}
	sv.splitMu.Lock()
	if existing, ok := sv.splitPairs[key]; ok {
		delete(sv.splitPairs, key)
		sv.splitMu.Unlock()
		existing.stopTimer()
		return existing
	}
	pair := &qSplitPair{
		ulPipe:    carrier.NewAsyncPipe(256 * 1024),
		createdAt: time.Now(),
	}
	sv.splitPairs[key] = pair
	pair.mu.Lock()
	pair.timer = time.AfterFunc(12*time.Second, func() {
		sv.splitMu.Lock()
		cur, ok := sv.splitPairs[key]
		if ok && cur == pair {
			delete(sv.splitPairs, key)
		}
		sv.splitMu.Unlock()
		if ok && cur == pair {
			pair.teardown()
		}
	})
	pair.mu.Unlock()
	sv.splitMu.Unlock()
	return pair
}

func (sv *Server) authSplitStreamOpen(w http.ResponseWriter, r *http.Request, dirTag byte) (*ServerSession, [16]byte, [12]byte, [32]byte, Address, bool) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))
	var matchedSess *ServerSession
	sid, _, salt, epochKey, addr, err := ReadStreamOpen(r.Body, sv.psk, func(sid [16]byte, epoch uint32, salt [12]byte) ([32]byte, bool) {
		sv.mu.RLock()
		sess := sv.sessions[sid]
		sv.mu.RUnlock()
		if sess == nil || sess.closed.Load() {
			return [32]byte{}, false
		}
		var rk [24]byte
		copy(rk[:12], salt[:])
		rk[12] = dirTag
		if !sess.saltReplay.CheckAndAdd(rk) {
			return [32]byte{}, false
		}
		sess.epochMu.RLock()
		ek, ok := sess.epochs[epoch]
		sess.epochMu.RUnlock()
		if !ok {
			return [32]byte{}, false
		}
		matchedSess = sess
		return ek, true
	})
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil || matchedSess == nil {
		return nil, sid, salt, epochKey, addr, false
	}
	matchedSess.touch()
	return matchedSess, sid, salt, epochKey, addr, true
}

func (sv *Server) handleSplitDataUL(w http.ResponseWriter, r *http.Request, flusher http.Flusher) {
	matchedSess, sid, salt, _, _, ok := sv.authSplitStreamOpen(w, r, 'u')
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
	if _, werr := w.Write([]byte(StreamPreamble)); werr != nil {
		return
	}
	flusher.Flush()

	pair := sv.getOrCreateSplitPair(sid, salt)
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
			matchedSess.touch()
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

func (sv *Server) handleSplitDataDL(w http.ResponseWriter, r *http.Request, flusher http.Flusher) {
	matchedSess, sid, salt, epochKey, addr, ok := sv.authSplitStreamOpen(w, r, 'd')
	if !ok {
		sv.decoy(w, r)
		return
	}
	sc, serr := NewStreamCipher(epochKey, salt[:], matchedSess.cipherID, true, "data")
	if serr != nil {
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
	if _, werr := w.Write([]byte(StreamPreamble)); werr != nil {
		return
	}
	flusher.Flush()

	pair := sv.getOrCreateSplitPair(sid, salt)
	defer pair.teardown()

	ctrlTr, _ := matchedSess.activeProto.Load().(string)
	dlTr := detectQuantaProto(r)
	rec := &connRecEntry{
		id:                matchedSess.streamSeq.Add(1),
		host:              addr.Host,
		port:              addr.Port,
		transport:         dlTr + "-split",
		controlTransport:  ctrlTr,
		downloadTransport: dlTr,
		startedAt:         time.Now().Unix(),
	}
	matchedSess.recordConn(rec)
	matchedSess.activeStreams.Add(1)

	st := newServerStream(
		r.Context(),
		addr,
		sc,
		pair.ulPipe,
		w,
		flusher,
		matchedSess.currentShaper,
		func(n int64) {
			matchedSess.txBytes.Add(uint64(n))
			rec.txBytes.Add(uint64(n))
			matchedSess.touch()
		},
		func(n int64) {
			matchedSess.rxBytes.Add(uint64(n))
			rec.rxBytes.Add(uint64(n))
			matchedSess.touch()
		},
		func() {
			rec.status.Store(1)
			matchedSess.activeStreams.Add(-1)
		},
	)
	st.cancelInput = pair.teardown
	defer st.Close()

	if sv.onStream != nil {
		sv.onStream(r.Context(), matchedSess, st, addr)
	}
}

func (sv *Server) gcLoop() {
	ticker := time.NewTicker(15 * time.Second)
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
			var expired []*ServerSession
			sv.mu.Lock()
			for sid, sess := range sv.sessions {
				if sess.closed.Load() || (sess.activeStreams.Load() == 0 && sess.lastActive.Load() < cutoff) {
					expired = append(expired, sess)
					delete(sv.sessions, sid)
				}
			}
			sv.mu.Unlock()
			for _, sess := range expired {
				sv.archivedTx.Add(sess.txBytes.Load())
				sv.archivedRx.Add(sess.rxBytes.Load())
				_ = sess.Close()
			}
		}
	}
}

func (sv *Server) SessionSnapshots() []ServerSessionSnapshot {
	sv.mu.RLock()
	out := make([]ServerSessionSnapshot, 0, len(sv.sessions))
	for sid, sess := range sv.sessions {
		out = append(out, ServerSessionSnapshot{
			ID:        sid,
			CreatedAt: sess.createdAt,
			Stats:     sess.Stats(),
			Recent:    sess.RecentConns(),
		})
	}
	sv.mu.RUnlock()
	return out
}

func (sv *Server) ActiveSessionCount() int {
	sv.mu.RLock()
	n := len(sv.sessions)
	sv.mu.RUnlock()
	return n
}

func (sv *Server) ArchivedBytes() (tx, rx uint64) {
	return sv.archivedTx.Load(), sv.archivedRx.Load()
}

func (sv *Server) BroadcastSync(payload []byte, excludeSID [16]byte) {
	sv.mu.RLock()
	list := make([]*ServerSession, 0, len(sv.sessions))
	for sid, sess := range sv.sessions {
		if sid == excludeSID {
			continue
		}
		list = append(list, sess)
	}
	sv.mu.RUnlock()
	for _, sess := range list {
		_ = sess.SendConfigSync(payload)
	}
}

func (sv *Server) ApplyRuntimeConfig(paddingMode, morphMode, windowProfile string) {
	sv.mu.RLock()
	list := make([]*ServerSession, 0, len(sv.sessions))
	for _, sess := range sv.sessions {
		list = append(list, sess)
	}
	sv.mu.RUnlock()
	for _, sess := range list {
		sess.SetPaddingMode(paddingMode)
		sess.SetMorphMode(morphMode)
		sess.SetWindowProfile(windowProfile)
	}
}

func (sv *Server) KickSession(shortID string) bool {
	var target *ServerSession
	sv.mu.Lock()
	for sid, sess := range sv.sessions {
		if fmt.Sprintf("%x", sid[:6]) == shortID {
			target = sess
			delete(sv.sessions, sid)
			break
		}
	}
	sv.mu.Unlock()
	if target != nil {
		sv.archivedTx.Add(target.txBytes.Load())
		sv.archivedRx.Add(target.rxBytes.Load())
		_ = target.Close()
		return true
	}
	return false
}

func (sv *Server) CloseAll() {
	sv.stopOnce.Do(func() { close(sv.stopCh) })
	sv.mu.Lock()
	list := make([]*ServerSession, 0, len(sv.sessions))
	for sid, sess := range sv.sessions {
		list = append(list, sess)
		delete(sv.sessions, sid)
	}
	sv.mu.Unlock()
	for _, sess := range list {
		sv.archivedTx.Add(sess.txBytes.Load())
		sv.archivedRx.Add(sess.rxBytes.Load())
		_ = sess.Close()
	}
}
