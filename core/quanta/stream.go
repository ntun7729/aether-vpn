package quanta

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
)

var serverFirstChunkIW10 atomic.Bool

func init() {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("AETHER_FIRST_CHUNK_IW10")))
	if v == "1" || v == "true" || v == "yes" || v == "on" {
		serverFirstChunkIW10.Store(true)
	}
}

// SetServerFirstChunkIW10 toggles the opt-in 8 KiB server chunk #0 IW10 cap (disabled by default).
func SetServerFirstChunkIW10(enabled bool) {
	serverFirstChunkIW10.Store(enabled)
}

// ServerFirstChunkIW10Enabled reports whether the opt-in 8 KiB server chunk #0 IW10 cap is enabled.
func ServerFirstChunkIW10Enabled() bool {
	return serverFirstChunkIW10.Load()
}

type dummyAddr string

func (a dummyAddr) Network() string { return "quanta" }
func (a dummyAddr) String() string  { return string(a) }

// Stream is a 1:1 Zero-Mux native QUIC/HTTP3 (or HTTP/2) bidirectional proxied connection.
// Implements net.Conn and CloseWrite() error with true 0-RTT first-write piggybacking,
// native QUIC/H2 flow control, and zero inner muxing or Head-of-Line blocking.
type Stream struct {
	isServer bool
	addr     Address
	sc       *StreamCipher
	shaperFn func() PaddingShaper
	onTx     func(int64)
	onRx     func(int64)
	onClose  func()
	connRec  *connRecEntry

	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	closeOnce sync.Once

	// Write path (serialized by writeMu)
	writeMu     sync.Mutex
	writeClosed bool
	txChunks    uint32
	txBuf       []byte
	pipe        *carrier.AsyncPipe
	rw          http.ResponseWriter
	flusher     http.Flusher

	// Read path (serialized by readMu)
	readMu                sync.Mutex
	rxScratch             []byte
	leftover              []byte
	eof                   bool
	readDeadline          atomic.Int64 // UnixNano, 0 = none
	readDeadCh            chan struct{}
	readDeadMu            sync.Mutex
	readTimer             *time.Timer
	readTimedOut          atomic.Bool
	reqBody               io.Reader // server side
	cancelInput           func()
	cancelInputOnce       sync.Once
	rcDeadlineUnsupported atomic.Bool

	// Client-side 0-RTT open & response state
	clientSess    *ClientSession
	epoch         uint32
	epochKey      [32]byte
	salt          [12]byte
	openMu        sync.Mutex
	opened        bool
	openedFlag    atomic.Bool
	openErr       error
	openTimer     *time.Timer
	openedCh      chan struct{}
	initWriteDone chan struct{}
	h3Lease       *carrier.SharedH3Lease
	h2Lease       *carrier.SharedH2Lease
	ulH3Lease     *carrier.SharedH3Lease
	ulH2Lease     *carrier.SharedH2Lease

	laneMu        sync.Mutex
	laneIsH3      bool
	laneIdx       int
	laneBulk      bool
	laneClosed    bool
	netGen        uint64
	isSplit       bool
	cleanEOF      atomic.Bool
	sampleBytes   int64
	sampleStart   time.Time
	txWarmupBytes int64
	txSampleBytes int64
	txSampleStart time.Time
	totalIO       atomic.Int64

	respReady    chan struct{}
	respOnce     sync.Once
	respMu       sync.Mutex
	resp         *http.Response
	respErr      error
	preambleRead bool
}

func (s *Stream) setRecordTransport(tr string) {
	if s != nil && s.connRec != nil {
		s.connRec.setDataTransport(tr)
	}
}

func (s *Stream) setRecordSplitUpload(tr string) {
	if s != nil && s.connRec != nil {
		s.connRec.setSplitUploadTransport(tr)
	}
}

func (s *Stream) setRecordSplitDownload(tr string) {
	if s != nil && s.connRec != nil {
		s.connRec.setSplitDownloadTransport(tr)
	}
}

func newClientStream(
	parentCtx context.Context,
	sess *ClientSession,
	addr Address,
	epoch uint32,
	epochKey [32]byte,
	cipherID byte,
	shaperFn func() PaddingShaper,
	onTx, onRx func(int64),
	onClose func(),
) (*Stream, error) {
	return newClientStreamWithRecord(parentCtx, sess, addr, epoch, epochKey, cipherID, shaperFn, nil, onTx, onRx, onClose)
}

func newClientStreamWithRecord(
	parentCtx context.Context,
	sess *ClientSession,
	addr Address,
	epoch uint32,
	epochKey [32]byte,
	cipherID byte,
	shaperFn func() PaddingShaper,
	connRec *connRecEntry,
	onTx, onRx func(int64),
	onClose func(),
) (*Stream, error) {
	var salt [12]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	sc, err := NewStreamCipher(epochKey, salt[:], cipherID, false, "data")
	if err != nil {
		return nil, err
	}
	sctx, scancel := context.WithCancel(parentCtx)
	st := &Stream{
		isServer:   false,
		addr:       addr,
		sc:         sc,
		shaperFn:   shaperFn,
		onTx:       onTx,
		onRx:       onRx,
		onClose:    onClose,
		connRec:    connRec,
		ctx:        sctx,
		cancel:     scancel,
		clientSess: sess,
		epoch:      epoch,
		epochKey:   epochKey,
		salt:       salt,
		openedCh:   make(chan struct{}),
		respReady:  make(chan struct{}),
		readDeadCh: make(chan struct{}, 1),
		laneIdx:    -1,
	}
	// If app opens a server-speaks-first protocol and neither Reads nor Writes immediately,
	// flush the 0-RTT Open Header after 5ms so server dials immediately.
	st.openMu.Lock()
	st.openTimer = time.AfterFunc(5*time.Millisecond, func() {
		if !st.closed.Load() && !st.openedFlag.Load() {
			_, _ = st.ensureOpenedWithFirst(nil, 0)
		}
	})
	st.openMu.Unlock()
	return st, nil
}

func newServerStream(
	ctx context.Context,
	addr Address,
	sc *StreamCipher,
	reqBody io.Reader,
	rw http.ResponseWriter,
	flusher http.Flusher,
	shaperFn func() PaddingShaper,
	onTx, onRx func(int64),
	onClose func(),
) *Stream {
	sctx, scancel := context.WithCancel(ctx)
	st := &Stream{
		isServer: true,
		addr:     addr,
		sc:       sc,
		shaperFn: shaperFn,
		onTx:     onTx,
		onRx:     onRx,
		onClose:  onClose,
		ctx:      sctx,
		cancel:   scancel,
		reqBody:  reqBody,
		rw:       rw,
		flusher:  flusher,
	}
	if ap, ok := reqBody.(*carrier.AsyncPipe); ok {
		st.rcDeadlineUnsupported.Store(true)
		st.cancelInput = func() { ap.CloseBoth() }
	} else {
		if rw == nil {
			st.rcDeadlineUnsupported.Store(true)
		}
		st.cancelInput = func() {
			if rw != nil {
				_ = http.NewResponseController(rw).SetReadDeadline(time.Now().Add(-time.Second))
			}
			if cl, ok := reqBody.(io.Closer); ok {
				_ = cl.Close()
			}
		}
	}
	st.opened = true
	st.openedFlag.Store(true)
	return st
}

func (s *Stream) abortInput() {
	if s.cancelInput != nil {
		s.cancelInputOnce.Do(s.cancelInput)
	}
}

func (s *Stream) attachLane(isH3 bool, lane int) {
	if s.isServer || s.clientSess == nil || lane < 0 {
		return
	}
	if isH3 && lane >= 3 {
		return
	}
	if !isH3 && lane >= 4 {
		return
	}
	s.laneMu.Lock()
	if s.laneClosed || s.laneIdx >= 0 {
		s.laneMu.Unlock()
		return
	}
	s.laneIsH3 = isH3
	s.laneIdx = lane
	s.netGen = s.clientSess.netGen.Load()
	s.sampleStart = time.Now()
	if isH3 {
		s.clientSess.laneStreams[lane].Add(1)
		if s.laneBulk {
			s.clientSess.laneBulk[lane].Add(1)
		}
	} else {
		s.clientSess.h2LaneStreams[lane].Add(1)
		if s.laneBulk {
			s.clientSess.h2LaneBulk[lane].Add(1)
		}
	}
	s.laneMu.Unlock()
}

const txBrainWarmupBytes = 256 * 1024

func (s *Stream) trackStreamTxQueued(n int64) {
	if s.isServer || s.clientSess == nil || n <= 0 {
		return
	}
	tot := s.totalIO.Add(n)
	if tot < 256*1024 {
		return
	}
	s.laneMu.Lock()
	if !s.laneClosed && !s.laneBulk {
		s.laneBulk = true
		if s.laneIdx >= 0 {
			if s.laneIsH3 && s.laneIdx < 3 {
				s.clientSess.laneBulk[s.laneIdx].Add(1)
			} else if !s.laneIsH3 && s.laneIdx < 4 {
				s.clientSess.h2LaneBulk[s.laneIdx].Add(1)
			}
		}
	}
	s.laneMu.Unlock()
}

func (s *Stream) trackStreamTxDrained(n int64) {
	if s.isServer || s.clientSess == nil || s.isSplit || n <= 0 {
		return
	}
	s.laneMu.Lock()
	if s.laneClosed || s.laneIdx < 0 {
		s.laneMu.Unlock()
		return
	}
	if s.txWarmupBytes < txBrainWarmupBytes {
		s.txWarmupBytes += n
		if s.txWarmupBytes <= txBrainWarmupBytes {
			s.laneMu.Unlock()
			return
		}
		n = s.txWarmupBytes - txBrainWarmupBytes
	}
	if s.txSampleStart.IsZero() {
		s.txSampleStart = time.Now()
	}
	s.txSampleBytes += n
	if s.txSampleBytes >= 512*1024 {
		elapsed := time.Since(s.txSampleStart)
		if elapsed >= 15*time.Millisecond {
			sb := s.txSampleBytes
			isH3 := s.laneIsH3
			gen := s.netGen
			s.txSampleBytes = 0
			s.txSampleStart = time.Now()
			s.laneMu.Unlock()
			s.clientSess.hybridBrain.RecordThroughputForGen(gen, isH3, sb, elapsed)
			return
		}
	}
	s.laneMu.Unlock()
}

func (s *Stream) trackStreamIO(n int64) {
	if s.isServer || s.clientSess == nil || n <= 0 {
		return
	}
	tot := s.totalIO.Add(n)
	needBulk := tot >= 256*1024
	s.laneMu.Lock()
	if s.laneClosed {
		s.laneMu.Unlock()
		return
	}
	if needBulk && !s.laneBulk {
		s.laneBulk = true
		if s.laneIdx >= 0 {
			if s.laneIsH3 && s.laneIdx < 3 {
				s.clientSess.laneBulk[s.laneIdx].Add(1)
			} else if !s.laneIsH3 && s.laneIdx < 4 {
				s.clientSess.h2LaneBulk[s.laneIdx].Add(1)
			}
		}
	}
	if s.laneIdx >= 0 {
		if s.sampleStart.IsZero() {
			s.sampleStart = time.Now()
		}
		s.sampleBytes += n
		if s.sampleBytes >= 512*1024 {
			elapsed := time.Since(s.sampleStart)
			if elapsed >= 15*time.Millisecond {
				sb := s.sampleBytes
				isH3 := s.laneIsH3
				gen := s.netGen
				s.sampleBytes = 0
				s.sampleStart = time.Now()
				s.laneMu.Unlock()
				s.clientSess.hybridBrain.RecordThroughputForGen(gen, isH3, sb, elapsed)
				return
			}
		}
	}
	s.laneMu.Unlock()
}

func (s *Stream) detachLane() {
	if s.isServer || s.clientSess == nil {
		return
	}
	var finalBytes int64
	var finalElapsed time.Duration
	var finalH3 bool
	var finalGen uint64
	s.laneMu.Lock()
	s.laneClosed = true
	if s.laneIdx >= 0 {
		if s.sampleBytes >= 128*1024 && !s.sampleStart.IsZero() {
			finalBytes = s.sampleBytes
			finalElapsed = time.Since(s.sampleStart)
			finalH3 = s.laneIsH3
			finalGen = s.netGen
		}
		if s.laneIsH3 && s.laneIdx < 3 {
			s.clientSess.laneStreams[s.laneIdx].Add(-1)
			if s.laneBulk {
				s.clientSess.laneBulk[s.laneIdx].Add(-1)
			}
		} else if !s.laneIsH3 && s.laneIdx < 4 {
			s.clientSess.h2LaneStreams[s.laneIdx].Add(-1)
			if s.laneBulk {
				s.clientSess.h2LaneBulk[s.laneIdx].Add(-1)
				if s.cleanEOF.Load() {
					s.clientSess.h2WarmCWNDLane.Store(int32(s.laneIdx))
					s.clientSess.h2WarmCWNDAtNs.Store(time.Now().UnixNano())
				} else if s.clientSess.h2WarmCWNDLane.Load() == int32(s.laneIdx) {
					s.clientSess.h2WarmCWNDAtNs.Store(0)
				}
			}
		}
		s.laneIdx = -1
	}
	s.laneMu.Unlock()
	if finalBytes > 0 {
		s.clientSess.hybridBrain.RecordThroughputForGen(finalGen, finalH3, finalBytes, finalElapsed)
	}
	s.clientSess.maybeFlushPendingShadowProbe()
}

func (s *Stream) setResp(resp *http.Response, err error) {
	s.respOnce.Do(func() {
		s.respMu.Lock()
		s.resp = resp
		s.respErr = err
		closed := s.closed.Load()
		s.respMu.Unlock()
		close(s.respReady)
		if closed && resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	})
}

// ensureOpenedWithFirst opens the underlying 1:1 H3/H2 POST stream once.
// If firstChunk is non-empty and this call performs the open, it coalesces
// [OpenHeader + encrypted(firstChunk)] into ONE single initial write (true 0-RTT!)
// and returns (consumedFirst=true, nil).
func (s *Stream) ensureOpenedWithFirst(firstChunk []byte, firstPad int) (bool, error) {
	if s.isServer {
		return false, nil
	}
	s.openMu.Lock()
	if s.closed.Load() {
		s.openMu.Unlock()
		return false, net.ErrClosed
	}
	if s.opened {
		err := s.openErr
		doneCh := s.initWriteDone
		s.openMu.Unlock()
		if err != nil {
			return false, err
		}
		if doneCh != nil {
			select {
			case <-doneCh:
			case <-s.ctx.Done():
				return false, net.ErrClosed
			}
		}
		return false, nil
	}
	if s.openTimer != nil {
		s.openTimer.Stop()
		s.openTimer = nil
	}

	shaper := PaddingShaper{PaddingMode: "balanced"}
	if s.shaperFn != nil {
		shaper = s.shaperFn()
	}
	openHdr, err := SealStreamOpen(s.clientSess.psk, s.epochKey, s.epoch, s.clientSess.sid, s.salt, s.addr, shaper.PadForOpen())
	if err != nil {
		s.opened = true
		s.openErr = err
		s.openedFlag.Store(true)
		close(s.openedCh)
		s.openMu.Unlock()
		return false, err
	}

	var initWire []byte
	consumedFirst := false
	if len(firstChunk) > 0 {
		chunkWire, cerr := s.sc.EncodeChunk(nil, firstChunk, 0, firstPad)
		if cerr != nil {
			s.opened = true
			s.openErr = cerr
			s.openedFlag.Store(true)
			close(s.openedCh)
			s.openMu.Unlock()
			return false, cerr
		}
		s.txChunks++
		initWire = make([]byte, len(openHdr)+len(chunkWire))
		copy(initWire, openHdr)
		copy(initWire[len(openHdr):], chunkWire)
		consumedFirst = true
	} else {
		initWire = openHdr
	}

	if s.clientSess.splitDomain {
		dlURL, dlEp, dlH3, dlH2, dlErr := s.clientSess.acquireSplitLease(s.ctx, false)
		if dlErr != nil {
			s.opened = true
			s.openErr = dlErr
			s.openedFlag.Store(true)
			close(s.openedCh)
			s.openMu.Unlock()
			return false, dlErr
		}
		ulURL, ulEp, ulH3, ulH2, ulErr := s.clientSess.acquireSplitLease(s.ctx, true)
		if ulErr != nil {
			if dlH3 != nil {
				dlH3.Release()
			}
			if dlH2 != nil {
				dlH2.Release()
			}
			s.opened = true
			s.openErr = ulErr
			s.openedFlag.Store(true)
			close(s.openedCh)
			s.openMu.Unlock()
			return false, ulErr
		}
		ap := carrier.NewAsyncPipe(256 * 1024)
		ulReq, uerr := http.NewRequestWithContext(s.ctx, http.MethodPost, ulURL, ap)
		dlReq, derr := http.NewRequestWithContext(s.ctx, http.MethodPost, dlURL, bytes.NewReader(openHdr))
		if uerr != nil || derr != nil {
			ap.CloseBoth()
			if dlH3 != nil {
				dlH3.Release()
			}
			if dlH2 != nil {
				dlH2.Release()
			}
			if ulH3 != nil {
				ulH3.Release()
			}
			if ulH2 != nil {
				ulH2.Release()
			}
			errOut := uerr
			if errOut == nil {
				errOut = derr
			}
			s.opened = true
			s.openErr = errOut
			s.openedFlag.Store(true)
			close(s.openedCh)
			s.openMu.Unlock()
			return false, errOut
		}
		for _, pair := range []struct {
			r *http.Request
			e carrier.Endpoint
		}{{ulReq, ulEp}, {dlReq, dlEp}} {
			carrier.ApplyStealthHeaders(pair.r.Header, pair.e)
			carrier.ApplyHostHeader(pair.r, pair.e)
			pair.r.Header.Set("Content-Type", "application/grpc")
			pair.r.Header.Set("TE", "trailers")
			pair.r.Header.Set("Cache-Control", "no-store, no-transform")
		}
		dlReq.ContentLength = int64(len(openHdr))

		initDone := make(chan struct{})
		s.pipe = ap
		s.isSplit = true
		s.h3Lease = dlH3
		s.h2Lease = dlH2
		s.ulH3Lease = ulH3
		s.ulH2Lease = ulH2
		s.attachLane(dlH3 != nil, 0)
		s.initWriteDone = initDone
		s.opened = true
		s.openedFlag.Store(true)
		close(s.openedCh)
		s.openMu.Unlock()

		// Launch Download leg (feeds st.Read)
		dialGen := s.clientSess.netGen.Load()
		go func() {
			var resp *http.Response
			var rtErr error
			if dlH3 != nil {
				resp, rtErr = dlH3.RoundTrip(dlReq)
			} else {
				resp, rtErr = dlH2.RoundTrip(dlReq)
			}
			if rtErr != nil {
				if !s.closed.Load() && s.ctx.Err() == nil {
					if dlH3 != nil {
						dlH3.MarkBroken()
					}
					if dlH2 != nil {
						dlH2.MarkBroken()
					}
				}
				s.setResp(nil, rtErr)
				return
			}
			if resp != nil && resp.StatusCode == http.StatusOK && !carrier.IsHTMLDecoyResponse(resp) {
				if dlH3 != nil {
					s.setRecordSplitDownload("quanta-h3")
				} else {
					s.setRecordSplitDownload("quanta-h2")
				}
				if s.clientSess.netGen.Load() == dialGen {
					s.clientSess.splitDownloadConfirmed.Store(true)
					if dlH3 != nil {
						s.clientSess.splitDownloadTransport.Store("h3")
						s.clientSess.lastDataTransport.Store("h3")
						s.clientSess.dataOpensH3.Add(1)
					} else {
						s.clientSess.splitDownloadTransport.Store("h2")
						s.clientSess.lastDataTransport.Store("h2")
						s.clientSess.dataOpensH2.Add(1)
					}
					s.clientSess.lastDataAtUnixMs.Store(time.Now().UnixMilli())
				}
			}
			s.setResp(resp, nil)
		}()
		// Launch Upload leg (streams ap -> server)
		go func() {
			var resp *http.Response
			var rtErr error
			if ulH3 != nil {
				resp, rtErr = ulH3.RoundTrip(ulReq)
			} else {
				resp, rtErr = ulH2.RoundTrip(ulReq)
			}
			if rtErr != nil {
				if !s.closed.Load() && s.ctx.Err() == nil {
					if ulH3 != nil {
						ulH3.MarkBroken()
					}
					if ulH2 != nil {
						ulH2.MarkBroken()
					}
				}
				_ = ap.CloseWithError(rtErr)
				return
			}
			if resp != nil && resp.StatusCode == http.StatusOK && !carrier.IsHTMLDecoyResponse(resp) {
				if ulH3 != nil {
					s.setRecordSplitUpload("quanta-h3")
				} else {
					s.setRecordSplitUpload("quanta-h2")
				}
				if s.clientSess.netGen.Load() == dialGen {
					s.clientSess.splitUploadConfirmed.Store(true)
					if ulH3 != nil {
						s.clientSess.splitUploadTransport.Store("h3")
					} else {
						s.clientSess.splitUploadTransport.Store("h2")
					}
				}
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}()

		_, werr := ap.Write(initWire)
		close(initDone)
		if werr != nil {
			_ = s.Close()
			return false, werr
		}
		if s.onTx != nil && consumedFirst {
			s.onTx(int64(len(firstChunk)))
		}
		return consumedFirst, nil
	}

	reqURL, ep, h3Lease, h2Lease, isH3, laneIdx, lerr := s.clientSess.acquireDataLease(s.ctx)
	if lerr != nil {
		s.opened = true
		s.openErr = lerr
		s.openedFlag.Store(true)
		close(s.openedCh)
		s.openMu.Unlock()
		return false, lerr
	}

	ap := carrier.NewAsyncPipe(256 * 1024)
	ap.SetOnRead(func(n int) {
		s.trackStreamTxDrained(int64(n))
	})
	req, rerr := http.NewRequestWithContext(s.ctx, http.MethodPost, reqURL, ap)
	if rerr != nil {
		ap.CloseBoth()
		if h3Lease != nil {
			h3Lease.Release()
		}
		if h2Lease != nil {
			h2Lease.Release()
		}
		s.opened = true
		s.openErr = rerr
		s.openedFlag.Store(true)
		close(s.openedCh)
		s.openMu.Unlock()
		return false, rerr
	}
	carrier.ApplyStealthHeaders(req.Header, ep)
	carrier.ApplyHostHeader(req, ep)
	// Critical Cloudflare Tunnel full-duplex trigger (client sends application/grpc + TE: trailers;
	// server replies application/octet-stream + immediate 4-byte "QS1\x01" flush!).
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")

	initDone := make(chan struct{})
	s.pipe = ap
	s.h3Lease = h3Lease
	s.h2Lease = h2Lease
	s.attachLane(isH3, laneIdx)
	s.initWriteDone = initDone
	s.opened = true
	s.openedFlag.Store(true)
	close(s.openedCh)
	s.openMu.Unlock()

	dialGen := s.clientSess.netGen.Load()
	if isH3 {
		s.clientSess.dataOpensH3.Add(1)
	} else {
		s.clientSess.dataOpensH2.Add(1)
	}
	go func() {
		tRT := time.Now()
		var resp *http.Response
		var rtErr error
		if h3Lease != nil {
			resp, rtErr = h3Lease.RoundTrip(req)
		} else {
			resp, rtErr = h2Lease.RoundTrip(req)
		}
		if rtErr != nil {
			if !s.closed.Load() && s.ctx.Err() == nil {
				s.clientSess.hybridBrain.RecordError(isH3)
				if h3Lease != nil {
					h3Lease.MarkBroken()
				}
				if h2Lease != nil {
					h2Lease.MarkBroken()
				}
			}
			_ = ap.CloseWithError(rtErr)
			s.setResp(nil, rtErr)
			return
		}
		s.clientSess.hybridBrain.RecordTTFB(isH3, time.Since(tRT))
		if resp != nil && resp.StatusCode == http.StatusOK && !carrier.IsHTMLDecoyResponse(resp) {
			if isH3 {
				s.setRecordTransport("quanta-h3")
			} else {
				s.setRecordTransport("quanta-h2")
			}
			if s.clientSess.netGen.Load() == dialGen {
				if isH3 {
					s.clientSess.lastDataTransport.Store("h3")
				} else {
					s.clientSess.lastDataTransport.Store("h2")
				}
				s.clientSess.lastDataAtUnixMs.Store(time.Now().UnixMilli())
			}
		}
		s.setResp(resp, nil)
	}()

	// Write [OpenHeader (+ optional 0-RTT chunk #0)] OUTSIDE openMu so Close() can never deadlock!
	_, werr := ap.Write(initWire)
	close(initDone)
	if werr != nil {
		_ = s.Close()
		return false, werr
	}
	if s.onTx != nil && consumedFirst {
		s.onTx(int64(len(firstChunk)))
	}
	return consumedFirst, nil
}

// Write encrypts p into AnyTLS-shaped chunks and writes directly onto the native QUIC/H2 stream.
func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeClosed || s.closed.Load() {
		return 0, net.ErrClosed
	}

	shaper := PaddingShaper{PaddingMode: "balanced"}
	if s.shaperFn != nil {
		shaper = s.shaperFn()
	}
	// Opt-in experiment (disabled by default): cap ONLY the server's very first encrypted chunk at
	// 8 KiB inside the chunk planner so chunk #1+ keep full configured padding at their true indices
	// while fresh/idle 1500B-MTU TCP connections (IW10 ≈ 14.4 KiB) can decrypt chunk #0 in RTT #1.
	firstCap := 0
	if s.isServer && s.txChunks == 0 && ServerFirstChunkIW10Enabled() {
		firstCap = 8192
	}
	chunks, pads := shaper.PlanChunksWithFirstCap(p, s.txChunks, firstCap)
	firstServerIW10 := firstCap > 0 && len(p) > firstCap && len(chunks) > 1
	startIdx := 0

	if !s.isServer && !s.openedFlag.Load() {
		consumed, err := s.ensureOpenedWithFirst(chunks[0], pads[0])
		if err != nil {
			return 0, err
		}
		if consumed {
			startIdx = 1
		}
	} else if !s.isServer {
		// Wait if another goroutine (e.g. Read) just triggered ensureOpenedWithFirst
		s.openMu.Lock()
		doneCh := s.initWriteDone
		oerr := s.openErr
		s.openMu.Unlock()
		if oerr != nil {
			return 0, oerr
		}
		if doneCh != nil {
			select {
			case <-doneCh:
			case <-s.ctx.Done():
				return 0, net.ErrClosed
			}
		}
	}

	writtenPayload := 0
	if startIdx == 1 {
		writtenPayload += len(chunks[0])
	}

	for i := startIdx; i < len(chunks); i++ {
		if s.closed.Load() {
			return writtenPayload, net.ErrClosed
		}
		wire, err := s.sc.EncodeChunk(s.txBuf[:0], chunks[i], 0, pads[i])
		if err != nil {
			return writtenPayload, err
		}
		s.txBuf = wire
		s.txChunks++
		if s.isServer {
			if _, werr := s.rw.Write(wire); werr != nil {
				return writtenPayload, werr
			}
			if firstServerIW10 && i == 0 && s.flusher != nil {
				s.flusher.Flush()
			}
		} else {
			if _, werr := s.pipe.Write(wire); werr != nil {
				return writtenPayload, werr
			}
		}
		writtenPayload += len(chunks[i])
		if s.isServer {
			s.trackStreamIO(int64(len(chunks[i])))
		} else {
			s.trackStreamTxQueued(int64(len(chunks[i])))
		}
		if s.onTx != nil {
			s.onTx(int64(len(chunks[i])))
		}
	}
	// Coalesce chunks within a single Write() into one H2/H3 flush (reduces loopback cloudflared framing overhead!)
	if s.isServer && s.flusher != nil {
		s.flusher.Flush()
	}
	return len(p), nil
}

// CloseWrite sends an encrypted FlagFIN marker and half-closes the upload direction
// while keeping the download stream open until the peer closes.
func (s *Stream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.writeClosed {
		return nil
	}
	s.writeClosed = true
	if s.closed.Load() {
		return nil
	}

	if !s.isServer && !s.openedFlag.Load() {
		if _, err := s.ensureOpenedWithFirst(nil, 0); err != nil {
			return err
		}
	} else if !s.isServer {
		s.openMu.Lock()
		doneCh := s.initWriteDone
		s.openMu.Unlock()
		if doneCh != nil {
			select {
			case <-doneCh:
			case <-s.ctx.Done():
				return nil
			}
		}
	}

	var firstErr error
	finWire, err := s.sc.EncodeChunk(s.txBuf[:0], nil, FlagFIN, 0)
	if err != nil {
		firstErr = err
	} else {
		s.txBuf = finWire
		if s.isServer {
			if _, werr := s.rw.Write(finWire); werr != nil {
				firstErr = werr
			} else if s.flusher != nil {
				s.flusher.Flush()
			}
		} else if s.pipe != nil {
			if _, werr := s.pipe.Write(finWire); werr != nil {
				firstErr = werr
			}
		}
	}
	if !s.isServer && s.pipe != nil {
		if cerr := s.pipe.CloseWrite(); cerr != nil && firstErr == nil {
			firstErr = cerr
		}
	}
	return firstErr
}

func (s *Stream) waitClientResponse() (io.ReadCloser, error) {
	// Wait briefly for Write() (TLS ClientHello) or the 12ms openTimer to perform 0-RTT open
	// instead of eagerly racing ahead with an empty open header on Android TUN io.Copy!
	if !s.openedFlag.Load() {
		select {
		case <-s.openedCh:
		case <-s.ctx.Done():
			return nil, net.ErrClosed
		}
		s.openMu.Lock()
		oerr := s.openErr
		s.openMu.Unlock()
		if oerr != nil {
			return nil, oerr
		}
	}

	// Quanta server ALWAYS flushes HTTP 200 + 4-byte "QS1\x01" immediately upon receiving OpenHeader
	// (before dialing the remote destination). If headers haven't arrived within 12s, the pooled
	// QUIC/H2 connection died silently — abort and evict it instead of hanging 75s!
	hdrWatch := time.NewTimer(12 * time.Second)
	defer hdrWatch.Stop()

	for {
		var timer *time.Timer
		var timerCh <-chan time.Time
		if dlNs := s.readDeadline.Load(); dlNs > 0 {
			rem := time.Until(time.Unix(0, dlNs))
			if rem <= 0 {
				return nil, osTimeoutErr{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-s.respReady:
			if timer != nil {
				timer.Stop()
			}
		case <-s.readDeadCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			return nil, osTimeoutErr{}
		case <-hdrWatch.C:
			if timer != nil {
				timer.Stop()
			}
			s.openMu.Lock()
			h3L := s.h3Lease
			h2L := s.h2Lease
			s.openMu.Unlock()
			if h3L != nil {
				h3L.MarkBroken()
			}
			if h2L != nil {
				h2L.MarkBroken()
			}
			_ = s.Close()
			return nil, osTimeoutErr{}
		case <-s.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return nil, net.ErrClosed
		}
		break
	}

	s.respMu.Lock()
	resp := s.resp
	rerr := s.respErr
	s.respMu.Unlock()
	if rerr != nil {
		return nil, rerr
	}
	if resp == nil || resp.Body == nil {
		return nil, io.EOF
	}
	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		return nil, errors.New("quanta: stream rejected by edge")
	}
	if !s.preambleRead {
		var pre [4]byte
		if _, perr := io.ReadFull(resp.Body, pre[:]); perr != nil {
			_ = resp.Body.Close()
			return nil, perr
		}
		if string(pre[:]) != StreamPreamble {
			_ = resp.Body.Close()
			return nil, errors.New("quanta: invalid stream preamble")
		}
		s.preambleRead = true
	}
	return resp.Body, nil
}

// Read decrypts data directly from the native QUIC/H2 stream into p.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if len(s.leftover) > 0 {
		n := copy(p, s.leftover)
		s.leftover = s.leftover[n:]
		return n, nil
	}
	if s.eof {
		return 0, io.EOF
	}

	var reader io.Reader
	if s.isServer {
		reader = s.reqBody
	} else {
		var err error
		reader, err = s.waitClientResponse()
		if err != nil {
			return 0, err
		}
	}

	for {
		dlNs := s.readDeadline.Load()
		if dlNs > 0 && time.Now().UnixNano() >= dlNs {
			return 0, osTimeoutErr{}
		}
		payload, flags, newScratch, err := s.sc.ReadChunk(reader, s.rxScratch)
		s.rxScratch = newScratch
		if err != nil {
			if s.readTimedOut.Load() {
				return 0, osTimeoutErr{}
			}
			if errors.Is(err, io.EOF) {
				s.eof = true
				s.cleanEOF.Store(true)
				return 0, io.EOF
			}
			return 0, err
		}
		if len(payload) > 0 {
			s.trackStreamIO(int64(len(payload)))
			if s.onRx != nil {
				s.onRx(int64(len(payload)))
			}
		}
		if flags&FlagFIN != 0 {
			s.eof = true
			s.cleanEOF.Store(true)
			if len(payload) == 0 {
				return 0, io.EOF
			}
		}
		if len(payload) == 0 {
			continue
		}
		n := copy(p, payload)
		if n < len(payload) {
			s.leftover = append(s.leftover[:0], payload[n:]...)
		}
		return n, nil
	}
}

// Close closes both directions of the stream and releases any pooled QUIC/H2 stream lease.
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.readDeadMu.Lock()
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		s.readDeadMu.Unlock()
		s.detachLane()
		s.cancel()
		s.abortInput()

		if !s.isServer {
			s.openMu.Lock()
			if s.openTimer != nil {
				s.openTimer.Stop()
				s.openTimer = nil
			}
			ap := s.pipe
			h3Lease := s.h3Lease
			h2Lease := s.h2Lease
			ulH3Lease := s.ulH3Lease
			ulH2Lease := s.ulH2Lease
			s.h3Lease = nil
			s.h2Lease = nil
			s.ulH3Lease = nil
			s.ulH2Lease = nil
			s.openMu.Unlock()

			if ap != nil {
				_ = ap.CloseWithError(net.ErrClosed)
			}
			s.respMu.Lock()
			resp := s.resp
			s.respMu.Unlock()
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			if h3Lease != nil {
				h3Lease.Release()
			}
			if h2Lease != nil {
				h2Lease.Release()
			}
			if ulH3Lease != nil {
				ulH3Lease.Release()
			}
			if ulH2Lease != nil {
				ulH2Lease.Release()
			}
		}

		if s.onClose != nil {
			s.onClose()
		}
	})
	return nil
}

func (s *Stream) LocalAddr() net.Addr  { return dummyAddr("quanta-local") }
func (s *Stream) RemoteAddr() net.Addr { return dummyAddr(s.addr.String()) }

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	var dlNs int64
	if !t.IsZero() {
		dlNs = t.UnixNano()
	}
	s.readDeadline.Store(dlNs)
	s.readTimedOut.Store(false)
	if s.readDeadCh != nil {
		select {
		case s.readDeadCh <- struct{}{}:
		default:
		}
	}
	if s.isServer && s.rw != nil && !s.rcDeadlineUnsupported.Load() {
		err := http.NewResponseController(s.rw).SetReadDeadline(t)
		if err != nil {
			if errors.Is(err, http.ErrNotSupported) {
				s.rcDeadlineUnsupported.Store(true)
			} else {
				return err
			}
		}
	}
	if !s.isServer || s.rcDeadlineUnsupported.Load() {
		s.readDeadMu.Lock()
		if s.readTimer != nil {
			s.readTimer.Stop()
			s.readTimer = nil
		}
		if dlNs > 0 && !s.closed.Load() {
			fire := func() {
				if s.readDeadline.Load() == dlNs && !s.closed.Load() {
					s.readTimedOut.Store(true)
					if s.isServer {
						s.abortInput()
					} else {
						_ = s.Close()
					}
				}
			}
			if rem := time.Until(t); rem <= 0 {
				s.readDeadMu.Unlock()
				fire()
			} else {
				s.readTimer = time.AfterFunc(rem, fire)
				s.readDeadMu.Unlock()
			}
		} else {
			s.readDeadMu.Unlock()
		}
	}
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	if s.isServer && s.rw != nil {
		err := http.NewResponseController(s.rw).SetWriteDeadline(t)
		if errors.Is(err, http.ErrNotSupported) {
			return nil
		}
		return err
	}
	return nil
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }
