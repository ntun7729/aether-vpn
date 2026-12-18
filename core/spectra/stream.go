package spectra

import (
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

	"github.com/quic-go/quic-go"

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

func (a dummyAddr) Network() string { return "spectra" }
func (a dummyAddr) String() string  { return string(a) }

// Stream is a unified 1:1 Zero-Mux bidirectional proxied connection supporting:
//   - Direct VPS Raw QUIC (*quic.Stream) with optional Direct Zero-Copy ("Vision") transition
//   - Direct VPS REALITY H2 (full-duplex HTTP/2 over borrowed TLS 1.3) with optional Direct Zero-Copy
//   - Edge Mode H3 / H2 (full-duplex streaming POST with mandatory inner AEAD)
//
// Implements net.Conn and CloseWrite() error with true 0-RTT opening and Vision opening de-fingerprinting.
type Stream struct {
	isServer       bool
	directMode     bool
	directZeroCopy bool
	addr           Address
	sc             *StreamCipher
	shaperFn       func() PaddingShaper
	onTx           func(int64)
	onRx           func(int64)
	onClose        func()
	connRec        *connRecEntry

	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	closeOnce sync.Once

	// Underlying transport legs (either qStream for Direct QUIC, or HTTP pipe/response for H3/H2/REALITY)
	qStream atomic.Pointer[quic.Stream]

	// Write path
	writeMu     sync.Mutex
	writeClosed bool
	txRaw       bool
	txChunks    uint32
	txBuf       []byte
	pipe        *asyncPipe
	rw          http.ResponseWriter
	flusher     http.Flusher

	// Read path
	readMu                sync.Mutex
	rxRaw                 bool
	rxScratch             []byte
	leftover              []byte
	eof                   bool
	readDeadline          atomic.Int64
	readDeadCh            chan struct{}
	readDeadMu            sync.Mutex
	readTimer             *time.Timer
	readTimedOut          atomic.Bool
	reqBody               io.Reader
	cancelInput           func()
	cancelInputOnce       sync.Once
	rcDeadlineUnsupported atomic.Bool

	// Client-side 0-RTT open state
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

	laneMu               sync.Mutex
	laneIsH3             bool
	laneIdx              int
	laneBulk             bool
	laneClosed           bool
	netGen               uint64
	isSplit              bool
	openStartNs          atomic.Int64
	firstPayloadRecorded atomic.Bool
	splitErrRecorded     atomic.Bool
	splitAbortRecorded   atomic.Bool
	cleanEOF             atomic.Bool
	openFailed           atomic.Bool
	sampleBytes          int64
	sampleStart          time.Time
	txWarmupBytes        int64
	txSampleBytes        int64
	txSampleStart        time.Time
	totalIO              atomic.Int64

	respReady chan struct{}
	respOnce  sync.Once
	respMu    sync.Mutex
	resp      *http.Response
	respErr   error
}

func (st *Stream) setRecordTransport(tr string) {
	if st != nil && st.connRec != nil {
		st.connRec.setDataTransport(tr)
	}
}

func (st *Stream) setRecordSplitUpload(tr string) {
	if st != nil && st.connRec != nil {
		st.connRec.setSplitUploadTransport(tr)
	}
}

func (st *Stream) setRecordSplitDownload(tr string) {
	if st != nil && st.connRec != nil {
		st.connRec.setSplitDownloadTransport(tr)
	}
}

func newClientStream(
	parentCtx context.Context,
	sess *ClientSession,
	addr Address,
	epoch uint32,
	epochKey [32]byte,
	cipherID byte,
	directMode bool,
	directZeroCopy bool,
	shaperFn func() PaddingShaper,
	onTx, onRx func(int64),
	onClose func(),
) (*Stream, error) {
	return newClientStreamWithRecord(parentCtx, sess, addr, epoch, epochKey, cipherID, directMode, directZeroCopy, shaperFn, nil, onTx, onRx, onClose)
}

func newClientStreamWithRecord(
	parentCtx context.Context,
	sess *ClientSession,
	addr Address,
	epoch uint32,
	epochKey [32]byte,
	cipherID byte,
	directMode bool,
	directZeroCopy bool,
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
	var streamGen uint64
	if sess != nil {
		streamGen = sess.NetworkGeneration()
	}
	st := &Stream{
		isServer:       false,
		directMode:     directMode,
		directZeroCopy: directMode && directZeroCopy,
		addr:           addr,
		sc:             sc,
		shaperFn:       shaperFn,
		onTx:           onTx,
		onRx:           onRx,
		onClose:        onClose,
		connRec:        connRec,
		ctx:            sctx,
		cancel:         scancel,
		clientSess:     sess,
		epoch:          epoch,
		epochKey:       epochKey,
		salt:           salt,
		readDeadCh:     make(chan struct{}, 1),
		openedCh:       make(chan struct{}),
		initWriteDone:  make(chan struct{}),
		respReady:      make(chan struct{}),
		laneIdx:        -1,
		netGen:         streamGen,
	}
	// Protect openTimer under openMu to avoid data race with Close().
	// Allow 5ms for the app's TLS ClientHello to arrive via Write() for true 0-RTT piggybacking,
	// while still opening server-speaks-first protocols (SSH/SMTP) promptly.
	st.openMu.Lock()
	st.openTimer = time.AfterFunc(5*time.Millisecond, func() {
		if !st.closed.Load() && !st.openedFlag.Load() {
			_, _ = st.ensureOpened(nil)
		}
	})
	st.openMu.Unlock()
	return st, nil
}

func newServerQUICStream(
	parentCtx context.Context,
	qs *quic.Stream,
	addr Address,
	sc *StreamCipher,
	directZeroCopy bool,
	initialData []byte,
	shaperFn func() PaddingShaper,
	onTx, onRx func(int64),
	onClose func(),
) *Stream {
	sctx, scancel := context.WithCancel(parentCtx)
	st := &Stream{
		isServer:       true,
		directMode:     true,
		directZeroCopy: directZeroCopy,
		addr:           addr,
		sc:             sc,
		shaperFn:       shaperFn,
		onTx:           onTx,
		onRx:           onRx,
		onClose:        onClose,
		ctx:            sctx,
		cancel:         scancel,
		leftover:       initialData,
		readDeadCh:     make(chan struct{}, 1),
	}
	st.qStream.Store(qs)
	st.opened = true
	st.openedFlag.Store(true)
	return st
}

func newServerHTTPStream(
	parentCtx context.Context,
	reqBody io.Reader,
	rw http.ResponseWriter,
	flusher http.Flusher,
	addr Address,
	sc *StreamCipher,
	directMode bool,
	directZeroCopy bool,
	initialData []byte,
	shaperFn func() PaddingShaper,
	onTx, onRx func(int64),
	onClose func(),
) *Stream {
	sctx, scancel := context.WithCancel(parentCtx)
	st := &Stream{
		isServer:       true,
		directMode:     directMode,
		directZeroCopy: directMode && directZeroCopy,
		addr:           addr,
		sc:             sc,
		shaperFn:       shaperFn,
		onTx:           onTx,
		onRx:           onRx,
		onClose:        onClose,
		ctx:            sctx,
		cancel:         scancel,
		reqBody:        reqBody,
		rw:             rw,
		flusher:        flusher,
		leftover:       initialData,
		readDeadCh:     make(chan struct{}, 1),
	}
	if ap, ok := reqBody.(*asyncPipe); ok {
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

func (st *Stream) abortInput() {
	if st.cancelInput != nil {
		st.cancelInputOnce.Do(st.cancelInput)
	}
}

func (st *Stream) ensureOpened(initialPayload []byte) (bool, error) {
	if st.isServer || st.openedFlag.Load() {
		return false, st.openErr
	}
	st.openMu.Lock()
	if st.opened {
		err := st.openErr
		st.openMu.Unlock()
		return false, err
	}
	if st.openTimer != nil {
		st.openTimer.Stop()
		st.openTimer = nil
	}
	if st.closed.Load() {
		st.openErr = net.ErrClosed
		st.opened = true
		st.openedFlag.Store(true)
		close(st.openedCh)
		close(st.initWriteDone)
		st.openMu.Unlock()
		return false, net.ErrClosed
	}

	var initEmbed []byte
	// Allow up to 3200B 0-RTT piggybacking so modern PQ TLS 1.3 ClientHellos (even with large
	// extensions / cookies) ride inside the opening envelope in a single flight (fits cleanly inside maxEnvelopeWire=4096).
	if len(initialPayload) > 0 && len(initialPayload) <= MaxZeroRTTInitialData {
		initEmbed = initialPayload
	}
	envWire, err := BuildStreamOpenEnvelope(
		st.clientSess.psk,
		EnvKindStream,
		st.clientSess.sid,
		st.epoch,
		st.salt,
		st.directZeroCopy,
		st.addr,
		initEmbed,
	)
	if err != nil {
		st.openErr = err
		st.opened = true
		st.openedFlag.Store(true)
		close(st.openedCh)
		close(st.initWriteDone)
		st.openMu.Unlock()
		return false, err
	}

	// Branch 1: Direct VPS Obfuscated Raw QUIC (native 1:1 *quic.Stream)
	if qs, qerr := st.clientSess.openDirectQUICStream(st.ctx); qerr == nil && qs != nil {
		if _, werr := qs.Write(envWire); werr != nil {
			_ = qs.Close()
			qs.CancelRead(0)
			st.openErr = werr
			st.opened = true
			st.openedFlag.Store(true)
			close(st.openedCh)
			close(st.initWriteDone)
			st.openMu.Unlock()
			return false, werr
		}
		st.qStream.Store(qs)
		st.setRecordTransport("spectra-quic")
		if st.onTx != nil {
			st.onTx(int64(len(envWire)))
		}
		st.opened = true
		st.openedFlag.Store(true)
		close(st.openedCh)
		close(st.initWriteDone)
		st.openMu.Unlock()
		return len(initEmbed) > 0, nil
	}

	// Branch 2: Split 2-Domain Edge Mode (Upload POST on UploadURL, Download POST on DownloadURL, paired by SID+Salt!)
	if st.clientSess.splitDomain && !st.directMode {
		ulEnvWire, uerr := BuildStreamOpenEnvelope(
			st.clientSess.psk,
			EnvKindSplitUL,
			st.clientSess.sid,
			st.epoch,
			st.salt,
			false,
			st.addr,
			nil,
		)
		if uerr != nil {
			st.openErr = uerr
			st.opened = true
			st.openedFlag.Store(true)
			close(st.openedCh)
			close(st.initWriteDone)
			st.openMu.Unlock()
			return false, uerr
		}
		dlEnvWire, derr := BuildStreamOpenEnvelope(
			st.clientSess.psk,
			EnvKindSplitDL,
			st.clientSess.sid,
			st.epoch,
			st.salt,
			false,
			st.addr,
			nil,
		)
		if derr != nil {
			st.openErr = derr
			st.opened = true
			st.openedFlag.Store(true)
			close(st.openedCh)
			close(st.initWriteDone)
			st.openMu.Unlock()
			return false, derr
		}
		ap := newAsyncPipe(256 * 1024)
		st.pipe = ap
		st.isSplit = true
		st.openStartNs.Store(time.Now().UnixNano())
		st.opened = true
		st.openedFlag.Store(true)
		close(st.openedCh)
		st.openMu.Unlock()

		go st.clientSess.launchSplitDownloadStream(st, dlEnvWire)
		go st.clientSess.launchSplitUploadStream(st, ap)

		if _, werr := ap.Write(ulEnvWire); werr != nil {
			close(st.initWriteDone)
			_ = st.Close()
			return false, werr
		}
		if st.onTx != nil {
			st.onTx(int64(len(ulEnvWire) + len(dlEnvWire)))
		}
		// Write any initial payload as normal encrypted chunk onto the Upload leg!
		consumed := false
		if len(initialPayload) > 0 && len(initialPayload) <= MaxZeroRTTInitialData {
			st.writeMu.Lock()
			shaper := PaddingShaper{}
			if st.shaperFn != nil {
				shaper = st.shaperFn()
			}
			padLen := shaper.ComputePad(st.txChunks, len(initialPayload))
			var wire []byte
			var cerr error
			wire, cerr = st.sc.EncodeChunk(st.txBuf, initialPayload, 0, padLen)
			if cerr == nil {
				st.txBuf = wire[:0]
				_, cerr = ap.Write(wire)
				if cerr == nil {
					st.txChunks++
					consumed = true
					if st.onTx != nil {
						st.onTx(int64(len(wire)))
					}
				}
			}
			st.writeMu.Unlock()
			if cerr != nil {
				close(st.initWriteDone)
				_ = st.Close()
				return false, cerr
			}
		}
		close(st.initWriteDone)
		return consumed, nil
	}

	// Branch 3: HTTP/3, HTTP/2, or REALITY H2 full-duplex streaming POST with 256KB buffered upload pipe
	ap := newAsyncPipe(256 * 1024)
	ap.SetOnRead(func(n int) {
		st.trackStreamTxDrained(int64(n))
	})
	st.pipe = ap
	st.opened = true
	st.openedFlag.Store(true)
	close(st.openedCh)
	st.openMu.Unlock()

	go st.clientSess.launchHTTPDataStream(st, ap)

	if _, werr := ap.Write(envWire); werr != nil {
		close(st.initWriteDone)
		_ = st.Close()
		return false, werr
	}
	if st.onTx != nil {
		st.onTx(int64(len(envWire)))
	}
	close(st.initWriteDone)
	return len(initEmbed) > 0, nil
}

func (st *Stream) setHTTPResponse(resp *http.Response, err error) {
	st.respOnce.Do(func() {
		st.respMu.Lock()
		st.resp = resp
		st.respErr = err
		closed := st.closed.Load()
		st.respMu.Unlock()
		if err != nil && !closed {
			st.openFailed.Store(true)
		}
		close(st.respReady)
		// Prevent HTTP/3 / HTTP/2 stream leaks if Close() raced ahead of RoundTrip() returning!
		if closed && resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	})
}

func (st *Stream) Write(p []byte) (int, error) {
	if st.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}

	// 0-RTT piggyback on client's first write if <= MaxZeroRTTInitialData (covers PQ TLS 1.3 ClientHello)!
	// Check consumed == true so if openTimer raced and opened with nil initialPayload, we do NOT drop p!
	if !st.isServer && !st.openedFlag.Load() {
		if len(p) <= MaxZeroRTTInitialData {
			consumed, err := st.ensureOpened(p)
			if err != nil {
				return 0, err
			}
			if consumed {
				return len(p), nil
			}
		} else {
			if _, err := st.ensureOpened(nil); err != nil {
				return 0, err
			}
		}
	}
	if !st.isServer {
		select {
		case <-st.initWriteDone:
		case <-st.ctx.Done():
			return 0, net.ErrClosed
		}
		if st.openErr != nil {
			return 0, st.openErr
		}
	}

	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	if st.closed.Load() || st.writeClosed {
		return 0, net.ErrClosed
	}

	// Opt-in Direct Zero-Copy ("Vision"): once outer TLS/QUIC is Direct VPS and we've cleared
	// the 5-packet opening TLS-in-TLS de-fingerprinting schedule + seen inner TLS AppData, switch to raw!
	if st.txRaw {
		return st.writeRawLocked(p)
	}
	if st.directZeroCopy && st.txChunks >= VisionOpeningPackets && LooksLikeInnerTLSAppData(p) {
		wire, err := st.sc.EncodeChunk(st.txBuf, nil, FlagSwitchRaw, 0)
		if err != nil {
			return 0, err
		}
		st.txBuf = wire[:0]
		if err := st.writeFramedBytesLocked(wire, true); err != nil {
			return 0, err
		}
		st.txRaw = true
		return st.writeRawLocked(p)
	}

	written := 0
	shaper := PaddingShaper{}
	if st.shaperFn != nil {
		shaper = st.shaperFn()
	}
	for len(p) > 0 {
		chunk := p
		maxChunk := MaxChunkPayload
		// Opt-in experiment (disabled by default): cap ONLY the server's very first encrypted chunk
		// at 8 KiB and flush immediately so fresh/idle 1500B-MTU TCP connections (IW10 ≈ 14.4 KiB)
		// deliver and AEAD-decrypt the first useful payload in RTT #1.
		firstServerIW10 := st.isServer && st.txChunks == 0 && ServerFirstChunkIW10Enabled()
		if firstServerIW10 && maxChunk > 8192 {
			maxChunk = 8192
		}
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		padLen := shaper.ComputePad(st.txChunks, len(chunk))
		st.txChunks++
		wire, err := st.sc.EncodeChunk(st.txBuf, chunk, 0, padLen)
		if err != nil {
			if st.isServer && st.flusher != nil && written > 0 {
				st.flusher.Flush()
			}
			return written, err
		}
		st.txBuf = wire[:0]
		if err := st.writeFramedBytesLocked(wire, firstServerIW10); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	if st.isServer && st.flusher != nil && written > 0 {
		st.flusher.Flush()
	}
	return written, nil
}

func (st *Stream) attachLane(isH3 bool, lane int) {
	if st.isServer || st.clientSess == nil || lane < 0 {
		return
	}
	if isH3 && lane >= 3 {
		return
	}
	if !isH3 && lane >= 4 {
		return
	}
	st.laneMu.Lock()
	if st.laneClosed || st.laneIdx >= 0 {
		st.laneMu.Unlock()
		return
	}
	st.laneIsH3 = isH3
	st.laneIdx = lane
	st.sampleStart = time.Now()
	if isH3 {
		st.clientSess.laneStreams[lane].Add(1)
		if st.laneBulk {
			st.clientSess.laneBulk[lane].Add(1)
		}
	} else {
		st.clientSess.h2LaneStreams[lane].Add(1)
		if st.laneBulk {
			st.clientSess.h2LaneBulk[lane].Add(1)
		}
	}
	st.laneMu.Unlock()
}

func (st *Stream) trackStreamTxQueued(n int64) {
	if st.isServer || st.clientSess == nil || n <= 0 {
		return
	}
	tot := st.totalIO.Add(n)
	if tot < 256*1024 {
		return
	}
	st.laneMu.Lock()
	if !st.laneClosed && !st.laneBulk {
		st.laneBulk = true
		if st.laneIdx >= 0 {
			if st.laneIsH3 && st.laneIdx < 3 {
				st.clientSess.laneBulk[st.laneIdx].Add(1)
			} else if !st.laneIsH3 && st.laneIdx < 4 {
				st.clientSess.h2LaneBulk[st.laneIdx].Add(1)
			}
		}
	}
	st.laneMu.Unlock()
}

const txBrainWarmupBytes = 256 * 1024

func (st *Stream) trackStreamTxDrained(n int64) {
	if st.isServer || st.clientSess == nil || st.isSplit || n <= 0 {
		return
	}
	st.laneMu.Lock()
	if st.laneClosed || st.laneIdx < 0 {
		st.laneMu.Unlock()
		return
	}
	// Skip the initial 256 KiB asyncPipe/socket burst so buffered writes never fabricate
	// artificially inflated upload throughput samples in HybridTransportBrain.
	if st.txWarmupBytes < txBrainWarmupBytes {
		st.txWarmupBytes += n
		if st.txWarmupBytes <= txBrainWarmupBytes {
			st.laneMu.Unlock()
			return
		}
		n = st.txWarmupBytes - txBrainWarmupBytes
	}
	if st.txSampleStart.IsZero() {
		st.txSampleStart = time.Now()
	}
	st.txSampleBytes += n
	if st.txSampleBytes >= 512*1024 {
		elapsed := time.Since(st.txSampleStart)
		if elapsed >= 15*time.Millisecond {
			sb := st.txSampleBytes
			isH3 := st.laneIsH3
			gen := st.netGen
			st.txSampleBytes = 0
			st.txSampleStart = time.Now()
			st.laneMu.Unlock()
			st.clientSess.hybridBrain.RecordThroughputForGen(gen, isH3, sb, elapsed)
			return
		}
	}
	st.laneMu.Unlock()
}

func (st *Stream) trackStreamIO(n int64) {
	if st.isServer || st.clientSess == nil || n <= 0 {
		return
	}
	tot := st.totalIO.Add(n)
	needBulk := tot >= 256*1024
	st.laneMu.Lock()
	if st.laneClosed {
		st.laneMu.Unlock()
		return
	}
	if needBulk && !st.laneBulk {
		st.laneBulk = true
		if st.laneIdx >= 0 {
			if st.laneIsH3 && st.laneIdx < 3 {
				st.clientSess.laneBulk[st.laneIdx].Add(1)
			} else if !st.laneIsH3 && st.laneIdx < 4 {
				st.clientSess.h2LaneBulk[st.laneIdx].Add(1)
			}
		}
	}
	if st.laneIdx >= 0 {
		if st.sampleStart.IsZero() {
			st.sampleStart = time.Now()
		}
		st.sampleBytes += n
		if st.sampleBytes >= 512*1024 {
			elapsed := time.Since(st.sampleStart)
			if elapsed >= 15*time.Millisecond {
				sb := st.sampleBytes
				isH3 := st.laneIsH3
				gen := st.netGen
				st.sampleBytes = 0
				st.sampleStart = time.Now()
				st.laneMu.Unlock()
				st.clientSess.hybridBrain.RecordThroughputForGen(gen, isH3, sb, elapsed)
				return
			}
		}
	}
	st.laneMu.Unlock()
}

func (st *Stream) detachLane() {
	if st.isServer || st.clientSess == nil {
		return
	}
	var finalBytes int64
	var finalElapsed time.Duration
	var finalH3 bool
	var finalGen uint64
	st.laneMu.Lock()
	st.laneClosed = true
	if st.laneIdx >= 0 {
		if st.sampleBytes >= 128*1024 && !st.sampleStart.IsZero() {
			finalBytes = st.sampleBytes
			finalElapsed = time.Since(st.sampleStart)
			finalH3 = st.laneIsH3
			finalGen = st.netGen
		}
		if st.laneIsH3 && st.laneIdx < 3 {
			st.clientSess.laneStreams[st.laneIdx].Add(-1)
			if st.laneBulk {
				st.clientSess.laneBulk[st.laneIdx].Add(-1)
			}
		} else if !st.laneIsH3 && st.laneIdx < 4 {
			st.clientSess.h2LaneStreams[st.laneIdx].Add(-1)
			if st.laneBulk {
				st.clientSess.h2LaneBulk[st.laneIdx].Add(-1)
				if !st.clientSess.realityActive {
					if st.cleanEOF.Load() {
						st.clientSess.h2WarmCWNDLane.Store(int32(st.laneIdx))
						st.clientSess.h2WarmCWNDAtNs.Store(time.Now().UnixNano())
					} else if st.clientSess.h2WarmCWNDLane.Load() == int32(st.laneIdx) {
						st.clientSess.h2WarmCWNDAtNs.Store(0)
					}
				}
			}
		}
		st.laneIdx = -1
	}
	st.laneMu.Unlock()
	if finalBytes > 0 {
		st.clientSess.hybridBrain.RecordThroughputForGen(finalGen, finalH3, finalBytes, finalElapsed)
	}
	st.clientSess.maybeFlushPendingShadowProbe()
}

// abortSplitPair tears down both legs of a split 2-domain stream atomically when either leg fails.
func (st *Stream) abortSplitPair(err error) {
	if st.clientSess != nil && !st.closed.Load() && st.splitAbortRecorded.CompareAndSwap(false, true) {
		st.clientSess.edgeMetrics.recordSplitPairAbort()
	}
	if err == nil {
		err = net.ErrClosed
	}
	st.cancel()
	st.openMu.Lock()
	ap := st.pipe
	st.openMu.Unlock()
	if ap != nil {
		ap.CloseBoth()
	}
	st.setHTTPResponse(nil, err)
	_ = st.Close()
}

func (st *Stream) writeFramedBytesLocked(wire []byte, flush bool) error {
	if qs := st.qStream.Load(); qs != nil {
		n, err := qs.Write(wire)
		if n > 0 && st.onTx != nil {
			st.onTx(int64(n))
		}
		return err
	}
	if st.isServer {
		n, err := st.rw.Write(wire)
		if n > 0 && st.onTx != nil {
			st.onTx(int64(n))
		}
		if err != nil {
			return err
		}
		if flush && st.flusher != nil {
			st.flusher.Flush()
		}
		return nil
	}
	n, err := st.pipe.Write(wire)
	if n > 0 {
		st.trackStreamTxQueued(int64(n))
		if st.onTx != nil {
			st.onTx(int64(n))
		}
	}
	return err
}

func (st *Stream) writeRawLocked(p []byte) (int, error) {
	if qs := st.qStream.Load(); qs != nil {
		n, err := qs.Write(p)
		if n > 0 && st.onTx != nil {
			st.onTx(int64(n))
		}
		return n, err
	}
	if st.isServer {
		n, err := st.rw.Write(p)
		if n > 0 && st.onTx != nil {
			st.onTx(int64(n))
		}
		if err == nil {
			st.flusher.Flush()
		}
		return n, err
	}
	n, err := st.pipe.Write(p)
	if n > 0 && st.onTx != nil {
		st.onTx(int64(n))
	}
	return n, err
}

// CloseWrite half-closes the transmit direction cleanly while allowing downstream reads to finish.
func (st *Stream) CloseWrite() error {
	if st.closed.Load() {
		return nil
	}
	if !st.isServer {
		if !st.openedFlag.Load() {
			if _, err := st.ensureOpened(nil); err != nil {
				return err
			}
		}
		select {
		case <-st.initWriteDone:
		case <-st.ctx.Done():
			return net.ErrClosed
		}
		if st.openErr != nil {
			return st.openErr
		}
	}
	st.writeMu.Lock()
	if st.writeClosed {
		st.writeMu.Unlock()
		return nil
	}
	st.writeClosed = true
	var firstErr error
	qs := st.qStream.Load()
	if !st.txRaw && st.sc != nil && (qs != nil || st.isServer || st.pipe != nil) {
		wire, err := st.sc.EncodeChunk(st.txBuf, nil, FlagFIN, 0)
		if err != nil {
			firstErr = err
		} else {
			st.txBuf = wire[:0]
			if werr := st.writeFramedBytesLocked(wire, true); werr != nil {
				firstErr = werr
			}
		}
	}
	if qs != nil {
		if cerr := qs.Close(); cerr != nil && firstErr == nil {
			firstErr = cerr
		}
	} else if !st.isServer && st.pipe != nil {
		if cerr := st.pipe.CloseWrite(); cerr != nil && firstErr == nil {
			firstErr = cerr
		}
	}
	st.writeMu.Unlock()
	return firstErr
}

func (st *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.readMu.Lock()
	defer st.readMu.Unlock()

	if len(st.leftover) > 0 {
		n := copy(p, st.leftover)
		st.leftover = st.leftover[n:]
		if len(st.leftover) == 0 {
			st.leftover = nil
		}
		return n, nil
	}
	if st.eof {
		return 0, io.EOF
	}
	if st.closed.Load() {
		return 0, net.ErrClosed
	}

	var reader io.Reader
	if !st.isServer && !st.openedFlag.Load() {
		// Give local Write() (e.g. Chrome's TLS ClientHello arriving 0.2-3ms after SYN-ACK on Android TUN)
		// a brief window to open with 0-RTT piggybacking; openTimer triggers automatically at 5ms for
		// server-speaks-first protocols (SSH/SMTP) if Write() hasn't arrived!
		select {
		case <-st.openedCh:
		case <-st.ctx.Done():
			return 0, net.ErrClosed
		}
		st.openMu.Lock()
		oerr := st.openErr
		st.openMu.Unlock()
		if oerr != nil {
			return 0, oerr
		}
	}
	if qs := st.qStream.Load(); qs != nil {
		// Stop any pre-open fallback timer once the native QUIC stream handles read deadlines directly.
		st.readDeadMu.Lock()
		if st.readTimer != nil {
			st.readTimer.Stop()
			st.readTimer = nil
		}
		st.readDeadMu.Unlock()
		reader = qs
		if dl := st.readDeadline.Load(); dl > 0 {
			_ = qs.SetReadDeadline(time.Unix(0, dl))
		} else {
			_ = qs.SetReadDeadline(time.Time{})
		}
	} else if st.isServer {
		reader = st.reqBody
	} else {
		// Wait for HTTP response headers with a 12s stall watchdog (server ALWAYS flushes 200 OK + ready frame
		// immediately upon receiving the opening envelope). Evicts dead QUIC/H2 connections instead of hanging!
		hdrWatch := time.NewTimer(12 * time.Second)
		defer hdrWatch.Stop()
		for {
			var timer *time.Timer
			var timerCh <-chan time.Time
			if dl := st.readDeadline.Load(); dl > 0 {
				d := time.Until(time.Unix(0, dl))
				if d <= 0 {
					return 0, osTimeoutErr{}
				}
				timer = time.NewTimer(d)
				timerCh = timer.C
			}
			select {
			case <-st.respReady:
				if timer != nil {
					timer.Stop()
				}
			case <-st.readDeadCh:
				if timer != nil {
					timer.Stop()
				}
				continue
			case <-timerCh:
				return 0, osTimeoutErr{}
			case <-hdrWatch.C:
				if timer != nil {
					timer.Stop()
				}
				st.respMu.Lock()
				h3L := st.h3Lease
				h2L := st.h2Lease
				st.respMu.Unlock()
				if h3L != nil {
					h3L.MarkBroken()
				}
				if h2L != nil {
					h2L.MarkBroken()
				}
				_ = st.Close()
				return 0, osTimeoutErr{}
			case <-st.ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return 0, net.ErrClosed
			}
			break
		}
		st.respMu.Lock()
		resp, rerr := st.resp, st.respErr
		st.respMu.Unlock()
		if rerr != nil {
			return 0, rerr
		}
		if resp == nil || resp.Body == nil {
			st.eof = true
			st.cleanEOF.Store(true)
			return 0, io.EOF
		}
		reader = resp.Body
	}

	if st.rxRaw {
		n, err := reader.Read(p)
		if n > 0 {
			if !st.isServer && st.clientSess != nil && st.firstPayloadRecorded.CompareAndSwap(false, true) {
				if startNs := st.openStartNs.Load(); startNs > 0 {
					dur := time.Since(time.Unix(0, startNs))
					if st.isSplit {
						st.clientSess.edgeMetrics.recordSplitFirstPayload(st.netGen, dur)
					} else {
						st.clientSess.edgeMetrics.recordFirstPayload(st.netGen, dur)
					}
				}
			}
			if st.onRx != nil {
				st.onRx(int64(n))
			}
		}
		if err == io.EOF {
			st.eof = true
			st.cleanEOF.Store(true)
		}
		return n, err
	}

	// Lazily allocate a reusable read scratch buffer once per stream (0 allocs per chunk!).
	if st.rxScratch == nil {
		st.rxScratch = make([]byte, MaxChunkPayload+MaxChunkPad+32)
	}

	for {
		dlNs := st.readDeadline.Load()
		if dlNs > 0 && time.Now().UnixNano() >= dlNs {
			return 0, osTimeoutErr{}
		}
		flags, payload, err := st.sc.ReadChunk(reader, st.rxScratch)
		if err != nil {
			if st.readTimedOut.Load() {
				return 0, osTimeoutErr{}
			}
			if errors.Is(err, io.EOF) {
				st.eof = true
				st.cleanEOF.Store(true)
				return 0, io.EOF
			}
			return 0, err
		}
		if len(payload) > 0 {
			if !st.isServer && st.clientSess != nil && st.firstPayloadRecorded.CompareAndSwap(false, true) {
				if startNs := st.openStartNs.Load(); startNs > 0 {
					dur := time.Since(time.Unix(0, startNs))
					if st.isSplit {
						st.clientSess.edgeMetrics.recordSplitFirstPayload(st.netGen, dur)
					} else {
						st.clientSess.edgeMetrics.recordFirstPayload(st.netGen, dur)
					}
				}
			}
			st.trackStreamIO(int64(len(payload)))
			if st.onRx != nil {
				st.onRx(int64(len(payload)))
			}
		}
		if flags&FlagSwitchRaw != 0 && st.directZeroCopy {
			st.rxRaw = true
			if len(payload) == 0 {
				n, rerr := reader.Read(p)
				if n > 0 && st.onRx != nil {
					st.onRx(int64(n))
				}
				if rerr == io.EOF {
					st.eof = true
					st.cleanEOF.Store(true)
				}
				return n, rerr
			}
		}
		if flags&FlagFIN != 0 {
			st.eof = true
			st.cleanEOF.Store(true)
			if len(payload) == 0 {
				return 0, io.EOF
			}
		}
		if len(payload) == 0 {
			continue
		}
		n := copy(p, payload)
		if n < len(payload) {
			st.leftover = append(st.leftover[:0], payload[n:]...)
		}
		return n, nil
	}
}

func (st *Stream) Close() error {
	st.closeOnce.Do(func() {
		tClose := time.Now()
		st.closed.Store(true)
		st.readDeadMu.Lock()
		if st.readTimer != nil {
			st.readTimer.Stop()
			st.readTimer = nil
		}
		st.readDeadMu.Unlock()
		st.detachLane()
		st.openMu.Lock()
		if st.openTimer != nil {
			st.openTimer.Stop()
			st.openTimer = nil
		}
		ap := st.pipe
		st.openMu.Unlock()
		st.cancel()
		st.abortInput()
		st.writeMu.Lock()
		wasWriteClosed := st.writeClosed
		st.writeMu.Unlock()
		if qs := st.qStream.Load(); qs != nil {
			if !st.cleanEOF.Load() {
				qs.CancelRead(0)
			}
			if !wasWriteClosed {
				qs.CancelWrite(0)
			}
			_ = qs.Close()
		}
		if ap != nil {
			ap.CloseBoth()
		}
		st.respMu.Lock()
		if st.resp != nil && st.resp.Body != nil {
			_ = st.resp.Body.Close()
		}
		h3L := st.h3Lease
		st.h3Lease = nil
		h2L := st.h2Lease
		st.h2Lease = nil
		ulH3L := st.ulH3Lease
		st.ulH3Lease = nil
		ulH2L := st.ulH2Lease
		st.ulH2Lease = nil
		st.respMu.Unlock()
		hadLease := h3L != nil || h2L != nil || ulH3L != nil || ulH2L != nil
		if h3L != nil {
			h3L.Release()
		}
		if h2L != nil {
			h2L.Release()
		}
		if ulH3L != nil {
			ulH3L.Release()
		}
		if ulH2L != nil {
			ulH2L.Release()
		}
		if !st.isServer && st.clientSess != nil {
			switch {
			case st.cleanEOF.Load():
				st.clientSess.edgeMetrics.recordStreamCleanEOF()
			case st.openFailed.Load():
				st.clientSess.edgeMetrics.recordStreamOpenFailed()
			case !hadLease:
				st.clientSess.edgeMetrics.recordStreamClosedPreOpen()
			default:
				st.clientSess.edgeMetrics.recordAbortLeaseRelease(st.netGen, time.Since(tClose))
			}
		}
		if st.onClose != nil {
			st.onClose()
		}
	})
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return dummyAddr("spectra-local") }
func (st *Stream) RemoteAddr() net.Addr { return dummyAddr(st.addr.String()) }
func (st *Stream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}
func (st *Stream) SetReadDeadline(t time.Time) error {
	var dlNs int64
	if !t.IsZero() {
		dlNs = t.UnixNano()
	}
	st.readDeadline.Store(dlNs)
	st.readTimedOut.Store(false)
	qs := st.qStream.Load()
	if qs != nil {
		_ = qs.SetReadDeadline(t)
		st.readDeadMu.Lock()
		if st.readTimer != nil {
			st.readTimer.Stop()
			st.readTimer = nil
		}
		st.readDeadMu.Unlock()
	} else if st.isServer && st.rw != nil && !st.rcDeadlineUnsupported.Load() {
		if err := http.NewResponseController(st.rw).SetReadDeadline(t); err != nil {
			if errors.Is(err, http.ErrNotSupported) {
				st.rcDeadlineUnsupported.Store(true)
			} else {
				return err
			}
		}
	}
	// Stream-owned resettable fallback timer so deadlines set/extended/cleared mid-Read work dynamically!
	if qs == nil && (!st.isServer || st.rcDeadlineUnsupported.Load()) {
		st.readDeadMu.Lock()
		if st.readTimer != nil {
			st.readTimer.Stop()
			st.readTimer = nil
		}
		if dlNs > 0 && !st.closed.Load() {
			fire := func() {
				if st.readDeadline.Load() == dlNs && !st.closed.Load() {
					st.readTimedOut.Store(true)
					if st.isServer {
						st.abortInput()
					} else {
						_ = st.Close()
					}
				}
			}
			if rem := time.Until(t); rem <= 0 {
				st.readDeadMu.Unlock()
				fire()
			} else {
				st.readTimer = time.AfterFunc(rem, fire)
				st.readDeadMu.Unlock()
			}
		} else {
			st.readDeadMu.Unlock()
		}
	}
	select {
	case st.readDeadCh <- struct{}{}:
	default:
	}
	return nil
}
func (st *Stream) SetWriteDeadline(t time.Time) error {
	if qs := st.qStream.Load(); qs != nil {
		return qs.SetWriteDeadline(t)
	}
	if st.isServer && st.rw != nil {
		err := http.NewResponseController(st.rw).SetWriteDeadline(t)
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
