package phantom

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/net/http2"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

const (
	PhantomPathSuffix  = "/p"
	maxWireFrameSize   = 128 * 1024
	maxH3PostBodyBytes = 2 * 1024 * 1024
	h3WriteTimeout     = 12 * time.Second
	binaryReadTimeout  = 90 * time.Second
	binaryWriteTimeout = 25 * time.Second
	h3PendingLaneTTL   = 20 * time.Second
)

// RawLane is a single ordered full-duplex frame pipe carrying opaque PHANTOM handshake messages and cells.
type RawLane interface {
	LaneKind() string // "p-ws" or "p-h3"
	WriteFrame(data []byte) error
	ReadFrame() ([]byte, error)
	Close() error
	IsClosed() bool
}

var (
	phantomWSPool    = &sync.Pool{}
	phantomQUICCache = tls.NewLRUClientSessionCache(64)
)

func buildPhantomURL(ep carrier.Endpoint, forWS bool) (string, error) {
	raw := carrier.ResolveEndpointURL(ep.URL, ep.CustomPath)
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	p := strings.TrimSuffix(u.Path, "/")
	if p == "" || p == "/health" {
		p = "/ws/sync"
	}
	if !strings.HasSuffix(p, PhantomPathSuffix) {
		p += PhantomPathSuffix
	}
	u.Path = p
	if forWS {
		switch strings.ToLower(u.Scheme) {
		case "https", "":
			u.Scheme = "wss"
		case "http":
			u.Scheme = "ws"
		}
	} else {
		switch strings.ToLower(u.Scheme) {
		case "wss", "":
			u.Scheme = "https"
		case "ws":
			u.Scheme = "http"
		}
	}
	return u.String(), nil
}

// ---------------------------------------------------------------------------
// LANE TYPE A: FULL-DUPLEX BINARY STREAM OVER uTLS + ECH + TLS-FRAGMENT (/p)
// ---------------------------------------------------------------------------

type binaryLane struct {
	conn            *websocket.Conn
	sendMask        *acrypto.WireMask
	recvMask        *acrypto.WireMask
	writeMu         sync.Mutex
	lastWriteDeadNs int64
	lastReadDeadNs  int64
	closed          atomic.Bool
	closeOnce       sync.Once
}

func wrapBinaryLane(conn *websocket.Conn) *binaryLane {
	return wrapBinaryLaneWithMask(conn, nil, "", false)
}

func wrapBinaryLaneWithMask(conn *websocket.Conn, psk []byte, maskID string, isClient bool) *binaryLane {
	conn.SetReadLimit(maxWireFrameSize + 1024)
	if tc, ok := conn.UnderlyingConn().(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	var sendMask, recvMask *acrypto.WireMask
	if len(psk) > 0 && len(maskID) >= 12 {
		c2s, err1 := acrypto.NewWireMask(psk, maskID, "p-ws-c2s")
		s2c, err2 := acrypto.NewWireMask(psk, maskID, "p-ws-s2c")
		if err1 == nil && err2 == nil {
			if isClient {
				sendMask, recvMask = c2s, s2c
			} else {
				sendMask, recvMask = s2c, c2s
			}
		}
	}
	return &binaryLane{conn: conn, sendMask: sendMask, recvMask: recvMask}
}

func (l *binaryLane) LaneKind() string { return "p-ws" }
func (l *binaryLane) IsClosed() bool   { return l.closed.Load() }

func (l *binaryLane) WriteFrame(data []byte) error {
	if l.closed.Load() {
		return net.ErrClosed
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	now := time.Now()
	if now.UnixNano()-l.lastWriteDeadNs > int64(2*time.Second) {
		_ = l.conn.SetWriteDeadline(now.Add(binaryWriteTimeout))
		l.lastWriteDeadNs = now.UnixNano()
	}
	out := data
	var maskBuf *[]byte
	if l.sendMask != nil && len(data) > 0 {
		maskBuf = borrowBuf(len(data))
		out = (*maskBuf)[:len(data)]
		l.sendMask.XORKeyStream(out, data)
	}
	err := l.conn.WriteMessage(websocket.BinaryMessage, out)
	if maskBuf != nil {
		returnBuf(maskBuf)
	}
	if err != nil {
		_ = l.Close()
	}
	return err
}

func (l *binaryLane) ReadFrame() ([]byte, error) {
	for {
		now := time.Now()
		if now.UnixNano()-l.lastReadDeadNs > int64(2*time.Second) {
			_ = l.conn.SetReadDeadline(now.Add(binaryReadTimeout))
			l.lastReadDeadNs = now.UnixNano()
		}
		mt, data, err := l.conn.ReadMessage()
		if err != nil {
			_ = l.Close()
			return nil, err
		}
		if mt == websocket.BinaryMessage {
			if l.recvMask != nil && len(data) > 0 {
				l.recvMask.XORKeyStream(data, data)
			}
			return data, nil
		}
	}
}

func (l *binaryLane) Close() error {
	var err error
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		err = l.conn.Close()
	})
	return err
}

// DialBinaryLane establishes a full-duplex PHANTOM binary lane over uTLS/ECH/TLS-Fragmentation.
func DialBinaryLane(ctx context.Context, ep carrier.Endpoint, timeout time.Duration) (RawLane, error) {
	ep = carrier.ResolveEndpointPersona(ep)
	dialURL, err := buildPhantomURL(ep, true)
	if err != nil {
		return nil, err
	}
	var wsMaskID string
	if ep.WireMask && strings.TrimSpace(ep.PSK) != "" {
		if u, uerr := url.Parse(dialURL); uerr == nil {
			var rid [12]byte
			_, _ = rand.Read(rid[:])
			wsMaskID = hex.EncodeToString(rid[:])
			q := u.Query()
			q.Set("xm", wsMaskID)
			u.RawQuery = q.Encode()
			dialURL = u.String()
		}
	}
	_, host, port, err := carrier.ParseTargetHostPort(dialURL)
	if err != nil {
		return nil, err
	}

	dialer := &websocket.Dialer{
		HandshakeTimeout:  timeout,
		ReadBufferSize:    256 * 1024,
		WriteBufferSize:   256 * 1024,
		WriteBufferPool:   phantomWSPool,
		EnableCompression: false,
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return carrier.DialStealthTCP(dctx, ep, network, addr, port, timeout)
		},
		NetDialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			epH1 := ep
			epH1.ALPNMode = "http/1.1"
			return carrier.DialStealthTLS(dctx, epH1, network, addr, host, port, []string{"http/1.1"}, timeout)
		},
	}

	headers := http.Header{}
	carrier.ApplyStealthHeaders(headers, ep)
	if hh := strings.TrimSpace(ep.HostHeader); hh != "" {
		headers.Set("Host", hh)
	}

	conn, resp, err := dialer.DialContext(ctx, dialURL, headers)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("phantom binary dial HTTP %d: %w", resp.StatusCode, err)
		}
		return nil, fmt.Errorf("phantom binary dial: %w", err)
	}
	if wsMaskID != "" && resp != nil && resp.Header.Get("X-Wire-Mask") == "1" {
		return wrapBinaryLaneWithMask(conn, []byte(strings.TrimSpace(ep.PSK)), wsMaskID, true), nil
	}
	return wrapBinaryLane(conn), nil
}

// ---------------------------------------------------------------------------
// LANE TYPE C: NATIVE HTTP/2 LANE ("p-h2") — Honors ALPN=h2 on PHANTOM!
// Uses single-stream full-duplex H2 on direct Railway/h2c origins, and clean
// H2 split-stream GET+POST on Cloudflare Workers (zero WS Upgrade header!).
// ---------------------------------------------------------------------------

type h2OneClientLane struct {
	kind      string
	isDirect  bool
	txBytes   atomic.Int64
	tr        *http2.Transport
	h2Lease   *carrier.SharedH2Lease
	h3Lease   *carrier.SharedH3Lease
	pw        *io.PipeWriter
	dlBody    io.ReadCloser
	ulMask    *chacha20.Cipher
	dlMask    *chacha20.Cipher
	writeMu   sync.Mutex
	readMu    sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
	runCancel context.CancelFunc
}

func (l *h2OneClientLane) LaneKind() string {
	if l.kind != "" {
		return l.kind
	}
	return "p-h2"
}
func (l *h2OneClientLane) IsClosed() bool { return l.closed.Load() }

// NeedsRotation triggers Make-Before-Break lane replacement at 64 MB uploaded on Cloudflare edges.
func (l *h2OneClientLane) NeedsRotation() bool {
	return !l.isDirect && !l.closed.Load() && l.txBytes.Load() >= 64*1024*1024
}

func (l *h2OneClientLane) WriteFrame(data []byte) error {
	if l.closed.Load() {
		return net.ErrClosed
	}
	if len(data) > maxWireFrameSize {
		return ErrCellTooLarge
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if l.closed.Load() {
		return net.ErrClosed
	}
	bufPtr := borrowBuf(4 + len(data))
	defer returnBuf(bufPtr)
	buf := (*bufPtr)[:4+len(data)]
	binary.BigEndian.PutUint32(buf[:4], uint32(len(data)))
	l.ulMask.XORKeyStream(buf[:4], buf[:4])
	copy(buf[4:], data)
	nW, err := l.pw.Write(buf)
	if err != nil {
		_ = l.Close()
		return err
	}
	l.txBytes.Add(int64(nW))
	return nil
}

func (l *h2OneClientLane) ReadFrame() ([]byte, error) {
	l.readMu.Lock()
	defer l.readMu.Unlock()
	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	var hdr [4]byte
	if _, err := io.ReadFull(l.dlBody, hdr[:]); err != nil {
		_ = l.Close()
		return nil, err
	}
	l.dlMask.XORKeyStream(hdr[:], hdr[:])
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxWireFrameSize {
		_ = l.Close()
		return nil, ErrCellCorrupt
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(l.dlBody, out); err != nil {
		_ = l.Close()
		return nil, err
	}
	return out, nil
}

func (l *h2OneClientLane) Close() error {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		if l.runCancel != nil {
			l.runCancel()
		}
		if l.pw != nil {
			_ = l.pw.Close()
		}
		if l.dlBody != nil {
			_ = l.dlBody.Close()
		}
		if l.tr != nil {
			l.tr.CloseIdleConnections()
		}
		if l.h2Lease != nil {
			l.h2Lease.Release()
		}
		if l.h3Lease != nil {
			l.h3Lease.Release()
		}
	})
	return nil
}

// openPhantomStreamOne attempts a single-stream full-duplex H3-gRPC or H2-gRPC lane (?m=one&v=2).
// Works natively on Railway Direct AND Cloudflare Tunnel (zero buffering, zero per-packet POSTs!).
func openPhantomStreamOne(
	ctx context.Context,
	ep carrier.Endpoint,
	baseURL string,
	token string,
	psk []byte,
	kind string,
	isDirect bool,
	rt http.RoundTripper,
	h2Tr *http2.Transport,
	h2Lease *carrier.SharedH2Lease,
	h3Lease *carrier.SharedH3Lease,
	timeout time.Duration,
) (RawLane, error) {
	ulMask, err1 := newH3LenMask(psk, token, "c2s")
	dlMask, err2 := newH3LenMask(psk, token, "s2c")
	if err1 != nil || err2 != nil {
		return nil, ErrAuthFailed
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	oneURL := carrier.RefreshTOTPURL(baseURL, ep, PhantomPathSuffix) + "?s=" + token + "&m=one&v=2"
	req, err := http.NewRequestWithContext(runCtx, http.MethodPost, oneURL, pr)
	if err != nil {
		runCancel()
		_ = pw.Close()
		return nil, err
	}
	carrier.ApplyHostHeader(req, ep)
	carrier.ApplyStealthHeaders(req.Header, ep)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")

	dlCtx, dlCancel := context.WithTimeout(ctx, timeout)
	defer dlCancel()
	type resT struct {
		resp *http.Response
		err  error
	}
	ch := make(chan resT, 1)
	go func() {
		r, e := rt.RoundTrip(req)
		if e != nil {
			_ = pr.CloseWithError(e)
		}
		ch <- resT{r, e}
	}()
	var resp *http.Response
	select {
	case r := <-ch:
		if r.err != nil {
			runCancel()
			_ = pw.Close()
			return nil, r.err
		}
		resp = r.resp
	case <-dlCtx.Done():
		runCancel()
		_ = pr.Close()
		_ = pw.Close()
		go func() {
			if late := <-ch; late.resp != nil && late.resp.Body != nil {
				_ = late.resp.Body.Close()
			}
		}()
		return nil, dlCtx.Err()
	}
	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		runCancel()
		_ = pw.Close()
		return nil, fmt.Errorf("phantom %s stream-one HTTP %d", kind, resp.StatusCode)
	}
	var pre [4]byte
	preCh := make(chan error, 1)
	go func() {
		_, e := io.ReadFull(resp.Body, pre[:])
		preCh <- e
	}()
	select {
	case perr := <-preCh:
		if perr != nil || string(pre[:]) != "PH2\x01" {
			_ = resp.Body.Close()
			runCancel()
			_ = pw.Close()
			return nil, fmt.Errorf("phantom %s stream-one preamble failed", kind)
		}
	case <-dlCtx.Done():
		_ = resp.Body.Close()
		runCancel()
		_ = pw.Close()
		return nil, dlCtx.Err()
	}
	return &h2OneClientLane{
		kind:      kind,
		isDirect:  isDirect,
		tr:        h2Tr,
		h2Lease:   h2Lease,
		h3Lease:   h3Lease,
		pw:        pw,
		dlBody:    resp.Body,
		ulMask:    ulMask,
		dlMask:    dlMask,
		runCancel: runCancel,
	}, nil
}

var phantomH2LaneRR atomic.Uint64

// DialH2Lane opens a genuine HTTP/2 ("h2" ALPN) PHANTOM lane — honoring ALPN=h2 natively
// on both Direct Railway (full-duplex stream-one) and Cloudflare Workers (multiplexed H2 split-stream).
func DialH2Lane(ctx context.Context, ep carrier.Endpoint, psk []byte, timeout time.Duration) (RawLane, error) {
	ep = carrier.ResolveEndpointPersona(ep)
	baseURL, err := buildPhantomURL(ep, false)
	if err != nil {
		return nil, err
	}
	u, host, port, err := carrier.ParseTargetHostPort(baseURL)
	if err != nil {
		return nil, err
	}

	isCleartext := strings.EqualFold(u.Scheme, "http")
	h2LaneIdx := int((phantomH2LaneRR.Add(1) - 1) % 4)
	h2Lease := carrier.AcquireSharedH2Lane(ep, host, port, isCleartext, timeout, 0, h2LaneIdx)

	var tokBytes [16]byte
	_, _ = rand.Read(tokBytes[:])
	token := hex.EncodeToString(tokBytes[:])

	lowHost := strings.ToLower(host)
	isDirect := isCleartext ||
		strings.HasSuffix(lowHost, ".railway.app") ||
		strings.HasSuffix(lowHost, ".onrender.com") ||
		lowHost == "localhost" || lowHost == "127.0.0.1"

	s1State := carrier.StreamOneState(host, "p-h2")
	if isDirect || s1State != -1 {
		probeTO := timeout
		if !isDirect && s1State == 0 && probeTO > 3500*time.Millisecond {
			probeTO = 3500 * time.Millisecond
		}
		if lane, oerr := openPhantomStreamOne(ctx, ep, baseURL, token, psk, "p-h2", isDirect, h2Lease, nil, h2Lease, nil, probeTO); oerr == nil {
			if !isDirect {
				carrier.RecordStreamOne(host, "p-h2", true)
			}
			return lane, nil
		}
		if ctx.Err() != nil {
			h2Lease.Release()
			return nil, ctx.Err()
		}
		if !isDirect && s1State == 0 {
			carrier.RecordStreamOne(host, "p-h2", false)
		}
		h2Lease.MarkBroken()
		h2Lease.Release()
		h2Lease = carrier.AcquireSharedH2Lane(ep, host, port, isCleartext, timeout, 0, h2LaneIdx)
		_, _ = rand.Read(tokBytes[:])
		token = hex.EncodeToString(tokBytes[:])
	}

	// Cloudflare Worker fallback: multiplexed HTTP/2 GET downlink + pipelined H2 POST uplink on Shared-H2!
	laneURL := carrier.RefreshTOTPURL(baseURL, ep, PhantomPathSuffix) + "?s=" + token
	dlMask, err := newH3LenMask(psk, token, "s2c")
	if err != nil {
		h2Lease.Release()
		return nil, err
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(runCtx, http.MethodGet, laneURL+"&v=2", nil)
	if err != nil {
		runCancel()
		h2Lease.Release()
		return nil, err
	}
	carrier.ApplyHostHeader(req, ep)
	carrier.ApplyStealthHeaders(req.Header, ep)
	req.Header.Set("Accept", "application/octet-stream")

	dlCtx, dlCancel := context.WithTimeout(ctx, timeout)
	defer dlCancel()
	type resT struct {
		resp *http.Response
		err  error
	}
	ch := make(chan resT, 1)
	go func() {
		r, e := h2Lease.RoundTrip(req)
		ch <- resT{r, e}
	}()
	var resp *http.Response
	select {
	case r := <-ch:
		if r.err != nil {
			runCancel()
			h2Lease.Release()
			return nil, r.err
		}
		resp = r.resp
	case <-dlCtx.Done():
		runCancel()
		h2Lease.Release()
		return nil, dlCtx.Err()
	}
	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		runCancel()
		h2Lease.Release()
		return nil, fmt.Errorf("phantom h2 downlink HTTP %d", resp.StatusCode)
	}
	var pre2 [4]byte
	preCh2 := make(chan error, 1)
	go func() {
		_, e := io.ReadFull(resp.Body, pre2[:])
		preCh2 <- e
	}()
	select {
	case perr := <-preCh2:
		if perr != nil || string(pre2[:]) != "PH2\x02" {
			_ = resp.Body.Close()
			runCancel()
			h2Lease.Release()
			return nil, fmt.Errorf("phantom h2 downlink preamble failed")
		}
	case <-dlCtx.Done():
		_ = resp.Body.Close()
		runCancel()
		h2Lease.Release()
		return nil, dlCtx.Err()
	}
	lane := &h3ClientLane{
		ep:        ep,
		psk:       append([]byte(nil), psk...),
		token:     token,
		postURL:   laneURL,
		rt:        h2Lease,
		kind:      "p-h2",
		h2Lease:   h2Lease,
		dlBody:    resp.Body,
		dlMask:    dlMask,
		ulCh:      make(chan []byte, 256),
		closeCh:   make(chan struct{}),
		runCtx:    runCtx,
		runCancel: runCancel,
	}
	go lane.uplinkLoop()
	return lane, nil
}

// ---------------------------------------------------------------------------
// LANE TYPE B: UDP-443 HTTP/3 QUIC SPLIT-STREAM (/p?s=<opaque>)
// Masks every 4-byte framing length with a PSK+Token ChaCha20 stream so zero
// plaintext length prefixes appear on the wire even inside HTTP/3 bodies!
// ---------------------------------------------------------------------------

func newH3LenMask(psk []byte, token string, dir string) (*chacha20.Cipher, error) {
	r := hkdf.New(sha256.New, psk, []byte(token), []byte("phantom-h3-frame-mask:"+dir))
	var mat [44]byte
	if _, err := io.ReadFull(r, mat[:]); err != nil {
		return nil, err
	}
	return chacha20.NewUnauthenticatedCipher(mat[:32], mat[32:44])
}

type h3ClientLane struct {
	ep        carrier.Endpoint
	psk       []byte
	token     string
	postURL   string
	kind      string
	rt        http.RoundTripper
	tr        *http3.Transport
	h3Lease   *carrier.SharedH3Lease
	h2Lease   *carrier.SharedH2Lease
	h2Tr      *http2.Transport
	qtr       *quic.Transport
	udpConn   *net.UDPConn
	dlBody    io.ReadCloser
	dlMask    *chacha20.Cipher
	ulSeq     atomic.Uint64
	ulCh      chan []byte
	dlMu      sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
	runCtx    context.Context
	runCancel context.CancelFunc
}

func (l *h3ClientLane) LaneKind() string {
	if l.kind != "" {
		return l.kind
	}
	return "p-h3"
}
func (l *h3ClientLane) IsClosed() bool { return l.closed.Load() }

func (l *h3ClientLane) WriteFrame(data []byte) error {
	if l.closed.Load() {
		return net.ErrClosed
	}
	if len(data) > maxWireFrameSize {
		return ErrCellTooLarge
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case l.ulCh <- cp:
		return nil
	case <-l.closeCh:
		return net.ErrClosed
	}
}

func (l *h3ClientLane) uplinkLoop() {
	var body bytes.Buffer
	body.Grow(64 * 1024)
	coalesce := time.NewTimer(time.Hour)
	if !coalesce.Stop() {
		select {
		case <-coalesce.C:
		default:
		}
	}
	defer coalesce.Stop()

	var batch [][]byte
	firstSent := false
	for {
		batch = batch[:0]
		totalBytes := 0
		select {
		case <-l.closeCh:
			return
		case first := <-l.ulCh:
			batch = append(batch, first)
			totalBytes += 4 + len(first)
		}

		// Drain any immediately queued frames without waiting
		for totalBytes < 128*1024 {
			select {
			case next := <-l.ulCh:
				batch = append(batch, next)
				totalBytes += 4 + len(next)
				continue
			default:
			}
			break
		}

		// After prologue (firstSent == true), micro-coalesce 1ms under burst to pack multiple cells per H3 POST
		if firstSent && totalBytes < 64*1024 && len(l.ulCh) > 0 {
			coalesce.Reset(1000 * time.Microsecond)
		drainLoop:
			for totalBytes < 128*1024 {
				select {
				case <-l.closeCh:
					return
				case next := <-l.ulCh:
					batch = append(batch, next)
					totalBytes += 4 + len(next)
				case <-coalesce.C:
					break drainLoop
				}
			}
			if !coalesce.Stop() {
				select {
				case <-coalesce.C:
				default:
				}
			}
		}
		firstSent = true

		// Stateless per-POST sequence-keyed length masking: retries NEVER desync server keystream!
		seq := l.ulSeq.Add(1)
		ulMask, merr := newH3LenMask(l.psk, l.token, "c2s-"+strconv.FormatUint(seq, 10))
		if merr != nil {
			_ = l.Close()
			return
		}
		body.Reset()
		for _, frame := range batch {
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
			ulMask.XORKeyStream(hdr[:], hdr[:])
			body.Write(hdr[:])
			body.Write(frame)
		}
		payload := make([]byte, body.Len())
		copy(payload, body.Bytes())

		// Never resend an already-transmitted sequential CellCipher batch on retry (prevents hdrMask/nonceSeq desync!).
		postURL := carrier.RefreshTOTPURL(l.postURL, l.ep, PhantomPathSuffix) + "&seq=" + strconv.FormatUint(seq, 10)
		pctx, cancel := context.WithTimeout(l.runCtx, h3WriteTimeout)
		req, err := http.NewRequestWithContext(pctx, http.MethodPost, postURL, bytes.NewReader(payload))
		ok := false
		if err == nil {
			req.ContentLength = int64(len(payload))
			carrier.ApplyHostHeader(req, l.ep)
			carrier.ApplyStealthHeaders(req.Header, l.ep)
			req.Header.Set("Content-Type", "application/octet-stream")

			rt := l.rt
			if rt == nil {
				rt = l.tr
			}
			resp, rerr := rt.RoundTrip(req)
			if rerr == nil {
				isDecoy := carrier.IsHTMLDecoyResponse(resp)
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 && !isDecoy {
					ok = true
				}
			}
		}
		cancel()
		if !ok {
			if l.h3Lease != nil {
				l.h3Lease.MarkBroken()
			}
			if l.h2Lease != nil {
				l.h2Lease.MarkBroken()
			}
			_ = l.Close()
			return
		}
	}
}

func (l *h3ClientLane) ReadFrame() ([]byte, error) {
	l.dlMu.Lock()
	defer l.dlMu.Unlock()
	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	var hdr [4]byte
	if _, err := io.ReadFull(l.dlBody, hdr[:]); err != nil {
		_ = l.Close()
		return nil, err
	}
	l.dlMask.XORKeyStream(hdr[:], hdr[:])
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxWireFrameSize {
		_ = l.Close()
		return nil, ErrCellCorrupt
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(l.dlBody, out); err != nil {
		_ = l.Close()
		return nil, err
	}
	return out, nil
}

func (l *h3ClientLane) Close() error {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		if l.closeCh != nil {
			close(l.closeCh)
		}
		l.runCancel()
		if l.dlBody != nil {
			_ = l.dlBody.Close()
		}
		if l.tr != nil {
			_ = l.tr.Close()
		}
		if l.h3Lease != nil {
			l.h3Lease.Release()
		}
		if l.h2Lease != nil {
			l.h2Lease.Release()
		}
		if l.h2Tr != nil {
			l.h2Tr.CloseIdleConnections()
		}
		if l.qtr != nil {
			_ = l.qtr.Close()
		}
		if l.udpConn != nil {
			_ = l.udpConn.Close()
		}
	})
	return nil
}

// DialH3Lane opens a genuine UDP-443 HTTP/3 QUIC PHANTOM lane via the Shared-QUIC pool!
// Automatically uses single-stream full-duplex H3-gRPC (?m=one&v=2) on Cloudflare Tunnel,
// with seamless cached fallback to split-stream H3 on Cloudflare Workers.
func DialH3Lane(ctx context.Context, ep carrier.Endpoint, psk []byte, timeout time.Duration) (RawLane, error) {
	ep = carrier.ResolveEndpointPersona(ep)
	baseURL, err := buildPhantomURL(ep, false)
	if err != nil {
		return nil, err
	}
	_, host, port, err := carrier.ParseTargetHostPort(baseURL)
	if err != nil {
		return nil, err
	}

	lease, err := carrier.AcquireSharedH3(ctx, ep, host, port, timeout)
	if err != nil {
		return nil, err
	}

	var tokBytes [16]byte
	_, _ = rand.Read(tokBytes[:])
	token := hex.EncodeToString(tokBytes[:])

	s1State := carrier.StreamOneState(host, "p-h3")
	if s1State != -1 {
		probeTO := timeout
		if s1State == 0 && probeTO > 2800*time.Millisecond {
			probeTO = 2800 * time.Millisecond
		}
		if lane, oerr := openPhantomStreamOne(ctx, ep, baseURL, token, psk, "p-h3", false, lease, nil, nil, lease, probeTO); oerr == nil {
			carrier.RecordStreamOne(host, "p-h3", true)
			return lane, nil
		}
		if ctx.Err() != nil {
			lease.MarkBroken()
			lease.Release()
			return nil, ctx.Err()
		}
		if s1State == 0 {
			carrier.RecordStreamOne(host, "p-h3", false)
		}
		// Evict potentially half-open pooled QUIC conn before split fallback!
		if lease.QUICConn() == nil || lease.QUICConn().Context().Err() != nil {
			lease.MarkBroken()
			lease.Release()
			lease, err = carrier.AcquireSharedH3(ctx, ep, host, port, timeout)
			if err != nil {
				return nil, err
			}
		}
		_, _ = rand.Read(tokBytes[:])
		token = hex.EncodeToString(tokBytes[:])
	}

	laneURL := carrier.RefreshTOTPURL(baseURL, ep, PhantomPathSuffix) + "?s=" + token
	dlMask, err := newH3LenMask(psk, token, "s2c")
	if err != nil {
		lease.Release()
		return nil, err
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(runCtx, http.MethodGet, laneURL+"&v=2", nil)
	if err != nil {
		runCancel()
		lease.Release()
		return nil, err
	}
	carrier.ApplyHostHeader(req, ep)
	carrier.ApplyStealthHeaders(req.Header, ep)
	req.Header.Set("Accept", "application/octet-stream")

	dlCtx, dlCancel := context.WithTimeout(ctx, timeout)
	defer dlCancel()
	type dlRes struct {
		resp *http.Response
		err  error
	}
	ch := make(chan dlRes, 1)
	go func() {
		r, e := lease.RoundTrip(req)
		ch <- dlRes{r, e}
	}()
	var resp *http.Response
	select {
	case res := <-ch:
		if res.err != nil {
			runCancel()
			lease.MarkBroken()
			lease.Release()
			return nil, fmt.Errorf("phantom h3 downlink: %w", res.err)
		}
		resp = res.resp
	case <-dlCtx.Done():
		runCancel()
		lease.MarkBroken()
		lease.Release()
		return nil, dlCtx.Err()
	}

	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		runCancel()
		lease.Release()
		return nil, fmt.Errorf("phantom h3 downlink HTTP %d", resp.StatusCode)
	}
	var pre3 [4]byte
	preCh3 := make(chan error, 1)
	go func() {
		_, e := io.ReadFull(resp.Body, pre3[:])
		preCh3 <- e
	}()
	select {
	case perr := <-preCh3:
		if perr != nil || string(pre3[:]) != "PH2\x02" {
			_ = resp.Body.Close()
			runCancel()
			lease.Release()
			return nil, fmt.Errorf("phantom h3 downlink preamble failed")
		}
	case <-dlCtx.Done():
		_ = resp.Body.Close()
		runCancel()
		lease.Release()
		return nil, dlCtx.Err()
	}

	lane := &h3ClientLane{
		ep:        ep,
		psk:       append([]byte(nil), psk...),
		token:     token,
		postURL:   laneURL,
		kind:      "p-h3",
		rt:        lease,
		h3Lease:   lease,
		dlBody:    resp.Body,
		dlMask:    dlMask,
		ulCh:      make(chan []byte, 256),
		closeCh:   make(chan struct{}),
		runCtx:    runCtx,
		runCancel: runCancel,
	}
	go lane.uplinkLoop()
	return lane, nil
}

// ---------------------------------------------------------------------------
// SERVER-SIDE H3 SPLIT-STREAM LANE (Matches DialH3Lane cleanly over HTTP/1.1/2/3)
// ---------------------------------------------------------------------------

type h3ServerLane struct {
	token      string
	psk        []byte
	w          http.ResponseWriter
	flusher    http.Flusher
	rc         *http.ResponseController
	dlMask     *chacha20.Cipher
	ulMask     *chacha20.Cipher
	writeMu    sync.Mutex
	ulMu       sync.Mutex
	inCh       chan []byte
	closed     atomic.Bool
	closeOnce  sync.Once
	detachOnce sync.Once
	closeCh    chan struct{}
}

func newH3ServerLane(token string, psk []byte, w http.ResponseWriter, flusher http.Flusher) (*h3ServerLane, error) {
	dlMask, err := newH3LenMask(psk, token, "s2c")
	if err != nil {
		return nil, err
	}
	ulMask, err := newH3LenMask(psk, token, "c2s")
	if err != nil {
		return nil, err
	}
	var rc *http.ResponseController
	if w != nil {
		rc = http.NewResponseController(w)
	}
	return &h3ServerLane{
		token:   token,
		psk:     append([]byte(nil), psk...),
		w:       w,
		flusher: flusher,
		rc:      rc,
		dlMask:  dlMask,
		ulMask:  ulMask,
		inCh:    make(chan []byte, 256),
		closeCh: make(chan struct{}),
	}, nil
}

func (l *h3ServerLane) LaneKind() string { return "p-h3" }
func (l *h3ServerLane) IsClosed() bool   { return l.closed.Load() }

func (l *h3ServerLane) WriteFrame(data []byte) error {
	if l.closed.Load() {
		return net.ErrClosed
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if l.closed.Load() || l.w == nil {
		return net.ErrClosed
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	l.dlMask.XORKeyStream(hdr[:], hdr[:])
	if _, err := l.w.Write(hdr[:]); err != nil {
		_ = l.Close()
		return err
	}
	if _, err := l.w.Write(data); err != nil {
		_ = l.Close()
		return err
	}
	if l.flusher != nil {
		l.flusher.Flush()
	}
	return nil
}

// DetachWriter aborts any blocked HTTP write and detaches ResponseWriter under writeMu
// before ServeHTTP returns so writerLoop never touches recycled net/http state.
func (l *h3ServerLane) DetachWriter() {
	l.detachOnce.Do(func() {
		_ = l.Close()
		if l.rc != nil {
			_ = l.rc.SetWriteDeadline(time.Now().Add(-time.Second))
		}
		l.writeMu.Lock()
		l.w = nil
		l.flusher = nil
		l.writeMu.Unlock()
	})
}

func (l *h3ServerLane) ingestPost(r io.Reader, seq uint64) error {
	var mask *chacha20.Cipher
	if seq > 0 {
		var err error
		mask, err = newH3LenMask(l.psk, l.token, "c2s-"+strconv.FormatUint(seq, 10))
		if err != nil {
			return err
		}
	} else {
		l.ulMu.Lock()
		defer l.ulMu.Unlock()
		mask = l.ulMask
	}
	for {
		var hdr [4]byte
		_, err := io.ReadFull(r, hdr[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		mask.XORKeyStream(hdr[:], hdr[:])
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxWireFrameSize {
			return ErrCellCorrupt
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(r, frame); err != nil {
			return err
		}
		select {
		case l.inCh <- frame:
		case <-l.closeCh:
			return net.ErrClosed
		}
	}
}

func (l *h3ServerLane) ReadFrame() ([]byte, error) {
	select {
	case frame := <-l.inCh:
		return frame, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *h3ServerLane) Close() error {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.closeCh)
	})
	return nil
}
