package carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	GRPCPath          = "/aether.v1.SyncService/Tunnel"
	MaxGRPCPacketSize = 256 * 1024
)

// GRPCCarrier implements an HTTP/2 gRPC-framed full-duplex carrier multiplexed over a single
// HTTP/2 TLS connection:
//   - GET  /aether.v1.SyncService/Tunnel?id=<id>  streams server -> client 5-byte gRPC frames
//   - POST /aether.v1.SyncService/Tunnel?id=<id>  uploads batched client -> server 5-byte gRPC frames
// Works seamlessly over Railway Envoy, Cloudflare Workers, Render, and native HTTP/2 servers!
type GRPCCarrier struct {
	id        uint64
	endpoint  Endpoint
	postURL   string
	tr        *http2.Transport
	respBody  io.ReadCloser
	br        *bufio.Reader
	highCh    chan []byte
	bulkCh    chan []byte
	onWritten atomic.Value // func(int)
	degraded  atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
}

// DialGRPC opens an HTTP/2 gRPC-framed carrier using uTLS fingerprinting + optional TLS fragmentation.
// Supports both default /aether.v1.SyncService/Tunnel and custom camouflage paths (<customPath>/grpc).
func DialGRPC(ctx context.Context, ep Endpoint, timeout time.Duration) (*GRPCCarrier, error) {
	rawURL := ep.URL
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	cp := strings.TrimSpace(ep.CustomPath)
	if cp != "" && cp != "/ws/sync" {
		if !strings.HasPrefix(cp, "/") {
			cp = "/" + cp
		}
		cp = strings.TrimSuffix(cp, "/")
		if !strings.HasSuffix(cp, "/grpc") {
			cp += "/grpc"
		}
		u.Path = cp
	} else {
		u.Path = GRPCPath
	}
	u.RawQuery = ""
	baseURL := u.String()

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	var sid [12]byte
	_, _ = rand.Read(sid[:])
	fullURL := baseURL + "?id=" + hex.EncodeToString(sid[:])

	netDialer := &net.Dialer{Timeout: timeout, KeepAlive: 25 * time.Second}
	setDialerInterface(netDialer, ep.BindInterface)

	tr := &http2.Transport{
		AllowHTTP:        u.Scheme == "http",
		MaxReadFrameSize: 256 * 1024,
		DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			target := addr
			if ep.ResolveIP != "" {
				target = net.JoinHostPort(ep.ResolveIP, port)
			}
			if u.Scheme == "http" {
				rawConn, err := netDialer.DialContext(dctx, network, target)
				if err != nil {
					return nil, err
				}
				if tc, ok := rawConn.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
				return rawConn, nil
			}
			return dialTCPWithTLS(dctx, netDialer, network, target, effectiveSNI(ep, host), ep, []string{"h2"})
		},
	}

	reqCtx, reqCancel := context.WithCancel(context.Background())
	getReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fullURL, nil)
	if err != nil {
		reqCancel()
		return nil, err
	}
	applyHostHeader(getReq, ep)
	getReq.Header.Set("Content-Type", "application/grpc")
	getReq.Header.Set("TE", "trailers")
	if strings.TrimSpace(ep.UAProfile) != "" && !strings.EqualFold(strings.TrimSpace(ep.UAProfile), "auto") {
		applyStealthHeaders(getReq.Header, ep)
	} else {
		getReq.Header.Set("User-Agent", "grpc-go/1.69.0")
		if ref := strings.TrimSpace(ep.CustomReferer); ref != "" {
			getReq.Header.Set("Referer", ref)
		}
	}

	type doRes struct {
		resp *http.Response
		err  error
	}
	resCh := make(chan doRes, 1)
	go func() {
		resp, err := tr.RoundTrip(getReq)
		resCh <- doRes{resp, err}
	}()

	var resp *http.Response
	select {
	case res := <-resCh:
		if res.err != nil {
			reqCancel()
			tr.CloseIdleConnections()
			return nil, fmt.Errorf("grpc dial %s failed: %w", baseURL, res.err)
		}
		resp = res.resp
	case <-ctx.Done():
		reqCancel()
		tr.CloseIdleConnections()
		return nil, ctx.Err()
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		reqCancel()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("grpc dial %s returned HTTP %d", baseURL, resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); !strings.HasPrefix(ct, "application/grpc") {
		_ = resp.Body.Close()
		reqCancel()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("grpc dial %s unexpected content-type %q", baseURL, ct)
	}

	c := &GRPCCarrier{
		id:       nextCarrierID.Add(1),
		endpoint: ep,
		postURL:  fullURL,
		tr:       tr,
		respBody: resp.Body,
		br:       bufio.NewReaderSize(resp.Body, 256*1024),
		highCh:   make(chan []byte, 256),
		bulkCh:   make(chan []byte, 16),
		closeCh:  make(chan struct{}),
	}
	go func() {
		<-c.closeCh
		reqCancel()
		tr.CloseIdleConnections()
	}()
	go c.writerLoop()
	return c, nil
}

func (c *GRPCCarrier) CarrierID() uint64     { return c.id }
func (c *GRPCCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *GRPCCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *GRPCCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *GRPCCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *GRPCCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *GRPCCarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

func (c *GRPCCarrier) writerLoop() {
	var batch bytes.Buffer
	appendFrame := func(pkt []byte) {
		var hdr [5]byte
		hdr[0] = 0 // uncompressed gRPC frame
		binary.BigEndian.PutUint32(hdr[1:5], uint32(len(pkt)))
		batch.Write(hdr[:])
		batch.Write(pkt)
	}

	flush := func(payloadBytes int) bool {
		t0 := time.Now()
		pctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, err := http.NewRequestWithContext(pctx, http.MethodPost, c.postURL, bytes.NewReader(batch.Bytes()))
		if err != nil {
			cancel()
			_ = c.Close()
			return false
		}
		applyHostHeader(req, c.endpoint)
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")
		if strings.TrimSpace(c.endpoint.UAProfile) != "" && !strings.EqualFold(strings.TrimSpace(c.endpoint.UAProfile), "auto") {
			applyStealthHeaders(req.Header, c.endpoint)
		} else {
			req.Header.Set("User-Agent", "grpc-go/1.69.0")
			if ref := strings.TrimSpace(c.endpoint.CustomReferer); ref != "" {
				req.Header.Set("Referer", ref)
			}
		}
		resp, err := c.tr.RoundTrip(req)
		cancel()
		if err != nil {
			_ = c.Close()
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = c.Close()
			return false
		}
		c.degraded.Store(time.Since(t0) > 1200*time.Millisecond)
		c.notifyWritten(payloadBytes)
		batch.Reset()
		return true
	}

	for {
		batch.Reset()
		payloadBytes := 0
		select {
		case <-c.closeCh:
			return
		case pkt := <-c.highCh:
			appendFrame(pkt)
			payloadBytes += len(pkt)
		default:
			select {
			case <-c.closeCh:
				return
			case pkt := <-c.highCh:
				appendFrame(pkt)
				payloadBytes += len(pkt)
			case pkt := <-c.bulkCh:
				appendFrame(pkt)
				payloadBytes += len(pkt)
			}
		}

		for batch.Len() < 256*1024 {
			select {
			case pkt := <-c.highCh:
				appendFrame(pkt)
				payloadBytes += len(pkt)
				continue
			default:
			}
			select {
			case pkt := <-c.bulkCh:
				appendFrame(pkt)
				payloadBytes += len(pkt)
				continue
			default:
			}
			break
		}

		if !flush(payloadBytes) {
			return
		}
	}
}

func (c *GRPCCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *GRPCCarrier) WritePacketPriority(data []byte, high bool) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if high {
		select {
		case c.highCh <- data:
			return nil
		case <-c.closeCh:
			return net.ErrClosed
		}
	}
	select {
	case c.bulkCh <- data:
		return nil
	case <-c.closeCh:
		return net.ErrClosed
	}
}

func (c *GRPCCarrier) ReadPacket() ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n == 0 || n > MaxGRPCPacketSize {
		return nil, errors.New("aether/grpc: invalid frame size")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.br, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (c *GRPCCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		if c.respBody != nil {
			_ = c.respBody.Close()
		}
	})
	return nil
}

// GRPCServerCarrier pairs an async priority-coalesced gRPC GET downlink with incoming gRPC POST uplink frames.
type GRPCServerCarrier struct {
	id         uint64
	endpoint   Endpoint
	w          http.ResponseWriter
	flusher    http.Flusher
	highCh     chan []byte
	bulkCh     chan []byte
	inCh       chan []byte
	onWritten  atomic.Value // func(int)
	gotFirst   atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
	writerDone chan struct{}
}

// NewGRPCServerCarrier creates a server-side HTTP/2 gRPC carrier with async coalesced downlink writer.
func NewGRPCServerCarrier(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ep Endpoint) *GRPCServerCarrier {
	c := &GRPCServerCarrier{
		id:         nextCarrierID.Add(1),
		endpoint:   ep,
		w:          w,
		flusher:    flusher,
		highCh:     make(chan []byte, 256),
		bulkCh:     make(chan []byte, 16),
		inCh:       make(chan []byte, 256),
		closeCh:    make(chan struct{}),
		writerDone: make(chan struct{}),
	}
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = c.Close()
			case <-c.closeCh:
			}
		}()
	}
	go c.downlinkWriterLoop()
	return c
}

// WaitWriter waits for the async downlink goroutine to finish before the HTTP handler returns.
func (c *GRPCServerCarrier) WaitWriter() {
	_ = c.Close()
	select {
	case <-c.writerDone:
	case <-time.After(2 * time.Second):
	}
}

func (c *GRPCServerCarrier) downlinkWriterLoop() {
	defer close(c.writerDone)
	var outBuf bytes.Buffer
	outBuf.Grow(128 * 1024)
	var hdr [5]byte
	appendFrame := func(data []byte) {
		hdr[0] = 0
		binary.BigEndian.PutUint32(hdr[1:5], uint32(len(data)))
		outBuf.Write(hdr[:])
		outBuf.Write(data)
	}

	for {
		outBuf.Reset()
		payloadBytes := 0
		select {
		case <-c.closeCh:
			return
		case pkt := <-c.highCh:
			appendFrame(pkt)
			payloadBytes += len(pkt)
		default:
			select {
			case <-c.closeCh:
				return
			case pkt := <-c.highCh:
				appendFrame(pkt)
				payloadBytes += len(pkt)
			case pkt := <-c.bulkCh:
				appendFrame(pkt)
				payloadBytes += len(pkt)
			}
		}

		for outBuf.Len() < 256*1024 {
			select {
			case pkt := <-c.highCh:
				appendFrame(pkt)
				payloadBytes += len(pkt)
				continue
			default:
			}
			select {
			case pkt := <-c.bulkCh:
				appendFrame(pkt)
				payloadBytes += len(pkt)
				continue
			default:
			}
			break
		}

		if _, err := c.w.Write(outBuf.Bytes()); err != nil {
			_ = c.Close()
			return
		}
		c.flusher.Flush()
		if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
			fn(payloadBytes)
		}
	}
}

func (c *GRPCServerCarrier) CarrierID() uint64     { return c.id }
func (c *GRPCServerCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *GRPCServerCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *GRPCServerCarrier) Degraded() bool        { return false }
func (c *GRPCServerCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *GRPCServerCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *GRPCServerCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *GRPCServerCarrier) WritePacketPriority(data []byte, high bool) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	if high {
		select {
		case c.highCh <- data:
			return nil
		case <-c.closeCh:
			return net.ErrClosed
		}
	}
	select {
	case c.bulkCh <- data:
		return nil
	case <-c.closeCh:
		return net.ErrClosed
	}
}

// FeedPostBody parses 5-byte gRPC length-prefixed frames from a client POST uplink.
func (c *GRPCServerCarrier) FeedPostBody(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var hdr [5]byte
	for {
		_, err := io.ReadFull(br, hdr[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(hdr[1:5])
		if n == 0 || n > MaxGRPCPacketSize {
			return errors.New("aether/grpc: invalid uplink frame size")
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(br, pkt); err != nil {
			return err
		}
		select {
		case c.inCh <- pkt:
		case <-c.closeCh:
			return net.ErrClosed
		}
	}
}

func (c *GRPCServerCarrier) ReadPacket() ([]byte, error) {
	timeout := 90 * time.Second
	if !c.gotFirst.Load() {
		timeout = 12 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case pkt := <-c.inCh:
		c.gotFirst.Store(true)
		return pkt, nil
	case <-c.closeCh:
		return nil, io.EOF
	case <-timer.C:
		_ = c.Close()
		return nil, context.DeadlineExceeded
	}
}

func (c *GRPCServerCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}
