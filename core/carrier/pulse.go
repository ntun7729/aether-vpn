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
	MaxPulsePacketSize = 256 * 1024
	pulsePollWait      = 3000 * time.Millisecond // Short-lived poll keeps every HTTP request < 3.5s!
	pulseIdleTimeout   = 45 * time.Second
)

// PulseCarrier implements Aether-Pulse (Stateless Binary Micro-Burst over HTTP/2):
//   - ZERO WebSockets and ZERO long-lived persistent streaming GETs!
//   - Every exchange is a short-lived HTTP/2 POST (1ms–3s) disguised as normal API/CDN bursts:
//       * m=u (uplink): sends coalesced binary packets, piggybacks any ready downlink packets in reply
//       * m=d (poll):   pulls coalesced downlink bursts immediately when active, or returns empty after 3s idle
//   - Zero Base64 overhead; works 100% through Railway Envoy, Cloudflare Workers, and strict proxies!
type PulseCarrier struct {
	id        uint64
	endpoint  Endpoint
	baseURL   string
	tr        *http2.Transport
	highCh    chan []byte
	bulkCh    chan []byte
	inCh      chan []byte
	onWritten atomic.Value // func(int)
	degraded  atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
}

func (c *PulseCarrier) CarrierID() uint64     { return c.id }
func (c *PulseCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *PulseCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *PulseCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *PulseCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *PulseCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *PulseCarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

// DialPulse establishes an Aether-Pulse stateless HTTP/2 micro-burst carrier.
func DialPulse(ctx context.Context, ep Endpoint, timeout time.Duration) (*PulseCarrier, error) {
	rawURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)
	if !strings.HasSuffix(rawURL, "/pulse") {
		rawURL = strings.TrimSuffix(rawURL, "/") + "/pulse"
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	streamID := hex.EncodeToString(idBytes[:])
	q := u.Query()
	q.Set("id", streamID)
	u.RawQuery = q.Encode()
	baseURL := u.String()

	netDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 25 * time.Second,
	}
	setDialerInterface(netDialer, ep.BindInterface)

	tr := &http2.Transport{
		AllowHTTP:          true,
		DisableCompression: true,
		MaxReadFrameSize:   256 * 1024,
		ReadIdleTimeout:    30 * time.Second,
		PingTimeout:        10 * time.Second,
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

	// Verify server supports Pulse via lightweight m=init POST (rejects decoy HTML immediately!)
	initReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"&m=init", nil)
	if err != nil {
		return nil, err
	}
	applyHostHeader(initReq, ep)
	initReq.Header.Set("Content-Type", "application/octet-stream")
	applyStealthHeaders(initReq.Header, ep)

	resp, err := tr.RoundTrip(initReq)
	if err != nil {
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("pulse dial %s failed: %w", rawURL, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("pulse dial %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); !strings.HasPrefix(ct, "application/octet-stream") {
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("pulse dial %s unexpected content-type %q", rawURL, ct)
	}

	c := &PulseCarrier{
		id:       nextCarrierID.Add(1),
		endpoint: ep,
		baseURL:  baseURL,
		tr:       tr,
		highCh:   make(chan []byte, 256),
		bulkCh:   make(chan []byte, 16),
		inCh:     make(chan []byte, 256),
		closeCh:  make(chan struct{}),
	}
	go func() {
		<-c.closeCh
		tr.CloseIdleConnections()
	}()
	go c.writerLoop()
	go c.pollLoop()
	return c, nil
}

func (c *PulseCarrier) ingestResponseBody(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var lb [4]byte
	for {
		_, err := io.ReadFull(br, lb[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(lb[:])
		if n == 0 || n > MaxPulsePacketSize {
			return fmt.Errorf("aether/pulse: invalid downlink packet size %d", n)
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

func (c *PulseCarrier) writerLoop() {
	var batch bytes.Buffer
	appendPkt := func(pkt []byte) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(pkt)))
		batch.Write(lb[:])
		batch.Write(pkt)
	}

	var seq atomic.Uint64
	flush := func(payloadBytes int) bool {
		t0 := time.Now()
		pctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		urlStr := fmt.Sprintf("%s&m=u&s=%d", c.baseURL, seq.Add(1))
		req, err := http.NewRequestWithContext(pctx, http.MethodPost, urlStr, bytes.NewReader(batch.Bytes()))
		if err != nil {
			cancel()
			_ = c.Close()
			return false
		}
		applyHostHeader(req, c.endpoint)
		req.Header.Set("Content-Type", "application/octet-stream")
		applyStealthHeaders(req.Header, c.endpoint)
		resp, err := c.tr.RoundTrip(req)
		if err != nil {
			cancel()
			_ = c.Close()
			return false
		}
		status := resp.StatusCode
		var ingestErr error
		if status == http.StatusOK {
			ingestErr = c.ingestResponseBody(resp.Body)
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
		}
		_ = resp.Body.Close()
		cancel()
		if status != http.StatusOK || ingestErr != nil {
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
			appendPkt(pkt)
			payloadBytes += len(pkt)
		default:
			select {
			case <-c.closeCh:
				return
			case pkt := <-c.highCh:
				appendPkt(pkt)
				payloadBytes += len(pkt)
			case pkt := <-c.bulkCh:
				appendPkt(pkt)
				payloadBytes += len(pkt)
			}
		}

		for batch.Len() < 256*1024 {
			select {
			case pkt := <-c.highCh:
				appendPkt(pkt)
				payloadBytes += len(pkt)
				continue
			default:
			}
			select {
			case pkt := <-c.bulkCh:
				appendPkt(pkt)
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

func (c *PulseCarrier) pollLoop() {
	var seq uint64
	for {
		if c.closed.Load() {
			return
		}
		seq++
		pctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		urlStr := fmt.Sprintf("%s&m=d&s=%d", c.baseURL, seq)
		req, err := http.NewRequestWithContext(pctx, http.MethodPost, urlStr, nil)
		if err != nil {
			cancel()
			_ = c.Close()
			return
		}
		applyHostHeader(req, c.endpoint)
		req.Header.Set("Content-Type", "application/octet-stream")
		applyStealthHeaders(req.Header, c.endpoint)

		// Cancel in-flight poll immediately when carrier closes
		stopCancel := make(chan struct{})
		go func() {
			select {
			case <-c.closeCh:
				cancel()
			case <-stopCancel:
			}
		}()

		resp, err := c.tr.RoundTrip(req)
		close(stopCancel)
		if err != nil {
			cancel()
			_ = c.Close()
			return
		}
		status := resp.StatusCode
		var ingestErr error
		if status == http.StatusOK {
			ingestErr = c.ingestResponseBody(resp.Body)
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
		}
		_ = resp.Body.Close()
		cancel()
		if status != http.StatusOK || ingestErr != nil {
			_ = c.Close()
			return
		}
	}
}

func (c *PulseCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *PulseCarrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *PulseCarrier) ReadPacket() ([]byte, error) {
	select {
	case pkt := <-c.inCh:
		return pkt, nil
	case <-c.closeCh:
		return nil, io.EOF
	}
}

func (c *PulseCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}

// PulseServerCarrier manages stateless micro-burst uplink/downlink channels for a single Pulse carrier ID.
type PulseServerCarrier struct {
	id         uint64
	endpoint   Endpoint
	inCh       chan []byte
	outCh      chan []byte
	onWritten  atomic.Value // func(int)
	lastActive atomic.Int64
	gotFirst   atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
}

// NewPulseServerCarrier creates a server-side Aether-Pulse carrier with automatic idle GC.
func NewPulseServerCarrier(ep Endpoint) *PulseServerCarrier {
	c := &PulseServerCarrier{
		id:       nextCarrierID.Add(1),
		endpoint: ep,
		inCh:     make(chan []byte, 256),
		outCh:    make(chan []byte, 512),
		closeCh:  make(chan struct{}),
	}
	c.touch()
	// Idle watchdog guarantees cleanup even if client vanishes mid-session
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if time.Since(time.Unix(0, c.lastActive.Load())) > pulseIdleTimeout {
					_ = c.Close()
					return
				}
			case <-c.closeCh:
				return
			}
		}
	}()
	return c
}

func (c *PulseServerCarrier) touch() {
	c.lastActive.Store(time.Now().UnixNano())
}

func (c *PulseServerCarrier) CarrierID() uint64     { return c.id }
func (c *PulseServerCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *PulseServerCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *PulseServerCarrier) Degraded() bool        { return false }
func (c *PulseServerCarrier) QueueLen() int         { return len(c.outCh) }

func (c *PulseServerCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *PulseServerCarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

func (c *PulseServerCarrier) WritePacketPriority(data []byte, _ bool) error {
	return c.WritePacket(data)
}

func (c *PulseServerCarrier) WritePacket(data []byte) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	cp := append([]byte(nil), data...)
	select {
	case c.outCh <- cp:
		return nil
	case <-c.closeCh:
		return net.ErrClosed
	}
}

// FeedPostBody ingests binary length-prefixed packets from a client m=u burst.
func (c *PulseServerCarrier) FeedPostBody(r io.Reader) error {
	c.touch()
	br := bufio.NewReaderSize(r, 64*1024)
	var lb [4]byte
	for {
		_, err := io.ReadFull(br, lb[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(lb[:])
		if n == 0 || n > MaxPulsePacketSize {
			return errors.New("aether/pulse: invalid uplink packet size")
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

// WriteDownlinkBurst writes queued downlink packets into w. If waitForFirst is true (m=d poll),
// waits up to pulsePollWait for the first packet; otherwise drains only immediately ready packets (m=u piggyback).
func (c *PulseServerCarrier) WriteDownlinkBurst(ctx context.Context, w http.ResponseWriter, waitForFirst bool) {
	c.touch()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	var batch bytes.Buffer
	payloadBytes := 0
	appendPkt := func(pkt []byte) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(pkt)))
		batch.Write(lb[:])
		batch.Write(pkt)
		payloadBytes += len(pkt)
	}

	if waitForFirst {
		timer := time.NewTimer(pulsePollWait)
		defer timer.Stop()
		select {
		case pkt := <-c.outCh:
			appendPkt(pkt)
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		case <-c.closeCh:
			return
		}
	}

	// Drain any immediately queued packets (up to 512 KB per micro-burst) for full download speed!
	for batch.Len() < 512*1024 {
		select {
		case pkt := <-c.outCh:
			appendPkt(pkt)
		default:
			goto flush
		}
	}

flush:
	if batch.Len() > 0 {
		if _, err := w.Write(batch.Bytes()); err == nil {
			c.notifyWritten(payloadBytes)
		}
	}
}

func (c *PulseServerCarrier) ReadPacket() ([]byte, error) {
	timeout := pulseIdleTimeout
	if !c.gotFirst.Load() {
		timeout = 12 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case pkt := <-c.inCh:
		c.gotFirst.Store(true)
		c.touch()
		return pkt, nil
	case <-c.closeCh:
		return nil, io.EOF
	case <-timer.C:
		_ = c.Close()
		return nil, context.DeadlineExceeded
	}
}

func (c *PulseServerCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}
