package carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
)

const (
	MaxSSEPacketSize = 256 * 1024
	MaxSSEPostBytes  = 2 * 1024 * 1024
)

type sseUplinkBatch struct {
	V      int      `json:"v"`
	Chunks []string `json:"chunks"`
}

// SSECarrier implements Aether-SSE ("AI-Stream Camouflage"):
//   - Downlink: persistent HTTP GET returning genuine text/event-stream ("event: delta\ndata: <b64>\n\n")
//   - Uplink:   coalesced JSON POST ("application/json" -> {"v":1,"chunks":[...]})
// Indistinguishable on the wire from ChatGPT / Claude live streaming; works on Railway & Cloudflare Workers.
type SSECarrier struct {
	id        uint64
	endpoint  Endpoint
	postURL   string
	client    *http.Client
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

func (c *SSECarrier) CarrierID() uint64     { return c.id }
func (c *SSECarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *SSECarrier) IsClosed() bool        { return c.closed.Load() }
func (c *SSECarrier) Degraded() bool        { return c.degraded.Load() }
func (c *SSECarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *SSECarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *SSECarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

// DialSSE opens an Aether-SSE AI-Stream camouflage carrier (text/event-stream GET + JSON POST).
func DialSSE(ctx context.Context, ep Endpoint, timeout time.Duration) (*SSECarrier, error) {
	rawURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)
	if !strings.HasSuffix(rawURL, "/sse") {
		rawURL = strings.TrimSuffix(rawURL, "/") + "/sse"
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
	fullURL := u.String()

	netDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 25 * time.Second,
	}
	setDialerInterface(netDialer, ep.BindInterface)

	tr := &http.Transport{
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false, // Explicit HTTP/1.1 ALPN avoids Envoy HTTP/2->1.1 streaming stalls
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			target := addr
			if ep.ResolveIP != "" {
				target = net.JoinHostPort(ep.ResolveIP, port)
			}
			conn, err := netDialer.DialContext(dctx, network, target)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			return conn, err
		},
		DialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			target := addr
			if ep.ResolveIP != "" {
				target = net.JoinHostPort(ep.ResolveIP, port)
			}
			rawConn, err := netDialer.DialContext(dctx, network, target)
			if err != nil {
				return nil, err
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			return dialUTLS(dctx, rawConn, host, ep.Fingerprint, ep.FragmentMode, []string{"http/1.1"})
		},
		TLSClientConfig: &tls.Config{ServerName: host},
	}

	client := &http.Client{Transport: tr}

	reqCtx, reqCancel := context.WithCancel(context.Background())
	getReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fullURL, nil)
	if err != nil {
		reqCancel()
		return nil, err
	}
	getReq.Header.Set("User-Agent", defaultUserAgent)
	getReq.Header.Set("Accept", "text/event-stream")
	getReq.Header.Set("Cache-Control", "no-cache")

	type resWrap struct {
		resp *http.Response
		err  error
	}
	ch := make(chan resWrap, 1)
	go func() {
		r, e := client.Do(getReq)
		ch <- resWrap{r, e}
	}()

	var resp *http.Response
	select {
	case out := <-ch:
		if out.err != nil {
			reqCancel()
			tr.CloseIdleConnections()
			return nil, fmt.Errorf("sse dial %s failed: %w", rawURL, out.err)
		}
		resp = out.resp
	case <-ctx.Done():
		reqCancel()
		tr.CloseIdleConnections()
		return nil, ctx.Err()
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		reqCancel()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("sse dial %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); !strings.HasPrefix(ct, "text/event-stream") {
		_ = resp.Body.Close()
		reqCancel()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("sse dial %s unexpected content-type %q", rawURL, ct)
	}

	c := &SSECarrier{
		id:       nextCarrierID.Add(1),
		endpoint: ep,
		postURL:  fullURL,
		client:   client,
		respBody: resp.Body,
		br:       bufio.NewReaderSize(resp.Body, 256*1024),
		highCh:   make(chan []byte, 256),
		bulkCh:   make(chan []byte, 48),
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

func (c *SSECarrier) writerLoop() {
	var chunks []string
	var bodyBuf bytes.Buffer

	flushBatch := func(payloadBytes int) bool {
		t0 := time.Now()
		bodyBuf.Reset()
		enc := json.NewEncoder(&bodyBuf)
		if err := enc.Encode(sseUplinkBatch{V: 1, Chunks: chunks}); err != nil {
			_ = c.Close()
			return false
		}
		pctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, err := http.NewRequestWithContext(pctx, http.MethodPost, c.postURL, bytes.NewReader(bodyBuf.Bytes()))
		if err != nil {
			cancel()
			_ = c.Close()
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", defaultUserAgent)
		resp, err := c.client.Do(req)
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
		return true
	}

	for {
		chunks = chunks[:0]
		payloadBytes := 0

		select {
		case <-c.closeCh:
			return
		case pkt := <-c.highCh:
			chunks = append(chunks, base64.RawURLEncoding.EncodeToString(pkt))
			payloadBytes += len(pkt)
		default:
			select {
			case <-c.closeCh:
				return
			case pkt := <-c.highCh:
				chunks = append(chunks, base64.RawURLEncoding.EncodeToString(pkt))
				payloadBytes += len(pkt)
			case pkt := <-c.bulkCh:
				chunks = append(chunks, base64.RawURLEncoding.EncodeToString(pkt))
				payloadBytes += len(pkt)
			}
		}

		// Coalesce immediately available packets up to 160 KB raw per JSON POST
		for payloadBytes < 160*1024 && len(chunks) < 64 {
			select {
			case pkt := <-c.highCh:
				chunks = append(chunks, base64.RawURLEncoding.EncodeToString(pkt))
				payloadBytes += len(pkt)
				continue
			default:
			}
			select {
			case pkt := <-c.bulkCh:
				chunks = append(chunks, base64.RawURLEncoding.EncodeToString(pkt))
				payloadBytes += len(pkt)
				continue
			default:
			}
			break
		}

		if !flushBatch(payloadBytes) {
			return
		}
	}
}

func (c *SSECarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *SSECarrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *SSECarrier) ReadPacket() ([]byte, error) {
	for {
		line, err := c.br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		b64 := line[6:]
		if b64 == "" || b64 == "[DONE]" {
			continue
		}
		pkt, err := base64.RawURLEncoding.DecodeString(b64)
		if err != nil || len(pkt) == 0 || len(pkt) > MaxSSEPacketSize {
			return nil, errors.New("aether/sse: invalid event payload")
		}
		return pkt, nil
	}
}

func (c *SSECarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		if c.respBody != nil {
			_ = c.respBody.Close()
		}
	})
	return nil
}

// SSEServerCarrier pairs a text/event-stream GET downlink with incoming JSON POST uplink batches.
type SSEServerCarrier struct {
	id        uint64
	endpoint  Endpoint
	w         http.ResponseWriter
	flusher   http.Flusher
	writeMu   sync.Mutex
	inCh      chan []byte
	onWritten atomic.Value // func(int)
	gotFirst  atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
}

// NewSSEServerCarrier creates a server-side Aether-SSE carrier bound to r.Context().
func NewSSEServerCarrier(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ep Endpoint) *SSEServerCarrier {
	c := &SSEServerCarrier{
		id:       nextCarrierID.Add(1),
		endpoint: ep,
		w:        w,
		flusher:  flusher,
		inCh:     make(chan []byte, 256),
		closeCh:  make(chan struct{}),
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
	// Periodic SSE comment keepalive keeps mobile NAT, Railway Envoy, and Cloudflare alive
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if c.closed.Load() {
					return
				}
				c.writeMu.Lock()
				if !c.closed.Load() {
					if _, err := io.WriteString(c.w, ": keepalive\n\n"); err != nil {
						c.writeMu.Unlock()
						_ = c.Close()
						return
					}
					c.flusher.Flush()
				}
				c.writeMu.Unlock()
			case <-c.closeCh:
				return
			}
		}
	}()
	return c
}

func (c *SSEServerCarrier) CarrierID() uint64     { return c.id }
func (c *SSEServerCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *SSEServerCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *SSEServerCarrier) Degraded() bool        { return false }
func (c *SSEServerCarrier) QueueLen() int         { return 0 }

func (c *SSEServerCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *SSEServerCarrier) WritePacketPriority(data []byte, _ bool) error {
	return c.WritePacket(data)
}

func (c *SSEServerCarrier) WritePacket(data []byte) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	b64Len := base64.RawURLEncoding.EncodedLen(len(data))
	buf := make([]byte, 0, 20+b64Len+2)
	buf = append(buf, "event: delta\ndata: "...)
	start := len(buf)
	buf = buf[:start+b64Len]
	base64.RawURLEncoding.Encode(buf[start:], data)
	buf = append(buf, '\n', '\n')

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if _, err := c.w.Write(buf); err != nil {
		_ = c.Close()
		return err
	}
	c.flusher.Flush()
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(len(data))
	}
	return nil
}

// FeedPostBody parses a JSON batch {"v":1,"chunks":["<b64>",...]} and delivers packets to ReadPacket.
func (c *SSEServerCarrier) FeedPostBody(r io.Reader) error {
	var batch sseUplinkBatch
	if err := json.NewDecoder(io.LimitReader(r, MaxSSEPostBytes)).Decode(&batch); err != nil {
		return err
	}
	for _, ch := range batch.Chunks {
		pkt, err := base64.RawURLEncoding.DecodeString(ch)
		if err != nil || len(pkt) == 0 || len(pkt) > MaxSSEPacketSize {
			return errors.New("aether/sse: invalid uplink chunk")
		}
		select {
		case c.inCh <- pkt:
		case <-c.closeCh:
			return net.ErrClosed
		}
	}
	return nil
}

func (c *SSEServerCarrier) ReadPacket() ([]byte, error) {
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

func (c *SSEServerCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}
