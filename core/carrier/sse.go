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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	MaxSSEPacketSize = 256 * 1024
	MaxSSEPostBytes  = 4 * 1024 * 1024
	sseUplinkWorkers = 6 // 6 pipelined coalesced HTTP/2 POSTs saturate high-BDP uplinks (>100 Mbps)
)

type sseUplinkBatch struct {
	V      int      `json:"v"`
	Seq    uint64   `json:"seq,omitempty"`
	Chunks []string `json:"chunks"`
}

type sseSendJob struct {
	seq          uint64
	body         []byte
	payloadBytes int
}

// SSECarrier implements Aether-SSE ("AI-Stream Camouflage") v2 Turbo:
//   - Downlink: HTTP/2 GET returning coalesced genuine text/event-stream ("event: delta\ndata: <b64>\n\n")
//   - Uplink:   3x pipelined seq-ordered JSON POSTs ("application/json" -> {"v":2,"seq":N,"chunks":[...]})
// Indistinguishable on the wire from ChatGPT / Claude live streaming, with high full-duplex throughput!
type SSECarrier struct {
	id        uint64
	endpoint  Endpoint
	postURL   string
	tr        *http2.Transport
	respBody  io.ReadCloser
	br        *bufio.Reader
	highCh    chan []byte
	bulkCh    chan []byte
	jobsCh    chan sseSendJob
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

// DialSSE opens a pipelined HTTP/2-multiplexed Aether-SSE AI-Stream camouflage carrier.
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
			rawConn, err := netDialer.DialContext(dctx, network, target)
			if err != nil {
				return nil, err
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			if u.Scheme == "http" {
				return rawConn, nil
			}
			return dialUTLSEndpoint(dctx, rawConn, effectiveSNI(ep, host), ep, []string{"h2"})
		},
	}

	reqCtx, reqCancel := context.WithCancel(context.Background())
	getReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fullURL, nil)
	if err != nil {
		reqCancel()
		return nil, err
	}
	applyHostHeader(getReq, ep)
	applyStealthHeaders(getReq.Header, ep)
	getReq.Header.Set("Accept", "text/event-stream")
	getReq.Header.Set("Cache-Control", "no-cache")

	type resWrap struct {
		resp *http.Response
		err  error
	}
	ch := make(chan resWrap, 1)
	go func() {
		r, e := tr.RoundTrip(getReq)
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
		tr:       tr,
		respBody: resp.Body,
		br:       bufio.NewReaderSize(resp.Body, 512*1024),
		highCh:   make(chan []byte, 256),
		bulkCh:   make(chan []byte, 32),
		jobsCh:   make(chan sseSendJob), // Unbuffered: forces coalescing into large 512KB batches while workers are busy!
		closeCh:  make(chan struct{}),
	}
	go func() {
		<-c.closeCh
		reqCancel()
		tr.CloseIdleConnections()
	}()
	for w := 0; w < sseUplinkWorkers; w++ {
		go c.uplinkWorker()
	}
	go c.batcherLoop()
	return c, nil
}

func (c *SSECarrier) uplinkWorker() {
	for {
		select {
		case <-c.closeCh:
			return
		case job := <-c.jobsCh:
			t0 := time.Now()
			pctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			req, err := http.NewRequestWithContext(pctx, http.MethodPost, c.postURL, bytes.NewReader(job.body))
			if err != nil {
				cancel()
				_ = c.Close()
				return
			}
			applyHostHeader(req, c.endpoint)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			applyStealthHeaders(req.Header, c.endpoint)
			resp, err := c.tr.RoundTrip(req)
			cancel()
			if err != nil {
				_ = c.Close()
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				_ = c.Close()
				return
			}
			c.degraded.Store(time.Since(t0) > 1200*time.Millisecond)
			c.notifyWritten(job.payloadBytes)
		}
	}
}

func (c *SSECarrier) batcherLoop() {
	var pkts [][]byte
	var seq uint64
	var b64Scratch []byte

	for {
		pkts = pkts[:0]
		payloadBytes := 0
		hasHigh := false

		select {
		case <-c.closeCh:
			return
		case pkt := <-c.highCh:
			pkts = append(pkts, pkt)
			payloadBytes += len(pkt)
			hasHigh = true
		default:
			select {
			case <-c.closeCh:
				return
			case pkt := <-c.highCh:
				pkts = append(pkts, pkt)
				payloadBytes += len(pkt)
				hasHigh = true
			case pkt := <-c.bulkCh:
				pkts = append(pkts, pkt)
				payloadBytes += len(pkt)
			}
		}

		// Coalesce immediately available packets up to 512 KB raw per JSON POST
		drainReady := func() {
			for payloadBytes < 512*1024 && len(pkts) < 64 {
				select {
				case pkt := <-c.highCh:
					pkts = append(pkts, pkt)
					payloadBytes += len(pkt)
					hasHigh = true
					continue
				default:
				}
				select {
				case pkt := <-c.bulkCh:
					pkts = append(pkts, pkt)
					payloadBytes += len(pkt)
					continue
				default:
				}
				break
			}
		}
		drainReady()

		// For bulk-only batches under 192 KB, allow a tiny 1.5ms micro-coalesce window so consecutive
		// 60 KB upload chunks pack into large 256-512 KB HTTP/2 POSTs instead of 1-packet micro-POSTs.
		// High-priority frames (StreamOpen, WindowUpdate, Ping, manhua seq<=2) ALWAYS dispatch at 0ms!
		if !hasHigh && payloadBytes < 192*1024 && len(pkts) < 64 {
			timer := time.NewTimer(1500 * time.Microsecond)
		coalesceWait:
			for payloadBytes < 192*1024 && len(pkts) < 64 {
				select {
				case <-c.closeCh:
					timer.Stop()
					return
				case pkt := <-c.highCh:
					pkts = append(pkts, pkt)
					payloadBytes += len(pkt)
					hasHigh = true
					drainReady()
					break coalesceWait
				case pkt := <-c.bulkCh:
					pkts = append(pkts, pkt)
					payloadBytes += len(pkt)
					drainReady()
				case <-timer.C:
					break coalesceWait
				}
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}

		seq++
		// Fast zero-reflection JSON builder: {"v":2,"seq":N,"chunks":["<b64>",...]}
		estSize := 40 + (payloadBytes*4)/3 + len(pkts)*4
		body := make([]byte, 0, estSize)
		body = append(body, `{"v":2,"seq":`...)
		body = strconv.AppendUint(body, seq, 10)
		body = append(body, `,"chunks":[`...)
		for i, pkt := range pkts {
			if i > 0 {
				body = append(body, ',')
			}
			body = append(body, '"')
			encLen := base64.RawURLEncoding.EncodedLen(len(pkt))
			if cap(b64Scratch) < encLen {
				b64Scratch = make([]byte, encLen)
			} else {
				b64Scratch = b64Scratch[:encLen]
			}
			base64.RawURLEncoding.Encode(b64Scratch, pkt)
			body = append(body, b64Scratch...)
			body = append(body, '"')
		}
		body = append(body, "]}"...)

		select {
		case c.jobsCh <- sseSendJob{seq: seq, body: body, payloadBytes: payloadBytes}:
		case <-c.closeCh:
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

var (
	sseDataPrefix = []byte("data: ")
	sseDoneToken  = []byte("[DONE]")
)

func (c *SSECarrier) ReadPacket() ([]byte, error) {
	var overflow []byte
	for {
		line, err := c.br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			overflow = append(overflow[:0], line...)
			for err == bufio.ErrBufferFull {
				line, err = c.br.ReadSlice('\n')
				overflow = append(overflow, line...)
			}
			line = overflow
		}
		if err != nil && (err != io.EOF || len(line) == 0) {
			return nil, err
		}
		for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
			line = line[:len(line)-1]
		}
		if !bytes.HasPrefix(line, sseDataPrefix) {
			continue
		}
		b64 := line[len(sseDataPrefix):]
		if len(b64) == 0 || bytes.Equal(b64, sseDoneToken) {
			continue
		}
		maxLen := base64.RawURLEncoding.DecodedLen(len(b64))
		if maxLen == 0 || maxLen > MaxSSEPacketSize+3 {
			return nil, errors.New("aether/sse: invalid event payload")
		}
		pkt := make([]byte, maxLen)
		n, decErr := base64.RawURLEncoding.Decode(pkt, b64)
		if decErr != nil || n == 0 || n > MaxSSEPacketSize {
			return nil, errors.New("aether/sse: invalid event payload")
		}
		return pkt[:n], nil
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

// SSEServerCarrier pairs a coalesced async text/event-stream GET downlink with pipelined JSON POST uplinks.
type SSEServerCarrier struct {
	id        uint64
	endpoint  Endpoint
	w         http.ResponseWriter
	flusher   http.Flusher
	highCh    chan []byte
	bulkCh    chan []byte
	inCh      chan []byte
	onWritten atomic.Value // func(int)
	gotFirst  atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
	writerDone chan struct{}

	// Reorder buffer for pipelined seq-ordered client POST batches
	seqMu      sync.Mutex
	nextSeq    uint64
	pendingSeq map[uint64][][]byte
}

// NewSSEServerCarrier creates a server-side Aether-SSE carrier with async coalesced downlink writer.
func NewSSEServerCarrier(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ep Endpoint) *SSEServerCarrier {
	c := &SSEServerCarrier{
		id:         nextCarrierID.Add(1),
		endpoint:   ep,
		w:          w,
		flusher:    flusher,
		highCh:     make(chan []byte, 256),
		bulkCh:     make(chan []byte, 32),
		inCh:       make(chan []byte, 512),
		closeCh:    make(chan struct{}),
		writerDone: make(chan struct{}),
		nextSeq:    1,
		pendingSeq: make(map[uint64][][]byte, 16),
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
func (c *SSEServerCarrier) WaitWriter() {
	_ = c.Close()
	select {
	case <-c.writerDone:
	case <-time.After(2 * time.Second):
	}
}

func (c *SSEServerCarrier) downlinkWriterLoop() {
	defer close(c.writerDone)
	var outBuf bytes.Buffer
	outBuf.Grow(256 * 1024)
	var b64Scratch []byte
	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	appendEvent := func(data []byte) {
		outBuf.WriteString("event: delta\ndata: ")
		b64Len := base64.RawURLEncoding.EncodedLen(len(data))
		if cap(b64Scratch) < b64Len {
			b64Scratch = make([]byte, b64Len)
		} else {
			b64Scratch = b64Scratch[:b64Len]
		}
		base64.RawURLEncoding.Encode(b64Scratch, data)
		outBuf.Write(b64Scratch)
		outBuf.WriteString("\n\n")
	}

	for {
		outBuf.Reset()
		payloadBytes := 0
		hasHigh := false

		select {
		case <-c.closeCh:
			return
		case <-keepalive.C:
			if _, err := io.WriteString(c.w, ": keepalive\n\n"); err != nil {
				_ = c.Close()
				return
			}
			c.flusher.Flush()
			continue
		case pkt := <-c.highCh:
			appendEvent(pkt)
			payloadBytes += len(pkt)
			hasHigh = true
		default:
			select {
			case <-c.closeCh:
				return
			case <-keepalive.C:
				if _, err := io.WriteString(c.w, ": keepalive\n\n"); err != nil {
					_ = c.Close()
					return
				}
				c.flusher.Flush()
				continue
			case pkt := <-c.highCh:
				appendEvent(pkt)
				payloadBytes += len(pkt)
				hasHigh = true
			case pkt := <-c.bulkCh:
				appendEvent(pkt)
				payloadBytes += len(pkt)
			}
		}

		// Coalesce immediately available queued SSE events into ONE write + ONE Flush up to 512 KB!
		drainReady := func() {
			for outBuf.Len() < 512*1024 {
				select {
				case pkt := <-c.highCh:
					appendEvent(pkt)
					payloadBytes += len(pkt)
					hasHigh = true
					continue
				default:
				}
				select {
				case pkt := <-c.bulkCh:
					appendEvent(pkt)
					payloadBytes += len(pkt)
					continue
				default:
				}
				break
			}
		}
		drainReady()

		// Tiny 1ms bulk-only micro-coalesce window so consecutive 60 KB download chunks combine into
		// large 256-512 KB HTTP/2 DATA writes instead of flushing every 80 KB event!
		// High-priority frames (control, WindowUpdate, Ping, manhua seq<=2) ALWAYS flush at 0ms!
		if !hasHigh && outBuf.Len() < 192*1024 {
			timer := time.NewTimer(1 * time.Millisecond)
		coalesceDown:
			for outBuf.Len() < 192*1024 {
				select {
				case <-c.closeCh:
					timer.Stop()
					return
				case pkt := <-c.highCh:
					appendEvent(pkt)
					payloadBytes += len(pkt)
					hasHigh = true
					drainReady()
					break coalesceDown
				case pkt := <-c.bulkCh:
					appendEvent(pkt)
					payloadBytes += len(pkt)
					drainReady()
				case <-timer.C:
					break coalesceDown
				}
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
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

func (c *SSEServerCarrier) CarrierID() uint64     { return c.id }
func (c *SSEServerCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *SSEServerCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *SSEServerCarrier) Degraded() bool        { return false }
func (c *SSEServerCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *SSEServerCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *SSEServerCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *SSEServerCarrier) WritePacketPriority(data []byte, high bool) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	cp := append([]byte(nil), data...)
	if high {
		select {
		case c.highCh <- cp:
			return nil
		case <-c.closeCh:
			return net.ErrClosed
		}
	}
	select {
	case c.bulkCh <- cp:
		return nil
	case <-c.closeCh:
		return net.ErrClosed
	}
}

// FeedPostBody parses a JSON batch {"v":2,"seq":N,"chunks":["<b64>",...]} and delivers packets in order.
func (c *SSEServerCarrier) FeedPostBody(r io.Reader) error {
	var batch sseUplinkBatch
	if err := json.NewDecoder(io.LimitReader(r, MaxSSEPostBytes)).Decode(&batch); err != nil {
		return err
	}
	pkts := make([][]byte, 0, len(batch.Chunks))
	for _, ch := range batch.Chunks {
		pkt, err := base64.RawURLEncoding.DecodeString(ch)
		if err != nil || len(pkt) == 0 || len(pkt) > MaxSSEPacketSize {
			return errors.New("aether/sse: invalid uplink chunk")
		}
		pkts = append(pkts, pkt)
	}
	if batch.Seq == 0 {
		// Legacy unsequenced v1 client: deliver immediately
		for _, pkt := range pkts {
			select {
			case c.inCh <- pkt:
			case <-c.closeCh:
				return net.ErrClosed
			}
		}
		return nil
	}

	c.seqMu.Lock()
	var toDeliver [][]byte
	if batch.Seq == c.nextSeq {
		toDeliver = append(toDeliver, pkts...)
		c.nextSeq++
		for {
			nextPkts, ok := c.pendingSeq[c.nextSeq]
			if !ok {
				break
			}
			delete(c.pendingSeq, c.nextSeq)
			toDeliver = append(toDeliver, nextPkts...)
			c.nextSeq++
		}
	} else if batch.Seq > c.nextSeq && len(c.pendingSeq) < 64 {
		c.pendingSeq[batch.Seq] = pkts
	}
	c.seqMu.Unlock()

	for _, pkt := range toDeliver {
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
