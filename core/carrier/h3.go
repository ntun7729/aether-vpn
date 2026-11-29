package carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// H3Carrier implements Aether-H3: genuine HTTP/3 over UDP/443 QUIC (RFC 9114) using
// a persistent streaming GET downlink paired with priority-coalesced binary POST uplinks
// multiplexed over a single QUIC connection (zero TCP head-of-line blocking!).
type H3Carrier struct {
	id        uint64
	endpoint  Endpoint
	postURL   string
	tr        *http3.Transport
	qtr       *quic.Transport
	udpConn   *net.UDPConn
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

func (c *H3Carrier) CarrierID() uint64     { return c.id }
func (c *H3Carrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *H3Carrier) IsClosed() bool        { return c.closed.Load() }
func (c *H3Carrier) Degraded() bool        { return c.degraded.Load() }
func (c *H3Carrier) QueueLen() int         { return len(c.bulkCh) }

func (c *H3Carrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *H3Carrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

// DialH3 establishes a genuine HTTP/3 (QUIC over UDP/443) carrier (ideal for Cloudflare edge
// & Clean IPs). If the target is TCP-only (e.g. Railway Direct without UDP/443), it cleanly
// falls back to HTTP/2 so the user is never locked out.
func DialH3(ctx context.Context, ep Endpoint, timeout time.Duration) (Conn, error) {
	rawURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)
	if !strings.HasSuffix(rawURL, "/h3") {
		rawURL = strings.TrimSuffix(rawURL, "/") + "/h3"
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	// Plain HTTP cannot run QUIC/HTTP3 — cleanly route through H2C
	if u.Scheme != "https" {
		return DialH2(ctx, ep, timeout)
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}

	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	streamID := hex.EncodeToString(idBytes[:])
	q := u.Query()
	q.Set("id", streamID)
	u.RawQuery = q.Encode()
	fullURL := u.String()

	udpConn, err := listenUDPInterface(ep.BindInterface)
	if err != nil {
		return DialH2(ctx, ep, timeout)
	}

	qtr := &quic.Transport{Conn: udpConn}
	hsTimeout := 3 * time.Second
	if timeout > 0 && timeout < hsTimeout {
		hsTimeout = timeout
	}

	sni := effectiveSNI(ep, host)
	tlsCfg := &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{http3.NextProtoH3},
	}
	if ep.ECHEnabled {
		if echList, _, eerr := GetECHConfigList(ctx, ep.ECHDomain, ep.BindInterface); eerr == nil && len(echList) >= 16 {
			tlsCfg.EncryptedClientHelloConfigList = echList
		} else if eerr != nil {
			log.Printf("[aether/h3] ECH config lookup failed (%v) — continuing QUIC without ECH", eerr)
		}
	}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout: hsTimeout,
		MaxIdleTimeout:       90 * time.Second,
		KeepAlivePeriod:      15 * time.Second,
		MaxIncomingStreams:   256,
		InitialStreamReceiveWindow:     2 * 1024 * 1024,
		MaxStreamReceiveWindow:         8 * 1024 * 1024,
		InitialConnectionReceiveWindow: 4 * 1024 * 1024,
		MaxConnectionReceiveWindow:     16 * 1024 * 1024,
	}

	h3tr := &http3.Transport{
		DisableCompression: true,
		TLSClientConfig:    tlsCfg,
		QUICConfig:         quicCfg,
		Dial: func(dctx context.Context, addr string, tcfg *tls.Config, qcfg *quic.Config) (*quic.Conn, error) {
			dialTarget := addr
			if ep.ResolveIP != "" {
				dialTarget = net.JoinHostPort(ep.ResolveIP, port)
			}
			udpAddr, rerr := net.ResolveUDPAddr("udp4", dialTarget)
			if rerr != nil {
				return nil, rerr
			}
			return qtr.Dial(dctx, udpAddr, tcfg, qcfg)
		},
	}

	cleanupTransport := func() {
		_ = h3tr.Close()
		_ = qtr.Close()
		_ = udpConn.Close()
	}

	reqCtx, reqCancel := context.WithCancel(context.Background())
	getReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fullURL, nil)
	if err != nil {
		reqCancel()
		cleanupTransport()
		return nil, err
	}
	applyHostHeader(getReq, ep)
	applyStealthHeaders(getReq.Header, ep)
	getReq.Header.Set("Accept", "application/octet-stream")
	getReq.Header.Set("Cache-Control", "no-store")

	type resWrap struct {
		resp *http.Response
		err  error
	}
	ch := make(chan resWrap, 1)
	go func() {
		r, e := h3tr.RoundTrip(getReq)
		ch <- resWrap{r, e}
	}()

	var resp *http.Response
	select {
	case out := <-ch:
		if out.err != nil {
			reqCancel()
			cleanupTransport()
			log.Printf("[aether/h3] UDP/443 QUIC unavailable on %s (%v) — falling back to HTTP/2", host, out.err)
			return DialH2(ctx, ep, timeout)
		}
		resp = out.resp
	case <-time.After(hsTimeout + 1500*time.Millisecond):
		reqCancel()
		cleanupTransport()
		log.Printf("[aether/h3] UDP/443 QUIC timed out on %s — falling back to HTTP/2", host)
		return DialH2(ctx, ep, timeout)
	case <-ctx.Done():
		reqCancel()
		cleanupTransport()
		return nil, ctx.Err()
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		reqCancel()
		cleanupTransport()
		log.Printf("[aether/h3] HTTP/3 returned %d on %s — falling back to HTTP/2", resp.StatusCode, host)
		return DialH2(ctx, ep, timeout)
	}

	c := &H3Carrier{
		id:       nextCarrierID.Add(1),
		endpoint: ep,
		postURL:  fullURL,
		tr:       h3tr,
		qtr:      qtr,
		udpConn:  udpConn,
		respBody: resp.Body,
		br:       bufio.NewReaderSize(resp.Body, 256*1024),
		highCh:   make(chan []byte, 256),
		bulkCh:   make(chan []byte, 16),
		closeCh:  make(chan struct{}),
	}
	go func() {
		<-c.closeCh
		reqCancel()
		cleanupTransport()
	}()
	go c.postWriterLoop()
	return c, nil
}

func (c *H3Carrier) postWriterLoop() {
	var batch bytes.Buffer
	batch.Grow(128 * 1024)
	var lb [4]byte

	appendPkt := func(pkt []byte) {
		binary.BigEndian.PutUint32(lb[:], uint32(len(pkt)))
		batch.Write(lb[:])
		batch.Write(pkt)
	}

	flushBatch := func(payloadBytes int) bool {
		if batch.Len() == 0 {
			return true
		}
		t0 := time.Now()
		pctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, err := http.NewRequestWithContext(pctx, http.MethodPost, c.postURL, bytes.NewReader(batch.Bytes()))
		if err != nil {
			cancel()
			_ = c.Close()
			return false
		}
		applyHostHeader(req, c.endpoint)
		applyStealthHeaders(req.Header, c.endpoint)
		req.Header.Set("Content-Type", "application/octet-stream")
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

		if !flushBatch(payloadBytes) {
			return
		}
	}
}

func (c *H3Carrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *H3Carrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *H3Carrier) ReadPacket() ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(c.br, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > MaxXHTTPPacketSize {
		return nil, fmt.Errorf("aether/h3: invalid packet size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.br, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (c *H3Carrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		if c.respBody != nil {
			_ = c.respBody.Close()
		}
	})
	return nil
}
