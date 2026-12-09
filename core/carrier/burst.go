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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	MaxBurstPacketSize = 256 * 1024
	MaxBurstBodyBytes  = 4 * 1024 * 1024
	burstPollWait      = 3000 * time.Millisecond
	burstIdleTimeout   = 60 * time.Second
	burstUplinkWorkers = 6
	burstDownWorkers   = 2 // 2 pipelined workers: 1 transferring + 1 pre-armed (eliminates 4-way H2 interleaving & 0.0 Mbps stalls!)
	burstDownChunkCap  = 192 * 1024
	burstMaxDownQueue  = 512
)

// BurstMode selects the wire framing and HTTP semantics for stateless multi-burst protocols.
type BurstMode int

const (
	BurstPulse BurstMode = iota // POST /pulse (application/octet-stream)
	BurstRange                  // GET /range (Range: bytes=... -> 206 Partial Content) + POST /range
	BurstDoH                    // POST /doh (application/dns-message with valid RFC 1035 DNS header)
)

// BurstProfile configures a stateless zero-persistent-stream multi-burst protocol.
type BurstProfile struct {
	Name        string
	PathSuffix  string
	Mode        BurstMode
	ContentType string
	Accept      string
}

var (
	ProfilePulseBurst = BurstProfile{
		Name:        "pulse",
		PathSuffix:  "/pulse",
		Mode:        BurstPulse,
		ContentType: "application/octet-stream",
		Accept:      "application/octet-stream",
	}
	ProfileRange = BurstProfile{
		Name:        "range",
		PathSuffix:  "/range",
		Mode:        BurstRange,
		ContentType: "application/octet-stream",
		Accept:      "*/*",
	}
	ProfileDoH = BurstProfile{
		Name:        "doh",
		PathSuffix:  "/doh",
		Mode:        BurstDoH,
		ContentType: "application/dns-message",
		Accept:      "application/dns-message",
	}
)

// Dynamic RFC 1035 DNS query/response prefix generator (randomized 16-bit TxID + rotating realistic QNAMEs)
// so Aether-DoH has zero static byte fingerprint, while remaining 100% backward-compatible with legacy clients.
var dohQNames = [][]byte{
	{0x03, 'c', 'd', 'n', 0x07, 'e', 'd', 'g', 'e', 'a', 'p', 'i', 0x03, 'n', 'e', 't', 0x00},
	{0x07, 'm', 'e', 't', 'r', 'i', 'c', 's', 0x09, 'c', 'l', 'o', 'u', 'd', 's', 'y', 'n', 'c', 0x02, 'i', 'o', 0x00},
	{0x03, 'a', 'p', 'i', 0x08, 'a', 's', 's', 'e', 't', 'c', 'd', 'n', 0x03, 'o', 'r', 'g', 0x00},
	{0x04, 'e', 'd', 'g', 'e', 0x09, 't', 'e', 'l', 'e', 'm', 'e', 't', 'r', 'y', 0x03, 'c', 'o', 'm', 0x00},
}

func buildDoHPrefix(isResp bool) []byte {
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	qn := dohQNames[int(rnd[2])%len(dohQNames)]
	out := make([]byte, 12+len(qn)+4)
	out[0], out[1] = rnd[0], rnd[1] // Fresh randomized 16-bit DNS Transaction ID per POST
	if isResp {
		copy(out[2:12], []byte{0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01})
	} else {
		copy(out[2:12], []byte{0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01})
	}
	copy(out[12:], qn)
	copy(out[12+len(qn):], []byte{0x00, 0x10, 0x00, 0x01}) // QTYPE=TXT, QCLASS=IN
	return out
}

// Legacy static slices retained for any external test references; runtime uses buildDoHPrefix().
var (
	dohQueryPrefix = []byte{
		0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x03, 'c', 'd', 'n', 0x07, 'e', 'd', 'g', 'e', 'a', 'p', 'i', 0x03, 'n', 'e', 't', 0x00,
		0x00, 0x10, 0x00, 0x01, // QTYPE=TXT, QCLASS=IN
	}
	dohRespPrefix = []byte{
		0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x03, 'c', 'd', 'n', 0x07, 'e', 'd', 'g', 'e', 'a', 'p', 'i', 0x03, 'n', 'e', 't', 0x00,
		0x00, 0x10, 0x00, 0x01, // Question echo
	}
)

type burstDownBatch struct {
	seq          uint64
	wire         []byte
	payloadBytes int
}

type burstSendJob struct {
	seq          uint64
	body         []byte
	payloadBytes int
}

// BurstCarrier implements stateless zero-persistent-stream HTTP/2 multi-burst tunneling:
//   - Aether-Range: 4x overlapping HTTP/2 GET Range requests (206 Partial Content) + 6x pipelined POSTs
//   - Aether-DoH:   4x overlapping HTTP/2 POST /doh (application/dns-message) + 6x pipelined POSTs
//   - Aether-Pulse: 4x overlapping HTTP/2 POST /pulse (m=d) + 6x pipelined POSTs (m=u)
//
// Idle power-saving: uses 1 lightweight poll when idle and automatically wakes all 4 burst workers under load!
type BurstCarrier struct {
	id         uint64
	endpoint   Endpoint
	profile    BurstProfile
	baseURL    string
	tr         http.RoundTripper
	closeTR    func()
	highCh     chan []byte
	bulkCh     chan []byte
	jobsCh     chan burstSendJob
	inFlightUL atomic.Int32
	onWritten  atomic.Value // func(int)
	degraded   atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
	runCtx     context.Context
	runCancel  context.CancelFunc
	rangeOff   atomic.Uint64
	pollSeq    atomic.Uint64
	activeDown atomic.Int64 // unix ms until extra burst workers stay awake

	downMu       sync.Mutex
	downCond     *sync.Cond
	nextDownSeq  uint64
	pendingDown  map[uint64][][]byte
	pendingBytes int
	downReady    [][]byte
	downHead     int
	downErr      error
	wakeBurstCh  chan struct{}
}

func (c *BurstCarrier) CarrierID() uint64     { return c.id }
func (c *BurstCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *BurstCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *BurstCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *BurstCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *BurstCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *BurstCarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

func encodeBurstPkt(buf *bytes.Buffer, pkt []byte) {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(pkt)))
	buf.Write(lb[:])
	buf.Write(pkt)
	ReleaseFrameBuf(pkt)
}

func decodeBurstPkts(r io.Reader, mode BurstMode, expectRespPrefix bool) (uint64, [][]byte, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, MaxBurstBodyBytes), 64*1024)
	if mode == BurstDoH {
		// Dynamically parse any valid RFC 1035 DNS header (12B header + variable QNAME labels + 4B QTYPE/QCLASS)
		// Supports BOTH legacy cdn.edgeapi.net clients AND v10 randomized QNAME/TxID clients!
		var hdr [12]byte
		n, err := io.ReadFull(br, hdr[:])
		if err == io.EOF && n == 0 {
			return 0, nil, nil
		}
		if err != nil {
			return 0, nil, err
		}
		foundRoot := false
		for labels := 0; labels < 64; labels++ {
			lb, lerr := br.ReadByte()
			if lerr != nil {
				return 0, nil, lerr
			}
			if lb == 0 {
				foundRoot = true
				break
			}
			if lb > 63 {
				return 0, nil, errors.New("aether/burst: invalid DNS QNAME label")
			}
			if _, serr := br.Discard(int(lb)); serr != nil {
				return 0, nil, serr
			}
		}
		if !foundRoot {
			return 0, nil, errors.New("aether/burst: unterminated DNS QNAME")
		}
		if _, serr := br.Discard(4); serr != nil { // QTYPE + QCLASS
			return 0, nil, serr
		}
	}

	var batchSeq uint64
	if expectRespPrefix {
		var sb [8]byte
		n, err := io.ReadFull(br, sb[:])
		if err == io.EOF && n == 0 {
			return 0, nil, nil
		}
		if err != nil {
			return 0, nil, err
		}
		batchSeq = binary.BigEndian.Uint64(sb[:])
	}

	var pkts [][]byte
	var lb [4]byte
	for {
		_, err := io.ReadFull(br, lb[:])
		if err == io.EOF {
			return batchSeq, pkts, nil
		}
		if err != nil {
			return batchSeq, pkts, err
		}
		sz := binary.BigEndian.Uint32(lb[:])
		if sz == 0 || sz > MaxBurstPacketSize {
			return batchSeq, pkts, fmt.Errorf("aether/burst: invalid packet size %d", sz)
		}
		pkt := make([]byte, sz)
		if _, err := io.ReadFull(br, pkt); err != nil {
			return batchSeq, pkts, err
		}
		pkts = append(pkts, pkt)
	}
}

// DialBurst dials a stateless multi-burst HTTP/2 carrier (Range, DoH, or Pulse v2).
func DialBurst(ctx context.Context, ep Endpoint, timeout time.Duration, prof BurstProfile) (*BurstCarrier, error) {
	ep = ResolveEndpointPersona(ep)
	ep.Transport = prof.Name
	rawURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(u.Path, prof.PathSuffix) {
		u.Path = strings.TrimSuffix(u.Path, "/") + prof.PathSuffix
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
	q.Set("v", "2")
	u.RawQuery = q.Encode()
	baseURL := u.String()

	netDialer := &net.Dialer{Timeout: timeout, KeepAlive: 25 * time.Second}
	setDialerInterface(netDialer, ep.BindInterface)

	var tr http.RoundTripper
	var closeTR func()
	useH2 := strings.EqualFold(strings.TrimSpace(ep.ALPNMode), "h2")
	if !useH2 {
		h1tr := &http.Transport{
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     60 * time.Second,
			DisableCompression:  true,
			ForceAttemptHTTP2:   false,
			ReadBufferSize:      256 * 1024,
			WriteBufferSize:     256 * 1024,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				target := addr
				if resolved := ResolveEndpointDialAddr(dctx, ep, host, port); resolved != "" {
					target = resolved
				}
				rawConn, derr := netDialer.DialContext(dctx, network, target)
				if derr != nil {
					ReportCleanIPFailure(target)
				} else {
					ReportCleanIPSuccess(target)
				}
				if tc, ok := rawConn.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
				return rawConn, derr
			},
			DialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				target := addr
				if resolved := ResolveEndpointDialAddr(dctx, ep, host, port); resolved != "" {
					target = resolved
				}
				epH1 := ep
				epH1.ALPNMode = "http/1.1"
				conn, derr := dialTCPWithTLS(dctx, netDialer, network, target, effectiveSNI(ep, host), epH1, []string{"http/1.1"})
				if derr != nil {
					ReportCleanIPFailure(target)
				} else {
					ReportCleanIPSuccess(target)
				}
				return conn, derr
			},
			TLSClientConfig: &tls.Config{ServerName: effectiveSNI(ep, host)},
		}
		tr = h1tr
		closeTR = h1tr.CloseIdleConnections
	} else {
		h2tr := &http2.Transport{
			AllowHTTP:          u.Scheme == "http",
			DisableCompression: true,
			MaxReadFrameSize:   256 * 1024,
			ReadIdleTimeout:    30 * time.Second,
			PingTimeout:        10 * time.Second,
			DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				target := addr
				if resolved := ResolveEndpointDialAddr(dctx, ep, host, port); resolved != "" {
					target = resolved
				}
				if u.Scheme == "http" {
					rawConn, derr := netDialer.DialContext(dctx, network, target)
					if derr != nil {
						return nil, derr
					}
					if tc, ok := rawConn.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
					}
					return rawConn, nil
				}
				return dialTCPWithTLS(dctx, netDialer, network, target, effectiveSNI(ep, host), ep, []string{"h2"})
			},
		}
		tr = h2tr
		closeTR = h2tr.CloseIdleConnections
	}

	// Lightweight init handshake to register session & reject decoy HTML immediately
	var initBody io.Reader
	var initLen int64
	if prof.Mode == BurstDoH {
		pre := buildDoHPrefix(false)
		initBody = bytes.NewReader(pre)
		initLen = int64(len(pre))
	}
	initReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"&m=init", initBody)
	if err != nil {
		return nil, err
	}
	applyHostHeader(initReq, ep)
	applyStealthHeaders(initReq.Header, ep)
	initReq.Header.Set("Content-Type", prof.ContentType)
	initReq.Header.Set("Accept", prof.Accept)
	if prof.Mode == BurstDoH {
		initReq.ContentLength = initLen
	}

	resp, err := tr.RoundTrip(initReq)
	if err != nil {
		closeTR()
		return nil, fmt.Errorf("%s dial %s failed: %w", prof.Name, rawURL, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		closeTR()
		return nil, fmt.Errorf("%s dial %s returned HTTP %d", prof.Name, rawURL, resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); strings.HasPrefix(ct, "text/html") {
		closeTR()
		return nil, fmt.Errorf("%s dial %s hit decoy HTML (%q)", prof.Name, rawURL, ct)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	c := &BurstCarrier{
		id:          nextCarrierID.Add(1),
		endpoint:    ep,
		profile:     prof,
		baseURL:     baseURL,
		tr:          tr,
		closeTR:     closeTR,
		highCh:      make(chan []byte, 256),
		bulkCh:      make(chan []byte, 16),
		jobsCh:      make(chan burstSendJob),
		closeCh:     make(chan struct{}),
		runCtx:      runCtx,
		runCancel:   runCancel,
		nextDownSeq: 1,
		pendingDown: make(map[uint64][][]byte, 32),
		wakeBurstCh: make(chan struct{}, burstDownWorkers),
	}
	c.downCond = sync.NewCond(&c.downMu)

	go func() {
		<-c.closeCh
		runCancel()
		closeTR()
	}()

	for w := 0; w < burstUplinkWorkers; w++ {
		go c.uplinkWorker()
	}
	go c.batcherLoop()

	// Worker 0 always runs; workers 1..3 wake automatically whenever downlink traffic flows!
	for w := 0; w < burstDownWorkers; w++ {
		go c.downlinkWorker(w == 0)
	}
	return c, nil
}

func (c *BurstCarrier) bumpDownlinkActive() {
	c.activeDown.Store(time.Now().Add(8 * time.Second).UnixMilli())
	for i := 0; i < burstDownWorkers-1; i++ {
		select {
		case c.wakeBurstCh <- struct{}{}:
		default:
		}
	}
}

func (c *BurstCarrier) downlinkWorker(alwaysOn bool) {
	for {
		if c.closed.Load() {
			return
		}
		if !alwaysOn && time.Now().UnixMilli() > c.activeDown.Load() {
			select {
			case <-c.closeCh:
				return
			case <-c.wakeBurstCh:
			}
			continue
		}

		sNum := c.pollSeq.Add(1)
		pctx, cancel := context.WithTimeout(c.runCtx, 15*time.Second)

		baseURL := RefreshTOTPURL(c.baseURL, c.endpoint, c.profile.PathSuffix)
		var req *http.Request
		var err error
		if c.profile.Mode == BurstRange {
			// Authentic CDN Range-Download request with jittered 256KB..384KB window size
			// (>= burstDownChunkCap so 206 Partial Content length ALWAYS complies with requested Range!).
			var rb [1]byte
			_, _ = rand.Read(rb[:])
			winSize := uint64(256*1024 + (int(rb[0])%3)*64*1024)
			start := (c.rangeOff.Add(winSize) - winSize) % (512 * 1024 * 1024)
			end := start + winSize - 1
			reqURL := fmt.Sprintf("%s&m=d&s=%d&c=%d", baseURL, sNum, start/65536)
			req, err = http.NewRequestWithContext(pctx, http.MethodGet, reqURL, nil)
			if err == nil {
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
				req.Header.Set("Sec-Fetch-Dest", "empty")
				req.Header.Set("Sec-Fetch-Mode", "cors")
			}
		} else {
			reqURL := fmt.Sprintf("%s&m=d&s=%d", baseURL, sNum)
			var body io.Reader
			var bodyLen int64
			if c.profile.Mode == BurstDoH {
				qCopy := buildDoHPrefix(false)
				body = bytes.NewReader(qCopy)
				bodyLen = int64(len(qCopy))
			}
			req, err = http.NewRequestWithContext(pctx, http.MethodPost, reqURL, body)
			if err == nil {
				req.Header.Set("Content-Type", c.profile.ContentType)
				if c.profile.Mode == BurstDoH {
					req.ContentLength = bodyLen
				}
			}
		}
		if err != nil {
			cancel()
			_ = c.Close()
			return
		}
		applyHostHeader(req, c.endpoint)
		applyStealthHeaders(req.Header, c.endpoint)
		req.Header.Set("Accept", c.profile.Accept)
		req.Header.Set("Cache-Control", "no-store")

		resp, err := c.tr.RoundTrip(req)
		if err != nil {
			cancel()
			if !c.closed.Load() {
				c.failDownlink(err)
			}
			return
		}

		status := resp.StatusCode
		isDecoy := IsHTMLDecoyResponse(resp)
		var batchSeq uint64
		var pkts [][]byte
		var decErr error
		if !isDecoy && (status == http.StatusOK || status == http.StatusPartialContent) {
			batchSeq, pkts, decErr = decodeBurstPkts(resp.Body, c.profile.Mode, true)
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		}
		_ = resp.Body.Close()
		cancel()

		if status == http.StatusNoContent {
			continue
		}
		if isDecoy || (status != http.StatusOK && status != http.StatusPartialContent) || decErr != nil {
			if !c.closed.Load() {
				if isDecoy {
					c.failDownlink(fmt.Errorf("aether/%s: hit decoy HTML", c.profile.Name))
				} else if decErr != nil {
					c.failDownlink(decErr)
				} else {
					c.failDownlink(fmt.Errorf("aether/%s: HTTP %d", c.profile.Name, status))
				}
			}
			return
		}
		if len(pkts) > 0 {
			c.bumpDownlinkActive()
			c.deliverBatch(batchSeq, pkts)
		}
	}
}

func (c *BurstCarrier) deliverBatch(batchSeq uint64, pkts [][]byte) {
	c.downMu.Lock()
	defer c.downMu.Unlock()
	if c.closed.Load() || c.downErr != nil {
		return
	}

	if batchSeq == 0 {
		for len(c.downReady)-c.downHead >= burstMaxDownQueue && !c.closed.Load() && c.downErr == nil {
			c.downCond.Wait()
		}
		if c.closed.Load() || c.downErr != nil {
			return
		}
		c.downReady = append(c.downReady, pkts...)
		c.downCond.Broadcast()
		return
	}

	if batchSeq < c.nextDownSeq {
		return
	}
	if batchSeq == c.nextDownSeq {
		for len(c.downReady)-c.downHead >= burstMaxDownQueue && !c.closed.Load() && c.downErr == nil {
			c.downCond.Wait()
		}
		if c.closed.Load() || c.downErr != nil {
			return
		}
		c.downReady = append(c.downReady, pkts...)
		c.nextDownSeq++
		for {
			nextPkts, ok := c.pendingDown[c.nextDownSeq]
			if !ok {
				break
			}
			delete(c.pendingDown, c.nextDownSeq)
			c.pendingBytes -= batchByteSize(nextPkts)
			c.downReady = append(c.downReady, nextPkts...)
			c.nextDownSeq++
		}
		c.downCond.Broadcast()
		return
	}

	sz := batchByteSize(pkts)
	if len(c.pendingDown) > 512 || c.pendingBytes+sz > 8*1024*1024 {
		c.downErr = errors.New("aether/burst: downlink reorder gap overflow")
		c.downCond.Broadcast()
		go func() { _ = c.Close() }()
		return
	}
	if _, dup := c.pendingDown[batchSeq]; !dup {
		c.pendingDown[batchSeq] = pkts
		c.pendingBytes += sz
	}
}

func (c *BurstCarrier) failDownlink(err error) {
	c.downMu.Lock()
	if c.downErr == nil {
		c.downErr = err
	}
	c.downCond.Broadcast()
	c.downMu.Unlock()
	_ = c.Close()
}

func (c *BurstCarrier) batcherLoop() {
	var seq uint64
	coalesceTimer := time.NewTimer(time.Hour)
	if !coalesceTimer.Stop() {
		select {
		case <-coalesceTimer.C:
		default:
		}
	}
	defer coalesceTimer.Stop()

	for {
		buf := acquireBuf()
		if c.profile.Mode == BurstDoH {
			buf.Write(buildDoHPrefix(false))
		}
		payloadBytes := 0
		pktCount := 0
		hasHigh := false

		select {
		case <-c.closeCh:
			releaseBuf(buf)
			return
		case pkt := <-c.highCh:
			encodeBurstPkt(buf, pkt)
			payloadBytes += len(pkt)
			pktCount++
			hasHigh = true
		default:
			select {
			case <-c.closeCh:
				releaseBuf(buf)
				return
			case pkt := <-c.highCh:
				encodeBurstPkt(buf, pkt)
				payloadBytes += len(pkt)
				pktCount++
				hasHigh = true
			case pkt := <-c.bulkCh:
				encodeBurstPkt(buf, pkt)
				payloadBytes += len(pkt)
				pktCount++
			}
		}

		drainReady := func(maxBytes int) {
			for buf.Len() < maxBytes && pktCount < 64 {
				select {
				case pkt := <-c.highCh:
					encodeBurstPkt(buf, pkt)
					payloadBytes += len(pkt)
					pktCount++
					hasHigh = true
					continue
				default:
				}
				select {
				case pkt := <-c.bulkCh:
					encodeBurstPkt(buf, pkt)
					payloadBytes += len(pkt)
					pktCount++
					continue
				default:
				}
				break
			}
		}
		drainReady(256 * 1024)

		if (!hasHigh || c.inFlightUL.Load() >= burstUplinkWorkers) && buf.Len() < 192*1024 && pktCount < 48 {
			coalesceTimer.Reset(2500 * time.Microsecond)
		coalesceLoop:
			for buf.Len() < 192*1024 && pktCount < 48 {
				select {
				case <-c.closeCh:
					releaseBuf(buf)
					return
				case pkt := <-c.highCh:
					encodeBurstPkt(buf, pkt)
					payloadBytes += len(pkt)
					pktCount++
					drainReady(256 * 1024)
					if c.inFlightUL.Load() < burstUplinkWorkers {
						break coalesceLoop
					}
				case pkt := <-c.bulkCh:
					encodeBurstPkt(buf, pkt)
					payloadBytes += len(pkt)
					pktCount++
					drainReady(256 * 1024)
				case <-coalesceTimer.C:
					break coalesceLoop
				}
			}
			if !coalesceTimer.Stop() {
				select {
				case <-coalesceTimer.C:
				default:
				}
			}
		}

		seq++
		bodyCopy := make([]byte, buf.Len())
		copy(bodyCopy, buf.Bytes())
		releaseBuf(buf)

		select {
		case c.jobsCh <- burstSendJob{seq: seq, body: bodyCopy, payloadBytes: payloadBytes}:
		case <-c.closeCh:
			return
		}
	}
}

func (c *BurstCarrier) uplinkWorker() {
	for {
		select {
		case <-c.closeCh:
			return
		case job := <-c.jobsCh:
			c.inFlightUL.Add(1)
			t0 := time.Now()
			sentOK := false
			for attempt := 0; attempt < 2 && !c.closed.Load(); attempt++ {
				if attempt > 0 {
					time.Sleep(40 * time.Millisecond)
				}
				pctx, cancel := context.WithTimeout(c.runCtx, 20*time.Second)
				urlStr := fmt.Sprintf("%s&m=u&s=%d", RefreshTOTPURL(c.baseURL, c.endpoint, c.profile.PathSuffix), job.seq)
				req, err := http.NewRequestWithContext(pctx, http.MethodPost, urlStr, bytes.NewReader(job.body))
				if err != nil {
					cancel()
					break
				}
				applyHostHeader(req, c.endpoint)
				applyStealthHeaders(req.Header, c.endpoint)
				req.Header.Set("Content-Type", c.profile.ContentType)
				req.Header.Set("Accept", c.profile.Accept)
				req.ContentLength = int64(len(job.body))

				resp, err := c.tr.RoundTrip(req)
				if err != nil {
					cancel()
					continue
				}
				status := resp.StatusCode
				isDecoy := IsHTMLDecoyResponse(resp)
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				cancel()
				if (status == http.StatusOK || status == http.StatusNoContent) && !isDecoy {
					sentOK = true
					break
				}
				if isDecoy || status == http.StatusGone || status == http.StatusNotFound {
					break
				}
			}
			c.inFlightUL.Add(-1)
			if !sentOK {
				_ = c.Close()
				return
			}
			c.degraded.Store(time.Since(t0) > 700*time.Millisecond)
			c.notifyWritten(job.payloadBytes)
		}
	}
}

func (c *BurstCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *BurstCarrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *BurstCarrier) ReadPacket() ([]byte, error) {
	c.downMu.Lock()
	for len(c.downReady) == c.downHead && !c.closed.Load() && c.downErr == nil {
		c.downCond.Wait()
	}
	if len(c.downReady) > c.downHead {
		pkt := c.downReady[c.downHead]
		c.downReady[c.downHead] = nil
		c.downHead++
		if c.downHead == len(c.downReady) {
			c.downReady = c.downReady[:0]
			c.downHead = 0
		} else if c.downHead >= 128 && c.downHead*2 >= len(c.downReady) {
			n := copy(c.downReady, c.downReady[c.downHead:])
			for i := n; i < len(c.downReady); i++ {
				c.downReady[i] = nil
			}
			c.downReady = c.downReady[:n]
			c.downHead = 0
		}
		c.downCond.Broadcast()
		c.downMu.Unlock()
		return pkt, nil
	}
	err := c.downErr
	c.downMu.Unlock()
	if err != nil {
		return nil, err
	}
	return nil, io.EOF
}

func (c *BurstCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		c.downMu.Lock()
		c.downCond.Broadcast()
		c.downMu.Unlock()
	})
	return nil
}

// BurstServerCarrier is the stateless server-side carrier for Aether-Range (206 Partial Content),
// Aether-DoH (application/dns-message), and Aether-Pulse v2 (4x overlapping downlink + 6x pipelined uplink).
type BurstServerCarrier struct {
	id         uint64
	endpoint   Endpoint
	profile    BurstProfile
	highCh     chan []byte
	bulkCh     chan []byte
	downJobCh  chan burstDownBatch
	inbound    *orderedInbound
	onWritten  atomic.Value // func(int)
	lastActive atomic.Int64
	degraded   atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
}

func NewBurstServerCarrier(ep Endpoint, prof BurstProfile) *BurstServerCarrier {
	c := &BurstServerCarrier{
		id:        nextCarrierID.Add(1),
		endpoint:  ep,
		profile:   prof,
		highCh:    make(chan []byte, 256),
		bulkCh:    make(chan []byte, 16),
		downJobCh: make(chan burstDownBatch, 2),
		inbound:   newOrderedInbound(),
		closeCh:   make(chan struct{}),
	}
	c.lastActive.Store(time.Now().UnixNano())
	go c.idleWatchdog()
	go c.downlinkBatcherLoop()
	return c
}

func (c *BurstServerCarrier) touch() {
	c.lastActive.Store(time.Now().UnixNano())
}

func (c *BurstServerCarrier) idleWatchdog() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.closeCh:
			return
		case <-t.C:
			if time.Since(time.Unix(0, c.lastActive.Load())) > burstIdleTimeout {
				_ = c.Close()
				return
			}
		}
	}
}

func (c *BurstServerCarrier) downlinkBatcherLoop() {
	var seq uint64
	for {
		buf := acquireBuf()
		if c.profile.Mode == BurstDoH {
			buf.Write(buildDoHPrefix(true))
		}
		// Reserve 8-byte batch sequence placeholder (filled right before dispatching)
		seqPos := buf.Len()
		var sb [8]byte
		buf.Write(sb[:])
		payloadBytes := 0

		select {
		case <-c.closeCh:
			releaseBuf(buf)
			return
		case pkt := <-c.highCh:
			encodeBurstPkt(buf, pkt)
			payloadBytes += len(pkt)
		default:
			select {
			case <-c.closeCh:
				releaseBuf(buf)
				return
			case pkt := <-c.highCh:
				encodeBurstPkt(buf, pkt)
				payloadBytes += len(pkt)
			case pkt := <-c.bulkCh:
				encodeBurstPkt(buf, pkt)
				payloadBytes += len(pkt)
			}
		}

		for buf.Len() < burstDownChunkCap {
			select {
			case pkt := <-c.highCh:
				encodeBurstPkt(buf, pkt)
				payloadBytes += len(pkt)
				continue
			default:
			}
			select {
			case pkt := <-c.bulkCh:
				encodeBurstPkt(buf, pkt)
				payloadBytes += len(pkt)
				continue
			default:
			}
			break
		}

		seq++
		wireCopy := make([]byte, buf.Len())
		copy(wireCopy, buf.Bytes())
		binary.BigEndian.PutUint64(wireCopy[seqPos:seqPos+8], seq)
		releaseBuf(buf)

		select {
		case c.downJobCh <- burstDownBatch{seq: seq, wire: wireCopy, payloadBytes: payloadBytes}:
		case <-c.closeCh:
			return
		}
	}
}

func (c *BurstServerCarrier) FeedPostBody(r io.Reader, batchSeq uint64) error {
	return c.FeedPostBodyContext(context.Background(), r, batchSeq)
}

func (c *BurstServerCarrier) FeedPostBodyContext(ctx context.Context, r io.Reader, batchSeq uint64) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	_, pkts, err := decodeBurstPkts(r, c.profile.Mode, false)
	if err != nil {
		return err
	}
	if len(pkts) == 0 {
		return nil
	}
	if err := c.inbound.Feed(ctx, batchSeq, pkts); err != nil {
		if errors.Is(err, ErrInboundOverflow) {
			_ = c.Close()
		}
		return err
	}
	c.touch()
	return nil
}

// WriteDownlinkBurst serves one short-lived downlink burst (206 Partial Content for Range, 200 OK for DoH/Pulse, 204 No Content when idle).
func (c *BurstServerCarrier) WriteDownlinkBurst(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if c.inbound.GotFirst() {
		c.touch()
	}
	timer := time.NewTimer(burstPollWait)
	defer timer.Stop()

	var batch burstDownBatch
	var hasData bool
	select {
	case batch = <-c.downJobCh:
		hasData = true
	case <-c.closeCh:
		w.WriteHeader(http.StatusGone)
		return
	case <-ctx.Done():
		return
	case <-timer.C:
	}

	w.Header().Set("Cache-Control", "no-store")
	if !hasData {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	w.Header().Set("Content-Type", c.profile.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(batch.wire)))

	if c.profile.Mode == BurstRange {
		start := uint64(0)
		if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
			spec := strings.TrimPrefix(rng, "bytes=")
			if dash := strings.IndexByte(spec, '-'); dash > 0 {
				if v, err := strconv.ParseUint(spec[:dash], 10, 64); err == nil {
					start = v
				}
			}
		}
		end := start + uint64(len(batch.wire)) - 1
		const fakeTotal = uint64(1073741824) // 1 GiB virtual CDN asset
		if end >= fakeTotal {
			start = 0
			end = uint64(len(batch.wire)) - 1
		}
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, fakeTotal))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	tWrite := time.Now()
	if _, err := w.Write(batch.wire); err == nil {
		c.degraded.Store(time.Since(tWrite) > 400*time.Millisecond)
		if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
			fn(batch.payloadBytes)
		}
	} else {
		_ = c.Close()
	}
}

func (c *BurstServerCarrier) CarrierID() uint64     { return c.id }
func (c *BurstServerCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *BurstServerCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *BurstServerCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *BurstServerCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *BurstServerCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *BurstServerCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *BurstServerCarrier) WritePacketPriority(data []byte, high bool) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.touch()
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

func (c *BurstServerCarrier) ReadPacket() ([]byte, error) {
	pkt, err := c.inbound.Read(15*time.Second, 90*time.Second)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			_ = c.Close()
		}
		return nil, err
	}
	return pkt, nil
}

func (c *BurstServerCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		c.inbound.Close()
	})
	return nil
}

// Convenience dialers for Aether-Range and Aether-DoH:
func DialRange(ctx context.Context, ep Endpoint, timeout time.Duration) (*BurstCarrier, error) {
	return DialBurst(ctx, ep, timeout, ProfileRange)
}

func DialDoH(ctx context.Context, ep Endpoint, timeout time.Duration) (*BurstCarrier, error) {
	return DialBurst(ctx, ep, timeout, ProfileDoH)
}
