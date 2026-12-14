package carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

// Shared TLS 1.3 LRU session cache enables fast QUIC session resumption / 0-RTT across reconnects.
var quicSessionCache = tls.NewLRUClientSessionCache(64)

// H3Carrier implements Aether-H3 and Aether-QUIC-Multi: genuine HTTP/3 over UDP/443 QUIC (RFC 9114)
// upgraded in v5.5.0 to Turbo-Duplex:
//   - Downlink: 4x independent QUIC GET streams (zero TCP or QUIC Head-of-Line blocking!)
//   - Uplink:   6x pipelined concurrent QUIC POST streams (512 KB coalesced binary batches)
//   - Security: TLS 1.3 + ECH (with RFC 9849 RetryConfigList auto-retry) + 0-RTT session resumption
type H3Carrier struct {
	id             uint64
	endpoint       Endpoint
	streamID       string
	pathSuffix     string
	baseURL        string
	postBaseURL    string
	tr             *http3.Transport
	qtr            *quic.Transport
	udpConn        *net.UDPConn
	quicConn       atomic.Pointer[quic.Conn]
	rawDatagramsOK atomic.Bool
	turboSeq       bool
	wireMaskActive bool
	wireMaskPSK    []byte
	downMask       *acrypto.WireMask
	highCh         chan queuedPacket
	bulkCh         chan queuedPacket
	jobsCh         chan turboSendJob
	expressJobsCh  chan turboSendJob
	orderedSeq     atomic.Uint64
	expressSeq     atomic.Uint64
	inFlightUL     atomic.Int32
	onWritten      atomic.Value // func(int)
	queueTelemetry atomic.Pointer[QueueTelemetry]
	degraded       atomic.Bool
	closed         atomic.Bool
	admitMu        sync.RWMutex
	inFlightWrites sync.WaitGroup
	closeOnce      sync.Once
	closeCh        chan struct{}
	runCtx         context.Context
	runCancel      context.CancelFunc

	downMu       sync.Mutex
	downCond     *sync.Cond
	nextDownSeq  uint64
	pendingDown  map[uint64][]byte
	pendingBytes int
	downReady    [][]byte
	downHead     int
	downErr      error

	bodiesMu sync.Mutex
	bodies   []io.ReadCloser

	dgramMetrics H3DatagramMetrics
}

func (c *H3Carrier) CarrierID() uint64     { return c.id }
func (c *H3Carrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *H3Carrier) IsClosed() bool        { return c.closed.Load() }
func (c *H3Carrier) Degraded() bool        { return c.degraded.Load() }
func (c *H3Carrier) QueueLen() int         { return len(c.bulkCh) }

// SupportsDatagrams reports whether BOTH the QUIC transport AND the Aether server explicitly
// negotiated raw RFC 9221 Aether datagrams (X-Aether-Datagrams: 1). Cloudflare HTTP/3 edge advertises
// QUIC datagrams for MASQUE/CONNECT-UDP but drops raw non-H3 datagrams, so requiring explicit server opt-in
// prevents silent UDP/DNS blackholing through CDN proxies.
func (c *H3Carrier) SupportsDatagrams() bool {
	if !c.rawDatagramsOK.Load() || c.closed.Load() {
		return false
	}
	qc := c.quicConn.Load()
	if qc == nil {
		return false
	}
	return qc.ConnectionState().SupportsDatagrams.Remote
}

// WriteDatagram transmits a small encrypted UDP/control packet over RFC 9221 QUIC datagrams (zero HoL blocking).
func (c *H3Carrier) WriteDatagram(data []byte) error {
	qc := c.quicConn.Load()
	if qc == nil || c.closed.Load() {
		ReleaseFrameBuf(data)
		c.dgramMetrics.RecordSend(net.ErrClosed)
		return net.ErrClosed
	}
	err := qc.SendDatagram(data)
	n := len(data)
	ReleaseFrameBuf(data)
	c.dgramMetrics.RecordSend(err)
	if err == nil {
		c.notifyWritten(n)
	}
	return err
}

// SetQueueTelemetry attaches an optional passive QueueTelemetry observer (zero behavior change).
func (c *H3Carrier) SetQueueTelemetry(qt *QueueTelemetry) {
	if qt != nil {
		qt.MarkStageAvailable(StageEnqueueToWriterHigh | StageEnqueueToWriterBulk)
	}
	c.queueTelemetry.Store(qt)
}

// RecordDatagramFallbackUnavailable records a stream fallback because datagrams were not negotiated/supported.
func (c *H3Carrier) RecordDatagramFallbackUnavailable() {
	c.dgramMetrics.RecordFallbackUnavailable()
}

// RecordDatagramFallbackSendError records a stream fallback after a QUIC datagram send error.
func (c *H3Carrier) RecordDatagramFallbackSendError() {
	c.dgramMetrics.RecordFallbackSendError()
}

// DatagramTelemetry returns negotiated vs actually accepted/received RFC 9221 datagram counters.
func (c *H3Carrier) DatagramTelemetry() H3DatagramSnapshot {
	snap := c.dgramMetrics.Snapshot()
	if c.SupportsDatagrams() {
		snap.NegotiatedSupport = true
	}
	return snap
}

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

func (c *H3Carrier) trackBody(rc io.ReadCloser) {
	c.bodiesMu.Lock()
	if c.closed.Load() {
		c.bodiesMu.Unlock()
		_ = rc.Close()
		return
	}
	c.bodies = append(c.bodies, rc)
	c.bodiesMu.Unlock()
}

// DialH3 establishes an upgraded Aether-H3 QUIC carrier powered by Aether-Vortex's
// self-probing QUIC/H3 streaming engine (zero legacy 6-worker ordered POST HoL lockups!).
func DialH3(ctx context.Context, ep Endpoint, timeout time.Duration) (Conn, error) {
	return DialVortexH3(ctx, ep, timeout)
}

// DialQUICMulti establishes an upgraded mobile HTTP/3 QUIC carrier via Aether-Vortex H3.
func DialQUICMulti(ctx context.Context, ep Endpoint, timeout time.Duration) (Conn, error) {
	return DialVortexH3(ctx, ep, timeout)
}

func dialH3Internal(ctx context.Context, ep Endpoint, timeout time.Duration, suffix string, mobileTurbo bool) (Conn, error) {
	ep = ResolveEndpointPersona(ep)
	if mobileTurbo {
		ep.Transport = "quic"
	} else {
		ep.Transport = "h3"
	}
	rawURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(u.Path, suffix) {
		u.Path = strings.TrimSuffix(u.Path, "/") + suffix
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}

	strictH3 := false
	switch strings.ToLower(strings.TrimSpace(ep.ALPNMode)) {
	case "h3", "http/3", "http3", "quic":
		strictH3 = true
	}

	fallbackTCP := func(reason string) (Conn, error) {
		if strictH3 {
			return nil, fmt.Errorf("aether/h3: strict ALPN=h3 failed on %s: %s", host, reason)
		}
		log.Printf("[aether/h3] UDP/443 QUIC unavailable on %s (%s) — falling back to HTTP/1.1 XHTTP", host, reason)
		epFB := ep
		epFB.ALPNMode = "http/1.1"
		return DialXHTTP(ctx, epFB, timeout)
	}

	if u.Scheme != "https" {
		return fallbackTCP("non-https scheme")
	}

	// Fast-fail on known TCP-only origins (Railway/Render) when user selected strict ALPN=h3
	// so ClientManager immediately connects to Cloudflare UDP/443 QUIC without waiting 4s for a UDP timeout!
	lowHost := strings.ToLower(host)
	if strictH3 && (strings.HasSuffix(lowHost, ".railway.app") || strings.HasSuffix(lowHost, ".onrender.com")) {
		return nil, fmt.Errorf("aether/h3: %s does not expose UDP/443 QUIC (skipping to QUIC endpoint)", host)
	}

	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	streamID := hex.EncodeToString(idBytes[:])
	q := u.Query()
	q.Set("id", streamID)
	q.Set("v", "3")
	u.RawQuery = q.Encode()
	postBaseURL := u.String()
	if ep.WireMask && ep.PSK != "" {
		q.Set("xm", "1")
		u.RawQuery = q.Encode()
	}
	baseURL := u.String()

	udpConn, err := listenUDPInterface(ep.BindInterface)
	if err != nil {
		return fallbackTCP(err.Error())
	}

	qtr := &quic.Transport{Conn: udpConn}
	hsTimeout := 3 * time.Second
	if timeout > 0 && timeout < hsTimeout {
		hsTimeout = timeout
	}

	sni := effectiveSNI(ep, host)
	keepAlive := 10 * time.Second
	if mobileTurbo {
		keepAlive = 8 * time.Second
	}

	var echList []byte
	var echPubName string
	if ep.ECHEnabled && !isECHNegCached(sni) {
		if cfgList, pubName, eerr := GetECHConfigList(ctx, ep.ECHDomain, ep.BindInterface); eerr == nil && len(cfgList) >= 16 {
			echList = cfgList
			echPubName = pubName
		} else if eerr != nil {
			log.Printf("[aether/h3] ECH config lookup failed (%v) — continuing QUIC without ECH", eerr)
		}
	}

	var dialedQC atomic.Pointer[quic.Conn]
	buildH3Transport := func(useECH []byte) *http3.Transport {
		tlsCfg := &tls.Config{
			ServerName:                     sni,
			MinVersion:                     tls.VersionTLS13,
			NextProtos:                     []string{http3.NextProtoH3},
			ClientSessionCache:             quicSessionCache,
			EncryptedClientHelloConfigList: useECH,
		}
		quicCfg := &quic.Config{
			HandshakeIdleTimeout:           hsTimeout,
			MaxIdleTimeout:                 45 * time.Second,
			KeepAlivePeriod:                keepAlive,
			EnableDatagrams:                true,
			MaxIncomingStreams:             256,
			InitialStreamReceiveWindow:     4 * 1024 * 1024,
			MaxStreamReceiveWindow:         12 * 1024 * 1024,
			InitialConnectionReceiveWindow: 8 * 1024 * 1024,
			MaxConnectionReceiveWindow:     24 * 1024 * 1024,
		}
		return &http3.Transport{
			DisableCompression: true,
			TLSClientConfig:    tlsCfg,
			QUICConfig:         quicCfg,
			Dial: func(dctx context.Context, addr string, tcfg *tls.Config, qcfg *quic.Config) (*quic.Conn, error) {
				candidates := ResolveEndpointDialCandidates(dctx, ep, host, port, 2)
				if len(candidates) == 0 {
					candidates = []string{addr}
				}
				dialOne := func(attemptCtx context.Context, dialTarget string) (*quic.Conn, error) {
					udpAddr, rerr := net.ResolveUDPAddr("udp", dialTarget)
					if rerr != nil {
						udpAddr, rerr = net.ResolveUDPAddr("udp4", dialTarget)
						if rerr != nil {
							return nil, rerr
						}
					}
					tC := tcfg.Clone()
					qconn, qerr := qtr.DialEarly(attemptCtx, udpAddr, tC, qcfg)
					if qerr != nil && len(tC.EncryptedClientHelloConfigList) > 0 {
						var echRej *tls.ECHRejectionError
						if errors.As(qerr, &echRej) && len(echRej.RetryConfigList) >= 16 {
							UpdateECHCache(ep.ECHDomain, echRej.RetryConfigList)
							retryCfg := tC.Clone()
							retryCfg.EncryptedClientHelloConfigList = echRej.RetryConfigList
							qconn, qerr = qtr.DialEarly(attemptCtx, udpAddr, retryCfg, qcfg)
						}
						var ne net.Error
						isTimeout := (errors.As(qerr, &ne) && ne.Timeout()) ||
							errors.Is(qerr, context.DeadlineExceeded) || errors.Is(qerr, context.Canceled)
						if qerr != nil && !isTimeout && attemptCtx.Err() == nil {
							markECHNegCached(sni)
							plainCfg := tC.Clone()
							plainCfg.EncryptedClientHelloConfigList = nil
							qconn, qerr = qtr.DialEarly(attemptCtx, udpAddr, plainCfg, qcfg)
						}
					}
					if qerr == nil && qconn != nil {
						ReportCleanIPSuccess(dialTarget)
						return qconn, nil
					}
					if attemptCtx.Err() == nil || errors.Is(qerr, context.DeadlineExceeded) {
						ReportCleanIPFailure(dialTarget)
					}
					return nil, qerr
				}

				var qconn *quic.Conn
				var qerr error
				if len(candidates) == 1 {
					qconn, qerr = dialOne(dctx, candidates[0])
				} else {
					raceCtx, raceCancel := context.WithCancel(dctx)
					defer raceCancel()
					type res struct {
						addr string
						qc   *quic.Conn
						err  error
					}
					ch := make(chan res, len(candidates))
					launch := func(a string) {
						go func() {
							c, e := dialOne(raceCtx, a)
							ch <- res{addr: a, qc: c, err: e}
						}()
					}
					launch(candidates[0])
					launched := 1
					finished := 0
					stagger := time.NewTimer(250 * time.Millisecond)
					defer stagger.Stop()
					for finished < len(candidates) {
						if launched < len(candidates) {
							select {
							case r := <-ch:
								finished++
								if r.err == nil && r.qc != nil {
									qconn, qerr = r.qc, nil
									raceCancel()
									goto h3RaceDone
								}
								qerr = r.err
								stagger.Stop()
								launch(candidates[launched])
								launched++
							case <-stagger.C:
								launch(candidates[launched])
								launched++
							case <-dctx.Done():
								qerr = dctx.Err()
								goto h3RaceDone
							}
						} else {
							select {
							case r := <-ch:
								finished++
								if r.err == nil && r.qc != nil {
									qconn, qerr = r.qc, nil
									for _, cand := range candidates {
										if cand != r.addr {
											ReportCleanIPFailure(cand)
										}
									}
									raceCancel()
									goto h3RaceDone
								}
								qerr = r.err
							case <-dctx.Done():
								qerr = dctx.Err()
								goto h3RaceDone
							}
						}
					}
				h3RaceDone:
					if pending := launched - finished; pending > 0 {
						go func(n int) {
							for i := 0; i < n; i++ {
								if r := <-ch; r.qc != nil {
									_ = r.qc.CloseWithError(0, "race-lost")
								}
							}
						}(pending)
					}
				}
				if qerr == nil && qconn != nil {
					dialedQC.Store(qconn)
					RecordECHResult(sni, qconn.ConnectionState().TLS.ECHAccepted, echPubName, ep.ECHDomain)
				}
				return qconn, qerr
			},
		}
	}

	h3tr := buildH3Transport(echList)
	cleanupTransport := func() {
		_ = h3tr.Close()
		_ = qtr.Close()
		_ = udpConn.Close()
	}

	reqCtx, reqCancel := context.WithCancel(context.Background())
	getReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL, nil)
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
			return fallbackTCP(out.err.Error())
		}
		resp = out.resp
	case <-time.After(hsTimeout + 1500*time.Millisecond):
		reqCancel()
		go func() {
			if out := <-ch; out.resp != nil && out.resp.Body != nil {
				_ = out.resp.Body.Close()
			}
			cleanupTransport()
		}()
		return fallbackTCP("UDP/443 handshake timeout")
	case <-ctx.Done():
		reqCancel()
		go func() {
			if out := <-ch; out.resp != nil && out.resp.Body != nil {
				_ = out.resp.Body.Close()
			}
			cleanupTransport()
		}()
		return nil, ctx.Err()
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || strings.HasPrefix(ct, "text/html") {
		_ = resp.Body.Close()
		reqCancel()
		cleanupTransport()
		if strings.HasPrefix(ct, "text/html") {
			return fallbackTCP("decoy HTML response on H3 path")
		}
		return fallbackTCP(fmt.Sprintf("HTTP %d", resp.StatusCode))
	}
	rawDatagrams := strings.TrimSpace(resp.Header.Get("X-Aether-Datagrams")) == "1"

	serverLanes := 1
	turboSeq := false
	if hdr := strings.TrimSpace(resp.Header.Get("X-Turbo-Streams")); hdr != "" {
		turboSeq = true
		if n, perr := strconv.Atoi(hdr); perr == nil && n > 1 {
			if n > turboDownlinkLanes {
				n = turboDownlinkLanes
			}
			serverLanes = n
		}
	}

	var downMask *acrypto.WireMask
	wireMaskActive := false
	if ep.WireMask && ep.PSK != "" && resp.Header.Get("X-Wire-Mask") == "1" {
		if dm, merr := acrypto.NewWireMask([]byte(ep.PSK), streamID, "s2c"); merr == nil {
			downMask = dm
			wireMaskActive = true
		}
	}

	c := &H3Carrier{
		id:             nextCarrierID.Add(1),
		endpoint:       ep,
		streamID:       streamID,
		pathSuffix:     suffix,
		baseURL:        baseURL,
		postBaseURL:    postBaseURL,
		tr:             h3tr,
		qtr:            qtr,
		udpConn:        udpConn,
		turboSeq:       turboSeq,
		wireMaskActive: wireMaskActive,
		wireMaskPSK:    []byte(ep.PSK),
		downMask:       downMask,
		highCh:         make(chan queuedPacket, 256),
		bulkCh:         make(chan queuedPacket, 16),
		jobsCh:         make(chan turboSendJob, 8),
		expressJobsCh:  make(chan turboSendJob, 64),
		closeCh:        make(chan struct{}),
		runCtx:         reqCtx,
		runCancel:      reqCancel,
		nextDownSeq:    1,
		pendingDown:    make(map[uint64][]byte, 32),
	}
	c.downCond = sync.NewCond(&c.downMu)
	c.rawDatagramsOK.Store(rawDatagrams)
	c.trackBody(resp.Body)
	if qc := dialedQC.Load(); qc != nil {
		c.quicConn.Store(qc)
		dgramNegotiated := rawDatagrams && qc.ConnectionState().SupportsDatagrams.Remote
		c.dgramMetrics.SetNegotiated(dgramNegotiated)
		if dgramNegotiated {
			go c.readDatagramLoop(qc)
		}
	}

	go func() {
		<-c.closeCh
		reqCancel()
		cleanupTransport()
	}()

	go c.readLaneLoop(resp.Body, true)
	for lane := 1; lane < serverLanes; lane++ {
		go c.maintainExtraLane(reqCtx, lane)
	}
	for w := 0; w < turboUplinkWorkers; w++ {
		go c.uplinkWorker(c.jobsCh)
	}
	for w := 0; w < 2; w++ {
		go c.uplinkWorker(c.expressJobsCh)
	}
	go c.expressBatcherLoop()
	go c.bulkBatcherLoop()
	return c, nil
}

func (c *H3Carrier) maintainExtraLane(reqCtx context.Context, lane int) {
	for attempt := 0; attempt < 8 && !c.closed.Load(); attempt++ {
		if attempt > 0 {
			select {
			case <-c.closeCh:
				return
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			}
		}
		laneURL := RefreshTOTPURL(c.baseURL, c.endpoint, c.pathSuffix) + "&lane=" + strconv.Itoa(lane) + "&r=" + strconv.Itoa(attempt)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, laneURL, nil)
		if err != nil {
			return
		}
		applyHostHeader(req, c.endpoint)
		applyStealthHeaders(req.Header, c.endpoint)
		req.Header.Set("Accept", "application/octet-stream")
		resp, err := c.tr.RoundTrip(req)
		if err != nil {
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusGone {
				return
			}
			continue
		}
		c.trackBody(resp.Body)
		c.readLaneLoop(resp.Body, false)
	}
}

func (c *H3Carrier) readLaneLoop(body io.ReadCloser, isPrimary bool) {
	defer func() { _ = body.Close() }()
	var src io.Reader = body
	if isPrimary && c.downMask != nil {
		src = &maskedReader{r: body, mask: c.downMask}
	}
	br := bufio.NewReaderSize(src, 256*1024)
	for {
		seq, pkt, err := readTurboFrame(br, FrameLen4, c.turboSeq)
		if err != nil {
			if isPrimary {
				c.failDownlink(err)
			}
			return
		}
		c.deliverDownlinkPacket(seq, pkt)
	}
}

func (c *H3Carrier) deliverDownlinkPacket(seq uint64, pkt []byte) {
	c.downMu.Lock()
	defer c.downMu.Unlock()
	if c.closed.Load() || c.downErr != nil {
		return
	}
	if !c.turboSeq || seq == 0 {
		for len(c.downReady)-c.downHead >= turboMaxDownQueue && !c.closed.Load() && c.downErr == nil {
			c.downCond.Wait()
		}
		if c.closed.Load() || c.downErr != nil {
			return
		}
		c.downReady = append(c.downReady, pkt)
		c.downCond.Signal()
		return
	}
	if seq < c.nextDownSeq {
		return
	}
	if seq == c.nextDownSeq {
		for len(c.downReady)-c.downHead >= turboMaxDownQueue && !c.closed.Load() && c.downErr == nil {
			c.downCond.Wait()
		}
		if c.closed.Load() || c.downErr != nil {
			return
		}
		c.downReady = append(c.downReady, pkt)
		c.nextDownSeq++
		for {
			nextPkt, ok := c.pendingDown[c.nextDownSeq]
			if !ok {
				break
			}
			delete(c.pendingDown, c.nextDownSeq)
			c.pendingBytes -= len(nextPkt)
			c.downReady = append(c.downReady, nextPkt)
			c.nextDownSeq++
		}
		c.downCond.Broadcast()
		return
	}
	if len(c.pendingDown) > 4096 || c.pendingBytes+len(pkt) > 8*1024*1024 {
		c.downErr = errors.New("aether/h3: downlink reorder gap overflow")
		c.downCond.Broadcast()
		go func() { _ = c.Close() }()
		return
	}
	if _, dup := c.pendingDown[seq]; !dup {
		c.pendingDown[seq] = pkt
		c.pendingBytes += len(pkt)
	}
}

func (c *H3Carrier) readDatagramLoop(qc *quic.Conn) {
	for {
		dgram, err := qc.ReceiveDatagram(c.runCtx)
		if err != nil {
			return
		}
		if len(dgram) > 0 {
			c.dgramMetrics.RecordReceive()
			c.deliverDownlinkPacket(0, dgram)
		}
	}
}

func recordDequeuedPacket(item queuedPacket, high bool) {
	if item.qt == nil {
		return
	}
	if item.enqMonoNs > 0 {
		age := time.Duration(MonotonicNowNs() - item.enqMonoNs)
		if age < 0 {
			age = 0
		}
		item.qt.RecordEnqueueToWriter(item.enqGen, high, age)
	}
	item.qt.AddOutstandingBytes(-int64(len(item.data)))
}

func (c *H3Carrier) failDownlink(err error) {
	c.downMu.Lock()
	if c.downErr == nil {
		c.downErr = err
	}
	c.downCond.Broadcast()
	c.downMu.Unlock()
	_ = c.Close()
}

// expressBatcherLoop drains highCh with 0ms delay and NEVER blocks behind bulk jobsCh!
func (c *H3Carrier) expressBatcherLoop() {
	for {
		buf := acquireBuf()
		payloadBytes := 0
		pktCount := 0
		select {
		case <-c.closeCh:
			releaseBuf(buf)
			return
		case item := <-c.highCh:
			recordDequeuedPacket(item, true)
			appendTurboFrameRelease(buf, FrameLen4, 0, item.data, false)
			payloadBytes += len(item.data)
			pktCount++
		}
		for buf.Len() < 128*1024 && pktCount < 32 {
			select {
			case item := <-c.highCh:
				recordDequeuedPacket(item, true)
				appendTurboFrameRelease(buf, FrameLen4, 0, item.data, false)
				payloadBytes += len(item.data)
				pktCount++
			default:
				goto sendH3Express
			}
		}
	sendH3Express:
		bodyCopy := make([]byte, buf.Len())
		copy(bodyCopy, buf.Bytes())
		releaseBuf(buf)
		if c.orderedSeq.Load() == 0 && c.orderedSeq.CompareAndSwap(0, 1) {
			if c.wireMaskActive && len(c.wireMaskPSK) > 0 {
				if um, err := acrypto.NewWireMask(c.wireMaskPSK, c.streamID, "c2s-1"); err == nil {
					um.XORKeyStream(bodyCopy, bodyCopy)
				}
			}
			select {
			case c.jobsCh <- turboSendJob{seq: 1, body: bodyCopy, payloadBytes: payloadBytes}:
			case <-c.closeCh:
				return
			}
			continue
		}
		eSeq := c.expressSeq.Add(1)
		if c.wireMaskActive && len(c.wireMaskPSK) > 0 {
			if um, err := acrypto.NewWireMask(c.wireMaskPSK, c.streamID, "c2s-e-"+strconv.FormatUint(eSeq, 10)); err == nil {
				um.XORKeyStream(bodyCopy, bodyCopy)
			}
		}
		select {
		case c.expressJobsCh <- turboSendJob{expressSeq: eSeq, express: true, body: bodyCopy, payloadBytes: payloadBytes}:
		case <-c.closeCh:
			return
		}
	}
}

// bulkBatcherLoop drains bulkCh independently with 1.0ms micro-coalescing into buffered jobsCh.
func (c *H3Carrier) bulkBatcherLoop() {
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
		payloadBytes := 0
		pktCount := 0
		select {
		case <-c.closeCh:
			releaseBuf(buf)
			return
		case item := <-c.bulkCh:
			recordDequeuedPacket(item, false)
			appendTurboFrameRelease(buf, FrameLen4, 0, item.data, false)
			payloadBytes += len(item.data)
			pktCount++
		}

		drainBulk := func() {
			for buf.Len() < 256*1024 && pktCount < 64 {
				select {
				case item := <-c.bulkCh:
					recordDequeuedPacket(item, false)
					appendTurboFrameRelease(buf, FrameLen4, 0, item.data, false)
					payloadBytes += len(item.data)
					pktCount++
				default:
					return
				}
			}
		}
		drainBulk()

		if buf.Len() < 192*1024 && pktCount < 48 {
			coalesceTimer.Reset(1000 * time.Microsecond)
		coalesceLoop:
			for buf.Len() < 192*1024 && pktCount < 48 {
				select {
				case <-c.closeCh:
					releaseBuf(buf)
					return
				case item := <-c.bulkCh:
					recordDequeuedPacket(item, false)
					appendTurboFrameRelease(buf, FrameLen4, 0, item.data, false)
					payloadBytes += len(item.data)
					pktCount++
					drainBulk()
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

		bodyCopy := make([]byte, buf.Len())
		copy(bodyCopy, buf.Bytes())
		releaseBuf(buf)

		seq := c.orderedSeq.Add(1)
		if c.wireMaskActive && len(c.wireMaskPSK) > 0 {
			if um, err := acrypto.NewWireMask(c.wireMaskPSK, c.streamID, "c2s-"+strconv.FormatUint(seq, 10)); err == nil {
				um.XORKeyStream(bodyCopy, bodyCopy)
			}
		}
		select {
		case c.jobsCh <- turboSendJob{seq: seq, body: bodyCopy, payloadBytes: payloadBytes}:
		case <-c.closeCh:
			return
		}
	}
}

func (c *H3Carrier) uplinkWorker(ch <-chan turboSendJob) {
	for {
		select {
		case <-c.closeCh:
			return
		case job := <-ch:
			c.inFlightUL.Add(1)
			t0 := time.Now()
			postBase := RefreshTOTPURL(c.postBaseURL, c.endpoint, c.pathSuffix)
			var postURL string
			if job.express {
				postURL = postBase + "&seq=0&e=1&xm=" + strconv.FormatUint(job.expressSeq, 10)
			} else {
				postURL = postBase + "&seq=" + strconv.FormatUint(job.seq, 10)
			}
			ok := false
			for attempt := 0; attempt < 2 && !c.closed.Load(); attempt++ {
				if attempt > 0 {
					time.Sleep(40 * time.Millisecond)
				}
				pctx, cancel := context.WithTimeout(c.runCtx, 15*time.Second)
				req, err := http.NewRequestWithContext(pctx, http.MethodPost, postURL, bytes.NewReader(job.body))
				if err != nil {
					cancel()
					break
				}
				applyHostHeader(req, c.endpoint)
				applyStealthHeaders(req.Header, c.endpoint)
				req.Header.Set("Content-Type", "application/octet-stream")
				req.ContentLength = int64(len(job.body))

				resp, err := c.tr.RoundTrip(req)
				if err != nil {
					cancel()
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				cancel()
				if (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent) && !IsHTMLDecoyResponse(resp) {
					ok = true
					break
				}
				if IsHTMLDecoyResponse(resp) || resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
					break
				}
			}
			c.inFlightUL.Add(-1)
			if !ok {
				_ = c.Close()
				return
			}
			c.degraded.Store(time.Since(t0) > 280*time.Millisecond)
			c.notifyWritten(job.payloadBytes)
		}
	}
}

func (c *H3Carrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *H3Carrier) WritePacketPriority(data []byte, high bool) error {
	c.admitMu.RLock()
	if c.closed.Load() {
		c.admitMu.RUnlock()
		return net.ErrClosed
	}
	c.inFlightWrites.Add(1)
	c.admitMu.RUnlock()
	defer c.inFlightWrites.Done()

	qt := c.queueTelemetry.Load()
	n := int64(len(data))
	var enqNs int64
	var enqGen uint64
	if qt != nil {
		enqNs = MonotonicNowNs()
		enqGen = qt.Generation()
		qt.AddOutstandingBytes(n)
	}
	item := queuedPacket{
		data:      data,
		enqMonoNs: enqNs,
		enqGen:    enqGen,
		qt:        qt,
	}
	if high {
		select {
		case c.highCh <- item:
			return nil
		case <-c.closeCh:
			if qt != nil {
				qt.AddOutstandingBytes(-n)
			}
			return net.ErrClosed
		}
	}
	select {
	case c.bulkCh <- item:
		return nil
	case <-c.closeCh:
		if qt != nil {
			qt.AddOutstandingBytes(-n)
		}
		return net.ErrClosed
	}
}

func (c *H3Carrier) ReadPacket() ([]byte, error) {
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

func (c *H3Carrier) reconcileAbandoned() {
	drain := func(ch chan queuedPacket) {
		if ch == nil {
			return
		}
		for {
			select {
			case item := <-ch:
				if item.qt != nil {
					item.qt.AddOutstandingBytes(-int64(len(item.data)))
				}
			default:
				return
			}
		}
	}
	drain(c.highCh)
	drain(c.bulkCh)
}

func (c *H3Carrier) Close() error {
	c.closeOnce.Do(func() {
		c.admitMu.Lock()
		c.closed.Store(true)
		if c.closeCh != nil {
			close(c.closeCh)
		}
		c.admitMu.Unlock()
		c.downMu.Lock()
		c.downCond.Broadcast()
		c.downMu.Unlock()
		c.bodiesMu.Lock()
		bodies := c.bodies
		c.bodies = nil
		c.bodiesMu.Unlock()
		for _, rc := range bodies {
			if rc != nil {
				_ = rc.Close()
			}
		}
		c.inFlightWrites.Wait()
		c.reconcileAbandoned()
	})
	return nil
}
