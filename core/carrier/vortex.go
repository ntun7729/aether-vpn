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
	mathrand "math/rand/v2"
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
	"golang.org/x/net/http2"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

const (
	vortexPathSuffix     = "/vortex"
	vortexMaxPacketBytes = 256 * 1024
	vortexFlushCap       = 64 * 1024        // Coalesce high-priority queued packets up to 64 KB per flush
	vortexBulkFlushCap   = 32 * 1024        // Bound bulk coalescing per flush to keep serialization delay shallow
	vortexBulkQueueCap   = 8                // Bound carrier-local bulk queue (matches WS) to prevent bufferbloat
	vortexRolloverBytes  = 48 * 1024 * 1024 // Proactive Make-Before-Break rollover well below CF 100 MB cap
	vortexRolloverAge    = 65 * time.Second // Proactive Make-Before-Break rollover well below CF 100 s cap
	vortexStreamUpProbe  = 800 * time.Millisecond
	vortexRolloverMagic  = uint32(0xFFFFFFFF) // Clean EOF handoff sentinel inside stream-up body
	vortexKeepaliveMagic = uint32(0x00000000)
	vortexPreambleOne    = "VX1\x01" // Mode 1: Full-duplex H2 stream-one
	vortexPreambleSplit  = "VX1\x02" // Mode 2/3: Split GET DL + self-probing stream-up / 0-HoL H3/H2 burst
)

// VortexCarrier implements Aether-Vortex: a self-probing, 3-mode Non-WebSocket HTTP/2 & HTTP/3 transport
// replacing legacy XHTTP and upgrading H3:
//   - Mode 1 (stream-one): Single full-duplex HTTP/2 POST stream on direct Railway/h2c origins
//     (1 TCP socket, 0 per-packet POSTs, 0 Upgrade: websocket signature!).
//   - Mode 2 (stream-up): Persistent streaming GET downlink + continuous streaming POST uplink over H3/H2
//     with proactive Make-Before-Break rollover every 48 MB / 65s for zero-buffering CDN POPs.
//   - Mode 3 (0-HoL Burst): Automatically engaged in 0 failed retries if a strict CDN POP/WAF buffers POST
//     bodies until EOF — uses 1 single multiplexed H3/H2 connection with ZERO orderedInbound HoL lockup
//     (V5 Session SACK + Stream.reorderBuf handle ordering natively!) and 10x coalesced POST reduction.
type VortexCarrier struct {
	id             uint64
	vortexID       string
	endpoint       Endpoint
	mode           atomic.Value // string: "stream-one" | "stream-one-h3" | "stream-up" | "burst-0hol"
	baseURL        string
	wireMask       bool
	psk            []byte
	useH3          bool
	isDirectOrigin bool
	dialRTT        time.Duration
	txStreamBytes  atomic.Int64
	burstFailCount atomic.Int32
	h2Tr           *http2.Transport
	h2Lease        *SharedH2Lease
	h1Tr           *http.Transport
	h3Tr           *http3.Transport
	h3Lease        *SharedH3Lease
	qtr            *quic.Transport
	udpConn        *net.UDPConn
	quicConn       atomic.Pointer[quic.Conn]
	rawDgOK        atomic.Bool
	httpClient     *http.Client
	// Optional Split 2-Domain upload leg (UploadURL != DownloadURL)
	ulEndpoint     Endpoint
	ulBaseURL      string
	ulHTTPClient   *http.Client
	ulH2Lease      *SharedH2Lease
	ulH3Lease      *SharedH3Lease

	dlBody   io.ReadCloser
	dlMask   *acrypto.WireMask
	ulMask   *acrypto.WireMask
	dlReader *bufio.Reader

	// Stream-one pipe (Mode 1) — 256 KiB ring-buffer AsyncPipe avoids unbuffered io.Pipe upload stalls
	onePipeW *AsyncPipe

	// Split-mode auto-probe state (Mode 2 -> Mode 3 seamless self-selection)
	gotDLActivity chan struct{}
	dlActOnce     sync.Once
	streamUpOK    atomic.Bool
	ulSeq         atomic.Uint64

	highCh         chan queuedPacket
	bulkCh         chan queuedPacket
	onWritten      atomic.Value // func(int)
	queueTelemetry atomic.Pointer[QueueTelemetry]
	admitMu        sync.RWMutex
	inFlightWrites sync.WaitGroup
	degraded       atomic.Bool
	closed         atomic.Bool
	closeOnce      sync.Once
	closeCh        chan struct{}
	runCtx         context.Context
	runCancel      context.CancelFunc
	dgramMetrics   H3DatagramMetrics
}

// SetQueueTelemetry attaches an optional passive QueueTelemetry observer (zero behavior change).
func (c *VortexCarrier) SetQueueTelemetry(qt *QueueTelemetry) {
	if qt != nil {
		qt.MarkStageAvailable(StageEnqueueToWriterHigh | StageEnqueueToWriterBulk)
	}
	c.queueTelemetry.Store(qt)
}

func (c *VortexCarrier) CarrierID() uint64     { return c.id }
func (c *VortexCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *VortexCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *VortexCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *VortexCarrier) QueueLen() int         { return len(c.bulkCh) }
func (c *VortexCarrier) ActiveMode() string {
	if s, ok := c.mode.Load().(string); ok {
		return s
	}
	return ""
}

// NeedsRotation triggers seamless staggered Make-Before-Break replacement at 48–66 MB uploaded on
// Cloudflare edges (well below Cloudflare Free's 100 MB single-POST body limit, staggered per carrier
// ID so 4 parallel carriers never rotate at the exact same millisecond while keeping downloads unlimited!).
func (c *VortexCarrier) NeedsRotation() bool {
	if c.isDirectOrigin || c.closed.Load() {
		return false
	}
	m := c.ActiveMode()
	if m != "stream-one-h3" && m != "stream-one" {
		return false
	}
	limit := int64(48*1024*1024) + int64(c.id%4)*6*1024*1024
	return c.txStreamBytes.Load() >= limit
}

func (c *VortexCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *VortexCarrier) notifyWritten(n int) {
	if n > 0 {
		if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
			fn(n)
		}
	}
}

// SupportsDatagrams reports whether BOTH peer QUIC and the Aether server explicitly opted into raw RFC 9221 datagrams.
// Disabled on shared-QUIC pool leases because one *quic.Conn is multiplexed across multiple carriers with no per-carrier datagram demuxer.
func (c *VortexCarrier) SupportsDatagrams() bool {
	if c.h3Lease != nil || !c.rawDgOK.Load() || c.closed.Load() {
		return false
	}
	qc := c.quicConn.Load()
	return qc != nil && qc.ConnectionState().SupportsDatagrams.Remote
}

// WriteDatagram transmits a small UDP/control frame over RFC 9221 QUIC datagrams when negotiated.
func (c *VortexCarrier) WriteDatagram(data []byte) error {
	qc := c.quicConn.Load()
	if qc == nil || c.closed.Load() {
		ReleaseFrameBuf(data)
		c.dgramMetrics.RecordSend(net.ErrClosed)
		return net.ErrClosed
	}
	n := len(data)
	err := qc.SendDatagram(data)
	ReleaseFrameBuf(data)
	c.dgramMetrics.RecordSend(err)
	if err == nil {
		c.notifyWritten(n)
	}
	return err
}

func (c *VortexCarrier) RecordDatagramFallbackUnavailable() {
	c.dgramMetrics.RecordFallbackUnavailable()
}

func (c *VortexCarrier) RecordDatagramFallbackSendError() {
	c.dgramMetrics.RecordFallbackSendError()
}

func (c *VortexCarrier) DatagramTelemetry() H3DatagramSnapshot {
	snap := c.dgramMetrics.Snapshot()
	if c.SupportsDatagrams() {
		snap.NegotiatedSupport = true
	}
	return snap
}

func (c *VortexCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *VortexCarrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *VortexCarrier) reconcileAbandoned() {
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
				ReleaseFrameBuf(item.data)
			default:
				return
			}
		}
	}
	drain(c.highCh)
	drain(c.bulkCh)
}

func (c *VortexCarrier) ReadPacket() ([]byte, error) {
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	for {
		pkt, err := readVortexFrame(c.dlReader, c.dlMask)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		// Signal split-mode stream-up probe on ANY valid frame (including keepalive 0x00000000!)
		c.dlActOnce.Do(func() { close(c.gotDLActivity) })
		if len(pkt) == 0 {
			continue // keepalive / mode-ack
		}
		return pkt, nil
	}
}

func (c *VortexCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.admitMu.Lock()
		c.closed.Store(true)
		close(c.closeCh)
		c.admitMu.Unlock()
		if c.runCancel != nil {
			c.runCancel()
		}
		if c.onePipeW != nil {
			c.onePipeW.CloseBoth()
		}
		if c.dlBody != nil {
			_ = c.dlBody.Close()
		}
		if c.h2Tr != nil {
			c.h2Tr.CloseIdleConnections()
		}
		if c.h2Lease != nil {
			c.h2Lease.Release()
		}
		if c.h1Tr != nil {
			c.h1Tr.CloseIdleConnections()
		}
		if c.h3Tr != nil {
			_ = c.h3Tr.Close()
		}
		if c.h3Lease != nil {
			c.h3Lease.Release()
		}
		if c.ulH2Lease != nil {
			c.ulH2Lease.Release()
		}
		if c.ulH3Lease != nil {
			c.ulH3Lease.Release()
		}
		if c.qtr != nil {
			_ = c.qtr.Close()
		}
		if c.udpConn != nil {
			_ = c.udpConn.Close()
		}
		c.inFlightWrites.Wait()
		c.reconcileAbandoned()
	})
	return nil
}

func isLikelyDirectOrigin(host string, scheme string) bool {
	low := strings.ToLower(strings.TrimSpace(host))
	return scheme == "http" ||
		strings.HasSuffix(low, ".railway.app") ||
		strings.HasSuffix(low, ".onrender.com") ||
		low == "localhost" ||
		low == "127.0.0.1" ||
		low == "::1" ||
		strings.HasPrefix(low, "127.") ||
		strings.HasPrefix(low, "10.") ||
		strings.HasPrefix(low, "192.168.")
}

func buildVortexURL(ep Endpoint) (*url.URL, string, string, error) {
	rawURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", "", err
	}
	if !strings.HasSuffix(u.Path, vortexPathSuffix) {
		u.Path = strings.TrimSuffix(u.Path, "/") + vortexPathSuffix
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return u, host, port, nil
}

func quicInitialPacketSize(ep Endpoint) uint16 {
	// Honor fragment_mode / record_split on QUIC UDP/443 by randomizing QUIC Initial datagram padding (1200..1350B)
	fm := strings.ToLower(strings.TrimSpace(ep.FragmentMode))
	if fm != "" && fm != "off" || ep.RecordSplit {
		return uint16(1208 + mathrand.IntN(140))
	}
	return 0
}

// DialVortex opens an Aether-Vortex carrier honoring ALPNMode (auto | h3 | h2 | http/1.1),
// ECH, uTLS fingerprints, TLS fragmentation / QUIC Initial randomization, TOTP paths, Clean IP/Domain, and WireMask.
func DialVortex(ctx context.Context, ep Endpoint, timeout time.Duration) (Conn, error) {
	ep = ResolveEndpointPersona(ep)
	if ep.Transport == "" || ep.Transport == "xhttp" || ep.Transport == "h2" {
		ep.Transport = "vortex"
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	u, host, port, err := buildVortexURL(ep)
	if err != nil {
		return nil, err
	}

	alpn := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
	outer := strings.ToLower(strings.TrimSpace(ep.OuterPolicy))
	direct := isLikelyDirectOrigin(host, u.Scheme)
	h3Capable := u.Scheme == "https" && !strings.HasSuffix(strings.ToLower(host), ".railway.app") && !strings.HasSuffix(strings.ToLower(host), ".onrender.com")

	switch outer {
	case "require_h3", "require-h3", "strict_h3", "h3_only":
		if !h3Capable {
			return nil, fmt.Errorf("aether/vortex: require_h3 unsupported on TCP-only host %s", host)
		}
		return dialVortexH3Auto(ctx, ep, u, host, port, timeout)
	case "require_h2", "require-h2", "strict_h2", "h2_only":
		return dialVortexH2Auto(ctx, ep, u, host, port, direct, timeout)
	case "prefer_h3", "prefer-h3":
		if h3Capable {
			if c, herr := dialVortexH3Auto(ctx, ep, u, host, port, timeout); herr == nil {
				return c, nil
			}
		}
		return dialVortexH2Auto(ctx, ep, u, host, port, direct, timeout)
	}

	switch alpn {
	case "h3", "http/3", "http3", "quic":
		if !h3Capable {
			return nil, fmt.Errorf("aether/vortex: strict ALPN=h3 unsupported on TCP-only host %s", host)
		}
		return dialVortexH3Auto(ctx, ep, u, host, port, timeout)
	case "http/1.1", "http1", "h1":
		return dialVortexSplitH1(ctx, ep, u, host, port, timeout)
	case "h2":
		return dialVortexH2Auto(ctx, ep, u, host, port, direct, timeout)
	default: // "auto" / "adaptive"
		if direct {
			// Direct Railway / h2c origin: true full-duplex HTTP/2 stream-one (1 socket, 0 per-packet POSTs!)
			if c, derr := dialVortexStreamOneH2(ctx, ep, u, host, port, timeout); derr == nil {
				return c, nil
			}
			if c, derr := dialVortexSplitH2(ctx, ep, u, host, port, timeout); derr == nil {
				return c, nil
			}
			// Graceful fallback for HTTP/1.1-only origins or proxies
			return dialVortexSplitH1(ctx, ep, u, host, port, timeout)
		}
		// CDN / Cloudflare Tunnel / Worker edge: Happy-Eyeballs race H3 (full-duplex H3-gRPC -> split H3) vs H2!
		return dialVortexRaceH3H2(ctx, ep, u, host, port, timeout)
	}
}

// DialVortexH3 dials Aether-Vortex over QUIC/HTTP3 (powers the upgraded "h3" transport!).
func DialVortexH3(ctx context.Context, ep Endpoint, timeout time.Duration) (Conn, error) {
	ep = ResolveEndpointPersona(ep)
	alpn := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
	outer := strings.ToLower(strings.TrimSpace(ep.OuterPolicy))
	// Respect explicit non-H3 outer policy or ALPN override instead of hard-failing or silently ignoring!
	if outer == "require_h2" || outer == "require-h2" || outer == "strict_h2" || outer == "h2_only" ||
		(outer == "" && (alpn == "h2" || alpn == "http/1.1" || alpn == "http1" || alpn == "h1")) {
		epCopy := ep
		epCopy.Transport = "vortex"
		return DialVortex(ctx, epCopy, timeout)
	}
	ep.Transport = "h3"
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	u, host, port, err := buildVortexURL(ep)
	if err != nil {
		return nil, err
	}
	strictH3 := outer == "require_h3" || outer == "require-h3" || outer == "strict_h3" || outer == "h3_only" ||
		(outer == "" && (alpn == "h3" || alpn == "http/3" || alpn == "http3" || alpn == "quic"))
	lowHost := strings.ToLower(host)
	if u.Scheme != "https" || strings.HasSuffix(lowHost, ".railway.app") || strings.HasSuffix(lowHost, ".onrender.com") {
		if strictH3 {
			return nil, fmt.Errorf("aether/h3: %s does not expose UDP/443 QUIC", host)
		}
		// Clean fallback to Vortex auto (H2 stream-one -> H2 split -> H1 split) on TCP-only Railway/local origins!
		epFB := ep
		epFB.OuterPolicy = ""
		epFB.ALPNMode = "auto"
		return DialVortex(ctx, epFB, timeout)
	}
	c, derr := dialVortexH3Auto(ctx, ep, u, host, port, timeout)
	if derr != nil && !strictH3 && ctx.Err() == nil {
		// Graceful fallback to Vortex H2 if Wi-Fi/ISP blocks UDP/443
		epFB := ep
		epFB.OuterPolicy = "require_h2"
		epFB.ALPNMode = "h2"
		return DialVortex(ctx, epFB, timeout)
	}
	return c, derr
}

// dialVortexH3Auto tries Mode 1 Full-Duplex Shared-QUIC H3-gRPC stream-one first (wins in ~200ms on CF Tunnel!),
// caching per-host capability and seamlessly falling back to Shared-QUIC split H3 on CF Workers.
func dialVortexH3Auto(ctx context.Context, ep Endpoint, u *url.URL, host, port string, timeout time.Duration) (Conn, error) {
	// Split 2-Domain mode routes GET downlink over DownloadURL and POST uplink over UploadURL.
	if ep.IsSplitDomain() {
		return dialVortexSplitH3(ctx, ep, u, host, port, timeout)
	}
	state := StreamOneState(host, "h3")
	if state != -1 {
		probeTO := timeout
		if state == 0 && probeTO > 2400*time.Millisecond {
			probeTO = 2400 * time.Millisecond
		}
		c, quicOK, err := dialVortexStreamOneH3(ctx, ep, u, host, port, timeout, probeTO)
		if err == nil {
			RecordStreamOne(host, "h3", true)
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// If UDP/443 QUIC handshake itself failed (blocked UDP), return immediately instead of stalling another 3.5s!
		if !quicOK {
			return nil, err
		}
		// Only negative-cache stream-one if QUIC itself connected cleanly and the HTTP stream-one probe failed!
		if state == 0 {
			RecordStreamOne(host, "h3", false)
		}
	}
	return dialVortexSplitH3(ctx, ep, u, host, port, timeout)
}

// dialVortexH2Auto tries Mode 1 Full-Duplex H2-gRPC stream-one first (wins on Railway Direct & CF Tunnel!),
// caching per-host capability and seamlessly falling back to split H2 on CF Workers.
func dialVortexH2Auto(ctx context.Context, ep Endpoint, u *url.URL, host, port string, direct bool, timeout time.Duration) (Conn, error) {
	if ep.IsSplitDomain() {
		return dialVortexSplitH2(ctx, ep, u, host, port, timeout)
	}
	state := StreamOneState(host, "h2")
	if direct || state != -1 {
		probeTO := timeout
		if !direct && state == 0 && probeTO > 3500*time.Millisecond {
			probeTO = 3500 * time.Millisecond
		}
		if c, err := dialVortexStreamOneH2(ctx, ep, u, host, port, probeTO); err == nil {
			if !direct {
				RecordStreamOne(host, "h2", true)
			}
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !direct && state == 0 {
			RecordStreamOne(host, "h2", false)
		}
	}
	return dialVortexSplitH2(ctx, ep, u, host, port, timeout)
}

func dialVortexRaceH3H2(ctx context.Context, ep Endpoint, u *url.URL, host, port string, timeout time.Duration) (Conn, error) {
	rctx, rcancel := context.WithTimeout(ctx, timeout)
	defer rcancel()

	type res struct {
		c   Conn
		err error
	}
	ch := make(chan res, 2)
	go func() {
		c, err := dialVortexH3Auto(rctx, ep, u, host, port, timeout)
		ch <- res{c, err}
	}()
	go func() {
		t := time.NewTimer(900 * time.Millisecond)
		select {
		case <-t.C:
		case <-rctx.Done():
			t.Stop()
			ch <- res{nil, rctx.Err()}
			return
		}
		c, err := dialVortexH2Auto(rctx, ep, u, host, port, false, timeout)
		ch <- res{c, err}
	}()

	var lastErr error
	for i := 0; i < 2; i++ {
		r := <-ch
		if r.err == nil && r.c != nil {
			rcancel()
			if i == 0 {
				go func() {
					late := <-ch
					if late.c != nil {
						_ = late.c.Close()
					}
				}()
			}
			return r.c, nil
		}
		lastErr = r.err
	}
	return nil, lastErr
}

func makeVortexH2Transport(ep Endpoint, host, port string, isCleartext bool, timeout time.Duration) *http2.Transport {
	if isCleartext {
		return &http2.Transport{
			AllowHTTP:          true,
			DisableCompression: true,
			ReadIdleTimeout:    25 * time.Second,
			PingTimeout:        10 * time.Second,
			DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return DialStealthTCP(dctx, ep, network, addr, port, timeout)
			},
		}
	}
	return &http2.Transport{
		DisableCompression: true,
		ReadIdleTimeout:    25 * time.Second,
		PingTimeout:        10 * time.Second,
		DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			epH2 := ep
			epH2.ALPNMode = "h2"
			return DialStealthTLS(dctx, epH2, network, addr, host, port, []string{"h2"}, timeout)
		},
	}
}

func newVortexID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

var (
	vortexH2LaneRR atomic.Uint64
	vortexH3LaneRR atomic.Uint64
)

// Mode 1: Single full-duplex HTTP/2 POST stream (Direct Railway / CF Tunnel) — spreads parallel Vortex
// carriers across independent Shared-H2 TCP lanes (0..3) so bulk carriers never HoL-block interactive carriers!
func dialVortexStreamOneH2(ctx context.Context, ep Endpoint, u *url.URL, host, port string, timeout time.Duration) (Conn, error) {
	vid := newVortexID()
	lane := int((vortexH2LaneRR.Add(1) - 1) % 4)
	h2Lease := AcquireSharedH2Lane(ep, host, port, u.Scheme == "http", timeout, maxStreamsPerSharedH2, lane)

	q := u.Query()
	q.Set("id", vid)
	q.Set("m", "one")
	useMask := ep.WireMask && strings.TrimSpace(ep.PSK) != ""
	if useMask {
		q.Set("xm", "1")
	}
	uCopy := *u
	uCopy.RawQuery = q.Encode()
	reqURL := RefreshTOTPURL(uCopy.String(), ep, vortexPathSuffix)

	runCtx, runCancel := context.WithCancel(context.Background())
	pw := NewAsyncPipe(256 * 1024)
	req, err := http.NewRequestWithContext(runCtx, http.MethodPost, reqURL, pw)
	if err != nil {
		runCancel()
		pw.CloseBoth()
		h2Lease.Release()
		return nil, err
	}
	applyHostHeader(req, ep)
	applyStealthHeaders(req.Header, ep)
	// application/grpc + TE: trailers unlocks TRUE unbuffered full-duplex H2 streaming on Cloudflare Tunnel AND Railway!
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store")

	type rtRes struct {
		resp *http.Response
		err  error
	}
	ch := make(chan rtRes, 1)
	go func() {
		r, e := h2Lease.RoundTrip(req)
		ch <- rtRes{r, e}
	}()

	dctx, dcancel := context.WithTimeout(ctx, timeout)
	defer dcancel()
	var resp *http.Response
	select {
	case r := <-ch:
		if r.err != nil {
			runCancel()
			_ = pw.Close()
			if ctx.Err() == nil && !errors.Is(r.err, context.Canceled) && !errors.Is(r.err, context.DeadlineExceeded) {
				h2Lease.MarkBroken()
			}
			h2Lease.Release()
			return nil, r.err
		}
		resp = r.resp
	case <-dctx.Done():
		runCancel()
		_ = pw.Close()
		go func() {
			if late := <-ch; late.resp != nil && late.resp.Body != nil {
				_ = late.resp.Body.Close()
			}
			h2Lease.Release()
		}()
		return nil, dctx.Err()
	}

	if resp.StatusCode != http.StatusOK || IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		runCancel()
		_ = pw.Close()
		h2Lease.Release()
		return nil, fmt.Errorf("aether/vortex stream-one rejected HTTP %d", resp.StatusCode)
	}

	br := bufio.NewReaderSize(resp.Body, 128*1024)
	var pre [4]byte
	preDone := make(chan error, 1)
	go func() {
		_, e := io.ReadFull(br, pre[:])
		preDone <- e
	}()
	select {
	case perr := <-preDone:
		if perr != nil || string(pre[:]) != vortexPreambleOne {
			_ = resp.Body.Close()
			runCancel()
			_ = pw.Close()
			h2Lease.Release()
			return nil, errors.New("aether/vortex stream-one invalid preamble")
		}
	case <-dctx.Done():
		_ = resp.Body.Close()
		runCancel()
		_ = pw.Close()
		h2Lease.Release()
		return nil, dctx.Err()
	}

	var ulMask, dlMask *acrypto.WireMask
	if useMask {
		ulMask, _ = acrypto.NewWireMask([]byte(ep.PSK), vid, "vx-one-c2s")
		dlMask, _ = acrypto.NewWireMask([]byte(ep.PSK), vid, "vx-one-s2c")
	}

	vc := &VortexCarrier{
		id:             nextCarrierID.Add(1),
		vortexID:       vid,
		endpoint:       ep,
		isDirectOrigin: isLikelyDirectOrigin(host, u.Scheme),
		baseURL:        reqURL,
		wireMask:       ulMask != nil,
		psk:            []byte(strings.TrimSpace(ep.PSK)),
		h2Lease:        h2Lease,
		dlBody:         resp.Body,
		dlReader:       br,
		dlMask:         dlMask,
		ulMask:         ulMask,
		onePipeW:       pw,
		gotDLActivity:  make(chan struct{}),
		highCh:         make(chan queuedPacket, 256),
		bulkCh:         make(chan queuedPacket, vortexBulkQueueCap),
		closeCh:        make(chan struct{}),
		runCtx:         runCtx,
		runCancel:      runCancel,
	}
	vc.mode.Store("stream-one")
	go vc.streamOneWriterLoop()
	return vc, nil
}

// Mode 1 (H3): Single full-duplex HTTP/3 QUIC bidirectional gRPC stream over Shared-QUIC Pool!
// Spreads parallel Vortex/H3 carriers across 2 independent QUIC lanes so DL and UL never fight over 1 CWND.
// Uses full dialTimeout for QUIC+ECH handshake and streamProbeTimeout ONLY for the stream-one RoundTrip/preamble.
func dialVortexStreamOneH3(ctx context.Context, ep Endpoint, u *url.URL, host, port string, dialTimeout, streamProbeTimeout time.Duration) (Conn, bool, error) {
	lane := int(vortexH3LaneRR.Add(1) % 2)
	lease, err := AcquireSharedH3Lane(ctx, ep, host, port, dialTimeout, maxStreamsPerSharedQUIC, lane)
	if err != nil {
		return nil, false, err
	}
	vid := newVortexID()
	q := u.Query()
	q.Set("id", vid)
	q.Set("m", "one")
	useMask := ep.WireMask && strings.TrimSpace(ep.PSK) != ""
	if useMask {
		q.Set("xm", "1")
	}
	uCopy := *u
	uCopy.RawQuery = q.Encode()
	reqURL := RefreshTOTPURL(uCopy.String(), ep, vortexPathSuffix)

	runCtx, runCancel := context.WithCancel(context.Background())
	pw := NewAsyncPipe(256 * 1024)
	req, err := http.NewRequestWithContext(runCtx, http.MethodPost, reqURL, pw)
	if err != nil {
		runCancel()
		pw.CloseBoth()
		lease.Release()
		return nil, true, err
	}
	applyHostHeader(req, ep)
	applyStealthHeaders(req.Header, ep)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store")

	type rtRes struct {
		resp *http.Response
		err  error
	}
	ch := make(chan rtRes, 1)
	go func() {
		r, e := lease.RoundTrip(req)
		ch <- rtRes{r, e}
	}()

	dctx, dcancel := context.WithTimeout(ctx, streamProbeTimeout)
	defer dcancel()
	var resp *http.Response
	select {
	case r := <-ch:
		if r.err != nil {
			runCancel()
			_ = pw.Close()
			// SharedH3Lease.RoundTrip already marks broken if qc.Context() died; don't poison healthy shared QUIC on single-stream error!
			lease.Release()
			return nil, true, r.err
		}
		resp = r.resp
	case <-dctx.Done():
		runCancel()
		_ = pw.Close()
		go func() {
			if late := <-ch; late.resp != nil && late.resp.Body != nil {
				_ = late.resp.Body.Close()
			}
			lease.Release()
		}()
		return nil, true, dctx.Err()
	}

	if resp.StatusCode != http.StatusOK || IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		runCancel()
		_ = pw.Close()
		lease.Release()
		return nil, true, fmt.Errorf("aether/vortex h3 stream-one rejected HTTP %d", resp.StatusCode)
	}

	br := bufio.NewReaderSize(resp.Body, 128*1024)
	var pre [4]byte
	preDone := make(chan error, 1)
	go func() {
		_, e := io.ReadFull(br, pre[:])
		preDone <- e
	}()
	select {
	case perr := <-preDone:
		if perr != nil || string(pre[:]) != vortexPreambleOne {
			_ = resp.Body.Close()
			runCancel()
			_ = pw.Close()
			lease.Release()
			return nil, true, errors.New("aether/vortex h3 stream-one invalid preamble")
		}
	case <-dctx.Done():
		_ = resp.Body.Close()
		runCancel()
		_ = pw.Close()
		lease.Release()
		return nil, true, dctx.Err()
	}

	var ulMask, dlMask *acrypto.WireMask
	if useMask {
		ulMask, _ = acrypto.NewWireMask([]byte(ep.PSK), vid, "vx-one-c2s")
		dlMask, _ = acrypto.NewWireMask([]byte(ep.PSK), vid, "vx-one-s2c")
	}

	vc := &VortexCarrier{
		id:             nextCarrierID.Add(1),
		vortexID:       vid,
		endpoint:       ep,
		isDirectOrigin: isLikelyDirectOrigin(host, u.Scheme),
		baseURL:        reqURL,
		wireMask:       ulMask != nil,
		psk:            []byte(strings.TrimSpace(ep.PSK)),
		useH3:          true,
		h3Lease:        lease,
		dlBody:         resp.Body,
		dlReader:       br,
		dlMask:         dlMask,
		ulMask:         ulMask,
		onePipeW:       pw,
		gotDLActivity:  make(chan struct{}),
		highCh:         make(chan queuedPacket, 256),
		bulkCh:         make(chan queuedPacket, vortexBulkQueueCap),
		closeCh:        make(chan struct{}),
		runCtx:         runCtx,
		runCancel:      runCancel,
	}
	vc.mode.Store("stream-one-h3")
	if qc := lease.QUICConn(); qc != nil {
		vc.quicConn.Store(qc)
	}
	go vc.streamOneWriterLoop()
	return vc, true, nil
}

func recordVortexDequeue(item queuedPacket, high bool) {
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

func (c *VortexCarrier) streamOneWriterLoop() {
	buf := bytes.NewBuffer(make([]byte, 0, vortexFlushCap+1024))
	keepalive := time.NewTicker(22 * time.Second)
	defer keepalive.Stop()

	flush := func(payloadBytes int, high bool, qt *QueueTelemetry, qtGen uint64) bool {
		if buf.Len() == 0 {
			return true
		}
		raw := buf.Bytes()
		if c.ulMask != nil {
			c.ulMask.XORKeyStream(raw, raw)
		}
		t0 := time.Now()
		writeStartNs := MonotonicNowNs()
		nW, err := c.onePipeW.Write(raw)
		if qt != nil {
			wd := time.Duration(MonotonicNowNs() - writeStartNs)
			if wd < 0 {
				wd = 0
			}
			qt.RecordSocketWrite(qtGen, high, wd)
		}
		if err != nil {
			_ = c.Close()
			return false
		}
		c.txStreamBytes.Add(int64(nW))
		c.notifyWritten(payloadBytes)
		c.degraded.Store(time.Since(t0) > 600*time.Millisecond)
		buf.Reset()
		return true
	}

	for {
		buf.Reset()
		payloadBytes := 0
		hasHigh := false
		var batchQT *QueueTelemetry
		var batchGen uint64
		take := func(item queuedPacket, high bool) {
			recordVortexDequeue(item, high)
			if item.qt != nil && batchQT == nil {
				batchQT = item.qt
				batchGen = item.enqGen
			}
			if high {
				hasHigh = true
			}
			payloadBytes += appendVortexFrameRelease(buf, item.data)
		}
		select {
		case <-c.closeCh:
			return
		case <-keepalive.C:
			appendVortexKeepalive(buf)
			if !flush(0, true, nil, 0) {
				return
			}
			continue
		case item := <-c.highCh:
			take(item, true)
		default:
			select {
			case <-c.closeCh:
				return
			case <-keepalive.C:
				appendVortexKeepalive(buf)
				if !flush(0, true, nil, 0) {
					return
				}
				continue
			case item := <-c.highCh:
				take(item, true)
			case item := <-c.bulkCh:
				take(item, false)
			}
		}
		// Express batches drain ONLY immediately queued highCh packets and flush immediately
		// (never delaying high-priority probes behind bulk frames!). Bulk batches coalesce up to
		// vortexBulkFlushCap (32 KB) and stop immediately if a high-priority packet arrives.
		if hasHigh {
			for buf.Len() < vortexFlushCap {
				select {
				case item := <-c.highCh:
					take(item, true)
					continue
				default:
				}
				break
			}
		} else {
			for buf.Len() < vortexBulkFlushCap {
				select {
				case item := <-c.highCh:
					take(item, true)
				default:
					select {
					case item := <-c.bulkCh:
						take(item, false)
						continue
					default:
					}
				}
				break
			}
		}
		if !flush(payloadBytes, hasHigh, batchQT, batchGen) {
			return
		}
	}
}

// Mode 2/3 over HTTP/3 QUIC (UDP/443) — shares pooled QUIC connection across all H3 carriers!
func dialVortexSplitH3(ctx context.Context, ep Endpoint, u *url.URL, host, port string, timeout time.Duration) (Conn, error) {
	dlEp := ep
	dlU, dlHost, dlPort := u, host, port
	if ep.IsSplitDomain() {
		dlEp = ep.EndpointForDownload()
		if du, dh, dp, err := buildVortexURL(dlEp); err == nil {
			dlU, dlHost, dlPort = du, dh, dp
		}
	}
	dlLane := int(vortexH3LaneRR.Add(1) % 2)
	lease, err := AcquireSharedH3Lane(ctx, dlEp, dlHost, dlPort, timeout, maxStreamsPerSharedQUIC, dlLane)
	if err != nil {
		return nil, err
	}
	var ulLease *SharedH3Lease
	var ulHC *http.Client
	var ulEp Endpoint
	var ulU *url.URL
	if ep.IsSplitDomain() {
		ulEp = ep.EndpointForUpload()
		if uu, uh, up, uerr := buildVortexURL(ulEp); uerr == nil {
			ulLease, uerr = AcquireSharedH3(ctx, ulEp, uh, up, timeout)
			if uerr != nil {
				lease.Release()
				return nil, uerr
			}
			ulHC = &http.Client{Transport: ulLease}
			ulU = uu
		}
	}
	var dialedQC atomic.Pointer[quic.Conn]
	if qc := lease.QUICConn(); qc != nil {
		dialedQC.Store(qc)
	}
	hc := &http.Client{Transport: lease}
	c, err := openVortexSplit(ctx, dlEp, dlU, hc, nil, nil, nil, nil, lease, nil, nil, &dialedQC, true, timeout)
	if err != nil {
		lease.Release()
		if ulLease != nil {
			ulLease.Release()
		}
		return nil, err
	}
	if vc, ok := c.(*VortexCarrier); ok && ulHC != nil && ulU != nil {
		ulCopy := *ulU
		uq := ulCopy.Query()
		uq.Set("id", vc.vortexID)
		ulCopy.RawQuery = uq.Encode()
		vc.ulEndpoint = ulEp
		vc.ulBaseURL = ulCopy.String()
		vc.ulHTTPClient = ulHC
		vc.ulH3Lease = ulLease
	} else if ulLease != nil {
		ulLease.Release()
	}
	return c, nil
}

// Mode 2/3 over HTTP/2 (TCP/443) — shares pooled HTTP/2 connection across carriers!
func dialVortexSplitH2(ctx context.Context, ep Endpoint, u *url.URL, host, port string, timeout time.Duration) (Conn, error) {
	dlEp := ep
	dlU, dlHost, dlPort := u, host, port
	if ep.IsSplitDomain() {
		dlEp = ep.EndpointForDownload()
		if du, dh, dp, err := buildVortexURL(dlEp); err == nil {
			dlU, dlHost, dlPort = du, dh, dp
		}
	}
	lane := int((vortexH2LaneRR.Add(1) - 1) % 4)
	h2Lease := AcquireSharedH2Lane(dlEp, dlHost, dlPort, dlU.Scheme == "http", timeout, maxStreamsPerSharedH2, lane)
	var ulH2Lease *SharedH2Lease
	var ulHC *http.Client
	var ulEp Endpoint
	var ulU *url.URL
	if ep.IsSplitDomain() {
		ulEp = ep.EndpointForUpload()
		if uu, uh, up, uerr := buildVortexURL(ulEp); uerr == nil {
			ulH2Lease = AcquireSharedH2Lane(ulEp, uh, up, uu.Scheme == "http", timeout, maxStreamsPerSharedH2, lane)
			ulHC = &http.Client{Transport: ulH2Lease}
			ulU = uu
		}
	}
	hc := &http.Client{Transport: h2Lease}
	c, err := openVortexSplit(ctx, dlEp, dlU, hc, nil, h2Lease, nil, nil, nil, nil, nil, nil, false, timeout)
	if err != nil {
		h2Lease.Release()
		if ulH2Lease != nil {
			ulH2Lease.Release()
		}
		return nil, err
	}
	if vc, ok := c.(*VortexCarrier); ok && ulHC != nil && ulU != nil {
		ulCopy := *ulU
		uq := ulCopy.Query()
		uq.Set("id", vc.vortexID)
		ulCopy.RawQuery = uq.Encode()
		vc.ulEndpoint = ulEp
		vc.ulBaseURL = ulCopy.String()
		vc.ulHTTPClient = ulHC
		vc.ulH2Lease = ulH2Lease
	} else if ulH2Lease != nil {
		ulH2Lease.Release()
	}
	return c, nil
}

// Mode 3 over HTTP/1.1 (fallback for strict corporate HTTP/1.1 proxies)
func dialVortexSplitH1(ctx context.Context, ep Endpoint, u *url.URL, host, port string, timeout time.Duration) (Conn, error) {
	h1Tr := &http.Transport{
		ForceAttemptHTTP2:   false,
		DisableCompression:  true,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return DialStealthTCP(dctx, ep, network, addr, port, timeout)
		},
		DialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			epH1 := ep
			epH1.ALPNMode = "http/1.1"
			return DialStealthTLS(dctx, epH1, network, addr, host, port, []string{"http/1.1"}, timeout)
		},
	}
	hc := &http.Client{Transport: h1Tr}
	c, err := openVortexSplit(ctx, ep, u, hc, nil, nil, h1Tr, nil, nil, nil, nil, nil, false, timeout)
	if err != nil {
		h1Tr.CloseIdleConnections()
		return nil, err
	}
	return c, nil
}

func openVortexSplit(
	ctx context.Context,
	ep Endpoint,
	u *url.URL,
	hc *http.Client,
	h2Tr *http2.Transport,
	h2Lease *SharedH2Lease,
	h1Tr *http.Transport,
	h3Tr *http3.Transport,
	h3Lease *SharedH3Lease,
	qtr *quic.Transport,
	udpConn *net.UDPConn,
	dialedQC *atomic.Pointer[quic.Conn],
	useH3 bool,
	timeout time.Duration,
) (Conn, error) {
	vid := newVortexID()
	useMask := ep.WireMask && strings.TrimSpace(ep.PSK) != ""

	baseU := *u
	q := baseU.Query()
	q.Set("id", vid)
	baseU.RawQuery = q.Encode()
	baseURL := baseU.String()

	dlU := baseU
	dq := dlU.Query()
	dq.Set("m", "dl")
	if useMask {
		dq.Set("xm", "1")
	}
	dlU.RawQuery = dq.Encode()
	dlURL := RefreshTOTPURL(dlU.String(), ep, vortexPathSuffix)

	runCtx, runCancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(runCtx, http.MethodGet, dlURL, nil)
	if err != nil {
		runCancel()
		return nil, err
	}
	applyHostHeader(req, ep)
	applyStealthHeaders(req.Header, ep)
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")

	dialStart := time.Now()
	dctx, dcancel := context.WithTimeout(ctx, timeout)
	defer dcancel()
	type rtRes struct {
		resp *http.Response
		err  error
	}
	ch := make(chan rtRes, 1)
	go func() {
		r, e := hc.Do(req)
		ch <- rtRes{r, e}
	}()

	var resp *http.Response
	select {
	case r := <-ch:
		if r.err != nil {
			runCancel()
			return nil, r.err
		}
		resp = r.resp
	case <-dctx.Done():
		runCancel()
		go func() {
			if late := <-ch; late.resp != nil && late.resp.Body != nil {
				_ = late.resp.Body.Close()
			}
		}()
		return nil, dctx.Err()
	}

	if resp.StatusCode != http.StatusOK || IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		runCancel()
		return nil, fmt.Errorf("aether/vortex split DL rejected HTTP %d", resp.StatusCode)
	}

	br := bufio.NewReaderSize(resp.Body, 128*1024)
	var pre [4]byte
	preCh := make(chan error, 1)
	go func() {
		_, e := io.ReadFull(br, pre[:])
		preCh <- e
	}()
	select {
	case perr := <-preCh:
		if perr != nil || string(pre[:]) != vortexPreambleSplit {
			_ = resp.Body.Close()
			runCancel()
			return nil, errors.New("aether/vortex split invalid preamble")
		}
	case <-dctx.Done():
		_ = resp.Body.Close()
		runCancel()
		return nil, dctx.Err()
	}
	dialRTT := time.Since(dialStart)

	var dlMask *acrypto.WireMask
	maskActive := useMask
	if maskActive {
		dlMask, _ = acrypto.NewWireMask([]byte(ep.PSK), vid, "vx-dl-s2c")
	}

	vc := &VortexCarrier{
		id:            nextCarrierID.Add(1),
		vortexID:      vid,
		endpoint:      ep,
		baseURL:       baseURL,
		wireMask:      maskActive,
		psk:           []byte(strings.TrimSpace(ep.PSK)),
		useH3:         useH3,
		dialRTT:       dialRTT,
		h2Tr:          h2Tr,
		h2Lease:       h2Lease,
		h1Tr:          h1Tr,
		h3Tr:          h3Tr,
		h3Lease:       h3Lease,
		qtr:           qtr,
		udpConn:       udpConn,
		httpClient:    hc,
		dlBody:        resp.Body,
		dlReader:      br,
		dlMask:        dlMask,
		gotDLActivity: make(chan struct{}),
		highCh:        make(chan queuedPacket, 256),
		bulkCh:        make(chan queuedPacket, vortexBulkQueueCap),
		closeCh:       make(chan struct{}),
		runCtx:        runCtx,
		runCancel:     runCancel,
	}
	vc.mode.Store("stream-up")
	if dialedQC != nil {
		if qc := dialedQC.Load(); qc != nil {
			vc.quicConn.Store(qc)
		}
	}
	go vc.splitUplinkLoop(h1Tr != nil)
	return vc, nil
}

// splitUplinkLoop auto-probes real-time incremental streaming POST (Mode 2) on the very first packet:
//   - If the server sees ClientHello and responds within 450ms WHILE the POST pipe is open, stays in
//     true Zero-POST stream-up with Make-Before-Break 48 MB / 65s rollover!
//   - If the edge/WAF buffers the POST body until EOF, closes that first POST pipe (flushing immediately
//     so the handshake completes with 0 failed retries!) and switches to Mode 3 (0-HoL Multiplexed H3/H2 Burst).
func (c *VortexCarrier) splitUplinkLoop(forceBurst bool) {
	// Wait for the very first packet (ClientHello)
	var firstItem queuedPacket
	firstHigh := false
	select {
	case <-c.closeCh:
		return
	case firstItem = <-c.highCh:
		firstHigh = true
	case firstItem = <-c.bulkCh:
	}
	recordVortexDequeue(firstItem, firstHigh)
	firstPkt := firstItem.data

	if !forceBurst {
		if pw, mask, err := c.openStreamUpPipe(); err == nil {
			buf := bytes.NewBuffer(make([]byte, 0, len(firstPkt)+16))
			// Do NOT release firstPkt until pw.Write succeeds (prevents double-release / UAF on burst fallback!).
			nBytes := appendVortexFrame(buf, firstPkt)
			raw := buf.Bytes()
			if mask != nil {
				mask.XORKeyStream(raw, raw)
			}
			_, werr := pw.Write(raw)
			if werr == nil {
				ReleaseFrameBuf(firstPkt)
				c.notifyWritten(nBytes)
				// Adaptive stream-up probe window: max(800ms, 3*dialRTT) capped at 1.5s so high-RTT mobile links don't falsely fall back.
				probeTO := vortexStreamUpProbe
				if adaptive := c.dialRTT * 3; adaptive > probeTO {
					probeTO = adaptive
				}
				if probeTO > 1500*time.Millisecond {
					probeTO = 1500 * time.Millisecond
				}
				timer := time.NewTimer(probeTO)
				select {
				case <-c.gotDLActivity:
					timer.Stop()
					c.streamUpOK.Store(true)
					c.mode.Store("stream-up")
					c.runStreamUpLoop(pw, mask, int64(len(raw)), time.Now())
					return
				case <-c.closeCh:
					timer.Stop()
					pw.CloseBoth()
					return
				case <-timer.C:
					// Edge POP buffers POST until EOF -> close write side cleanly so ClientHello delivers immediately!
					_ = pw.CloseWrite()
					c.mode.Store("burst-0hol")
					c.runZeroHoLBurstLoop(nil)
					return
				}
			}
			pw.CloseBoth()
		}
	}
	if c.closed.Load() {
		ReleaseFrameBuf(firstPkt)
		return
	}
	c.mode.Store("burst-0hol")
	c.runZeroHoLBurstLoop(firstPkt)
}

func (c *VortexCarrier) openStreamUpPipe() (*AsyncPipe, *acrypto.WireMask, error) {
	seq := c.ulSeq.Add(1)
	rawBase := c.baseURL
	ulEp := c.endpoint
	ulHC := c.httpClient
	if c.ulBaseURL != "" && c.ulHTTPClient != nil {
		rawBase = c.ulBaseURL
		ulEp = c.ulEndpoint
		ulHC = c.ulHTTPClient
	}
	u, err := url.Parse(rawBase)
	if err != nil {
		return nil, nil, err
	}
	q := u.Query()
	q.Set("m", "ul")
	q.Set("s", strconv.FormatUint(seq, 10))
	var mask *acrypto.WireMask
	if c.wireMask && len(c.psk) > 0 {
		q.Set("xm", "1")
		mask, _ = acrypto.NewWireMask(c.psk, c.vortexID+"-"+strconv.FormatUint(seq, 10), "vx-ul-c2s")
	}
	u.RawQuery = q.Encode()
	postURL := RefreshTOTPURL(u.String(), ulEp, vortexPathSuffix)

	pw := NewAsyncPipe(256 * 1024)
	req, err := http.NewRequestWithContext(c.runCtx, http.MethodPost, postURL, pw)
	if err != nil {
		pw.CloseBoth()
		return nil, nil, err
	}
	applyHostHeader(req, ulEp)
	applyStealthHeaders(req.Header, ulEp)
	if c.h1Tr == nil {
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")
	} else {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	req.Header.Set("Cache-Control", "no-store")

	go func() {
		resp, derr := ulHC.Do(req)
		if derr != nil {
			_ = pw.CloseWithError(derr)
			return
		}
		isDecoy := IsHTMLDecoyResponse(resp)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if isDecoy || resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
			_ = c.Close()
		}
	}()
	return pw, mask, nil
}

// runStreamUpLoop streams frames over a continuous POST pipe with Make-Before-Break rollover every 48 MB / 65s.
func (c *VortexCarrier) runStreamUpLoop(pw *AsyncPipe, mask *acrypto.WireMask, sentBytes int64, openedAt time.Time) {
	defer func() {
		if pw != nil {
			_ = pw.CloseWrite()
		}
	}()

	buf := bytes.NewBuffer(make([]byte, 0, vortexFlushCap+1024))
	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	rolloverIfNeeded := func() bool {
		if sentBytes < vortexRolloverBytes && time.Since(openedAt) < vortexRolloverAge {
			return true
		}
		// Make-Before-Break: open successor streaming POST BEFORE closing old pipe!
		nextPW, nextMask, err := c.openStreamUpPipe()
		if err != nil {
			_ = c.Close()
			return false
		}
		var sentinel [4]byte
		binary.BigEndian.PutUint32(sentinel[:], vortexRolloverMagic)
		if mask != nil {
			mask.XORKeyStream(sentinel[:], sentinel[:])
		}
		_, _ = pw.Write(sentinel[:])
		_ = pw.CloseWrite()
		pw = nextPW
		mask = nextMask
		sentBytes = 0
		openedAt = time.Now()
		return true
	}

	flush := func(payloadBytes int) bool {
		if buf.Len() == 0 {
			return true
		}
		if !rolloverIfNeeded() {
			return false
		}
		raw := buf.Bytes()
		if mask != nil {
			mask.XORKeyStream(raw, raw)
		}
		t0 := time.Now()
		n, err := pw.Write(raw)
		if err != nil {
			pw.CloseBoth()
			_ = c.Close()
			return false
		}
		sentBytes += int64(n)
		c.notifyWritten(payloadBytes)
		c.degraded.Store(time.Since(t0) > 600*time.Millisecond)
		buf.Reset()
		return true
	}

	for {
		buf.Reset()
		payloadBytes := 0
		hasHigh := false
		take := func(item queuedPacket, high bool) {
			recordVortexDequeue(item, high)
			if high {
				hasHigh = true
			}
			payloadBytes += appendVortexFrameRelease(buf, item.data)
		}
		select {
		case <-c.closeCh:
			return
		case <-keepalive.C:
			appendVortexKeepalive(buf)
			if !flush(0) {
				return
			}
			continue
		case item := <-c.highCh:
			take(item, true)
		default:
			select {
			case <-c.closeCh:
				return
			case <-keepalive.C:
				appendVortexKeepalive(buf)
				if !flush(0) {
					return
				}
				continue
			case item := <-c.highCh:
				take(item, true)
			case item := <-c.bulkCh:
				take(item, false)
			}
		}
		if hasHigh {
			for buf.Len() < vortexFlushCap {
				select {
				case item := <-c.highCh:
					take(item, true)
					continue
				default:
				}
				break
			}
		} else {
			for buf.Len() < vortexBulkFlushCap {
				select {
				case item := <-c.highCh:
					take(item, true)
				default:
					select {
					case item := <-c.bulkCh:
						take(item, false)
						continue
					default:
					}
				}
				break
			}
		}
		if !flush(payloadBytes) {
			return
		}
	}
}

// runZeroHoLBurstLoop (Mode 3): sends coalesced, 100% independent H3/H2 POST streams over ONE multiplexed
// connection with ZERO carrier-level orderedInbound HoL lockup!
func (c *VortexCarrier) runZeroHoLBurstLoop(initialPkt []byte) {
	sem := make(chan struct{}, 3) // Bounded 3 concurrent multiplexed H3/H2 streams (zero socket explosion!)
	sendBatch := func(raw []byte, payloadBytes int) {
		if len(raw) == 0 || c.closed.Load() {
			return
		}
		select {
		case sem <- struct{}{}:
		case <-c.closeCh:
			return
		}
		go func(body []byte, pBytes int) {
			defer func() { <-sem }()
			c.sendZeroHoLPost(body, pBytes)
		}(raw, payloadBytes)
	}

	if len(initialPkt) > 0 {
		b := bytes.NewBuffer(make([]byte, 0, len(initialPkt)+8))
		n := appendVortexFrameRelease(b, initialPkt)
		out := append([]byte(nil), b.Bytes()...)
		sendBatch(out, n)
	}

	coalesce := time.NewTimer(time.Hour)
	if !coalesce.Stop() {
		select {
		case <-coalesce.C:
		default:
		}
	}
	defer coalesce.Stop()

	for {
		buf := bytes.NewBuffer(make([]byte, 0, vortexFlushCap+1024))
		payloadBytes := 0
		isExpress := false

		select {
		case <-c.closeCh:
			return
		case item := <-c.highCh:
			recordVortexDequeue(item, true)
			payloadBytes += appendVortexFrameRelease(buf, item.data)
			isExpress = true
		default:
			select {
			case <-c.closeCh:
				return
			case item := <-c.highCh:
				recordVortexDequeue(item, true)
				payloadBytes += appendVortexFrameRelease(buf, item.data)
				isExpress = true
			case item := <-c.bulkCh:
				recordVortexDequeue(item, false)
				payloadBytes += appendVortexFrameRelease(buf, item.data)
			}
		}

		// Adaptive micro-coalescing: 1.5ms for express, 6ms / 64 KB for bulk (cuts Worker POSTs by 10x!)
		win := 6 * time.Millisecond
		if isExpress {
			win = 1500 * time.Microsecond
		}
		if buf.Len() < vortexFlushCap {
			coalesce.Reset(win)
		drain:
			for buf.Len() < vortexFlushCap {
				select {
				case <-c.closeCh:
					return
				case item := <-c.highCh:
					recordVortexDequeue(item, true)
					payloadBytes += appendVortexFrameRelease(buf, item.data)
				case item := <-c.bulkCh:
					recordVortexDequeue(item, false)
					payloadBytes += appendVortexFrameRelease(buf, item.data)
				case <-coalesce.C:
					break drain
				}
			}
			if !coalesce.Stop() {
				select {
				case <-coalesce.C:
				default:
				}
			}
		}
		sendBatch(buf.Bytes(), payloadBytes)
	}
}

func (c *VortexCarrier) sendZeroHoLPost(plainBody []byte, payloadBytes int) {
	rawBase := c.baseURL
	ulEp := c.endpoint
	ulHC := c.httpClient
	if c.ulBaseURL != "" && c.ulHTTPClient != nil {
		rawBase = c.ulBaseURL
		ulEp = c.ulEndpoint
		ulHC = c.ulHTTPClient
	}
	u, err := url.Parse(rawBase)
	if err != nil {
		return
	}
	seq := c.ulSeq.Add(1)
	q := u.Query()
	q.Set("m", "pkt")
	body := plainBody
	if c.wireMask && len(c.psk) > 0 {
		nonce := strconv.FormatUint(seq, 36)
		q.Set("n", nonce)
		if mask, merr := acrypto.NewWireMask(c.psk, c.vortexID+"-p-"+nonce, "vx-pkt-c2s"); merr == nil {
			// plainBody is exclusively owned by this sendZeroHoLPost goroutine: XOR in-place (0 extra alloc!).
			mask.XORKeyStream(body, body)
		}
	}
	u.RawQuery = q.Encode()
	postURL := RefreshTOTPURL(u.String(), ulEp, vortexPathSuffix)

	for attempt := 0; attempt < 2 && !c.closed.Load(); attempt++ {
		if attempt > 0 {
			time.Sleep(35 * time.Millisecond)
		}
		pctx, cancel := context.WithTimeout(c.runCtx, 12*time.Second)
		req, err := http.NewRequestWithContext(pctx, http.MethodPost, postURL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return
		}
		req.ContentLength = int64(len(body))
		applyHostHeader(req, ulEp)
		applyStealthHeaders(req.Header, ulEp)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Cache-Control", "no-store")

		t0 := time.Now()
		resp, err := ulHC.Do(req)
		if err != nil {
			cancel()
			continue
		}
		isDecoy := IsHTMLDecoyResponse(resp)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && !isDecoy {
			c.burstFailCount.Store(0)
			c.notifyWritten(payloadBytes)
			c.degraded.Store(time.Since(t0) > 250*time.Millisecond)
			return
		}
		if isDecoy || resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
			_ = c.Close()
			return
		}
	}
	if !c.closed.Load() {
		c.degraded.Store(true)
		if c.burstFailCount.Add(1) >= 2 {
			if c.h3Lease != nil {
				c.h3Lease.MarkBroken()
			}
			if c.h2Lease != nil {
				c.h2Lease.MarkBroken()
			}
			_ = c.Close()
		}
	}
}

// ---------------------------------------------------------------------------
// SERVER-SIDE AETHER-VORTEX CARRIER (Supports Mode 1, Mode 2, and Mode 3!)
// ---------------------------------------------------------------------------

// VortexServerCarrier implements the server-side Conn for Aether-Vortex (stream-one, stream-up, & 0-HoL burst).
type VortexServerCarrier struct {
	id       uint64
	vortexID string
	endpoint Endpoint
	psk      []byte
	wireMask bool
	dlMask   *acrypto.WireMask
	w        http.ResponseWriter
	flusher  http.Flusher
	wMu      sync.Mutex
	wDetached bool
	ctx      context.Context

	highCh         chan queuedPacket
	bulkCh         chan queuedPacket
	readCh         chan []byte
	onWritten      atomic.Value // func(int)
	queueTelemetry atomic.Pointer[QueueTelemetry]
	admitMu        sync.RWMutex
	inFlightWrites sync.WaitGroup
	gotFirst       atomic.Bool
	started        atomic.Bool
	degraded       atomic.Bool
	closed         atomic.Bool
	closeOnce      sync.Once
	closeCh        chan struct{}
	writerDone     chan struct{}
}

// SetQueueTelemetry attaches an optional passive QueueTelemetry observer (zero behavior change).
func (c *VortexServerCarrier) SetQueueTelemetry(qt *QueueTelemetry) {
	if qt != nil {
		qt.MarkStageAvailable(StageEnqueueToWriterHigh | StageEnqueueToWriterBulk)
	}
	c.queueTelemetry.Store(qt)
}

var vortexBufioPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, 64*1024)
	},
}

func NewVortexServerCarrier(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ep Endpoint, vid string, psk []byte, enableMask, streamOne bool) *VortexServerCarrier {
	var dlMask *acrypto.WireMask
	if enableMask && len(psk) > 0 && len(vid) >= 8 {
		label := "vx-dl-s2c"
		if streamOne {
			label = "vx-one-s2c"
		}
		dlMask, _ = acrypto.NewWireMask(psk, vid, label)
	}
	return &VortexServerCarrier{
		id:         nextCarrierID.Add(1),
		vortexID:   vid,
		endpoint:   ep,
		psk:        psk,
		wireMask:   dlMask != nil,
		dlMask:     dlMask,
		w:          w,
		flusher:    flusher,
		ctx:        ctx,
		highCh:     make(chan queuedPacket, 256),
		bulkCh:     make(chan queuedPacket, vortexBulkQueueCap),
		readCh:     make(chan []byte, 512),
		closeCh:    make(chan struct{}),
		writerDone: make(chan struct{}),
	}
}

func (c *VortexServerCarrier) WireMasked() bool      { return c.wireMask }
func (c *VortexServerCarrier) CarrierID() uint64     { return c.id }
func (c *VortexServerCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *VortexServerCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *VortexServerCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *VortexServerCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *VortexServerCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *VortexServerCarrier) StartDownlink() {
	if c.started.CompareAndSwap(false, true) {
		go c.downlinkLoop()
	}
}

func (c *VortexServerCarrier) WaitWriter() {
	if c.started.Load() {
		<-c.writerDone
	}
	c.reconcileAbandoned()
	// Permanently detach the HTTP response writer before the handler returns so Close()
	// can never race with http2.(*responseWriter).handlerDone() or dereference a released writer!
	c.wMu.Lock()
	c.wDetached = true
	c.w = nil
	c.flusher = nil
	c.wMu.Unlock()
}

func (c *VortexServerCarrier) reconcileAbandoned() {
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
				ReleaseFrameBuf(item.data)
			default:
				return
			}
		}
	}
	drain(c.highCh)
	drain(c.bulkCh)
}

func (c *VortexServerCarrier) downlinkLoop() {
	defer close(c.writerDone)
	buf := bytes.NewBuffer(make([]byte, 0, vortexFlushCap+1024))
	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()
	ctxDone := c.ctx.Done()

	flush := func(payloadBytes int, high bool, qt *QueueTelemetry, qtGen uint64) bool {
		if buf.Len() == 0 {
			return true
		}
		raw := buf.Bytes()
		if c.dlMask != nil {
			c.dlMask.XORKeyStream(raw, raw)
		}
		t0 := time.Now()
		writeStartNs := MonotonicNowNs()
		if _, err := c.w.Write(raw); err != nil {
			_ = c.Close()
			return false
		}
		c.flusher.Flush()
		if qt != nil {
			wd := time.Duration(MonotonicNowNs() - writeStartNs)
			if wd < 0 {
				wd = 0
			}
			qt.RecordSocketWrite(qtGen, high, wd)
		}
		if payloadBytes > 0 {
			if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
				fn(payloadBytes)
			}
		}
		c.degraded.Store(time.Since(t0) > 600*time.Millisecond)
		buf.Reset()
		return true
	}

	for {
		buf.Reset()
		payloadBytes := 0
		hasHigh := false
		var batchQT *QueueTelemetry
		var batchGen uint64
		take := func(item queuedPacket, high bool) {
			recordVortexDequeue(item, high)
			if item.qt != nil && batchQT == nil {
				batchQT = item.qt
				batchGen = item.enqGen
			}
			if high {
				hasHigh = true
			}
			payloadBytes += appendVortexFrameRelease(buf, item.data)
		}
		select {
		case <-c.closeCh:
			return
		case <-ctxDone:
			_ = c.Close()
			return
		case <-keepalive.C:
			appendVortexKeepalive(buf)
			if !flush(0, true, nil, 0) {
				return
			}
			continue
		case item := <-c.highCh:
			take(item, true)
		default:
			select {
			case <-c.closeCh:
				return
			case <-ctxDone:
				_ = c.Close()
				return
			case <-keepalive.C:
				appendVortexKeepalive(buf)
				if !flush(0, true, nil, 0) {
					return
				}
				continue
			case item := <-c.highCh:
				take(item, true)
			case item := <-c.bulkCh:
				take(item, false)
			}
		}
		if hasHigh {
			for buf.Len() < vortexFlushCap {
				select {
				case item := <-c.highCh:
					take(item, true)
					continue
				default:
				}
				break
			}
		} else {
			for buf.Len() < vortexBulkFlushCap {
				select {
				case item := <-c.highCh:
					take(item, true)
				default:
					select {
					case item := <-c.bulkCh:
						take(item, false)
						continue
					default:
					}
				}
				break
			}
		}
		if !flush(payloadBytes, hasHigh, batchQT, batchGen) {
			return
		}
	}
}

// FeedStream reads framed packets INCREMENTALLY in real time from a continuous streaming POST body
// (powers BOTH Mode 1 stream-one AND Mode 2 stream-up with zero EOF buffering!).
func (c *VortexServerCarrier) FeedStream(ctx context.Context, body io.Reader, seqLabel string, streamOne bool) error {
	var ulMask *acrypto.WireMask
	if c.wireMask && len(c.psk) > 0 {
		if streamOne {
			ulMask, _ = acrypto.NewWireMask(c.psk, c.vortexID, "vx-one-c2s")
		} else {
			ulMask, _ = acrypto.NewWireMask(c.psk, c.vortexID+"-"+seqLabel, "vx-ul-c2s")
		}
	}
	br := vortexBufioPool.Get().(*bufio.Reader)
	br.Reset(body)
	defer func() {
		br.Reset(nil)
		vortexBufioPool.Put(br)
	}()
	for {
		pkt, rollover, err := readVortexFrameWithRollover(br, ulMask)
		if rollover || err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(pkt) == 0 {
			continue
		}
		select {
		case c.readCh <- pkt:
		case <-c.closeCh:
			return net.ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// FeedZeroHoLBurst ingests an independent Mode 3 POST burst directly into readCh with ZERO orderedInbound HoL!
func (c *VortexServerCarrier) FeedZeroHoLBurst(ctx context.Context, body io.Reader, nonce string) error {
	var ulMask *acrypto.WireMask
	if c.wireMask {
		if len(c.psk) == 0 || nonce == "" {
			return errors.New("aether/vortex: missing wiremask nonce on burst")
		}
		ulMask, _ = acrypto.NewWireMask(c.psk, c.vortexID+"-p-"+nonce, "vx-pkt-c2s")
	}
	br := vortexBufioPool.Get().(*bufio.Reader)
	br.Reset(io.LimitReader(body, 4*1024*1024))
	defer func() {
		br.Reset(nil)
		vortexBufioPool.Put(br)
	}()
	for {
		pkt, rollover, err := readVortexFrameWithRollover(br, ulMask)
		if rollover || err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(pkt) == 0 {
			continue
		}
		select {
		case c.readCh <- pkt:
		case <-c.closeCh:
			return net.ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *VortexServerCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *VortexServerCarrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *VortexServerCarrier) ReadPacket() ([]byte, error) {
	// Zero-alloc hot path when a packet is already queued in readCh
	select {
	case pkt := <-c.readCh:
		c.gotFirst.Store(true)
		return pkt, nil
	default:
	}
	timeout := 90 * time.Second
	if !c.gotFirst.Load() {
		timeout = 15 * time.Second
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case pkt := <-c.readCh:
		c.gotFirst.Store(true)
		return pkt, nil
	case <-c.closeCh:
		return nil, net.ErrClosed
	case <-c.ctx.Done():
		_ = c.Close()
		return nil, c.ctx.Err()
	case <-t.C:
		_ = c.Close()
		return nil, context.DeadlineExceeded
	}
}

func (c *VortexServerCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.admitMu.Lock()
		c.closed.Store(true)
		close(c.closeCh)
		c.admitMu.Unlock()
		c.wMu.Lock()
		if !c.wDetached && c.w != nil {
			rc := http.NewResponseController(c.w)
			_ = rc.SetWriteDeadline(time.Now().Add(-time.Second))
		}
		c.wMu.Unlock()
		c.inFlightWrites.Wait()
		c.reconcileAbandoned()
	})
	return nil
}

// ---------------------------------------------------------------------------
// LOW-LEVEL VORTEX FRAMING HELPERS
// ---------------------------------------------------------------------------

func appendVortexKeepalive(buf *bytes.Buffer) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], vortexKeepaliveMagic)
	buf.Write(hdr[:])
}

func appendVortexFrame(buf *bytes.Buffer, pkt []byte) int {
	n := len(pkt)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(n))
	buf.Write(hdr[:])
	buf.Write(pkt)
	return n
}

func appendVortexFrameRelease(buf *bytes.Buffer, pkt []byte) int {
	n := appendVortexFrame(buf, pkt)
	ReleaseFrameBuf(pkt)
	return n
}

func readVortexFrame(r io.Reader, mask *acrypto.WireMask) ([]byte, error) {
	pkt, _, err := readVortexFrameWithRollover(r, mask)
	return pkt, err
}

func readVortexFrameWithRollover(r io.Reader, mask *acrypto.WireMask) ([]byte, bool, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, false, err
	}
	if mask != nil {
		mask.XORKeyStream(hdr[:], hdr[:])
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == vortexRolloverMagic {
		return nil, true, nil
	}
	if n == vortexKeepaliveMagic {
		return nil, false, nil
	}
	if n > vortexMaxPacketBytes {
		return nil, false, fmt.Errorf("aether/vortex: frame too large (%d)", n)
	}
	pkt := make([]byte, n)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, false, err
	}
	if mask != nil {
		mask.XORKeyStream(pkt, pkt)
	}
	return pkt, false, nil
}
