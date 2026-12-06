package carrier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

// Aether-Prism (v14.0): Unified Multi-ALPN Adaptive Hybrid Protocol.
//
// Combines multiple heterogeneous ALPN transport planes inside ONE authenticated carrier:
//   - Plane WS  (ALPN http/1.1 WebSocket):  Full-duplex high-speed bulk download + rock-solid control/express.
//   - Plane H3  (ALPN h3 QUIC/UDP-443):     Zero-TCP-HoL images, video, streaming bursts & low-jitter uploads.
//   - Plane H2  (ALPN h2 HTTP/2):           Independent TCP window for asymmetric uploads & parallel downloads.
//   - Plane H1  (ALPN http/1.1 Split):      Dedicated TCP upload/download fallback when UDP/443 (H3) is blocked.
//
// Traffic-class routing happens automatically on BOTH directions:
//   - Express/Control/Ping/DNS (high || <=2KB): lowest-RTT uncongested plane (WS or H3)
//   - Images / Video / Streaming (2KB..36KB):   H3 (QUIC zero-HoL) -> H2 -> WS
//   - Bulk High-Speed Downloads (>36KB):        EDT-weighted bonding across WS (h1.1) + H2 + H3
//   - Bulk Uploads (client >16KB):              Asymmetric split onto H2 + H3 + H1 (keeps WS ACK path clean!)
const (
	PrismPathSuffix     = "/prism"
	prismMaxPacketBytes = 512 * 1024
	prismMaxPostBytes   = 4 * 1024 * 1024
	prismWriteTimeout   = 20 * time.Second
	prismReadTimeout    = 90 * time.Second

	prismLaneWSExpress uint8 = 0
	prismLaneWSBulk    uint8 = 1
	prismLaneH3        uint8 = 2
	prismLaneH2        uint8 = 3
	prismLaneH1        uint8 = 4

	prismIdxH3 = 0
	prismIdxH2 = 1
	prismIdxH1 = 2
)

var prismHTTPPlaneNames = [3]string{"h3", "h2", "h1"}

// PrismBindMAC computes the 24-hex HMAC binding token authenticating a secondary ALPN plane ("h3", "h2", "h1").
func PrismBindMAC(psk []byte, prismID, lane string) string {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("aether-prism-v1:" + prismID + ":" + strings.ToLower(strings.TrimSpace(lane))))
	return hex.EncodeToString(mac.Sum(nil)[:12])
}

// VerifyPrismBindMAC performs constant-time verification of a Prism secondary plane binding token.
func VerifyPrismBindMAC(psk []byte, prismID, lane, got string) bool {
	if len(psk) == 0 || len(prismID) < 16 || len(got) != 24 {
		return false
	}
	want := PrismBindMAC(psk, prismID, lane)
	return hmac.Equal([]byte(want), []byte(strings.ToLower(strings.TrimSpace(got))))
}

// PrismPlaneIndex maps a secondary HTTP plane name ("h3", "h2", "h1") to its slot index (0..2), or -1.
func PrismPlaneIndex(lane string) int {
	switch strings.ToLower(strings.TrimSpace(lane)) {
	case "h3":
		return prismIdxH3
	case "h2":
		return prismIdxH2
	case "h1":
		return prismIdxH1
	default:
		return -1
	}
}

func prismLaneTagForIdx(idx int) uint8 {
	switch idx {
	case prismIdxH3:
		return prismLaneH3
	case prismIdxH2:
		return prismLaneH2
	case prismIdxH1:
		return prismLaneH1
	default:
		return prismLaneWSBulk
	}
}

// prismClientHTTPPlane represents one client-side secondary ALPN plane (h3 QUIC, h2 HTTP/2, or h1 HTTP/1.1).
type prismClientHTTPPlane struct {
	name       string
	idx        int
	rt         http.RoundTripper
	closeRT    func()
	dlBody     io.ReadCloser
	ulSeq      atomic.Uint64
	ewmaNs     atomic.Int64
	degraded   atomic.Bool
	active     atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
	ulCh       chan prismULItem
	inFlightUL atomic.Int32
}

type prismULItem struct {
	data    []byte
	express bool
}

func (p *prismClientHTTPPlane) close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		p.active.Store(false)
		p.closed.Store(true)
		close(p.closeCh)
		if p.dlBody != nil {
			_ = p.dlBody.Close()
		}
		if p.closeRT != nil {
			p.closeRT()
		}
	})
}

// prismServerDLPlane represents one server-side streaming HTTP downlink plane (h3, h2, or h1).
type prismServerDLPlane struct {
	name      string
	idx       int
	w         http.ResponseWriter
	flusher   http.Flusher
	dlMask    *acrypto.WireMask
	writeCh   chan []byte
	ewmaNs    atomic.Int64
	degraded  atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
}

func (p *prismServerDLPlane) close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		close(p.closeCh)
	})
}

// PrismCarrier implements Aether-Prism on both client and server sides.
type PrismCarrier struct {
	id       uint64
	prismID  string
	endpoint Endpoint
	psk      []byte
	isClient bool
	dialTO   time.Duration
	baseHTTP string // https://host/path/prism (no query)
	host     string
	port     string

	// Primary ALPN http/1.1 WebSocket plane (always active for 1-RTT connect + bulk DL speed + express fallback)
	wsStrand *helixStrand

	// Client-side secondary ALPN planes: [0]=h3 (QUIC), [1]=h2 (HTTP/2), [2]=h1 (HTTP/1.1 split)
	cliPlanes   [3]atomic.Pointer[prismClientHTTPPlane]
	cliHealing  [3]atomic.Bool
	cliGen      [3]atomic.Uint64
	h3Disabled  atomic.Bool
	h2Disabled  atomic.Bool
	h1Enabled   atomic.Bool

	// Server-side secondary ALPN downlink planes: [0]=h3, [1]=h2, [2]=h1
	srvPlanes [3]atomic.Pointer[prismServerDLPlane]

	wsExpressCh   chan []byte
	wsBulkCh      chan []byte
	expressReadCh chan []byte
	bulkReadCh    chan []byte

	rrPick    atomic.Uint64
	onWritten atomic.Value // func(int)
	runCtx    context.Context
	runCancel context.CancelFunc
	closeOnce sync.Once
	closed    atomic.Bool
	closeCh   chan struct{}

	// Telemetry counters for diagnostics & unit tests
	wsWrites atomic.Uint64
	h3Writes atomic.Uint64
	h2Writes atomic.Uint64
	h1Writes atomic.Uint64
}

func buildPrismBaseURL(ep Endpoint) (wsURL, httpBase, host, port string, err error) {
	dialURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	if ep.TOTPEnabled && strings.TrimSpace(ep.PSK) != "" {
		dialURL = RefreshTOTPURL(dialURL, ep, PrismPathSuffix)
	}
	u, err := url.Parse(dialURL)
	if err != nil {
		return "", "", "", "", err
	}
	if !strings.HasSuffix(u.Path, PrismPathSuffix) {
		u.Path = strings.TrimSuffix(u.Path, "/") + PrismPathSuffix
	}
	u.RawQuery = ""
	host = u.Hostname()
	port = u.Port()
	isPlain := strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "ws")
	if port == "" {
		if isPlain {
			port = "80"
		} else {
			port = "443"
		}
	}
	uHTTP := *u
	uWS := *u
	if isPlain {
		uHTTP.Scheme = "http"
		uWS.Scheme = "ws"
	} else {
		uHTTP.Scheme = "https"
		uWS.Scheme = "wss"
	}
	return uWS.String(), uHTTP.String(), host, port, nil
}

// DialPrism opens a client-side Aether-Prism Unified Multi-ALPN carrier:
//   - Connects the primary ALPN http/1.1 WebSocket plane synchronously in 1 RTT (instant ready!).
//   - Immediately probes and activates secondary ALPN planes asynchronously based on ALPNMode:
//       * "auto" (default): WS (h1.1) + H3 (QUIC/UDP) + H2 (HTTP/2), auto-adding H1 split if H3 is blocked!
//       * "h3":             WS (h1.1) + H3 (QUIC/UDP)
//       * "h2":             WS (h1.1) + H2 (HTTP/2)
//       * "http/1.1":       WS (h1.1) + H1 (independent TCP split)
func DialPrism(ctx context.Context, ep Endpoint, timeout time.Duration) (*PrismCarrier, error) {
	ep = ResolveEndpointPersona(ep)
	ep.Transport = "prism"
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	prismID := hex.EncodeToString(rnd[:]) // 24 hex chars
	psk := []byte(strings.TrimSpace(ep.PSK))

	wsBase, httpBase, host, port, err := buildPrismBaseURL(ep)
	if err != nil {
		return nil, err
	}
	wsURL := wsBase + "?p=" + prismID + "&lane=ws"

	wsConn, err := dialHelixWS(ctx, ep, wsURL, host, port, timeout)
	if err != nil {
		return nil, fmt.Errorf("aether/prism ws plane dial %s: %w", ep.Name, err)
	}
	wsStrand, err := newHelixStrand(wsConn, psk, prismID, "prism-ws", true)
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	pc := &PrismCarrier{
		id:            nextCarrierID.Add(1),
		prismID:       prismID,
		endpoint:      ep,
		psk:           psk,
		isClient:      true,
		dialTO:        timeout,
		baseHTTP:      httpBase,
		host:          host,
		port:          port,
		wsStrand:      wsStrand,
		wsExpressCh:   make(chan []byte, 256),
		wsBulkCh:      make(chan []byte, 24),
		expressReadCh: make(chan []byte, 256),
		bulkReadCh:    make(chan []byte, 512),
		runCtx:        runCtx,
		runCancel:     runCancel,
		closeCh:       make(chan struct{}),
	}

	// Select ALPN matrix based on ALPNMode + origin capability
	alpn := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
	lowHost := strings.ToLower(host)
	isTCPOnlyOrigin := strings.HasPrefix(httpBase, "http://") ||
		strings.Contains(lowHost, ".railway.app") ||
		strings.Contains(lowHost, ".onrender.com")

	wantH3, wantH2, wantH1 := true, true, false
	switch alpn {
	case "h3", "http/3", "http3", "quic":
		wantH3, wantH2, wantH1 = !strings.HasPrefix(httpBase, "http://"), false, false
	case "h2":
		wantH3, wantH2, wantH1 = false, true, false
	case "http/1.1", "http1", "h1":
		wantH3, wantH2, wantH1 = false, false, true
	default: // "auto": full Multi-ALPN spectrum!
		if isTCPOnlyOrigin {
			// Skip UDP/443 probe on known TCP-only PaaS hosts and immediately run WS (h1.1) + H2 + H1!
			wantH3, wantH2, wantH1 = false, true, true
		}
	}

	pc.h3Disabled.Store(!wantH3)
	pc.h2Disabled.Store(!wantH2)
	pc.h1Enabled.Store(wantH1)

	go pc.readWSLoop()
	go pc.wsWriterLoop()

	if wantH3 {
		go pc.attachClientPlane(prismIdxH3)
	}
	if wantH2 {
		go pc.attachClientPlane(prismIdxH2)
	}
	if wantH1 {
		go pc.attachClientPlane(prismIdxH1)
	}
	return pc, nil
}

// NewServerPrismCarrier creates a server-side Aether-Prism carrier anchored on its primary WS plane.
func NewServerPrismCarrier(wsConn *websocket.Conn, psk []byte, prismID string, ep Endpoint) (*PrismCarrier, error) {
	ep.Transport = "prism"
	wsStrand, err := newHelixStrand(wsConn, psk, prismID, "prism-ws", false)
	if err != nil {
		return nil, err
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	pc := &PrismCarrier{
		id:            nextCarrierID.Add(1),
		prismID:       prismID,
		endpoint:      ep,
		psk:           append([]byte(nil), psk...),
		isClient:      false,
		wsStrand:      wsStrand,
		wsExpressCh:   make(chan []byte, 256),
		wsBulkCh:      make(chan []byte, 24),
		expressReadCh: make(chan []byte, 256),
		bulkReadCh:    make(chan []byte, 512),
		runCtx:        runCtx,
		runCancel:     runCancel,
		closeCh:       make(chan struct{}),
	}
	go pc.readWSLoop()
	go pc.wsWriterLoop()
	return pc, nil
}

func (c *PrismCarrier) prismPlaneBaseURL() string {
	return RefreshTOTPURL(c.baseHTTP, c.endpoint, PrismPathSuffix)
}

func (c *PrismCarrier) buildClientPlaneTransport(idx int) (http.RoundTripper, func(), error) {
	ep := c.endpoint
	host, port := c.host, c.port
	sni := effectiveSNI(ep, host)

	switch idx {
	case prismIdxH3:
		udpConn, err := listenUDPInterface(ep.BindInterface)
		if err != nil {
			return nil, nil, err
		}
		qtr := &quic.Transport{Conn: udpConn}
		var echList []byte
		var echPubName string
		if ep.ECHEnabled && !isECHNegCached(sni) {
			if cfgList, pubName, eerr := GetECHConfigList(c.runCtx, ep.ECHDomain, ep.BindInterface); eerr == nil && len(cfgList) >= 16 {
				echList = cfgList
				echPubName = pubName
			}
		}
		tlsCfg := &tls.Config{
			ServerName:                     sni,
			MinVersion:                     tls.VersionTLS13,
			NextProtos:                     []string{http3.NextProtoH3},
			ClientSessionCache:             quicSessionCache,
			EncryptedClientHelloConfigList: echList,
		}
		hsTO := 3 * time.Second
		if c.dialTO > 0 && c.dialTO < hsTO {
			hsTO = c.dialTO
		}
		quicCfg := &quic.Config{
			HandshakeIdleTimeout:           hsTO,
			MaxIdleTimeout:                 75 * time.Second,
			KeepAlivePeriod:                15 * time.Second,
			MaxIncomingStreams:             256,
			InitialStreamReceiveWindow:     4 * 1024 * 1024,
			MaxStreamReceiveWindow:         12 * 1024 * 1024,
			InitialConnectionReceiveWindow: 8 * 1024 * 1024,
			MaxConnectionReceiveWindow:     24 * 1024 * 1024,
		}
		h3tr := &http3.Transport{
			DisableCompression: true,
			TLSClientConfig:    tlsCfg,
			QUICConfig:         quicCfg,
			Dial: func(dctx context.Context, addr string, tcfg *tls.Config, qcfg *quic.Config) (*quic.Conn, error) {
				dialTarget := addr
				if ep.ResolveIP != "" {
					if resolved := ResolveCleanDialAddr(dctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
						dialTarget = resolved
					}
				} else if ep.BindInterface != "" {
					if resolved := ResolveCleanDialAddr(dctx, host, port, ep.BindInterface); resolved != "" {
						dialTarget = resolved
					}
				}
				udpAddr, rerr := net.ResolveUDPAddr("udp", dialTarget)
				if rerr != nil {
					udpAddr, rerr = net.ResolveUDPAddr("udp4", dialTarget)
					if rerr != nil {
						return nil, rerr
					}
				}
				qc, qerr := qtr.DialEarly(dctx, udpAddr, tcfg, qcfg)
				if qerr != nil && len(tcfg.EncryptedClientHelloConfigList) > 0 {
					var echRej *tls.ECHRejectionError
					if errors.As(qerr, &echRej) && len(echRej.RetryConfigList) >= 16 {
						UpdateECHCache(ep.ECHDomain, echRej.RetryConfigList)
						retryCfg := tcfg.Clone()
						retryCfg.EncryptedClientHelloConfigList = echRej.RetryConfigList
						qc, qerr = qtr.DialEarly(dctx, udpAddr, retryCfg, qcfg)
					}
					if qerr != nil && dctx.Err() == nil {
						markECHNegCached(sni)
						plainCfg := tcfg.Clone()
						plainCfg.EncryptedClientHelloConfigList = nil
						qc, qerr = qtr.DialEarly(dctx, udpAddr, plainCfg, qcfg)
					}
				}
				if qerr == nil && qc != nil {
					RecordECHResult(sni, qc.ConnectionState().TLS.ECHAccepted, echPubName, ep.ECHDomain)
				}
				return qc, qerr
			},
		}
		return h3tr, func() {
			_ = h3tr.Close()
			_ = qtr.Close()
			_ = udpConn.Close()
		}, nil

	case prismIdxH2:
		netDialer := &net.Dialer{Timeout: c.dialTO, KeepAlive: 25 * time.Second}
		setDialerInterface(netDialer, ep.BindInterface)
		isPlain := strings.HasPrefix(c.baseHTTP, "http://")
		epH2 := ep
		epH2.ALPNMode = "h2"
		h2tr := &http2.Transport{
			AllowHTTP:          isPlain,
			DisableCompression: true,
			ReadIdleTimeout:    25 * time.Second,
			PingTimeout:        8 * time.Second,
			DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				target := addr
				if ep.ResolveIP != "" {
					if resolved := ResolveCleanDialAddr(dctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
						target = resolved
					}
				}
				if isPlain {
					raw, derr := netDialer.DialContext(dctx, network, target)
					if tc, ok := raw.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
					}
					return raw, derr
				}
				return dialTCPWithTLS(dctx, netDialer, network, target, sni, epH2, []string{"h2"})
			},
		}
		return h2tr, func() { h2tr.CloseIdleConnections() }, nil

	default: // prismIdxH1: independent ALPN http/1.1 TCP split transport
		netDialer := &net.Dialer{Timeout: c.dialTO, KeepAlive: 25 * time.Second}
		setDialerInterface(netDialer, ep.BindInterface)
		epH1 := ep
		epH1.ALPNMode = "http/1.1"
		h1tr := &http.Transport{
			MaxIdleConns:        8,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
			DisableCompression:  true,
			ForceAttemptHTTP2:   false,
			ReadBufferSize:      256 * 1024,
			WriteBufferSize:     256 * 1024,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				target := addr
				if ep.ResolveIP != "" {
					if resolved := ResolveCleanDialAddr(dctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
						target = resolved
					}
				}
				raw, derr := netDialer.DialContext(dctx, network, target)
				if tc, ok := raw.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
				return raw, derr
			},
			DialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				target := addr
				if ep.ResolveIP != "" {
					if resolved := ResolveCleanDialAddr(dctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
						target = resolved
					}
				}
				return dialTCPWithTLS(dctx, netDialer, network, target, sni, epH1, []string{"http/1.1"})
			},
		}
		return h1tr, func() { h1tr.CloseIdleConnections() }, nil
	}
}

func (c *PrismCarrier) attachClientPlane(idx int) {
	if !c.isClient || c.closed.Load() || idx < 0 || idx > 2 {
		return
	}
	if !c.cliHealing[idx].CompareAndSwap(false, true) {
		return
	}
	defer c.cliHealing[idx].Store(false)

	laneName := prismHTTPPlaneNames[idx]
	sig := PrismBindMAC(c.psk, c.prismID, laneName)

	maxAttempts := 2
	for attempt := 0; attempt < maxAttempts && !c.closed.Load(); attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * 500 * time.Millisecond)
			select {
			case <-timer.C:
			case <-c.closeCh:
				timer.Stop()
				return
			}
		}

		rt, closeRT, err := c.buildClientPlaneTransport(idx)
		if err != nil {
			continue
		}

		gen := c.cliGen[idx].Add(1)
		dlURL := fmt.Sprintf("%s?p=%s&lane=%s&dir=dl&gen=%d&sig=%s",
			c.prismPlaneBaseURL(), c.prismID, laneName, gen, sig)

		req, err := http.NewRequestWithContext(c.runCtx, http.MethodGet, dlURL, nil)
		if err != nil {
			closeRT()
			return
		}
		applyHostHeader(req, c.endpoint)
		applyStealthHeaders(req.Header, c.endpoint)
		req.Header.Set("Accept", "application/octet-stream")
		req.Header.Set("Cache-Control", "no-store")

		hsTO := 4 * time.Second
		if idx == prismIdxH3 {
			hsTO = 3500 * time.Millisecond
		}
		type rtRes struct {
			resp *http.Response
			err  error
		}
		ch := make(chan rtRes, 1)
		go func() {
			r, e := rt.RoundTrip(req)
			ch <- rtRes{r, e}
		}()

		var resp *http.Response
		tDial := time.Now()
		select {
		case out := <-ch:
			if out.err != nil {
				closeRT()
				continue
			}
			resp = out.resp
		case <-time.After(hsTO):
			closeRT()
			go func() {
				if out := <-ch; out.resp != nil && out.resp.Body != nil {
					_ = out.resp.Body.Close()
				}
			}()
			continue
		case <-c.closeCh:
			closeRT()
			return
		}

		if resp.StatusCode != http.StatusOK || IsHTMLDecoyResponse(resp) {
			_ = resp.Body.Close()
			closeRT()
			continue
		}

		var dlMask *acrypto.WireMask
		if len(c.psk) > 0 {
			dm, merr := acrypto.NewWireMask(c.psk, c.prismID, fmt.Sprintf("prism-%s-dl-%d", laneName, gen))
			if merr != nil {
				_ = resp.Body.Close()
				closeRT()
				continue
			}
			dlMask = dm
		}

		pl := &prismClientHTTPPlane{
			name:    laneName,
			idx:     idx,
			rt:      rt,
			closeRT: closeRT,
			dlBody:  resp.Body,
			closeCh: make(chan struct{}),
			ulCh:    make(chan prismULItem, 64),
		}
		pl.ewmaNs.Store(time.Since(tDial).Nanoseconds())
		pl.active.Store(true)

		prev := c.cliPlanes[idx].Swap(pl)
		if prev != nil {
			prev.close()
		}

		go c.clientPlaneReadLoop(pl, dlMask)
		for w := 0; w < 2; w++ {
			go c.clientPlaneUplinkWorker(pl, sig)
		}
		return
	}

	// If H3 (UDP/443) failed (e.g., ISP blocks QUIC), automatically promote H1 split plane if in Auto mode!
	if idx == prismIdxH3 && !c.closed.Load() {
		c.h3Disabled.Store(true)
		alpn := strings.ToLower(strings.TrimSpace(c.endpoint.ALPNMode))
		if (alpn == "" || alpn == "auto") && !c.h1Enabled.Swap(true) {
			go c.attachClientPlane(prismIdxH1)
		}
	}
}

func (c *PrismCarrier) clientPlaneReadLoop(pl *prismClientHTTPPlane, dlMask *acrypto.WireMask) {
	defer func() {
		pl.close()
		c.cliPlanes[pl.idx].CompareAndSwap(pl, nil)
		// Self-heal secondary plane cleanly after brief pause (e.g. Cloudflare 100s stream recycle!)
		if c.isClient && !c.closed.Load() {
			go func(planeIdx int) {
				t := time.NewTimer(600 * time.Millisecond)
				defer t.Stop()
				select {
				case <-t.C:
					c.attachClientPlane(planeIdx)
				case <-c.closeCh:
				}
			}(pl.idx)
		}
	}()

	var src io.Reader = pl.dlBody
	if dlMask != nil {
		src = &maskedReader{r: pl.dlBody, mask: dlMask}
	}
	br := bufio.NewReaderSize(src, 256*1024)
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > prismMaxPacketBytes {
			return
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(br, pkt); err != nil {
			return
		}
		dest := c.bulkReadCh
		if n <= HelixExpressMaxBytes {
			dest = c.expressReadCh
		}
		select {
		case dest <- pkt:
		case <-c.closeCh:
			return
		}
	}
}

func (c *PrismCarrier) clientPlaneUplinkWorker(pl *prismClientHTTPPlane, sig string) {
	var body bytes.Buffer
	body.Grow(64 * 1024)
	for {
		var items []prismULItem
		totalPayload := 0
		isExpress := false

		select {
		case <-c.closeCh:
			return
		case <-pl.closeCh:
			return
		case first := <-pl.ulCh:
			items = append(items, first)
			totalPayload += len(first.data)
			if first.express {
				isExpress = true
			}
		}

		// Coalesce immediately queued frames without adding artificial delay to express packets!
		maxBatch := 192 * 1024
		if isExpress {
			maxBatch = 32 * 1024
		}
		for totalPayload < maxBatch && len(items) < 24 {
			select {
			case next := <-pl.ulCh:
				items = append(items, next)
				totalPayload += len(next.data)
				if next.express {
					isExpress = true
				}
			default:
				goto sendBatch
			}
		}

	sendBatch:
		body.Reset()
		var hdr [4]byte
		for _, it := range items {
			binary.BigEndian.PutUint32(hdr[:], uint32(len(it.data)))
			body.Write(hdr[:])
			body.Write(it.data)
		}
		rawBody := make([]byte, body.Len())
		copy(rawBody, body.Bytes())

		seq := pl.ulSeq.Add(1)
		if len(c.psk) > 0 {
			if um, err := acrypto.NewWireMask(c.psk, c.prismID, fmt.Sprintf("prism-%s-ul-%d", pl.name, seq)); err == nil {
				um.XORKeyStream(rawBody, rawBody)
			}
		}

		expFlag := "0"
		if isExpress {
			expFlag = "1"
		}
		postURL := fmt.Sprintf("%s?p=%s&lane=%s&dir=ul&seq=%d&e=%s&sig=%s",
			c.prismPlaneBaseURL(), c.prismID, pl.name, seq, expFlag, sig)

		pl.inFlightUL.Add(1)
		t0 := time.Now()
		ok := false
		for attempt := 0; attempt < 2 && !c.closed.Load() && !pl.closed.Load(); attempt++ {
			if attempt > 0 {
				time.Sleep(35 * time.Millisecond)
			}
			pctx, cancel := context.WithTimeout(c.runCtx, 12*time.Second)
			req, err := http.NewRequestWithContext(pctx, http.MethodPost, postURL, bytes.NewReader(rawBody))
			if err != nil {
				cancel()
				break
			}
			applyHostHeader(req, c.endpoint)
			applyStealthHeaders(req.Header, c.endpoint)
			req.Header.Set("Content-Type", "application/octet-stream")
			req.ContentLength = int64(len(rawBody))

			resp, err := pl.rt.RoundTrip(req)
			if err != nil {
				cancel()
				continue
			}
			isDecoy := IsHTMLDecoyResponse(resp)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			cancel()
			if (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent) && !isDecoy {
				ok = true
				break
			}
			if isDecoy || resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
				break
			}
		}
		pl.inFlightUL.Add(-1)

		if ok {
			dur := time.Since(t0)
			if prev := pl.ewmaNs.Load(); prev <= 0 {
				pl.ewmaNs.Store(dur.Nanoseconds())
			} else {
				pl.ewmaNs.Store((prev*3 + dur.Nanoseconds()) / 4)
			}
			pl.degraded.Store(dur > 260*time.Millisecond)
			for _, it := range items {
				ReleaseFrameBuf(it.data)
			}
			switch pl.idx {
			case prismIdxH3:
				c.h3Writes.Add(uint64(len(items)))
			case prismIdxH2:
				c.h2Writes.Add(uint64(len(items)))
			case prismIdxH1:
				c.h1Writes.Add(uint64(len(items)))
			}
			c.notifyWritten(totalPayload)
			continue
		}

		// Secondary plane failed mid-POST: close only that plane and seamlessly re-deliver every frame on WS (zero drop!)
		pl.close()
		c.cliPlanes[pl.idx].CompareAndSwap(pl, nil)
		for _, it := range items {
			n := len(it.data)
			err := c.wsStrand.writePacket(it.data)
			ReleaseFrameBuf(it.data)
			if err != nil {
				_ = c.Close()
				return
			}
			c.wsWrites.Add(1)
			c.notifyWritten(n)
		}
		return
	}
}

// ServeDownlinkPlane attaches a server-side streaming HTTP response (h3/h2/h1) and pumps frames until closed.
func (c *PrismCarrier) ServeDownlinkPlane(ctx context.Context, lane string, gen uint64, w http.ResponseWriter, flusher http.Flusher) error {
	idx := PrismPlaneIndex(lane)
	if idx < 0 || c.closed.Load() {
		return net.ErrClosed
	}
	laneName := prismHTTPPlaneNames[idx]
	var dlMask *acrypto.WireMask
	if len(c.psk) > 0 {
		dm, err := acrypto.NewWireMask(c.psk, c.prismID, fmt.Sprintf("prism-%s-dl-%d", laneName, gen))
		if err != nil {
			return err
		}
		dlMask = dm
	}
	pl := &prismServerDLPlane{
		name:    laneName,
		idx:     idx,
		w:       w,
		flusher: flusher,
		dlMask:  dlMask,
		writeCh: make(chan []byte, 48),
		closeCh: make(chan struct{}),
	}
	prev := c.srvPlanes[idx].Swap(pl)
	if prev != nil {
		prev.close()
	}
	defer func() {
		pl.close()
		c.srvPlanes[idx].CompareAndSwap(pl, nil)
	}()

	var hdr [4]byte
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.closeCh:
			return net.ErrClosed
		case <-pl.closeCh:
			return net.ErrClosed
		case pkt := <-pl.writeCh:
			n := len(pkt)
			t0 := time.Now()
			binary.BigEndian.PutUint32(hdr[:], uint32(n))
			outBuf := AcquireFrameBuf(4 + n)[:4+n]
			copy(outBuf[:4], hdr[:])
			copy(outBuf[4:], pkt)
			if pl.dlMask != nil {
				pl.dlMask.XORKeyStream(outBuf, outBuf)
			}
			_, werr := pl.w.Write(outBuf)
			ReleaseFrameBuf(outBuf)
			if werr != nil {
				// Re-deliver seamlessly on WS primary so a recycled HTTP stream drops ZERO download frames!
				c.srvPlanes[idx].CompareAndSwap(pl, nil)
				fbErr := c.wsStrand.writePacket(pkt)
				ReleaseFrameBuf(pkt)
				if fbErr != nil {
					_ = c.Close()
					return fbErr
				}
				c.wsWrites.Add(1)
				c.notifyWritten(n)
				return werr
			}
			pl.flusher.Flush()
			ReleaseFrameBuf(pkt)
			dur := time.Since(t0)
			if prevNs := pl.ewmaNs.Load(); prevNs <= 0 {
				pl.ewmaNs.Store(dur.Nanoseconds())
			} else {
				pl.ewmaNs.Store((prevNs*3 + dur.Nanoseconds()) / 4)
			}
			pl.degraded.Store(dur > 160*time.Millisecond)
			switch idx {
			case prismIdxH3:
				c.h3Writes.Add(1)
			case prismIdxH2:
				c.h2Writes.Add(1)
			case prismIdxH1:
				c.h1Writes.Add(1)
			}
			c.notifyWritten(n)
		}
	}
}

// IngestUplinkPost decodes a stateless ChaCha20-masked POST batch on any secondary ALPN plane (h3/h2/h1).
func (c *PrismCarrier) IngestUplinkPost(ctx context.Context, lane string, seq uint64, express bool, r io.Reader) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	idx := PrismPlaneIndex(lane)
	if idx < 0 {
		return errors.New("aether/prism: invalid plane")
	}
	laneName := prismHTTPPlaneNames[idx]
	src := io.LimitReader(r, prismMaxPostBytes)
	if len(c.psk) > 0 {
		um, err := acrypto.NewWireMask(c.psk, c.prismID, fmt.Sprintf("prism-%s-ul-%d", laneName, seq))
		if err != nil {
			return err
		}
		src = &maskedReader{r: src, mask: um}
	}
	br := bufio.NewReaderSize(src, 64*1024)
	var hdr [4]byte
	for {
		_, err := io.ReadFull(br, hdr[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > prismMaxPacketBytes {
			return errors.New("aether/prism: invalid frame size")
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(br, pkt); err != nil {
			return err
		}
		dest := c.bulkReadCh
		if express || n <= HelixExpressMaxBytes {
			dest = c.expressReadCh
		}
		select {
		case dest <- pkt:
		case <-ctx.Done():
			return ctx.Err()
		case <-c.closeCh:
			return net.ErrClosed
		}
	}
}

func (c *PrismCarrier) readWSLoop() {
	defer func() { _ = c.Close() }()
	for {
		pkt, err := c.wsStrand.readPacket()
		if err != nil {
			return
		}
		dest := c.bulkReadCh
		if len(pkt) <= HelixExpressMaxBytes {
			dest = c.expressReadCh
		}
		select {
		case dest <- pkt:
		case <-c.closeCh:
			return
		}
	}
}

func (c *PrismCarrier) wsWriterLoop() {
	writeWS := func(pkt []byte) bool {
		n := len(pkt)
		err := c.wsStrand.writePacket(pkt)
		ReleaseFrameBuf(pkt)
		if err != nil {
			_ = c.Close()
			return false
		}
		c.wsWrites.Add(1)
		c.notifyWritten(n)
		return true
	}
	for {
		select {
		case <-c.closeCh:
			return
		case pkt := <-c.wsExpressCh:
			if !writeWS(pkt) {
				return
			}
			continue
		default:
		}
		select {
		case <-c.closeCh:
			return
		case pkt := <-c.wsExpressCh:
			if !writeWS(pkt) {
				return
			}
		case pkt := <-c.wsBulkCh:
			if !writeWS(pkt) {
				return
			}
		}
	}
}

func (c *PrismCarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

func (c *PrismCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *PrismCarrier) WritePacketPriority(data []byte, high bool) error {
	_, err := c.WritePacketLane(data, high)
	return err
}

// WritePacketLane implements intelligent Multi-ALPN Traffic-Class + Direction-Aware Routing
// and reports exact physical plane laneTag so V5 SACK never triggers cross-ALPN false fast-retransmits!
func (c *PrismCarrier) WritePacketLane(data []byte, high bool) (uint8, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n := len(data)

	// 1. EXPRESS / CONTROL / PING / DNS (high priority or tiny <=2KB):
	//    Always route onto the lowest-RTT uncongested Express plane (WS primary or H3 QUIC!).
	if high || n <= 2048 {
		// On client, if H3 (QUIC) is active, uncongested, and faster than WS, prefer H3 for zero-HoL interactive control
		if c.isClient {
			if h3 := c.cliPlanes[prismIdxH3].Load(); h3 != nil && h3.active.Load() && !h3.degraded.Load() && len(h3.ulCh) < 8 && c.wsStrand.degraded.Load() {
				select {
				case h3.ulCh <- prismULItem{data: data, express: true}:
					return prismLaneH3, nil
				default:
				}
			}
		}
		select {
		case c.wsExpressCh <- data:
			return prismLaneWSExpress, nil
		case <-c.closeCh:
			return 0, net.ErrClosed
		}
	}

	// 2. CLIENT -> SERVER (UPLOAD) MULTI-ALPN STEERING:
	//    - Medium interactive / media / stream requests (2KB..16KB): prefer H3 (QUIC) -> H2 -> WS
	//    - Bulk uploads (>16KB): asymmetric split across H2 + H3 + H1 so WS download ACK pipe stays 100% bloat-free!
	if c.isClient {
		if target := c.pickClientUploadPlane(n); target != nil {
			select {
			case target.ulCh <- prismULItem{data: data, express: n <= 8192}:
				return prismLaneTagForIdx(target.idx), nil
			default:
				// Plane queue full: spill cleanly onto WS bulk
			}
		}
		select {
		case c.wsBulkCh <- data:
			return prismLaneWSBulk, nil
		case <-c.closeCh:
			return 0, net.ErrClosed
		}
	}

	// 3. SERVER -> CLIENT (DOWNLOAD) MULTI-ALPN STEERING:
	//    - Images / Video / Streaming Bursts (2KB..36KB): prefer H3 (QUIC zero-HoL!) -> H2 -> WS
	//    - Bulk High-Speed Downloads (>36KB): EDT-weighted bonding across WS (h1.1 primary speed!) + H2 + H3 + H1!
	if target := c.pickServerDownloadPlane(n); target != nil {
		select {
		case target.writeCh <- data:
			return prismLaneTagForIdx(target.idx), nil
		default:
			// Secondary plane queue full: spill seamlessly onto WS bulk
		}
	}
	select {
	case c.wsBulkCh <- data:
		return prismLaneWSBulk, nil
	case <-c.closeCh:
		return 0, net.ErrClosed
	}
}

func (c *PrismCarrier) pickClientUploadPlane(pktLen int) *prismClientHTTPPlane {
	var best *prismClientHTTPPlane
	bestScore := int64(1 << 60)

	// Order preference: for media/interactive bursts <=16KB give H3 bonus; for bulk uploads give H2/H3/H1 balanced EDT!
	start := int(c.rrPick.Add(1) % 3)
	for off := 0; off < 3; off++ {
		i := (start + off) % 3
		pl := c.cliPlanes[i].Load()
		if pl == nil || !pl.active.Load() || pl.closed.Load() {
			continue
		}
		if len(pl.ulCh) >= cap(pl.ulCh)-4 {
			continue
		}
		score := int64(len(pl.ulCh))*14 + int64(pl.inFlightUL.Load())*20 + pl.ewmaNs.Load()/int64(time.Millisecond)
		if pl.degraded.Load() {
			score += 250
		}
		if pktLen <= 16*1024 && i == prismIdxH3 {
			score -= 25 // Zero-HoL QUIC preference for interactive/image/stream uploads
		}
		if score < bestScore {
			bestScore = score
			best = pl
		}
	}
	return best
}

func (c *PrismCarrier) pickServerDownloadPlane(pktLen int) *prismServerDLPlane {
	// Images / Video / Streaming Bursts (<=36KB): strongly prefer H3 (QUIC zero-TCP-HoL!), then H2!
	isMediaClass := pktLen <= 36*1024

	wsQ := int64(len(c.wsBulkCh))
	wsScore := wsQ*16 + c.wsStrand.writeEwmaNs.Load()/int64(time.Millisecond)
	if c.wsStrand.degraded.Load() {
		wsScore += 220
	}
	if isMediaClass {
		// Bias media/image chunks toward H3/H2 when available so TCP HoL never stalls parallel images!
		wsScore += 45
	} else {
		// For >36KB bulk downloads, WS (h1.1) gets a slight speed-affinity bonus while still bonding H2/H3 when WS queues!
		wsScore -= 10
	}

	var best *prismServerDLPlane
	bestScore := wsScore // Must beat WS's EDT score to offload off WS!

	start := int(c.rrPick.Add(1) % 3)
	for off := 0; off < 3; off++ {
		i := (start + off) % 3
		pl := c.srvPlanes[i].Load()
		if pl == nil || pl.closed.Load() {
			continue
		}
		if len(pl.writeCh) >= cap(pl.writeCh)-4 {
			continue
		}
		score := int64(len(pl.writeCh))*14 + pl.ewmaNs.Load()/int64(time.Millisecond)
		if pl.degraded.Load() {
			score += 240
		}
		if isMediaClass && i == prismIdxH3 {
			score -= 35 // Strong zero-HoL QUIC preference for Manhua images, video & streams!
		} else if isMediaClass && i == prismIdxH2 {
			score -= 15 // Multiplexed H2 second preference for concurrent images/video!
		}
		if score < bestScore {
			bestScore = score
			best = pl
		}
	}
	return best
}

func (c *PrismCarrier) ReadPacket() ([]byte, error) {
	// Strict Express priority: always deliver control/DNS/Ping before bulk payloads!
	select {
	case pkt := <-c.expressReadCh:
		return pkt, nil
	default:
	}
	select {
	case pkt := <-c.expressReadCh:
		return pkt, nil
	case pkt := <-c.bulkReadCh:
		return pkt, nil
	case <-c.closeCh:
		return nil, net.ErrClosed
	}
}

func (c *PrismCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		c.runCancel()
		if c.wsStrand != nil {
			c.wsStrand.close()
		}
		for i := 0; i < 3; i++ {
			if pl := c.cliPlanes[i].Swap(nil); pl != nil {
				pl.close()
			}
			if sp := c.srvPlanes[i].Swap(nil); sp != nil {
				sp.close()
			}
		}
	})
	return nil
}

// ActivePlanes returns a human-readable summary of currently live ALPN planes (e.g. "ws+h3+h2" or "ws+h2+h1").
func (c *PrismCarrier) ActivePlanes() string {
	var names []string
	if c.wsStrand != nil && !c.wsStrand.closed.Load() {
		names = append(names, "ws")
	}
	for i := 0; i < 3; i++ {
		if c.isClient {
			if pl := c.cliPlanes[i].Load(); pl != nil && pl.active.Load() && !pl.closed.Load() {
				names = append(names, pl.name)
			}
		} else {
			if sp := c.srvPlanes[i].Load(); sp != nil && !sp.closed.Load() {
				names = append(names, sp.name)
			}
		}
	}
	return strings.Join(names, "+")
}

func (c *PrismCarrier) CarrierID() uint64     { return c.id }
func (c *PrismCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *PrismCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *PrismCarrier) PrismID() string       { return c.prismID }
func (c *PrismCarrier) QueueLen() int {
	q := len(c.wsBulkCh)
	for i := 0; i < 3; i++ {
		if c.isClient {
			if pl := c.cliPlanes[i].Load(); pl != nil && !pl.closed.Load() {
				q += len(pl.ulCh)
			}
		} else {
			if sp := c.srvPlanes[i].Load(); sp != nil && !sp.closed.Load() {
				q += len(sp.writeCh)
			}
		}
	}
	return q
}
func (c *PrismCarrier) Degraded() bool {
	wsDeg := c.wsStrand != nil && c.wsStrand.degraded.Load()
	if !wsDeg {
		return false
	}
	for i := 0; i < 3; i++ {
		if c.isClient {
			if pl := c.cliPlanes[i].Load(); pl != nil && pl.active.Load() && !pl.degraded.Load() {
				return false
			}
		} else {
			if sp := c.srvPlanes[i].Load(); sp != nil && !sp.closed.Load() && !sp.degraded.Load() {
				return false
			}
		}
	}
	return true
}
func (c *PrismCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}
