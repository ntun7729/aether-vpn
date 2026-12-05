package carrier

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

const (
	// HelixExpressMaxBytes routes interactive/manhua-GET bursts (<=4KB) onto Strand A (Express TCP socket),
	// while larger bulk data (>4KB) flows on Strand B (Bulk TCP socket) to physically eliminate TCP bufferbloat!
	HelixExpressMaxBytes = 4096
	helixMaxPacketBytes  = 512 * 1024
	helixWriteTimeout    = 25 * time.Second
	helixReadTimeout     = 90 * time.Second
	helixHandshakeSlack  = 12 * time.Second
)

// HelixBindMAC computes the 16-hex HMAC authentication token binding Strand B to a Helix carrier ID.
func HelixBindMAC(psk []byte, helixID string) string {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("aether-helix-v1:" + helixID + ":strand-b"))
	return hex.EncodeToString(mac.Sum(nil)[:12])
}

// VerifyHelixBindMAC performs constant-time verification of a Strand B binding token.
func VerifyHelixBindMAC(psk []byte, helixID, got string) bool {
	if len(psk) == 0 || len(helixID) < 16 || len(got) != 24 {
		return false
	}
	want := HelixBindMAC(psk, helixID)
	return hmac.Equal([]byte(want), []byte(strings.ToLower(strings.TrimSpace(got))))
}

// helixStrand wraps one full-duplex binary WebSocket socket with directional ChaCha20 wire cloaking.
type helixStrand struct {
	ws               *websocket.Conn
	sendMask         *acrypto.WireMask
	recvMask         *acrypto.WireMask
	writeMu          sync.Mutex
	lastWriteDeadNs  int64
	lastReadDeadNs   int64
	closed           atomic.Bool
	closeOnce        sync.Once
	degraded         atomic.Bool
}

func newHelixStrand(ws *websocket.Conn, psk []byte, helixID, strandTag string, isClient bool) (*helixStrand, error) {
	if ws != nil && ws.UnderlyingConn() != nil {
		if tc, ok := ws.UnderlyingConn().(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
	}
	var sendMask, recvMask *acrypto.WireMask
	if len(psk) > 0 {
		c2s, err := acrypto.NewWireMask(psk, helixID, "helix-"+strandTag+"-c2s")
		if err != nil {
			return nil, err
		}
		s2c, err := acrypto.NewWireMask(psk, helixID, "helix-"+strandTag+"-s2c")
		if err != nil {
			return nil, err
		}
		if isClient {
			sendMask, recvMask = c2s, s2c
		} else {
			sendMask, recvMask = s2c, c2s
		}
	}
	ws.SetReadLimit(helixMaxPacketBytes + 64)
	return &helixStrand{
		ws:       ws,
		sendMask: sendMask,
		recvMask: recvMask,
	}, nil
}

func (st *helixStrand) writePacket(data []byte) error {
	if st == nil || st.closed.Load() {
		return net.ErrClosed
	}
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	if st.closed.Load() {
		return net.ErrClosed
	}
	out := data
	var pooled []byte
	if st.sendMask != nil {
		pooled = AcquireFrameBuf(len(data))[:len(data)]
		st.sendMask.XORKeyStream(pooled, data)
		out = pooled
	}
	t0 := time.Now()
	if t0.UnixNano()-st.lastWriteDeadNs > int64(2*time.Second) {
		_ = st.ws.SetWriteDeadline(t0.Add(helixWriteTimeout))
		st.lastWriteDeadNs = t0.UnixNano()
	}
	err := st.ws.WriteMessage(websocket.BinaryMessage, out)
	if pooled != nil {
		ReleaseFrameBuf(pooled)
	}
	if err != nil {
		st.close()
		return err
	}
	st.degraded.Store(time.Since(t0) > 120*time.Millisecond)
	return nil
}

func (st *helixStrand) readPacket() ([]byte, error) {
	if st == nil || st.closed.Load() {
		return nil, net.ErrClosed
	}
	for {
		now := time.Now()
		if now.UnixNano()-st.lastReadDeadNs > int64(2*time.Second) {
			_ = st.ws.SetReadDeadline(now.Add(helixReadTimeout))
			st.lastReadDeadNs = now.UnixNano()
		}
		msgType, msg, err := st.ws.ReadMessage()
		if err != nil {
			st.close()
			return nil, err
		}
		if msgType != websocket.BinaryMessage || len(msg) == 0 {
			continue
		}
		if st.recvMask != nil {
			st.recvMask.XORKeyStream(msg, msg)
		}
		return msg, nil
	}
}

func (st *helixStrand) close() {
	if st == nil {
		return
	}
	st.closeOnce.Do(func() {
		st.closed.Store(true)
		if st.ws != nil {
			_ = st.ws.Close()
		}
	})
}

// HelixCarrier implements Aether-Helix: a Dual-Strand Asymmetric Full-Duplex Stealth protocol.
//   - Strand A (Express Socket): carries ONLY high-priority control (Ping/DNS/StreamOpen/WindowUpdate)
//     and small interactive bursts (<=4KB, e.g., Manhua HTTP GETs & TLS handshakes), keeping its
//     kernel TCP send buffer permanently free of bulk download bufferbloat.
//   - Strand B (Bulk Socket): carries bulk payloads (>4KB) with independent TCP congestion control
//     and automatic self-healing if Strand B resets — Strand A keeps the session alive uninterrupted!
//   - Both strands apply per-strand PSK-derived ChaCha20 wire cloaking over GraphQL-WS camouflage.
type HelixCarrier struct {
	id        uint64
	helixID   string
	endpoint  Endpoint
	psk       []byte
	isClient  bool
	dialURLB  string
	dialTO    time.Duration

	strandA   *helixStrand
	strandB   atomic.Pointer[helixStrand]
	bHealing  atomic.Bool

	expressCh     chan []byte
	bulkCh        chan []byte
	expressReadCh chan []byte
	bulkReadCh    chan []byte

	onWritten atomic.Value // func(int)
	closeOnce sync.Once
	closed    atomic.Bool
	closeCh   chan struct{}

	// Telemetry counters for tests/diagnostics
	strandAWrites atomic.Uint64
	strandBWrites atomic.Uint64
}

func buildHelixURL(ep Endpoint, helixID, strand, sig string) (string, string, string, error) {
	dialURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	u, err := url.Parse(dialURL)
	if err != nil {
		return "", "", "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	if !strings.HasSuffix(u.Path, "/helix") {
		u.Path = strings.TrimSuffix(u.Path, "/") + "/helix"
	}
	q := u.Query()
	q.Set("h", helixID)
	q.Set("s", strand)
	if sig != "" {
		q.Set("sig", sig)
	}
	u.RawQuery = q.Encode()

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "ws" {
			port = "80"
		} else {
			port = "443"
		}
	}
	return u.String(), host, port, nil
}

func dialHelixWS(ctx context.Context, ep Endpoint, wsURL, host, port string, timeout time.Duration) (*websocket.Conn, error) {
	dialer := &websocket.Dialer{
		HandshakeTimeout:  timeout,
		ReadBufferSize:    256 * 1024,
		WriteBufferSize:   256 * 1024,
		WriteBufferPool:   wsWritePool,
		EnableCompression: false,
		Subprotocols:      []string{"graphql-transport-ws"},
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return DialStealthTCP(dctx, ep, network, addr, port, timeout)
		},
		NetDialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return DialStealthTLS(dctx, ep, network, addr, host, port, []string{"http/1.1"}, timeout)
		},
	}
	headers := http.Header{}
	applyStealthHeaders(headers, ep)
	if hh := strings.TrimSpace(ep.HostHeader); hh != "" {
		headers.Set("Host", hh)
	}
	wsConn, resp, err := dialer.DialContext(ctx, wsURL, headers)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	if wsConn.Subprotocol() != "graphql-transport-ws" {
		_ = wsConn.Close()
		return nil, errors.New("aether/helix: server did not negotiate helix subprotocol")
	}
	return wsConn, nil
}

// DialHelix opens a client-side Aether-Helix Dual-Strand carrier:
//   - Strand A connects synchronously in 1 RTT for immediate handshake & Express traffic.
//   - Strand B attaches asynchronously in parallel right after Strand A connects.
func DialHelix(ctx context.Context, ep Endpoint, timeout time.Duration) (*HelixCarrier, error) {
	ep = ResolveEndpointPersona(ep)
	ep.Transport = "helix"
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	helixID := hex.EncodeToString(rnd[:]) // 24 hex chars
	psk := []byte(strings.TrimSpace(ep.PSK))

	urlA, host, port, err := buildHelixURL(ep, helixID, "a", "")
	if err != nil {
		return nil, err
	}
	sigB := HelixBindMAC(psk, helixID)
	urlB, _, _, err := buildHelixURL(ep, helixID, "b", sigB)
	if err != nil {
		return nil, err
	}

	wsA, err := dialHelixWS(ctx, ep, urlA, host, port, timeout)
	if err != nil {
		return nil, fmt.Errorf("aether/helix strand-a dial %s: %w", ep.Name, err)
	}
	stA, err := newHelixStrand(wsA, psk, helixID, "a", true)
	if err != nil {
		_ = wsA.Close()
		return nil, err
	}

	hc := &HelixCarrier{
		id:        nextCarrierID.Add(1),
		helixID:   helixID,
		endpoint:  ep,
		psk:       psk,
		isClient:  true,
		dialURLB:  urlB,
		dialTO:    timeout,
		strandA:       stA,
		expressCh:     make(chan []byte, 256),
		bulkCh:        make(chan []byte, 16),
		expressReadCh: make(chan []byte, 256),
		bulkReadCh:    make(chan []byte, 256),
		closeCh:       make(chan struct{}),
	}

	go hc.readStrandLoop(stA, true)
	go hc.expressWriterLoop()
	go hc.bulkWriterLoop()
	go hc.attachStrandB(host, port)
	return hc, nil
}

// NewServerHelixCarrier wraps Strand A on the server side; Strand B can be bound dynamically via AttachServerStrandB.
func NewServerHelixCarrier(wsA *websocket.Conn, psk []byte, helixID string, ep Endpoint) (*HelixCarrier, error) {
	ep.Transport = "helix"
	stA, err := newHelixStrand(wsA, psk, helixID, "a", false)
	if err != nil {
		return nil, err
	}
	hc := &HelixCarrier{
		id:        nextCarrierID.Add(1),
		helixID:   helixID,
		endpoint:  ep,
		psk:       append([]byte(nil), psk...),
		isClient:  false,
		strandA:       stA,
		expressCh:     make(chan []byte, 256),
		bulkCh:        make(chan []byte, 16),
		expressReadCh: make(chan []byte, 256),
		bulkReadCh:    make(chan []byte, 256),
		closeCh:       make(chan struct{}),
	}
	go hc.readStrandLoop(stA, true)
	go hc.expressWriterLoop()
	go hc.bulkWriterLoop()
	return hc, nil
}

// AttachServerStrandB binds an authenticated Strand B WebSocket onto an existing server HelixCarrier.
func (c *HelixCarrier) AttachServerStrandB(wsB *websocket.Conn) error {
	if c.closed.Load() {
		_ = wsB.Close()
		return net.ErrClosed
	}
	stB, err := newHelixStrand(wsB, c.psk, c.helixID, "b", false)
	if err != nil {
		_ = wsB.Close()
		return err
	}
	prev := c.strandB.Swap(stB)
	if prev != nil {
		prev.close()
	}
	go c.readStrandLoop(stB, false)
	return nil
}

func (c *HelixCarrier) attachStrandB(host, port string) {
	if !c.isClient || c.closed.Load() {
		return
	}
	if !c.bHealing.CompareAndSwap(false, true) {
		return
	}
	defer c.bHealing.Store(false)

	for attempt := 0; attempt < 4 && !c.closed.Load(); attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * 400 * time.Millisecond)
			select {
			case <-timer.C:
			case <-c.closeCh:
				timer.Stop()
				return
			}
		}
		dctx, cancel := context.WithTimeout(context.Background(), c.dialTO)
		stopClose := context.AfterFunc(dctx, func() {})
		wsB, err := dialHelixWS(dctx, c.endpoint, c.dialURLB, host, port, c.dialTO)
		stopClose()
		cancel()
		if err != nil {
			continue
		}
		if c.closed.Load() {
			_ = wsB.Close()
			return
		}
		stB, err := newHelixStrand(wsB, c.psk, c.helixID, "b", true)
		if err != nil {
			_ = wsB.Close()
			continue
		}
		prev := c.strandB.Swap(stB)
		if prev != nil {
			prev.close()
		}
		go c.readStrandLoop(stB, false)
		return
	}
}

func (c *HelixCarrier) readStrandLoop(st *helixStrand, isPrimary bool) {
	defer func() {
		st.close()
		if isPrimary {
			_ = c.Close()
		} else {
			c.strandB.CompareAndSwap(st, nil)
			if c.isClient && !c.closed.Load() {
				if u, err := url.Parse(c.dialURLB); err == nil {
					h := u.Hostname()
					p := u.Port()
					if p == "" {
						if u.Scheme == "ws" {
							p = "80"
						} else {
							p = "443"
						}
					}
					go c.attachStrandB(h, p)
				}
			}
		}
	}()

	destCh := c.bulkReadCh
	if isPrimary {
		destCh = c.expressReadCh
	}
	for {
		pkt, err := st.readPacket()
		if err != nil {
			return
		}
		select {
		case destCh <- pkt:
		case <-c.closeCh:
			return
		}
	}
}

func (c *HelixCarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

func (c *HelixCarrier) expressWriterLoop() {
	for {
		select {
		case <-c.closeCh:
			return
		case pkt := <-c.expressCh:
			n := len(pkt)
			err := c.strandA.writePacket(pkt)
			ReleaseFrameBuf(pkt)
			if err != nil {
				_ = c.Close()
				return
			}
			c.strandAWrites.Add(1)
			c.notifyWritten(n)
		}
	}
}

func (c *HelixCarrier) bulkWriterLoop() {
	for {
		select {
		case <-c.closeCh:
			return
		case pkt := <-c.bulkCh:
			n := len(pkt)
			target := c.strandB.Load()
			var err error
			if target != nil && !target.closed.Load() {
				err = target.writePacket(pkt)
				if err != nil {
					// Strand B dropped mid-write: clear it and seamlessly deliver on Strand A so zero frames drop!
					c.strandB.CompareAndSwap(target, nil)
					err = c.strandA.writePacket(pkt)
					if err == nil {
						c.strandAWrites.Add(1)
					}
				} else {
					c.strandBWrites.Add(1)
				}
			} else {
				err = c.strandA.writePacket(pkt)
				if err == nil {
					c.strandAWrites.Add(1)
				}
			}
			ReleaseFrameBuf(pkt)
			if err != nil {
				_ = c.Close()
				return
			}
			c.notifyWritten(n)
		}
	}
}

func (c *HelixCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *HelixCarrier) WritePacketPriority(data []byte, high bool) error {
	if c.closed.Load() {
		return net.ErrClosed
	}

	// Physical Dual-Strand QoS Routing (zero-copy ownership matching WS/Turbo/Media/H3):
	// Express/Control AND small interactive bursts (<=4KB: Manhua GETs, TLS ClientHello, DNS, Ping)
	// go to Strand A (empty TCP buffer). Large bulk chunks (>4KB) go to Strand B!
	if high || len(data) <= HelixExpressMaxBytes {
		select {
		case c.expressCh <- data:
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

func (c *HelixCarrier) ReadPacket() ([]byte, error) {
	// Strict Strand-A priority: always deliver Express packets before queued Strand-B bulk packets!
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

func (c *HelixCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		if c.strandA != nil {
			c.strandA.close()
		}
		if stB := c.strandB.Swap(nil); stB != nil {
			stB.close()
		}
	})
	return nil
}

func (c *HelixCarrier) CarrierID() uint64     { return c.id }
func (c *HelixCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *HelixCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *HelixCarrier) QueueLen() int         { return len(c.bulkCh) }
func (c *HelixCarrier) HasStrandB() bool {
	stB := c.strandB.Load()
	return stB != nil && !stB.closed.Load()
}
func (c *HelixCarrier) Degraded() bool {
	if c.strandA != nil && c.strandA.degraded.Load() {
		return true
	}
	if stB := c.strandB.Load(); stB != nil && stB.degraded.Load() {
		return true
	}
	return false
}
func (c *HelixCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

// HelixID returns the carrier's unique Dual-Strand binding ID.
func (c *HelixCarrier) HelixID() string { return c.helixID }

// ErrHelixAuth is returned when a Strand B binding fails HMAC verification.
var ErrHelixAuth = errors.New("aether/helix: invalid strand-b auth")
