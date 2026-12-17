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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

const (
	// HelixExpressMaxBytes routes interactive/manhua-GET bursts (<=4KB) onto Strand A (Express TCP socket),
	// while larger bulk data (>4KB) flows on Auto-Adaptive Multi-Strand Bulk sockets (B0/B1/B2) to physically
	// eliminate TCP bufferbloat and multiply aggregate speed!
	HelixExpressMaxBytes = 4096
	helixMaxBulkStrands  = 3 // B0 (always-on), B1 & B2 (auto-adaptive scale-up under load, scale-down when idle)
	helixMaxPacketBytes  = 512 * 1024
	helixWriteTimeout    = 25 * time.Second
	helixReadTimeout     = 90 * time.Second
)

var (
	helixBulkStrandNames = [helixMaxBulkStrands]string{"b", "b1", "b2"}
	activeClientHelix    atomic.Int32 // Session-budget counter so 4 carriers on 16 Mbps Wi-Fi never over-spawn 16 strands!
)

// HelixBindMAC computes the 24-hex HMAC authentication token binding Strand B0 ("b") to a Helix carrier ID.
func HelixBindMAC(psk []byte, helixID string) string {
	return HelixBindMACForStrand(psk, helixID, "b")
}

// HelixBindMACForStrand computes the 24-hex HMAC authentication token binding a named bulk strand ("b", "b1", "b2").
// For strand=="b", output is byte-for-byte identical to v13 HelixBindMAC for seamless rolling-upgrade compatibility.
func HelixBindMACForStrand(psk []byte, helixID, strand string) string {
	mac := hmac.New(sha256.New, psk)
	tag := "strand-b"
	if s := strings.ToLower(strings.TrimSpace(strand)); s != "" && s != "b" {
		tag = "strand-" + s
	}
	mac.Write([]byte("aether-helix-v1:" + helixID + ":" + tag))
	return hex.EncodeToString(mac.Sum(nil)[:12])
}

// HelixBindMACForStrandGen binds a named bulk strand + monotonic reconnect generation so
// re-attached B0/B1/B2 sockets NEVER reuse ChaCha20 WireMask keystreams.
// When gen == 0, output is identical to HelixBindMACForStrand for rolling-upgrade compatibility.
func HelixBindMACForStrandGen(psk []byte, helixID, strand string, gen uint64) string {
	if gen == 0 {
		return HelixBindMACForStrand(psk, helixID, strand)
	}
	mac := hmac.New(sha256.New, psk)
	tag := "strand-b"
	if s := strings.ToLower(strings.TrimSpace(strand)); s != "" && s != "b" {
		tag = "strand-" + s
	}
	mac.Write([]byte("aether-helix-v1:" + helixID + ":" + tag + ":g" + strconv.FormatUint(gen, 10)))
	return hex.EncodeToString(mac.Sum(nil)[:12])
}

// VerifyHelixBindMAC performs constant-time verification of a Strand B0 binding token.
func VerifyHelixBindMAC(psk []byte, helixID, got string) bool {
	return VerifyHelixBindMACForStrand(psk, helixID, "b", got)
}

// VerifyHelixBindMACForStrand performs constant-time verification of a named bulk strand ("b", "b1", "b2") token.
func VerifyHelixBindMACForStrand(psk []byte, helixID, strand, got string) bool {
	return VerifyHelixBindMACForStrandGen(psk, helixID, strand, 0, got)
}

// VerifyHelixBindMACForStrandGen verifies a bulk strand binding token for a specific generation (gen=0 for initial).
func VerifyHelixBindMACForStrandGen(psk []byte, helixID, strand string, gen uint64, got string) bool {
	if len(psk) == 0 || len(helixID) < 16 || len(got) != 24 {
		return false
	}
	want := HelixBindMACForStrandGen(psk, helixID, strand, gen)
	return hmac.Equal([]byte(want), []byte(strings.ToLower(strings.TrimSpace(got))))
}

// HelixBulkSlotIndex maps a strand name ("b", "b1", "b2") to its slot index (0..2), or -1 if invalid.
func HelixBulkSlotIndex(strand string) int {
	switch strings.ToLower(strings.TrimSpace(strand)) {
	case "b", "b0":
		return 0
	case "b1":
		return 1
	case "b2":
		return 2
	default:
		return -1
	}
}

// helixStrand wraps one full-duplex binary WebSocket socket with directional ChaCha20 wire cloaking
// and live EWMA write-latency tracking for EDT multi-strand scheduling.
type helixStrand struct {
	ws              *websocket.Conn
	sendMask        *acrypto.WireMask
	recvMask        *acrypto.WireMask
	writeMu         sync.Mutex
	lastWriteDeadNs int64
	lastReadDeadNs  atomic.Int64
	gotFirst        atomic.Bool
	writeEwmaNs     atomic.Int64
	closed          atomic.Bool
	closeOnce       sync.Once
	degraded        atomic.Bool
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
	st := &helixStrand{
		ws:       ws,
		sendMask: sendMask,
		recvMask: recvMask,
	}
	ws.SetPongHandler(func(string) error {
		now := time.Now()
		_ = ws.SetReadDeadline(now.Add(helixReadTimeout))
		st.lastReadDeadNs.Store(now.UnixNano())
		st.degraded.Store(false)
		return nil
	})
	return st, nil
}

func (st *helixStrand) writePing() error {
	if st == nil || st.closed.Load() {
		return net.ErrClosed
	}
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	if st.closed.Load() {
		return net.ErrClosed
	}
	t0 := time.Now()
	_ = st.ws.SetWriteDeadline(t0.Add(10 * time.Second))
	st.lastWriteDeadNs = 0
	if err := st.ws.WriteMessage(websocket.PingMessage, nil); err != nil {
		st.close()
		return err
	}
	return nil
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
	dur := time.Since(t0)
	durNs := dur.Nanoseconds()
	if prev := st.writeEwmaNs.Load(); prev <= 0 {
		st.writeEwmaNs.Store(durNs)
	} else {
		st.writeEwmaNs.Store((prev*3 + durNs) / 4)
	}
	st.degraded.Store(dur > 600*time.Millisecond)
	return nil
}

func (st *helixStrand) readPacket(preHandshakeTimeout bool) ([]byte, error) {
	if st == nil || st.closed.Load() {
		return nil, net.ErrClosed
	}
	for {
		now := time.Now()
		if preHandshakeTimeout && !st.gotFirst.Load() {
			_ = st.ws.SetReadDeadline(now.Add(12 * time.Second))
			st.lastReadDeadNs.Store(0)
		} else if now.UnixNano()-st.lastReadDeadNs.Load() > int64(2*time.Second) {
			_ = st.ws.SetReadDeadline(now.Add(helixReadTimeout))
			st.lastReadDeadNs.Store(now.UnixNano())
		}
		msgType, msg, err := st.ws.ReadMessage()
		if err != nil {
			st.close()
			return nil, err
		}
		if msgType != websocket.BinaryMessage || len(msg) == 0 {
			continue
		}
		if !st.gotFirst.Swap(true) {
			t := time.Now()
			_ = st.ws.SetReadDeadline(t.Add(helixReadTimeout))
			st.lastReadDeadNs.Store(t.UnixNano())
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

// HelixCarrier implements Aether-Helix v2: an Auto-Adaptive Multi-Strand Full-Duplex Stealth protocol.
//   - Strand A (Express Socket, laneTag=0): carries ONLY high-priority control (Ping/DNS/StreamOpen/WindowUpdate)
//     and small interactive bursts (<=4KB, dynamically up to 6KB when uncongested), keeping its kernel TCP send
//     buffer permanently free of bulk download bufferbloat!
//   - Strands B0..B2 (Auto-Adaptive Bulk Pool, laneTag=1..3):
//   - B0 attaches immediately in parallel after Strand A (100% compatible with v13 servers).
//   - Under sustained bulk load (>400 KB/s or queue backup), Helix v2 automatically scales up B1 and B2
//     to multiply TCP congestion windows and maximize aggregate download/upload speed!
//   - When idle (>35s), B1/B2 gracefully wind down to save mobile battery & sockets.
//   - Each bulk slot runs its own independent writer goroutine + EDT latency-weighted scheduler,
//     and implements LaneAwareConn so session SACK experiences ZERO cross-strand false fast-retransmits!
type HelixCarrier struct {
	id       uint64
	helixID  string
	endpoint Endpoint
	psk      []byte
	isClient bool
	dialHost string
	dialPort string
	dialTO   time.Duration

	strandA  *helixStrand
	bSlots   [helixMaxBulkStrands]atomic.Pointer[helixStrand]
	bHealing [helixMaxBulkStrands]atomic.Bool
	bGen     [helixMaxBulkStrands]atomic.Uint64
	bWriteCh [helixMaxBulkStrands]chan []byte
	bPickRR  atomic.Uint64

	expressCh     chan []byte
	expressReadCh chan []byte
	bulkReadCh    chan []byte

	// Auto-adaptive scaling telemetry
	bulkBytesWin  atomic.Uint64
	lastBulkAtNs  atomic.Int64
	b1Unsupported atomic.Bool

	onWritten atomic.Value // func(int)
	closeOnce sync.Once
	closed    atomic.Bool
	closeCh   chan struct{}
	runCtx    context.Context
	runCancel context.CancelFunc

	// Telemetry counters for tests/diagnostics
	strandAWrites atomic.Uint64
	strandBWrites atomic.Uint64
}

func buildHelixURL(ep Endpoint, helixID, strand, sig string, gen uint64) (string, string, string, error) {
	dialURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	if ep.TOTPEnabled && strings.TrimSpace(ep.PSK) != "" {
		dialURL = RefreshTOTPURL(dialURL, ep, "/helix")
	}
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
	if gen > 0 {
		q.Set("g", strconv.FormatUint(gen, 10))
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
	// CRITICAL: WebSocket RFC 6455 Upgrade requires HTTP/1.1; override ALPNMode so alpn_mode="h2" never breaks Helix!
	epWS := ep
	epWS.ALPNMode = "http/1.1"
	dialer := &websocket.Dialer{
		HandshakeTimeout:  timeout,
		ReadBufferSize:    256 * 1024,
		WriteBufferSize:   256 * 1024,
		WriteBufferPool:   wsWritePool,
		EnableCompression: false,
		Subprotocols:      []string{"graphql-transport-ws"},
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return DialStealthTCP(dctx, epWS, network, addr, port, timeout)
		},
		NetDialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return DialStealthTLS(dctx, epWS, network, addr, host, port, []string{"http/1.1"}, timeout)
		},
	}
	headers := http.Header{}
	applyStealthHeaders(headers, epWS)
	if hh := strings.TrimSpace(epWS.HostHeader); hh != "" {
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

// DialHelix opens a client-side Aether-Helix v2 Auto-Adaptive Multi-Strand carrier:
//   - Strand A connects synchronously in 1 RTT for immediate handshake & Express traffic.
//   - Strand B0 attaches asynchronously in parallel right after Strand A connects.
//   - Strands B1 & B2 scale up automatically under sustained bulk traffic and wind down when idle!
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

	urlA, host, port, err := buildHelixURL(ep, helixID, "a", "", 0)
	if err != nil {
		return nil, err
	}

	firstTO := timeout / 2
	if firstTO < 3*time.Second {
		firstTO = timeout
	} else if firstTO > 4*time.Second {
		firstTO = 4 * time.Second
	}
	fctx, fcancel := context.WithTimeout(ctx, firstTO)
	wsA, err := dialHelixWS(fctx, ep, urlA, host, port, firstTO)
	fcancel()
	if err != nil && ctx.Err() == nil && firstTO < timeout {
		// Retry once on transient dropped SYN/TLS packet so Helix never burns the full dial timeout on one stall.
		wsA, err = dialHelixWS(ctx, ep, urlA, host, port, timeout-firstTO)
	}
	if err != nil {
		return nil, fmt.Errorf("aether/helix strand-a dial %s: %w", ep.Name, err)
	}
	stA, err := newHelixStrand(wsA, psk, helixID, "a", true)
	if err != nil {
		_ = wsA.Close()
		return nil, err
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	hc := &HelixCarrier{
		id:            nextCarrierID.Add(1),
		helixID:       helixID,
		endpoint:      ep,
		psk:           psk,
		isClient:      true,
		dialHost:      host,
		dialPort:      port,
		dialTO:        timeout,
		strandA:       stA,
		expressCh:     make(chan []byte, 256),
		expressReadCh: make(chan []byte, 256),
		bulkReadCh:    make(chan []byte, 512),
		closeCh:       make(chan struct{}),
		runCtx:        runCtx,
		runCancel:     runCancel,
	}
	for i := 0; i < helixMaxBulkStrands; i++ {
		hc.bWriteCh[i] = make(chan []byte, 12)
	}

	go hc.readStrandLoop(stA, -1)
	go hc.expressWriterLoop()
	for i := 0; i < helixMaxBulkStrands; i++ {
		go hc.bulkSlotWriterLoop(i)
	}
	activeClientHelix.Add(1)
	go hc.attachBulkSlot(0)
	go hc.scaleControllerLoop()
	go hc.keepaliveLoop()
	return hc, nil
}

// NewServerHelixCarrier wraps Strand A on the server side; Bulk Strands B0..B2 bind dynamically via AttachServerStrand.
func NewServerHelixCarrier(wsA *websocket.Conn, psk []byte, helixID string, ep Endpoint) (*HelixCarrier, error) {
	ep.Transport = "helix"
	stA, err := newHelixStrand(wsA, psk, helixID, "a", false)
	if err != nil {
		return nil, err
	}
	hc := &HelixCarrier{
		id:            nextCarrierID.Add(1),
		helixID:       helixID,
		endpoint:      ep,
		psk:           append([]byte(nil), psk...),
		isClient:      false,
		strandA:       stA,
		expressCh:     make(chan []byte, 256),
		expressReadCh: make(chan []byte, 256),
		bulkReadCh:    make(chan []byte, 512),
		closeCh:       make(chan struct{}),
	}
	for i := 0; i < helixMaxBulkStrands; i++ {
		hc.bWriteCh[i] = make(chan []byte, 12)
	}
	go hc.readStrandLoop(stA, -1)
	go hc.expressWriterLoop()
	for i := 0; i < helixMaxBulkStrands; i++ {
		go hc.bulkSlotWriterLoop(i)
	}
	return hc, nil
}

// AttachServerStrandB binds an authenticated Strand B0 ("b") WebSocket onto an existing server HelixCarrier.
func (c *HelixCarrier) AttachServerStrandB(wsB *websocket.Conn) error {
	return c.AttachServerStrand("b", wsB)
}

// AttachServerStrand binds an authenticated bulk strand ("b", "b1", or "b2") onto a server HelixCarrier (gen=0).
func (c *HelixCarrier) AttachServerStrand(strand string, wsB *websocket.Conn) error {
	return c.AttachServerStrandGen(strand, 0, wsB)
}

// AttachServerStrandGen binds an authenticated bulk strand + reconnect generation onto a server HelixCarrier.
func (c *HelixCarrier) AttachServerStrandGen(strand string, gen uint64, wsB *websocket.Conn) error {
	if c.closed.Load() {
		_ = wsB.Close()
		return net.ErrClosed
	}
	slot := HelixBulkSlotIndex(strand)
	if slot < 0 || slot >= helixMaxBulkStrands {
		_ = wsB.Close()
		return ErrHelixAuth
	}
	tag := helixBulkStrandNames[slot]
	wireTag := tag
	if gen > 0 {
		wireTag = tag + "-g" + strconv.FormatUint(gen, 10)
	}
	stB, err := newHelixStrand(wsB, c.psk, c.helixID, wireTag, false)
	if err != nil {
		_ = wsB.Close()
		return err
	}
	prev := c.bSlots[slot].Swap(stB)
	if prev != nil {
		prev.close()
	}
	// Re-check closed AFTER Swap to prevent leaked socket/goroutine if Close() raced right before Swap!
	if c.closed.Load() {
		if c.bSlots[slot].CompareAndSwap(stB, nil) {
			stB.close()
		}
		return net.ErrClosed
	}
	go c.readStrandLoop(stB, slot)
	return nil
}

func (c *HelixCarrier) attachBulkSlot(slot int) {
	if !c.isClient || c.closed.Load() || slot < 0 || slot >= helixMaxBulkStrands {
		return
	}
	if slot > 0 && c.b1Unsupported.Load() {
		return
	}
	if !c.bHealing[slot].CompareAndSwap(false, true) {
		return
	}
	defer c.bHealing[slot].Store(false)

	strandTag := helixBulkStrandNames[slot]
	maxAttempts := 4
	if slot > 0 {
		maxAttempts = 2
	}

	for attempt := 0; attempt < maxAttempts && !c.closed.Load(); attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * 400 * time.Millisecond)
			select {
			case <-timer.C:
			case <-c.closeCh:
				timer.Stop()
				return
			}
		}
		// Monotonic generation per slot attach guarantees zero ChaCha20 WireMask keystream reuse on reconnect!
		gen := c.bGen[slot].Add(1) - 1
		sig := HelixBindMACForStrandGen(c.psk, c.helixID, strandTag, gen)
		urlB, host, port, err := buildHelixURL(c.endpoint, c.helixID, strandTag, sig, gen)
		if err != nil {
			return
		}
		dctx, cancel := context.WithTimeout(c.runCtx, c.dialTO)
		wsB, err := dialHelixWS(dctx, c.endpoint, urlB, host, port, c.dialTO)
		cancel()
		if err != nil {
			// Only mark b1/b2 unsupported on explicit HTTP non-101 handshake rejection (legacy v13 server / decoy),
			// NOT on transient mobile network timeouts!
			if slot > 0 && attempt == maxAttempts-1 && (errors.Is(err, websocket.ErrBadHandshake) || strings.Contains(err.Error(), "subprotocol")) {
				c.b1Unsupported.Store(true)
			}
			continue
		}
		if c.closed.Load() {
			_ = wsB.Close()
			return
		}
		wireTag := strandTag
		if gen > 0 {
			wireTag = strandTag + "-g" + strconv.FormatUint(gen, 10)
		}
		stB, err := newHelixStrand(wsB, c.psk, c.helixID, wireTag, true)
		if err != nil {
			_ = wsB.Close()
			continue
		}
		prev := c.bSlots[slot].Swap(stB)
		if prev != nil {
			// Grace-drain prev strand briefly so any in-flight bulkSlotWriterLoop write finishes cleanly
			// instead of racing into "use of closed network connection".
			time.AfterFunc(400*time.Millisecond, prev.close)
		}
		if c.closed.Load() {
			if c.bSlots[slot].CompareAndSwap(stB, nil) {
				stB.close()
			}
			return
		}
		go c.readStrandLoop(stB, slot)
		return
	}
}

// keepaliveLoop sends WebSocket Pings every 45s across Strand A and active bulk strands so idle B0 sockets
// never hit the 90s read timeout and churn reconnects while idle.
func (c *HelixCarrier) keepaliveLoop() {
	ticker := time.NewTicker(45 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-c.closeCh:
			return
		case <-ticker.C:
			if c.strandA != nil && !c.strandA.closed.Load() {
				if err := c.strandA.writePing(); err != nil {
					_ = c.Close()
					return
				}
			}
			for i := 0; i < helixMaxBulkStrands; i++ {
				if st := c.slotStrand(i); st != nil {
					if err := st.writePing(); err != nil {
						c.bSlots[i].CompareAndSwap(st, nil)
					}
				}
			}
		}
	}
}

// scaleControllerLoop dynamically scales Bulk Strands (1 -> 2 -> 3) under sustained load
// and winds extra strands (B2/B1) down after 35s idle to save battery & server sockets.
func (c *HelixCarrier) scaleControllerLoop() {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	highLoadTicks := 0
	ultraLoadTicks := 0
	for {
		select {
		case <-c.closeCh:
			return
		case now := <-ticker.C:
			if c.b1Unsupported.Load() {
				continue
			}
			winBytes := c.bulkBytesWin.Swap(0)
			bps := winBytes * 2 // 500ms window -> bytes/sec
			qLen := c.QueueLen()

			// Helix v2.1 Socket-Budget Cap: when >= 2 parallel Helix carriers are already open
			// (e.g. Carriers=2..4 -> 4..8 sockets already), only scale up B1/B2 on high-bandwidth
			// links with genuine per-carrier queue buildup so parallel carriers never thrash CWND!
			parallelHelix := int(activeClientHelix.Load())
			b1ThreshBps := uint64(400 * 1024)
			b2ThreshBps := uint64(1200 * 1024)
			b1ThreshQ := 4
			b2ThreshQ := 8
			if parallelHelix >= 2 {
				b1ThreshBps = 2400 * 1024 // Require >19.2 Mbps on THIS carrier alone
				b2ThreshBps = 4800 * 1024
				b1ThreshQ = 8
				b2ThreshQ = 10
			}

			if bps >= b1ThreshBps || qLen >= b1ThreshQ {
				highLoadTicks++
			} else {
				highLoadTicks = 0
			}
			if bps >= b2ThreshBps || qLen >= b2ThreshQ {
				ultraLoadTicks++
			} else {
				ultraLoadTicks = 0
			}

			// Scale up B1 when sustained > 400 KB/s or queue backing up for >= 500ms
			if highLoadTicks >= 1 && c.slotStrand(1) == nil && !c.bHealing[1].Load() {
				go c.attachBulkSlot(1)
			}
			// Scale up B2 when sustained > 1.2 MB/s or heavy queue backup while B1 is active
			if ultraLoadTicks >= 2 && c.slotStrand(1) != nil && c.slotStrand(2) == nil && !c.bHealing[2].Load() {
				go c.attachBulkSlot(2)
			}

			// Scale down B2/B1 after 35s of low/idle bulk traffic (with 400ms grace drain for in-flight writes)
			lastNs := c.lastBulkAtNs.Load()
			if lastNs > 0 && now.UnixNano()-lastNs > int64(35*time.Second) {
				if st2 := c.bSlots[2].Swap(nil); st2 != nil {
					time.AfterFunc(400*time.Millisecond, st2.close)
				}
				if now.UnixNano()-lastNs > int64(45*time.Second) {
					if st1 := c.bSlots[1].Swap(nil); st1 != nil {
						time.AfterFunc(400*time.Millisecond, st1.close)
					}
				}
			}
		}
	}
}

func (c *HelixCarrier) slotStrand(slot int) *helixStrand {
	if slot < 0 || slot >= helixMaxBulkStrands {
		return nil
	}
	st := c.bSlots[slot].Load()
	if st != nil && !st.closed.Load() {
		return st
	}
	return nil
}

func (c *HelixCarrier) readStrandLoop(st *helixStrand, slot int) {
	isPrimary := slot < 0
	defer func() {
		st.close()
		if isPrimary {
			_ = c.Close()
		} else {
			c.bSlots[slot].CompareAndSwap(st, nil)
			// Always self-heal primary bulk strand B0; B1/B2 re-attach on demand via scaleControllerLoop.
			if slot == 0 && c.isClient && !c.closed.Load() {
				go c.attachBulkSlot(0)
			}
		}
	}()

	destCh := c.bulkReadCh
	if isPrimary {
		destCh = c.expressReadCh
	}
	for {
		pkt, err := st.readPacket(isPrimary)
		if err != nil {
			return
		}
		// Count downlink bulk traffic too so download-heavy workloads scale up B1/B2 and never wind down mid-download!
		if !isPrimary && len(pkt) > 0 {
			c.bulkBytesWin.Add(uint64(len(pkt)))
			c.lastBulkAtNs.Store(time.Now().UnixNano())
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

func (c *HelixCarrier) writeFallbackBulk(failedSlot int, pkt []byte) error {
	// Try any surviving bulk strand first so Strand A stays 100% bloat-free!
	for i := 0; i < helixMaxBulkStrands; i++ {
		if i == failedSlot {
			continue
		}
		if sib := c.slotStrand(i); sib != nil {
			if err := sib.writePacket(pkt); err == nil {
				c.strandBWrites.Add(1)
				return nil
			}
			c.bSlots[i].CompareAndSwap(sib, nil)
		}
	}
	err := c.strandA.writePacket(pkt)
	if err == nil {
		c.strandAWrites.Add(1)
	}
	return err
}

func (c *HelixCarrier) bulkSlotWriterLoop(slot int) {
	ch := c.bWriteCh[slot]
	for {
		select {
		case <-c.closeCh:
			return
		case pkt := <-ch:
			n := len(pkt)
			target := c.slotStrand(slot)
			var err error
			if target != nil {
				err = target.writePacket(pkt)
				if err != nil {
					c.bSlots[slot].CompareAndSwap(target, nil)
					err = c.writeFallbackBulk(slot, pkt)
				} else {
					c.strandBWrites.Add(1)
				}
			} else {
				err = c.writeFallbackBulk(slot, pkt)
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

// pickBulkSlot chooses the fastest uncongested active bulk strand (B0..B2) using EDT scoring.
// Returns -1 when no bulk strand is currently attached (caller falls back to Strand A).
func (c *HelixCarrier) pickBulkSlot() int {
	bestSlot := -1
	bestScore := int64(1 << 60)
	start := int(c.bPickRR.Add(1) % helixMaxBulkStrands)
	for off := 0; off < helixMaxBulkStrands; off++ {
		i := (start + off) % helixMaxBulkStrands
		st := c.slotStrand(i)
		if st == nil {
			continue
		}
		q := int64(len(c.bWriteCh[i]))
		ewmaMs := st.writeEwmaNs.Load() / int64(time.Millisecond)
		score := q*18 + ewmaMs
		if st.degraded.Load() {
			score += 200
		}
		if score < bestScore {
			bestScore = score
			bestSlot = i
		}
	}
	return bestSlot
}

func (c *HelixCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *HelixCarrier) WritePacketPriority(data []byte, high bool) error {
	_, err := c.WritePacketLane(data, high)
	return err
}

// WritePacketLane implements LaneAwareConn, returning the exact physical strand laneTag
// (0 = Strand A Express, 1..3 = Bulk Strands B0..B2) so V5 SACK never triggers cross-strand false retransmits!
func (c *HelixCarrier) WritePacketLane(data []byte, high bool) (uint8, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}

	// Auto-adaptive Express threshold: 4 KB baseline, expands to 6 KB when Strand A is completely empty & fast!
	expressMax := HelixExpressMaxBytes
	if len(c.expressCh) < 4 && c.strandA != nil && !c.strandA.degraded.Load() && c.strandA.writeEwmaNs.Load() < int64(25*time.Millisecond) {
		expressMax = 6144
	}

	// Keep Strand A strictly bloat-free: only small packets (<=expressMax) or small high-priority
	// control/interactive frames (<=8 KB) ride Strand A; large 16-60 KB bulk frames ALWAYS use Bulk Strands
	// even during a stream's opening 256 KB SeekExpress phase!
	if len(data) <= expressMax || (high && len(data) <= 8192) {
		select {
		case c.expressCh <- data:
			return 0, nil
		case <-c.closeCh:
			return 0, net.ErrClosed
		}
	}

	c.bulkBytesWin.Add(uint64(len(data)))
	c.lastBulkAtNs.Store(time.Now().UnixNano())

	slot := c.pickBulkSlot()
	if slot < 0 {
		// No bulk strand attached yet — queue on Slot 0 (falls back cleanly to Strand A until B0 finishes handshake)
		slot = 0
	}
	select {
	case c.bWriteCh[slot] <- data:
		return uint8(slot + 1), nil
	case <-c.closeCh:
		return 0, net.ErrClosed
	}
}

func (c *HelixCarrier) ReadPacket() ([]byte, error) {
	// Strict Strand-A priority: always deliver Express packets before queued Bulk packets!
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
		if c.isClient {
			activeClientHelix.Add(-1)
		}
		close(c.closeCh)
		if c.runCancel != nil {
			c.runCancel()
		}
		if c.strandA != nil {
			c.strandA.close()
		}
		for i := 0; i < helixMaxBulkStrands; i++ {
			if st := c.bSlots[i].Swap(nil); st != nil {
				st.close()
			}
		}
	})
	return nil
}

func (c *HelixCarrier) CarrierID() uint64     { return c.id }
func (c *HelixCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *HelixCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *HelixCarrier) QueueLen() int {
	total := 0
	for i := 0; i < helixMaxBulkStrands; i++ {
		total += len(c.bWriteCh[i])
	}
	return total
}
func (c *HelixCarrier) ActiveBulkStrands() int {
	n := 0
	for i := 0; i < helixMaxBulkStrands; i++ {
		if c.slotStrand(i) != nil {
			n++
		}
	}
	return n
}
func (c *HelixCarrier) HasStrandB() bool {
	return c.ActiveBulkStrands() > 0
}
func (c *HelixCarrier) Degraded() bool {
	if c.strandA != nil && c.strandA.degraded.Load() {
		return true
	}
	active := 0
	degraded := 0
	for i := 0; i < helixMaxBulkStrands; i++ {
		if st := c.slotStrand(i); st != nil {
			active++
			if st.degraded.Load() {
				degraded++
			}
		}
	}
	return active > 0 && degraded == active
}
func (c *HelixCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

// HelixID returns the carrier's unique Multi-Strand binding ID.
func (c *HelixCarrier) HelixID() string { return c.helixID }

// ErrHelixAuth is returned when a Bulk Strand binding fails HMAC verification.
var ErrHelixAuth = errors.New("aether/helix: invalid bulk strand auth")
