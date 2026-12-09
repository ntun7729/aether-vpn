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

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

type maskedReader struct {
	r    io.Reader
	mask *acrypto.WireMask
}

func (m *maskedReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 && m.mask != nil {
		m.mask.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

const (
	MaxTurboPacketSize  = 256 * 1024
	MaxTurboPostBytes   = 4 * 1024 * 1024
	turboUplinkWorkers  = 6
	turboDownlinkLanes  = 1 // Smooth-Stream v6.1: 1 un-interleaved HTTP/2 GET stream eliminates 4-lane reorder sawtooth & matches WS sustained speed!
	turboMaxDownQueue   = 512
	turboSmoothFlushCap = 64 * 1024 // Smooth 64 KB downlink pacing (matches WS packet-by-packet flow; eliminates 300 KB microbursts)
)

// sharedBufPool reuses 96 KB bytes.Buffer instances across all Turbo-Duplex, Burst, and Media carriers
// to slash Go heap allocations and Android GC pauses under heavy throughput.
var sharedBufPool = sync.Pool{
	New: func() any {
		b := new(bytes.Buffer)
		b.Grow(96 * 1024)
		return b
	},
}

func acquireBuf() *bytes.Buffer {
	b := sharedBufPool.Get().(*bytes.Buffer)
	b.Reset()
	return b
}

func releaseBuf(b *bytes.Buffer) {
	if b == nil || b.Cap() > 2*1024*1024 {
		return
	}
	b.Reset()
	sharedBufPool.Put(b)
}

// TurboFrameMode selects the authentic binary wire framing for each HTTP/2 Turbo-Duplex protocol.
type TurboFrameMode int

const (
	FrameLen4 TurboFrameMode = iota
	FrameGRPC5
	FrameProtobuf
	FrameWSBinary
	FrameRIFFChunk
)

// TurboProfile defines the exact path, headers, MIME type, preamble, and wire framing of a Turbo-Duplex protocol.
type TurboProfile struct {
	Name            string
	PathSuffix      string
	DefaultPath     string // Optional fixed default path (e.g. gRPC /aether.v1.SyncService/Tunnel)
	ContentType     string
	Accept          string
	ExtraHeaders    map[string]string
	Preamble        []byte
	FrameMode       TurboFrameMode
	AllowH1Fallback bool
	PreferH1        bool   // Use dedicated HTTP/1.1 Dual-Socket by default in ALPN=auto (matches WS sustained speed & bypasses ISP H2 shaping!)
	DefaultUA       string // Optional UA override when UAProfile is "auto" (e.g. grpc-go)
}

// Valid 12-byte RIFF WEBP header used as stream preamble for Aether-Asset (image/webp camouflage).
var webpRiffPreamble = []byte{'R', 'I', 'F', 'F', 0xFF, 0xFF, 0xFF, 0x7F, 'W', 'E', 'B', 'P'}

var (
	ProfileH2 = TurboProfile{
		Name:            "h2",
		PathSuffix:      "/h2",
		ContentType:     "application/octet-stream",
		Accept:          "application/octet-stream",
		FrameMode:       FrameLen4,
		AllowH1Fallback: true,
	}
	ProfileXHTTP = TurboProfile{
		Name:            "xhttp",
		PathSuffix:      "/xhttp",
		ContentType:     "application/octet-stream",
		Accept:          "application/octet-stream, */*;q=0.8",
		FrameMode:       FrameLen4,
		AllowH1Fallback: true,
		PreferH1:        true,
	}
	ProfileGRPC = TurboProfile{
		Name:        "grpc",
		PathSuffix:  "/grpc",
		DefaultPath: GRPCStealthPath,
		ContentType: "application/grpc",
		Accept:      "application/grpc",
		ExtraHeaders: map[string]string{
			"TE": "trailers",
		},
		FrameMode:       FrameGRPC5,
		AllowH1Fallback: true,
		DefaultUA:       "grpc-go/1.80.0",
	}
	ProfileRPC = TurboProfile{
		Name:        "rpc",
		PathSuffix:  "/rpc",
		ContentType: "application/x-protobuf",
		Accept:      "application/x-protobuf, application/cbor;q=0.9",
		ExtraHeaders: map[string]string{
			"X-Rpc-Version":  "2",
			"Sec-Fetch-Dest": "empty",
			"Sec-Fetch-Mode": "cors",
		},
		FrameMode:       FrameProtobuf,
		AllowH1Fallback: true,
		PreferH1:        true,
	}
	ProfileWSH2 = TurboProfile{
		Name:        "wsh2",
		PathSuffix:  "/wsh2",
		ContentType: "application/octet-stream",
		Accept:      "*/*",
		ExtraHeaders: map[string]string{
			"Sec-WebSocket-Protocol": "sync.v2",
			"Sec-Fetch-Dest":         "empty",
			"Sec-Fetch-Mode":         "cors",
		},
		FrameMode:       FrameWSBinary,
		AllowH1Fallback: true,
		PreferH1:        true,
	}
	ProfileAsset = TurboProfile{
		Name:        "asset",
		PathSuffix:  "/asset",
		ContentType: "image/webp",
		Accept:      "image/webp, image/avif, application/wasm, */*;q=0.8",
		ExtraHeaders: map[string]string{
			"Sec-Fetch-Dest": "image",
			"Sec-Fetch-Mode": "no-cors",
		},
		Preamble:        webpRiffPreamble,
		FrameMode:       FrameRIFFChunk,
		AllowH1Fallback: true,
		PreferH1:        true,
	}
)

// appendTurboFrame encodes one frame (with optional 8-byte downlink sequence number when withSeq==true).
// If payload is nil/empty and seq==0, it writes a valid protocol keepalive frame.
func appendTurboFrame(buf *bytes.Buffer, mode TurboFrameMode, seq uint64, payload []byte, withSeq bool) {
	bodyLen := len(payload)
	if withSeq && len(payload) > 0 {
		bodyLen += 8
	}

	switch mode {
	case FrameGRPC5:
		var hdr [5]byte
		hdr[0] = 0
		binary.BigEndian.PutUint32(hdr[1:5], uint32(bodyLen))
		buf.Write(hdr[:])
		if withSeq && len(payload) > 0 {
			var sb [8]byte
			binary.BigEndian.PutUint64(sb[:], seq)
			buf.Write(sb[:])
		}
		if len(payload) > 0 {
			buf.Write(payload)
		}

	case FrameProtobuf:
		// Field #1 wire_type=2 (length-delimited): tag 0x0A + uvarint(bodyLen)
		// Keepalive uses Field #2 wire_type=2 length 0: 0x12 0x00
		if len(payload) == 0 {
			buf.Write([]byte{0x12, 0x00})
			return
		}
		buf.WriteByte(0x0A)
		var vb [binary.MaxVarintLen64]byte
		vn := binary.PutUvarint(vb[:], uint64(bodyLen))
		buf.Write(vb[:vn])
		if withSeq {
			var sb [8]byte
			binary.BigEndian.PutUint64(sb[:], seq)
			buf.Write(sb[:])
		}
		buf.Write(payload)

	case FrameWSBinary:
		// RFC 6455 unmasked binary frame (opcode 0x82) or ping keepalive (0x89 0x00)
		if len(payload) == 0 {
			buf.Write([]byte{0x89, 0x00})
			return
		}
		buf.WriteByte(0x82)
		switch {
		case bodyLen < 126:
			buf.WriteByte(byte(bodyLen))
		case bodyLen <= 65535:
			var lb [3]byte
			lb[0] = 126
			binary.BigEndian.PutUint16(lb[1:3], uint16(bodyLen))
			buf.Write(lb[:])
		default:
			var lb [9]byte
			lb[0] = 127
			binary.BigEndian.PutUint64(lb[1:9], uint64(bodyLen))
			buf.Write(lb[:])
		}
		if withSeq {
			var sb [8]byte
			binary.BigEndian.PutUint64(sb[:], seq)
			buf.Write(sb[:])
		}
		buf.Write(payload)

	case FrameRIFFChunk:
		// RIFF WebP chunk: FourCC ('VP8 ' for data, 'JUNK' for keepalive) + uint32le(size)
		if len(payload) == 0 {
			buf.Write([]byte{'J', 'U', 'N', 'K', 0, 0, 0, 0})
			return
		}
		var hdr [8]byte
		copy(hdr[0:4], "VP8 ")
		binary.LittleEndian.PutUint32(hdr[4:8], uint32(bodyLen))
		buf.Write(hdr[:])
		if withSeq {
			var sb [8]byte
			binary.BigEndian.PutUint64(sb[:], seq)
			buf.Write(sb[:])
		}
		buf.Write(payload)

	default: // FrameLen4
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(bodyLen))
		buf.Write(lb[:])
		if withSeq && len(payload) > 0 {
			var sb [8]byte
			binary.BigEndian.PutUint64(sb[:], seq)
			buf.Write(sb[:])
		}
		if len(payload) > 0 {
			buf.Write(payload)
		}
	}
}

func appendTurboFrameRelease(buf *bytes.Buffer, mode TurboFrameMode, seq uint64, payload []byte, withSeq bool) {
	appendTurboFrame(buf, mode, seq, payload, withSeq)
	ReleaseFrameBuf(payload)
}

// readTurboFrame reads the next non-keepalive frame from r.
// Returns (seq, payload, nil). When withSeq==false, seq is 0.
func readTurboFrame(r *bufio.Reader, mode TurboFrameMode, withSeq bool) (uint64, []byte, error) {
	for {
		var bodyLen uint64
		switch mode {
		case FrameGRPC5:
			var hdr [5]byte
			if _, err := io.ReadFull(r, hdr[:]); err != nil {
				return 0, nil, err
			}
			bodyLen = uint64(binary.BigEndian.Uint32(hdr[1:5]))
			if bodyLen == 0 {
				continue // keepalive
			}

		case FrameProtobuf:
			tag, err := r.ReadByte()
			if err != nil {
				return 0, nil, err
			}
			ln, err := binary.ReadUvarint(r)
			if err != nil {
				return 0, nil, err
			}
			if tag == 0x12 && ln == 0 {
				continue // keepalive
			}
			if tag != 0x0A {
				return 0, nil, fmt.Errorf("aether/rpc: invalid protobuf tag 0x%02x", tag)
			}
			bodyLen = ln

		case FrameWSBinary:
			var hdr [2]byte
			if _, err := io.ReadFull(r, hdr[:]); err != nil {
				return 0, nil, err
			}
			op := hdr[0] & 0x0F
			l7 := uint64(hdr[1] & 0x7F)
			switch l7 {
			case 126:
				var ext [2]byte
				if _, err := io.ReadFull(r, ext[:]); err != nil {
					return 0, nil, err
				}
				bodyLen = uint64(binary.BigEndian.Uint16(ext[:]))
			case 127:
				var ext [8]byte
				if _, err := io.ReadFull(r, ext[:]); err != nil {
					return 0, nil, err
				}
				bodyLen = binary.BigEndian.Uint64(ext[:])
			default:
				bodyLen = l7
			}
			if op == 0x09 || op == 0x0A || bodyLen == 0 {
				if bodyLen > 1024 {
					return 0, nil, fmt.Errorf("aether/wsh2: oversized control frame %d", bodyLen)
				}
				if bodyLen > 0 {
					if _, err := io.CopyN(io.Discard, r, int64(bodyLen)); err != nil {
						return 0, nil, err
					}
				}
				continue // ping/pong keepalive
			}

		case FrameRIFFChunk:
			var hdr [8]byte
			if _, err := io.ReadFull(r, hdr[:]); err != nil {
				return 0, nil, err
			}
			bodyLen = uint64(binary.LittleEndian.Uint32(hdr[4:8]))
			if string(hdr[0:4]) == "JUNK" {
				if bodyLen > 4096 {
					return 0, nil, fmt.Errorf("aether/asset: oversized JUNK chunk %d", bodyLen)
				}
				if bodyLen > 0 {
					if _, err := io.CopyN(io.Discard, r, int64(bodyLen)); err != nil {
						return 0, nil, err
					}
				}
				continue // keepalive
			}
			if string(hdr[0:4]) != "VP8 " {
				return 0, nil, fmt.Errorf("aether/asset: invalid RIFF chunk %q", string(hdr[0:4]))
			}

		default: // FrameLen4
			var lb [4]byte
			if _, err := io.ReadFull(r, lb[:]); err != nil {
				return 0, nil, err
			}
			bodyLen = uint64(binary.BigEndian.Uint32(lb[:]))
			if bodyLen == 0 {
				continue // keepalive
			}
		}

		maxAllowed := uint64(MaxTurboPacketSize)
		if withSeq {
			maxAllowed += 8
		}
		if bodyLen == 0 || bodyLen > maxAllowed {
			return 0, nil, fmt.Errorf("aether/turbo: invalid frame length %d", bodyLen)
		}

		var seq uint64
		payloadLen := bodyLen
		if withSeq {
			if bodyLen <= 8 {
				return 0, nil, errors.New("aether/turbo: short sequenced frame")
			}
			var sb [8]byte
			if _, err := io.ReadFull(r, sb[:]); err != nil {
				return 0, nil, err
			}
			seq = binary.BigEndian.Uint64(sb[:])
			payloadLen = bodyLen - 8
		}

		pkt := make([]byte, payloadLen)
		if _, err := io.ReadFull(r, pkt); err != nil {
			return 0, nil, err
		}
		return seq, pkt, nil
	}
}

type turboSendJob struct {
	seq          uint64
	expressSeq   uint64
	express      bool
	body         []byte
	payloadBytes int
}

// TurboCarrier implements the unified v5.5.0 Turbo-Duplex HTTP/2 client carrier:
//   - Downlink: 4x parallel HTTP/2 GET lanes on the SAME TCP connection (strict seq reassembly, auto-refreshing extra lanes)
//   - Uplink:   6x pipelined concurrent HTTP/2 POST workers (512 KB coalesced binary batches)
//
// Powers H2, gRPC, XHTTP (with H2+H1.1 dual-stack), Aether-RPC, Aether-WS-H2, and Aether-Asset!
type TurboCarrier struct {
	id             uint64
	endpoint       Endpoint
	profile        TurboProfile
	streamID       string
	baseURL        string
	postBaseURL    string
	rt             http.RoundTripper
	postRT         http.RoundTripper // Dedicated uplink transport (decouples POST ACKs/WindowUpdates from streaming GET downlink!)
	closeRT        func()
	turboSeq       bool // true only when legacy server responds with X-Turbo-Streams
	wireMaskActive bool
	wireMaskPSK    []byte
	downMask       *acrypto.WireMask
	highCh         chan []byte
	bulkCh         chan []byte
	jobsCh         chan turboSendJob
	expressJobsCh  chan turboSendJob
	orderedSeq     atomic.Uint64
	expressSeq     atomic.Uint64
	inFlightUL     atomic.Int32
	onWritten      atomic.Value // func(int)
	degraded       atomic.Bool
	closed         atomic.Bool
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
}

func (c *TurboCarrier) CarrierID() uint64     { return c.id }
func (c *TurboCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *TurboCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *TurboCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *TurboCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *TurboCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *TurboCarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

func (c *TurboCarrier) trackBody(rc io.ReadCloser) {
	c.bodiesMu.Lock()
	if c.closed.Load() {
		c.bodiesMu.Unlock()
		_ = rc.Close()
		return
	}
	c.bodies = append(c.bodies, rc)
	c.bodiesMu.Unlock()
}

func resolveTurboURL(ep Endpoint, prof TurboProfile) (string, *url.URL, error) {
	rawURL := ep.URL
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)

	if prof.DefaultPath != "" {
		u, err := url.Parse(rawURL)
		if err != nil {
			return "", nil, err
		}
		cp := strings.TrimSpace(ep.CustomPath)
		if cp != "" && cp != "/ws/sync" {
			if !strings.HasPrefix(cp, "/") {
				cp = "/" + cp
			}
			cp = strings.TrimSuffix(cp, "/")
			if !strings.HasSuffix(cp, prof.PathSuffix) {
				cp += prof.PathSuffix
			}
			u.Path = cp
		} else {
			u.Path = prof.DefaultPath
		}
		u.RawQuery = ""
		return u.String(), u, nil
	}

	rawURL = resolveEndpointURL(rawURL, ep.CustomPath)
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", nil, err
	}
	if !strings.HasSuffix(u.Path, prof.PathSuffix) {
		u.Path = strings.TrimSuffix(u.Path, "/") + prof.PathSuffix
	}
	u.RawQuery = ""
	return u.String(), u, nil
}

func applyTurboHeaders(h http.Header, ep Endpoint, prof TurboProfile, isPost bool) {
	if prof.DefaultUA != "" && (strings.TrimSpace(ep.UAProfile) == "" || strings.EqualFold(strings.TrimSpace(ep.UAProfile), "auto")) {
		h.Set("User-Agent", prof.DefaultUA)
		if ref := strings.TrimSpace(ep.CustomReferer); ref != "" {
			h.Set("Referer", ref)
		}
	} else {
		applyStealthHeaders(h, ep)
	}
	if isPost {
		h.Set("Content-Type", prof.ContentType)
	} else if prof.Accept != "" {
		h.Set("Accept", prof.Accept)
	}
	for k, v := range prof.ExtraHeaders {
		h.Set(k, v)
	}
}

// DialTurbo dials a Turbo-Duplex carrier for the given profile (H2, gRPC, XHTTP, RPC, WS-H2, or Asset).
func DialTurbo(ctx context.Context, ep Endpoint, timeout time.Duration, prof TurboProfile) (*TurboCarrier, error) {
	origAutoUA := strings.TrimSpace(ep.UAProfile) == "" || strings.EqualFold(strings.TrimSpace(ep.UAProfile), "auto")
	ep = ResolveEndpointPersona(ep)
	if origAutoUA && prof.DefaultUA != "" {
		// Preserve "auto" UA so applyTurboHeaders can apply protocol-authentic UA (e.g. grpc-go)
		ep.UAProfile = "auto"
	}
	ep.Transport = prof.Name
	baseNoQuery, u, err := resolveTurboURL(ep, prof)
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

	var sid [12]byte
	_, _ = rand.Read(sid[:])
	streamID := hex.EncodeToString(sid[:])
	postBaseURL := baseNoQuery + "?id=" + streamID + "&v=3"
	baseURL := postBaseURL
	if ep.WireMask && ep.PSK != "" {
		baseURL += "&xm=1"
	}

	netDialer := &net.Dialer{Timeout: timeout, KeepAlive: 25 * time.Second}
	setDialerInterface(netDialer, ep.BindInterface)

	var rt http.RoundTripper
	var postRT http.RoundTripper
	var closeRT func()

	alpnNorm := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
	useH1 := false
	switch alpnNorm {
	case "http/1.1", "http1", "h1":
		useH1 = true
	case "h2":
		useH1 = false
	default:
		useH1 = prof.PreferH1
	}

	if useH1 {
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
		rt = h1tr
		postRT = h1tr
		closeRT = h1tr.CloseIdleConnections
	} else {
		makeH2 := func() *http2.Transport {
			return &http2.Transport{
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
		}
		// Dual-Conn HTTP/2: separate H2 transport for GET downlink vs POST uplinks eliminates ClientConn write/flow contention!
		h2Get := makeH2()
		h2Post := makeH2()
		rt = h2Get
		postRT = h2Post
		closeRT = func() {
			h2Get.CloseIdleConnections()
			h2Post.CloseIdleConnections()
		}
	}

	reqCtx, reqCancel := context.WithCancel(context.Background())
	getReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL, nil)
	if err != nil {
		reqCancel()
		return nil, err
	}
	applyHostHeader(getReq, ep)
	applyTurboHeaders(getReq.Header, ep, prof, false)
	getReq.Header.Set("Cache-Control", "no-cache")

	type resWrap struct {
		resp *http.Response
		err  error
	}
	ch := make(chan resWrap, 1)
	go func() {
		r, e := rt.RoundTrip(getReq)
		ch <- resWrap{r, e}
	}()

	var resp *http.Response
	select {
	case out := <-ch:
		if out.err != nil {
			reqCancel()
			closeRT()
			// Only fall back to HTTP/1.1 when we actually attempted HTTP/2 and user didn't strictly request h2 (and ctx is still live).
			if !useH1 && prof.AllowH1Fallback && u.Scheme == "https" && alpnNorm != "h2" && alpnNorm != "http/1.1" && ctx.Err() == nil {
				epH1 := ep
				epH1.ALPNMode = "http/1.1"
				return DialTurbo(ctx, epH1, timeout, prof)
			}
			return nil, fmt.Errorf("%s dial %s failed: %w", prof.Name, baseNoQuery, out.err)
		}
		resp = out.resp
	case <-ctx.Done():
		reqCancel()
		go func() {
			if out := <-ch; out.resp != nil && out.resp.Body != nil {
				_ = out.resp.Body.Close()
			}
			closeRT()
		}()
		return nil, ctx.Err()
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		reqCancel()
		closeRT()
		return nil, fmt.Errorf("%s dial %s returned HTTP %d", prof.Name, baseNoQuery, resp.StatusCode)
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "text/html") {
		_ = resp.Body.Close()
		reqCancel()
		closeRT()
		return nil, fmt.Errorf("%s dial %s hit decoy HTML (%q)", prof.Name, baseNoQuery, ct)
	}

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

	c := &TurboCarrier{
		id:             nextCarrierID.Add(1),
		endpoint:       ep,
		profile:        prof,
		streamID:       streamID,
		baseURL:        baseURL,
		postBaseURL:    postBaseURL,
		rt:             rt,
		postRT:         postRT,
		closeRT:        closeRT,
		turboSeq:       turboSeq,
		wireMaskActive: wireMaskActive,
		wireMaskPSK:    []byte(ep.PSK),
		downMask:       downMask,
		highCh:         make(chan []byte, 256),
		bulkCh:         make(chan []byte, 16),
		jobsCh:         make(chan turboSendJob, 8),
		expressJobsCh:  make(chan turboSendJob, 64),
		closeCh:        make(chan struct{}),
		runCtx:         reqCtx,
		runCancel:      reqCancel,
		nextDownSeq:    1,
		pendingDown:    make(map[uint64][]byte, 32),
	}
	c.downCond = sync.NewCond(&c.downMu)
	c.trackBody(resp.Body)

	go func() {
		<-c.closeCh
		reqCancel()
		closeRT()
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

// maintainExtraLane keeps extra HTTP/2 GET lanes alive even if an edge proxy recycles a stream.
func (c *TurboCarrier) maintainExtraLane(reqCtx context.Context, lane int) {
	for attempt := 0; attempt < 8 && !c.closed.Load(); attempt++ {
		if attempt > 0 {
			select {
			case <-c.closeCh:
				return
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			}
		}
		laneURL := RefreshTOTPURL(c.baseURL, c.endpoint, c.profile.PathSuffix) + "&lane=" + strconv.Itoa(lane) + "&r=" + strconv.Itoa(attempt)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, laneURL, nil)
		if err != nil {
			return
		}
		applyHostHeader(req, c.endpoint)
		applyTurboHeaders(req.Header, c.endpoint, c.profile, false)
		resp, err := c.rt.RoundTrip(req)
		if err != nil {
			continue
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusOK || strings.HasPrefix(ct, "text/html") {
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

func (c *TurboCarrier) readLaneLoop(body io.ReadCloser, isPrimary bool) {
	defer func() { _ = body.Close() }()

	if len(c.profile.Preamble) > 0 {
		pre := make([]byte, len(c.profile.Preamble))
		if _, err := io.ReadFull(body, pre); err != nil {
			if isPrimary {
				c.failDownlink(err)
			}
			return
		}
	}
	var src io.Reader = body
	if isPrimary && c.downMask != nil {
		src = &maskedReader{r: body, mask: c.downMask}
	}
	br := bufio.NewReaderSize(src, 256*1024)

	for {
		seq, pkt, err := readTurboFrame(br, c.profile.FrameMode, c.turboSeq)
		if err != nil {
			if isPrimary {
				c.failDownlink(err)
			}
			return
		}
		c.deliverDownlinkPacket(seq, pkt)
	}
}

func (c *TurboCarrier) deliverDownlinkPacket(seq uint64, pkt []byte) {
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

	// Guard against runaway reorder buffer if a lane drops mid-flight (4096 pkts OR 8 MB cap)
	if len(c.pendingDown) > 4096 || c.pendingBytes+len(pkt) > 8*1024*1024 {
		c.downErr = errors.New("aether/turbo: downlink reorder gap overflow")
		c.downCond.Broadcast()
		go func() { _ = c.Close() }()
		return
	}
	if _, dup := c.pendingDown[seq]; !dup {
		c.pendingDown[seq] = pkt
		c.pendingBytes += len(pkt)
	}
}

func (c *TurboCarrier) failDownlink(err error) {
	c.downMu.Lock()
	if c.downErr == nil {
		c.downErr = err
	}
	c.downCond.Broadcast()
	c.downMu.Unlock()
	_ = c.Close()
}

// expressBatcherLoop drains highCh with 0ms delay and NEVER blocks behind bulk jobsCh!
func (c *TurboCarrier) expressBatcherLoop() {
	for {
		buf := acquireBuf()
		payloadBytes := 0
		pktCount := 0
		select {
		case <-c.closeCh:
			releaseBuf(buf)
			return
		case pkt := <-c.highCh:
			appendTurboFrameRelease(buf, c.profile.FrameMode, 0, pkt, false)
			payloadBytes += len(pkt)
			pktCount++
		}
		for buf.Len() < 128*1024 && pktCount < 32 {
			select {
			case pkt := <-c.highCh:
				appendTurboFrameRelease(buf, c.profile.FrameMode, 0, pkt, false)
				payloadBytes += len(pkt)
				pktCount++
			default:
				goto sendTurboExpress
			}
		}
	sendTurboExpress:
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
func (c *TurboCarrier) bulkBatcherLoop() {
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
		case pkt := <-c.bulkCh:
			appendTurboFrameRelease(buf, c.profile.FrameMode, 0, pkt, false)
			payloadBytes += len(pkt)
			pktCount++
		}

		drainBulk := func() {
			for buf.Len() < 256*1024 && pktCount < 64 {
				select {
				case pkt := <-c.bulkCh:
					appendTurboFrameRelease(buf, c.profile.FrameMode, 0, pkt, false)
					payloadBytes += len(pkt)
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
				case pkt := <-c.bulkCh:
					appendTurboFrameRelease(buf, c.profile.FrameMode, 0, pkt, false)
					payloadBytes += len(pkt)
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

func (c *TurboCarrier) uplinkWorker(ch <-chan turboSendJob) {
	for {
		select {
		case <-c.closeCh:
			return
		case job := <-ch:
			c.inFlightUL.Add(1)
			t0 := time.Now()
			postBase := RefreshTOTPURL(c.postBaseURL, c.endpoint, c.profile.PathSuffix)
			var postURL string
			if job.express {
				postURL = postBase + "&seq=0&e=1&xm=" + strconv.FormatUint(job.expressSeq, 10)
			} else {
				postURL = postBase + "&seq=" + strconv.FormatUint(job.seq, 10)
			}

			var lastErr error
			ok := false
			for attempt := 0; attempt < 2 && !c.closed.Load(); attempt++ {
				if attempt > 0 {
					time.Sleep(40 * time.Millisecond)
				}
				pctx, cancel := context.WithTimeout(c.runCtx, 15*time.Second)
				req, err := http.NewRequestWithContext(pctx, http.MethodPost, postURL, bytes.NewReader(job.body))
				if err != nil {
					cancel()
					lastErr = err
					break
				}
				applyHostHeader(req, c.endpoint)
				applyTurboHeaders(req.Header, c.endpoint, c.profile, true)
				req.ContentLength = int64(len(job.body))

				resp, err := c.postRT.RoundTrip(req)
				if err != nil {
					cancel()
					lastErr = err
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				cancel()
				if (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent) && !IsHTMLDecoyResponse(resp) {
					ok = true
					break
				}
				if IsHTMLDecoyResponse(resp) {
					lastErr = errors.New("hit decoy HTML on uplink")
					break
				}
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
				if resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
					break
				}
			}
			c.inFlightUL.Add(-1)
			if !ok {
				_ = lastErr
				_ = c.Close()
				return
			}
			c.degraded.Store(time.Since(t0) > 280*time.Millisecond)
			c.notifyWritten(job.payloadBytes)
		}
	}
}

func (c *TurboCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *TurboCarrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *TurboCarrier) ReadPacket() ([]byte, error) {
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

func (c *TurboCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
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
	})
	return nil
}

// TurboServerCarrier is the matching multi-lane server carrier for H2, gRPC, XHTTP, H3/QUIC, RPC, WS-H2, and Asset.
// Supports BOTH Turbo v3/v2 sequenced POSTs and legacy v1 single-stream clients!
type TurboServerCarrier struct {
	id             uint64
	endpoint       Endpoint
	profile        TurboProfile
	turboSeq       bool
	wireMaskActive bool
	wireMaskPSK    []byte
	streamID       string
	downMask       *acrypto.WireMask
	ctx            context.Context
	w              http.ResponseWriter
	flusher        http.Flusher
	highCh         chan []byte
	bulkCh         chan []byte
	inbound        *orderedInbound
	onWritten      atomic.Value // func(int)
	degraded       atomic.Bool
	closed         atomic.Bool
	closeOnce      sync.Once
	closeCh        chan struct{}
	startOnce      sync.Once
	started        atomic.Bool
	writerDone     chan struct{}
}

// NewTurboServerCarrier creates a server-side Smooth-Stream Turbo-Duplex carrier for any TurboProfile.
// Callers MUST write HTTP response headers/preamble + flusher.Flush(), then invoke StartDownlink().
func NewTurboServerCarrier(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ep Endpoint, prof TurboProfile, turboSeq bool) *TurboServerCarrier {
	c := &TurboServerCarrier{
		id:         nextCarrierID.Add(1),
		endpoint:   ep,
		profile:    prof,
		turboSeq:   turboSeq,
		ctx:        ctx,
		w:          w,
		flusher:    flusher,
		highCh:     make(chan []byte, 256),
		bulkCh:     make(chan []byte, 16), // Matches WS bufferbloat-free pacing!
		inbound:    newOrderedInbound(),
		closeCh:    make(chan struct{}),
		writerDone: make(chan struct{}),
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
	return c
}

// EnableWireMask activates PSK-derived ChaCha20 outer frame masking (must be called before StartDownlink).
func (c *TurboServerCarrier) EnableWireMask(psk []byte, streamID string) bool {
	dm, err := acrypto.NewWireMask(psk, streamID, "s2c")
	if err != nil {
		return false
	}
	c.wireMaskActive = true
	c.wireMaskPSK = append([]byte(nil), psk...)
	c.streamID = streamID
	c.downMask = dm
	return true
}

// StartDownlink launches the downlink writer goroutine AFTER the caller has written HTTP headers,
// status, optional preamble, and called flusher.Flush() (prevents concurrent ResponseWriter data races).
func (c *TurboServerCarrier) StartDownlink() {
	c.startOnce.Do(func() {
		c.started.Store(true)
		go func() {
			defer close(c.writerDone)
			c.serveSmoothDownlink(c.ctx, c.w, c.flusher)
		}()
	})
}

func (c *TurboServerCarrier) Profile() TurboProfile { return c.profile }

// ServeExtraDownlink is retained for legacy compatibility; Smooth-Stream v6.1 streams exclusively on the primary lane
// to eliminate HTTP/2 multi-stream interleaving and reorder stalls.
func (c *TurboServerCarrier) ServeExtraDownlink(ctx context.Context, _ http.ResponseWriter, _ http.Flusher) {
	if ctx != nil {
		select {
		case <-ctx.Done():
		case <-c.closeCh:
		}
	}
}

// WaitWriter unblocks any in-flight ResponseWriter write via ResponseController deadline and
// waits for the downlink goroutine to exit cleanly before the HTTP handler returns.
func (c *TurboServerCarrier) WaitWriter() {
	_ = c.Close()
	if !c.started.Load() {
		return
	}
	if c.w != nil {
		_ = http.NewResponseController(c.w).SetWriteDeadline(time.Now())
	}
	<-c.writerDone
}

// serveSmoothDownlink writes framed packets directly from a single pooled buffer with smooth 64 KB pacing
// (matching WebSocket's exact TCP flow — zero 300 KB microbursts, zero wireCopy allocations, zero multi-lane reordering!).
func (c *TurboServerCarrier) serveSmoothDownlink(ctx context.Context, w http.ResponseWriter, flusher http.Flusher) {
	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}

	var keepBuf bytes.Buffer
	appendTurboFrame(&keepBuf, c.profile.FrameMode, 0, nil, false)
	keepWire := keepBuf.Bytes()

	buf := acquireBuf()
	defer releaseBuf(buf)
	var seq uint64

	for {
		buf.Reset()
		payloadBytes := 0
		hasHigh := false

		// Strict priority: always drain high-priority lane (Ping/WindowUpdate/StreamOpenAck/DNS) first!
		select {
		case <-c.closeCh:
			return
		case <-ctxDone:
			return
		case <-keepalive.C:
			kw := keepWire
			if c.downMask != nil {
				kw = append([]byte(nil), keepWire...)
				c.downMask.XORKeyStream(kw, kw)
			}
			if _, err := w.Write(kw); err != nil {
				_ = c.Close()
				return
			}
			flusher.Flush()
			continue
		case pkt := <-c.highCh:
			if c.turboSeq {
				seq++
			}
			appendTurboFrameRelease(buf, c.profile.FrameMode, seq, pkt, c.turboSeq)
			payloadBytes += len(pkt)
			hasHigh = true
		default:
			select {
			case <-c.closeCh:
				return
			case <-ctxDone:
				return
			case <-keepalive.C:
				kw := keepWire
				if c.downMask != nil {
					kw = append([]byte(nil), keepWire...)
					c.downMask.XORKeyStream(kw, kw)
				}
				if _, err := w.Write(kw); err != nil {
					_ = c.Close()
					return
				}
				flusher.Flush()
				continue
			case pkt := <-c.highCh:
				if c.turboSeq {
					seq++
				}
				appendTurboFrameRelease(buf, c.profile.FrameMode, seq, pkt, c.turboSeq)
				payloadBytes += len(pkt)
				hasHigh = true
			case pkt := <-c.bulkCh:
				if c.turboSeq {
					seq++
				}
				appendTurboFrameRelease(buf, c.profile.FrameMode, seq, pkt, c.turboSeq)
				payloadBytes += len(pkt)
			}
		}

		// Coalesce only tiny already-queued packets up to 64 KB so 60 KB bulk packets flush immediately like WebSocket.
		if hasHigh {
			for buf.Len() < turboSmoothFlushCap {
				select {
				case pkt := <-c.highCh:
					if c.turboSeq {
						seq++
					}
					appendTurboFrameRelease(buf, c.profile.FrameMode, seq, pkt, c.turboSeq)
					payloadBytes += len(pkt)
					continue
				default:
				}
				break
			}
		} else {
			for buf.Len() < turboSmoothFlushCap {
				select {
				case pkt := <-c.highCh:
					if c.turboSeq {
						seq++
					}
					appendTurboFrameRelease(buf, c.profile.FrameMode, seq, pkt, c.turboSeq)
					payloadBytes += len(pkt)
					goto flushNow
				default:
				}
				select {
				case pkt := <-c.bulkCh:
					if c.turboSeq {
						seq++
					}
					appendTurboFrameRelease(buf, c.profile.FrameMode, seq, pkt, c.turboSeq)
					payloadBytes += len(pkt)
					continue
				default:
				}
				break
			}
		}
	flushNow:
		wireOut := buf.Bytes()
		if c.downMask != nil {
			c.downMask.XORKeyStream(wireOut, wireOut)
		}
		tWrite := time.Now()
		if _, err := w.Write(wireOut); err != nil {
			_ = c.Close()
			return
		}
		flusher.Flush()
		c.degraded.Store(time.Since(tWrite) > 150*time.Millisecond)
		if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
			fn(payloadBytes)
		}
	}
}

func (c *TurboServerCarrier) FeedPostBody(r io.Reader, batchSeq uint64) error {
	return c.FeedPostBodyContext(context.Background(), r, batchSeq)
}

func (c *TurboServerCarrier) FeedPostBodyContext(ctx context.Context, r io.Reader, batchSeq uint64) error {
	return c.FeedPostBodyExpress(ctx, r, batchSeq, false, 0)
}

func (c *TurboServerCarrier) FeedPostBodyExpress(ctx context.Context, r io.Reader, batchSeq uint64, express bool, expressMaskSeq uint64) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	src := io.LimitReader(r, MaxTurboPostBytes)
	if c.wireMaskActive && len(c.wireMaskPSK) > 0 {
		dir := "c2s-" + strconv.FormatUint(batchSeq, 10)
		if express && expressMaskSeq > 0 {
			dir = "c2s-e-" + strconv.FormatUint(expressMaskSeq, 10)
		}
		if um, err := acrypto.NewWireMask(c.wireMaskPSK, c.streamID, dir); err == nil {
			src = &maskedReader{r: src, mask: um}
		}
	}
	br := bufio.NewReaderSize(src, 64*1024)
	var pkts [][]byte
	for {
		_, pkt, err := readTurboFrame(br, c.profile.FrameMode, false)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		pkts = append(pkts, pkt)
	}
	if len(pkts) == 0 {
		return nil
	}
	feedSeq := batchSeq
	if express {
		feedSeq = 0
	}
	if err := c.inbound.Feed(ctx, feedSeq, pkts); err != nil {
		if errors.Is(err, ErrInboundOverflow) {
			_ = c.Close()
		}
		return err
	}
	return nil
}

func (c *TurboServerCarrier) CarrierID() uint64     { return c.id }
func (c *TurboServerCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *TurboServerCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *TurboServerCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *TurboServerCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *TurboServerCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *TurboServerCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *TurboServerCarrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *TurboServerCarrier) ReadPacket() ([]byte, error) {
	pkt, err := c.inbound.Read(15*time.Second, 90*time.Second)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			_ = c.Close()
		}
		return nil, err
	}
	return pkt, nil
}

func (c *TurboServerCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		c.inbound.Close()
	})
	return nil
}

// Convenience dialers for the 3 new Turbo-Duplex HTTP/2 protocols:
func DialRPC(ctx context.Context, ep Endpoint, timeout time.Duration) (*TurboCarrier, error) {
	return DialTurbo(ctx, ep, timeout, ProfileRPC)
}

func DialWSH2(ctx context.Context, ep Endpoint, timeout time.Duration) (*TurboCarrier, error) {
	return DialTurbo(ctx, ep, timeout, ProfileWSH2)
}

func DialAsset(ctx context.Context, ep Endpoint, timeout time.Duration) (*TurboCarrier, error) {
	return DialTurbo(ctx, ep, timeout, ProfileAsset)
}
