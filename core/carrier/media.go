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
	MaxMediaPacketSize  = 256 * 1024
	MaxMediaPostBytes   = 4 * 1024 * 1024
	mediaUplinkWorkers  = 6 // 6 pipelined HTTP/2 POST media ingest streams
	mediaDownlinkLanes  = 1 // Smooth-Stream v6.1: 1 un-interleaved HTTP/2 GET stream eliminates 4-lane reorder sawtooth & matches WS!
	mediaMaxDownQueue   = 512
	mediaPreambleLen    = 24
	mediaSmoothFlushCap = 64 * 1024 // Smooth 64 KB pacing (eliminates 300 KB microbursts)
)

// MediaProfileSpec defines authentic wire headers, MIME types, and binary container preambles/box tags
// for each media camouflage persona (CDN Video, Google Video, Video Call / Zoom-Meet, Live Stream / HLS).
type MediaProfileSpec struct {
	Key         string
	ContentType string
	QueryExtra  string
	SecFetch    string
	Preamble    [mediaPreambleLen]byte
	BoxTag      [4]byte
	KeepTag     [4]byte
}

var (
	// Valid 24-byte ISO BMFF ftyp box: size=24, type="ftyp", major="isom", minor=512, compat=["isom","iso2"]
	mp4IsomPreamble = [mediaPreambleLen]byte{
		0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p',
		'i', 's', 'o', 'm', 0x00, 0x00, 0x02, 0x00,
		'i', 's', 'o', 'm', 'i', 's', 'o', '2',
	}
	// Valid 24-byte DASH fMP4 ftyp box (YouTube / Google Video style): major="dash", compat=["iso6","mp41"]
	mp4DashPreamble = [mediaPreambleLen]byte{
		0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p',
		'd', 'a', 's', 'h', 0x00, 0x00, 0x00, 0x00,
		'i', 's', 'o', '6', 'm', 'p', '4', '1',
	}
	// Valid 24-byte EBML/WebM Matroska header (Zoom / Google Meet / WebRTC video stream)
	webmPreamble = [mediaPreambleLen]byte{
		0x1A, 0x45, 0xDF, 0xA3, 0x93, 0x42, 0x86, 0x81,
		0x01, 0x42, 0xF7, 0x81, 0x01, 0x42, 0xF2, 0x81,
		0x04, 0x42, 0x82, 0x84, 'w', 'e', 'b', 'm',
	}
	// 24-byte MPEG-TS live stream sync header (Twitch / HLS video/mp2t)
	mpegTSPreamble = [mediaPreambleLen]byte{
		0x47, 0x40, 0x00, 0x10, 0x00, 0x00, 0xB0, 0x0D,
		0x00, 0x01, 0xC1, 0x00, 0x00, 0x00, 0x01, 0xE1,
		0x00, 0x24, 0xAC, 0x48, 0x84, 0xFF, 0xFF, 0xFF,
	}
)

// NormalizeMediaProfile returns a canonical media camouflage profile name.
func NormalizeMediaProfile(profile string) string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "2", "google_video", "youtube", "googlevideo":
		return "google_video"
	case "3", "video_call", "zoom", "meet", "rtc", "webrtc":
		return "video_call"
	case "4", "live_stream", "live", "hls", "twitch":
		return "live_stream"
	default:
		return "cdn_video"
	}
}

// GetMediaProfileSpec returns the binary container spec and HTTP headers for a media camouflage persona.
// Uses neutral numeric fmt/itag query parameters (zero profile-name strings leaked on the wire).
func GetMediaProfileSpec(profile string) MediaProfileSpec {
	switch NormalizeMediaProfile(profile) {
	case "google_video":
		return MediaProfileSpec{
			Key:         "google_video",
			ContentType: "video/mp4",
			QueryExtra:  "&itag=248&mime=video%2Fmp4&clen=16777216&fmt=2",
			SecFetch:    "video",
			Preamble:    mp4DashPreamble,
			BoxTag:      [4]byte{'m', 'd', 'a', 't'},
			KeepTag:     [4]byte{'f', 'r', 'e', 'e'},
		}
	case "video_call":
		return MediaProfileSpec{
			Key:         "video_call",
			ContentType: "video/webm",
			QueryExtra:  "&codec=vp9&rtc=1&fmt=3",
			SecFetch:    "empty",
			Preamble:    webmPreamble,
			BoxTag:      [4]byte{0x1F, 0x43, 0xB6, 0x75}, // Matroska Cluster ID
			KeepTag:     [4]byte{'f', 'r', 'e', 'e'},
		}
	case "live_stream":
		return MediaProfileSpec{
			Key:         "live_stream",
			ContentType: "video/mp2t",
			QueryExtra:  "&live=1&fmt=4",
			SecFetch:    "video",
			Preamble:    mpegTSPreamble,
			BoxTag:      [4]byte{0x47, 0x1F, 0xFF, 0x10}, // MPEG-TS sync header tag
			KeepTag:     [4]byte{'f', 'r', 'e', 'e'},
		}
	default: // cdn_video
		return MediaProfileSpec{
			Key:         "cdn_video",
			ContentType: "video/mp4",
			QueryExtra:  "&itag=137&mime=video%2Fmp4&fmt=1",
			SecFetch:    "video",
			Preamble:    mp4IsomPreamble,
			BoxTag:      [4]byte{'m', 'd', 'a', 't'},
			KeepTag:     [4]byte{'f', 'r', 'e', 'e'},
		}
	}
}

type mediaSendJob struct {
	seq          uint64
	express      bool
	body         []byte
	payloadBytes int
}

// MediaCarrier implements Aether-Media (CDN Video / Google Video / Zoom-Meet Call / HLS Live camouflage):
//   - Downlink: Smooth-Stream single un-interleaved HTTP/2 GET video stream (raw binary MP4/WebM/TS boxes, ZERO Base64 bloat!)
//   - Uplink:   6x pipelined HTTP/2 POST media ingest streams with adaptive micro-coalescing
// Supports genuine TLS 1.3 ECH, uTLS, TLS Fragmentation, CF Clean IPs, and works on both Railway Direct & Cloudflare Workers!
type MediaCarrier struct {
	id         uint64
	endpoint   Endpoint
	spec       MediaProfileSpec
	baseURL    string
	tr         http.RoundTripper
	postTR     http.RoundTripper
	closeTR    func()
	highCh        chan []byte
	bulkCh        chan []byte
	jobsCh        chan mediaSendJob
	expressJobsCh chan mediaSendJob
	orderedSeq    atomic.Uint64
	inFlightUL    atomic.Int32
	onWritten  atomic.Value // func(int)
	degraded   atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
	runCtx     context.Context
	runCancel  context.CancelFunc

	downMu       sync.Mutex
	downCond     *sync.Cond
	downReady    [][]byte
	downHead     int
	nextDownSeq  uint64
	pendingDown  map[uint64][]byte
	pendingBytes int
	downErr      error
	bodiesMu     sync.Mutex
	bodies       []io.ReadCloser
}

func (c *MediaCarrier) CarrierID() uint64     { return c.id }
func (c *MediaCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *MediaCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *MediaCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *MediaCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *MediaCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *MediaCarrier) notifyWritten(n int) {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(n)
	}
}

func (c *MediaCarrier) trackBody(rc io.ReadCloser) {
	c.bodiesMu.Lock()
	if c.closed.Load() {
		c.bodiesMu.Unlock()
		_ = rc.Close()
		return
	}
	c.bodies = append(c.bodies, rc)
	c.bodiesMu.Unlock()
}

// DialMedia opens an Aether-Media 4x-DL / 6x-UL binary video/RTC-camouflaged HTTP/2 carrier.
func DialMedia(ctx context.Context, ep Endpoint, timeout time.Duration) (*MediaCarrier, error) {
	ep = ResolveEndpointPersona(ep)
	ep.Transport = "media"
	spec := GetMediaProfileSpec(ep.MediaProfile)

	rawURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	rawURL = strings.Replace(rawURL, "wss://", "https://", 1)
	rawURL = strings.Replace(rawURL, "ws://", "http://", 1)

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(u.Path, "/media") {
		u.Path = strings.TrimSuffix(u.Path, "/") + "/media"
	}
	u.RawQuery = ""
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
	baseURL := u.String() + "?id=" + streamID + spec.QueryExtra

	netDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 25 * time.Second,
	}
	setDialerInterface(netDialer, ep.BindInterface)

	var tr http.RoundTripper
	var postTR http.RoundTripper
	var closeTR func()

	// Default to HTTP/1.1 Dual-Socket (dedicated GET video stream + dedicated POST keepalive socket)
	// to match WebSocket sustained speed & avoid ISP HTTP/2 throttling; switches to Dual-Conn H2 when ALPN="h2".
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
				if ep.ResolveIP != "" {
					if resolved := ResolveCleanDialAddr(dctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
						target = resolved
					}
				}
				rawConn, derr := netDialer.DialContext(dctx, network, target)
				if tc, ok := rawConn.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
				return rawConn, derr
			},
			DialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				target := addr
				if ep.ResolveIP != "" {
					if resolved := ResolveCleanDialAddr(dctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
						target = resolved
					}
				}
				epH1 := ep
				epH1.ALPNMode = "http/1.1"
				return dialTCPWithTLS(dctx, netDialer, network, target, effectiveSNI(ep, host), epH1, []string{"http/1.1"})
			},
			TLSClientConfig: &tls.Config{ServerName: effectiveSNI(ep, host)},
		}
		h1post := h1tr.Clone()
		tr = h1tr
		postTR = h1post
		closeTR = func() {
			h1tr.CloseIdleConnections()
			h1post.CloseIdleConnections()
		}
	} else {
		makeH2 := func() *http2.Transport {
			return &http2.Transport{
				AllowHTTP:          true,
				DisableCompression: true,
				MaxReadFrameSize:   256 * 1024,
				ReadIdleTimeout:    30 * time.Second,
				PingTimeout:        10 * time.Second,
				DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
					target := addr
					if ep.ResolveIP != "" {
						if resolved := ResolveCleanDialAddr(dctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
							target = resolved
						}
					}
					if u.Scheme == "http" {
						rawConn, err := netDialer.DialContext(dctx, network, target)
						if err != nil {
							return nil, err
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
		h2Get := makeH2()
		h2Post := makeH2()
		tr = h2Get
		postTR = h2Post
		closeTR = func() {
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
	applyStealthHeaders(getReq.Header, ep)
	getReq.Header.Set("Accept", spec.ContentType+", */*;q=0.8")
	getReq.Header.Set("Sec-Fetch-Dest", spec.SecFetch)
	getReq.Header.Set("Sec-Fetch-Mode", "no-cors")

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
			closeTR()
			return nil, fmt.Errorf("media dial %s failed: %w", rawURL, out.err)
		}
		resp = out.resp
	case <-ctx.Done():
		reqCancel()
		go func() {
			if out := <-ch; out.resp != nil && out.resp.Body != nil {
				_ = out.resp.Body.Close()
			}
			closeTR()
		}()
		return nil, ctx.Err()
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		reqCancel()
		closeTR()
		return nil, fmt.Errorf("media dial %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "video/") && !strings.HasPrefix(ct, "application/octet-stream") {
		_ = resp.Body.Close()
		reqCancel()
		closeTR()
		return nil, fmt.Errorf("media dial %s unexpected content-type %q", rawURL, ct)
	}

	serverLanes := 1
	if hdr := strings.TrimSpace(resp.Header.Get("X-Media-Streams")); hdr != "" {
		if n, err := strconv.Atoi(hdr); err == nil && n > 1 {
			if n > mediaDownlinkLanes {
				n = mediaDownlinkLanes
			}
			serverLanes = n
		}
	}

	c := &MediaCarrier{
		id:          nextCarrierID.Add(1),
		endpoint:    ep,
		spec:        spec,
		baseURL:     baseURL,
		tr:          tr,
		postTR:      postTR,
		closeTR:     closeTR,
		highCh:        make(chan []byte, 256),
		bulkCh:        make(chan []byte, 16),
		jobsCh:        make(chan mediaSendJob, 8),
		expressJobsCh: make(chan mediaSendJob, 64),
		closeCh:       make(chan struct{}),
		runCtx:      reqCtx,
		runCancel:   reqCancel,
		nextDownSeq: 1,
		pendingDown: make(map[uint64][]byte, 32),
	}
	c.downCond = sync.NewCond(&c.downMu)
	c.trackBody(resp.Body)

	go func() {
		<-c.closeCh
		reqCancel()
		closeTR()
	}()

	go c.readLaneLoop(resp.Body, true)
	for lane := 1; lane < serverLanes; lane++ {
		go c.dialExtraDownlinkLane(reqCtx, lane)
	}
	for w := 0; w < mediaUplinkWorkers; w++ {
		go c.uplinkWorker(c.jobsCh)
	}
	for w := 0; w < 2; w++ {
		go c.uplinkWorker(c.expressJobsCh)
	}
	go c.expressBatcherLoop()
	go c.bulkBatcherLoop()
	return c, nil
}

func (c *MediaCarrier) dialExtraDownlinkLane(reqCtx context.Context, lane int) {
	for attempt := 0; attempt < 8 && !c.closed.Load(); attempt++ {
		if attempt > 0 {
			select {
			case <-c.closeCh:
				return
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			}
		}
		laneURL := c.baseURL + "&lane=" + strconv.Itoa(lane) + "&rn=" + strconv.Itoa(lane+1+attempt*4)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, laneURL, nil)
		if err != nil {
			return
		}
		applyHostHeader(req, c.endpoint)
		applyStealthHeaders(req.Header, c.endpoint)
		req.Header.Set("Accept", c.spec.ContentType+", */*;q=0.8")
		req.Header.Set("Sec-Fetch-Dest", c.spec.SecFetch)
		req.Header.Set("Sec-Fetch-Mode", "no-cors")

		resp, err := c.tr.RoundTrip(req)
		if err != nil {
			continue
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusOK || (!strings.HasPrefix(ct, "video/") && !strings.HasPrefix(ct, "application/octet-stream")) {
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

func (c *MediaCarrier) readLaneLoop(body io.ReadCloser, isPrimary bool) {
	defer func() { _ = body.Close() }()
	br := bufio.NewReaderSize(body, 256*1024)
	// Consume the 24-byte authentic container init header (MP4 ftyp / WebM EBML / MPEG-TS sync)
	var preamble [mediaPreambleLen]byte
	if _, err := io.ReadFull(br, preamble[:]); err != nil {
		if isPrimary {
			c.failDownlink(err)
		}
		return
	}

	var hdr [16]byte // [4B totalBoxLen][4B boxTag][8B seq]
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			if isPrimary {
				c.failDownlink(err)
			}
			return
		}
		boxLen := binary.BigEndian.Uint32(hdr[0:4])
		if boxLen < 16 || boxLen > 16+MaxMediaPacketSize {
			c.failDownlink(errors.New("aether/media: invalid media box size"))
			return
		}
		payloadLen := int(boxLen - 16)
		seq := binary.BigEndian.Uint64(hdr[8:16])
		// Keepalive box ("free") or 0-length padding box
		if payloadLen == 0 || (hdr[4] == 'f' && hdr[5] == 'r' && hdr[6] == 'e' && hdr[7] == 'e') {
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, br, int64(payloadLen)); err != nil {
					c.failDownlink(err)
					return
				}
			}
			continue
		}
		pkt := make([]byte, payloadLen)
		if _, err := io.ReadFull(br, pkt); err != nil {
			c.failDownlink(err)
			return
		}
		if !c.deliverDownlink(seq, pkt) {
			return
		}
	}
}

func (c *MediaCarrier) failDownlink(err error) {
	if err == nil {
		err = io.EOF
	}
	c.downMu.Lock()
	if c.downErr == nil {
		c.downErr = err
	}
	c.downCond.Broadcast()
	c.downMu.Unlock()
	_ = c.Close()
}

func (c *MediaCarrier) deliverDownlink(seq uint64, pkt []byte) bool {
	c.downMu.Lock()
	if c.closed.Load() || c.downErr != nil {
		c.downMu.Unlock()
		return false
	}

	if seq == 0 {
		for len(c.downReady)-c.downHead >= mediaMaxDownQueue && !c.closed.Load() && c.downErr == nil {
			c.downCond.Wait()
		}
		if c.closed.Load() || c.downErr != nil {
			c.downMu.Unlock()
			return false
		}
		c.downReady = append(c.downReady, pkt)
		c.downCond.Signal()
		c.downMu.Unlock()
		return true
	}
	if seq < c.nextDownSeq {
		c.downMu.Unlock()
		return true
	}
	if seq == c.nextDownSeq {
		for len(c.downReady)-c.downHead >= mediaMaxDownQueue && !c.closed.Load() && c.downErr == nil {
			c.downCond.Wait()
		}
		if c.closed.Load() || c.downErr != nil {
			c.downMu.Unlock()
			return false
		}
		c.downReady = append(c.downReady, pkt)
		c.nextDownSeq++
		for len(c.pendingDown) > 0 {
			next, ok := c.pendingDown[c.nextDownSeq]
			if !ok {
				break
			}
			delete(c.pendingDown, c.nextDownSeq)
			c.pendingBytes -= len(next)
			c.downReady = append(c.downReady, next)
			c.nextDownSeq++
		}
		c.downCond.Broadcast()
	} else {
		if len(c.pendingDown) > 4096 || c.pendingBytes+len(pkt) > 8*1024*1024 {
			c.downErr = errors.New("aether/media: downlink reorder gap overflow")
			c.downCond.Broadcast()
			c.downMu.Unlock()
			go func() { _ = c.Close() }()
			return false
		}
		if _, dup := c.pendingDown[seq]; !dup {
			c.pendingDown[seq] = pkt
			c.pendingBytes += len(pkt)
		}
	}
	c.downMu.Unlock()
	return true
}

func (c *MediaCarrier) uplinkWorker(ch <-chan mediaSendJob) {
	for {
		select {
		case <-c.closeCh:
			return
		case job := <-ch:
			c.inFlightUL.Add(1)
			t0 := time.Now()
			var postURL string
			if job.express {
				postURL = c.baseURL + "&seq=0&e=1"
			} else {
				postURL = c.baseURL + "&seq=" + strconv.FormatUint(job.seq, 10)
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
				req.Header.Set("Content-Type", c.spec.ContentType)
				req.Header.Set("Accept", "*/*")
				req.Header.Set("Sec-Fetch-Dest", c.spec.SecFetch)
				req.Header.Set("Sec-Fetch-Mode", "no-cors")
				applyStealthHeaders(req.Header, c.endpoint)
				req.ContentLength = int64(len(job.body))
				resp, err := c.postTR.RoundTrip(req)
				if err != nil {
					cancel()
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				cancel()
				if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
					ok = true
					break
				}
				if resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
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

func (c *MediaCarrier) encodeMediaBatch(pkts [][]byte, payloadBytes int) []byte {
	// Authentic binary media segment: [24B container preamble] + N * ([4B boxLen][4B boxTag][payload])
	totalSize := mediaPreambleLen + payloadBytes + len(pkts)*8
	body := make([]byte, totalSize)
	copy(body[:mediaPreambleLen], c.spec.Preamble[:])
	off := mediaPreambleLen
	for _, pkt := range pkts {
		binary.BigEndian.PutUint32(body[off:off+4], uint32(8+len(pkt)))
		copy(body[off+4:off+8], c.spec.BoxTag[:])
		copy(body[off+8:off+8+len(pkt)], pkt)
		off += 8 + len(pkt)
		ReleaseFrameBuf(pkt)
	}
	return body
}

// expressBatcherLoop drains highCh with 0ms delay and NEVER blocks behind bulk jobsCh!
func (c *MediaCarrier) expressBatcherLoop() {
	var pkts [][]byte
	for {
		pkts = pkts[:0]
		payloadBytes := 0
		select {
		case <-c.closeCh:
			return
		case pkt := <-c.highCh:
			pkts = append(pkts, pkt)
			payloadBytes += len(pkt)
		}
		for payloadBytes < 128*1024 && len(pkts) < 32 {
			select {
			case pkt := <-c.highCh:
				pkts = append(pkts, pkt)
				payloadBytes += len(pkt)
			default:
				goto sendExpress
			}
		}
	sendExpress:
		body := c.encodeMediaBatch(pkts, payloadBytes)
		// First packet (ClientHello) takes seq=1 on ordered path so server marks gotFirst=true;
		// all subsequent Express packets ride the Zero-HoL Express workers immediately!
		if c.orderedSeq.Load() == 0 && c.orderedSeq.CompareAndSwap(0, 1) {
			select {
			case c.jobsCh <- mediaSendJob{seq: 1, body: body, payloadBytes: payloadBytes}:
			case <-c.closeCh:
				return
			}
			continue
		}
		select {
		case c.expressJobsCh <- mediaSendJob{express: true, body: body, payloadBytes: payloadBytes}:
		case <-c.closeCh:
			return
		}
	}
}

// bulkBatcherLoop drains bulkCh independently with 1.0ms micro-coalescing into buffered jobsCh.
func (c *MediaCarrier) bulkBatcherLoop() {
	var pkts [][]byte
	coalesceTimer := time.NewTimer(time.Hour)
	if !coalesceTimer.Stop() {
		select {
		case <-coalesceTimer.C:
		default:
		}
	}
	defer coalesceTimer.Stop()

	for {
		pkts = pkts[:0]
		payloadBytes := 0
		select {
		case <-c.closeCh:
			return
		case pkt := <-c.bulkCh:
			pkts = append(pkts, pkt)
			payloadBytes += len(pkt)
		}

		drainBulk := func() {
			for payloadBytes < 512*1024 && len(pkts) < 64 {
				select {
				case pkt := <-c.bulkCh:
					pkts = append(pkts, pkt)
					payloadBytes += len(pkt)
				default:
					return
				}
			}
		}
		drainBulk()

		if payloadBytes < 192*1024 && len(pkts) < 48 {
			coalesceTimer.Reset(1000 * time.Microsecond)
		coalesceWait:
			for payloadBytes < 192*1024 && len(pkts) < 48 {
				select {
				case <-c.closeCh:
					return
				case pkt := <-c.bulkCh:
					pkts = append(pkts, pkt)
					payloadBytes += len(pkt)
					drainBulk()
				case <-coalesceTimer.C:
					break coalesceWait
				}
			}
			if !coalesceTimer.Stop() {
				select {
				case <-coalesceTimer.C:
				default:
				}
			}
		}

		body := c.encodeMediaBatch(pkts, payloadBytes)
		seq := c.orderedSeq.Add(1)
		select {
		case c.jobsCh <- mediaSendJob{seq: seq, body: body, payloadBytes: payloadBytes}:
		case <-c.closeCh:
			return
		}
	}
}

func (c *MediaCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *MediaCarrier) WritePacketPriority(data []byte, high bool) error {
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

func (c *MediaCarrier) ReadPacket() ([]byte, error) {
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

func (c *MediaCarrier) Close() error {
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

// MediaServerCarrier pairs a smooth single-lane binary video/RTC GET downlink with 6x pipelined POST media ingest.
type MediaServerCarrier struct {
	id         uint64
	endpoint   Endpoint
	spec       MediaProfileSpec
	ctx        context.Context
	w          http.ResponseWriter
	flusher    http.Flusher
	highCh     chan []byte
	bulkCh     chan []byte
	inbound    *orderedInbound
	onWritten  atomic.Value // func(int)
	degraded   atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
	startOnce  sync.Once
	started    atomic.Bool
	writerDone chan struct{}
}

// NewMediaServerCarrier creates a server-side Aether-Media carrier with smooth 64 KB single-lane binary downlink.
// Callers MUST write HTTP response headers/preamble + flusher.Flush(), then invoke StartDownlink().
func NewMediaServerCarrier(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ep Endpoint, profile string) *MediaServerCarrier {
	spec := GetMediaProfileSpec(profile)
	c := &MediaServerCarrier{
		id:         nextCarrierID.Add(1),
		endpoint:   ep,
		spec:       spec,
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

// StartDownlink launches the downlink writer goroutine AFTER the caller has written HTTP headers,
// status, container preamble, and called flusher.Flush().
func (c *MediaServerCarrier) StartDownlink() {
	c.startOnce.Do(func() {
		c.started.Store(true)
		go func() {
			defer close(c.writerDone)
			c.serveSmoothDownlink(c.ctx, c.w, c.flusher)
		}()
	})
}

// Spec returns the active MediaProfileSpec for extra lane HTTP headers & preamble.
func (c *MediaServerCarrier) Spec() MediaProfileSpec { return c.spec }

// ServeExtraDownlink is retained for legacy compatibility; Smooth-Stream v6.1 streams exclusively on the primary lane.
func (c *MediaServerCarrier) ServeExtraDownlink(ctx context.Context, _ http.ResponseWriter, _ http.Flusher) {
	if ctx != nil {
		select {
		case <-ctx.Done():
		case <-c.closeCh:
		}
	}
}

// WaitWriter unblocks any in-flight ResponseWriter write via ResponseController deadline and
// waits for the downlink goroutine to exit cleanly before the HTTP handler returns.
func (c *MediaServerCarrier) WaitWriter() {
	_ = c.Close()
	if !c.started.Load() {
		return
	}
	if c.w != nil {
		_ = http.NewResponseController(c.w).SetWriteDeadline(time.Now())
	}
	<-c.writerDone
}

// serveSmoothDownlink writes binary media container boxes directly from a pooled buffer with 64 KB smooth pacing.
func (c *MediaServerCarrier) serveSmoothDownlink(ctx context.Context, w http.ResponseWriter, flusher http.Flusher) {
	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}

	var freeBox [16]byte
	binary.BigEndian.PutUint32(freeBox[0:4], 16)
	copy(freeBox[4:8], c.spec.KeepTag[:])

	var seq uint64
	var hdr [16]byte
	copy(hdr[4:8], c.spec.BoxTag[:])

	outBuf := acquireBuf()
	defer releaseBuf(outBuf)

	appendBox := func(data []byte) {
		seq++
		binary.BigEndian.PutUint32(hdr[0:4], uint32(16+len(data)))
		binary.BigEndian.PutUint64(hdr[8:16], seq)
		outBuf.Write(hdr[:])
		outBuf.Write(data)
		ReleaseFrameBuf(data)
	}

	for {
		outBuf.Reset()
		payloadBytes := 0
		hasHigh := false

		select {
		case <-c.closeCh:
			return
		case <-ctxDone:
			return
		case <-keepalive.C:
			if _, err := w.Write(freeBox[:]); err != nil {
				_ = c.Close()
				return
			}
			flusher.Flush()
			continue
		case pkt := <-c.highCh:
			appendBox(pkt)
			payloadBytes += len(pkt)
			hasHigh = true
		default:
			select {
			case <-c.closeCh:
				return
			case <-ctxDone:
				return
			case <-keepalive.C:
				if _, err := w.Write(freeBox[:]); err != nil {
					_ = c.Close()
					return
				}
				flusher.Flush()
				continue
			case pkt := <-c.highCh:
				appendBox(pkt)
				payloadBytes += len(pkt)
				hasHigh = true
			case pkt := <-c.bulkCh:
				appendBox(pkt)
				payloadBytes += len(pkt)
			}
		}

		if hasHigh {
			for outBuf.Len() < mediaSmoothFlushCap {
				select {
				case pkt := <-c.highCh:
					appendBox(pkt)
					payloadBytes += len(pkt)
					continue
				default:
				}
				break
			}
		} else {
			for outBuf.Len() < mediaSmoothFlushCap {
				select {
				case pkt := <-c.highCh:
					appendBox(pkt)
					payloadBytes += len(pkt)
					goto flushMedia
				default:
				}
				select {
				case pkt := <-c.bulkCh:
					appendBox(pkt)
					payloadBytes += len(pkt)
					continue
				default:
				}
				break
			}
		}
	flushMedia:
		tWrite := time.Now()
		if _, err := w.Write(outBuf.Bytes()); err != nil {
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

func (c *MediaServerCarrier) CarrierID() uint64     { return c.id }
func (c *MediaServerCarrier) GetEndpoint() Endpoint { return c.endpoint }
func (c *MediaServerCarrier) IsClosed() bool        { return c.closed.Load() }
func (c *MediaServerCarrier) Degraded() bool        { return c.degraded.Load() }
func (c *MediaServerCarrier) QueueLen() int         { return len(c.bulkCh) }

func (c *MediaServerCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func (c *MediaServerCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

func (c *MediaServerCarrier) WritePacketPriority(data []byte, high bool) error {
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

// FeedPostBody parses a binary media ingest segment ([24B preamble] + N * [4B boxLen][4B tag][payload])
// and delivers packets strictly ordered by batchSeq.
func (c *MediaServerCarrier) FeedPostBody(r io.Reader, batchSeq uint64) error {
	return c.FeedPostBodyContext(context.Background(), r, batchSeq)
}

func (c *MediaServerCarrier) FeedPostBodyContext(ctx context.Context, r io.Reader, batchSeq uint64) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	lr := io.LimitReader(r, MaxMediaPostBytes)
	br := bufio.NewReaderSize(lr, 64*1024)
	var preamble [mediaPreambleLen]byte
	if _, err := io.ReadFull(br, preamble[:]); err != nil {
		return err
	}
	var pkts [][]byte
	var hdr [8]byte
	for {
		_, err := io.ReadFull(br, hdr[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		boxLen := binary.BigEndian.Uint32(hdr[0:4])
		if boxLen < 8 || boxLen > 8+MaxMediaPacketSize {
			return errors.New("aether/media: invalid uplink box size")
		}
		n := int(boxLen - 8)
		if n == 0 {
			continue
		}
		pkt := make([]byte, n)
		if _, err := io.ReadFull(br, pkt); err != nil {
			return err
		}
		pkts = append(pkts, pkt)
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
	return nil
}

func (c *MediaServerCarrier) ReadPacket() ([]byte, error) {
	pkt, err := c.inbound.Read(12*time.Second, 90*time.Second)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			_ = c.Close()
		}
		return nil, err
	}
	return pkt, nil
}

func (c *MediaServerCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		c.inbound.Close()
	})
	return nil
}
