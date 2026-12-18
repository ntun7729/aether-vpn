package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/session"
)

// startEchoTCP starts a local TCP echo server for end-to-end tunnel verification.
func startEchoTCP(t *testing.T) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, uint16(p), func() { _ = ln.Close() }
}

// startBulkSinkTCP starts a local TCP server that sends `totalBytes` of random-seeded data on connect.
func startBulkSinkTCP(t *testing.T, totalBytes int) (string, uint16, func()) {
	t.Helper()
	chunk := make([]byte, 32*1024)
	_, _ = rand.Read(chunk)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen sink: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				rem := totalBytes
				for rem > 0 {
					n := len(chunk)
					if n > rem {
						n = rem
					}
					if _, werr := conn.Write(chunk[:n]); werr != nil {
						return
					}
					rem -= n
				}
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()
	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, uint16(p), func() { _ = ln.Close() }
}

// runTunnelEchoCheck connects a ClientManager with the given config, verifies data echo & optional SyncAck.
func runTunnelEchoCheck(t *testing.T, label string, cfg session.ClientConfig, echoHost string, echoPort uint16, payloadSize int, checkSyncAck bool) {
	t.Helper()
	ackCh := make(chan int64, 4)
	if checkSyncAck {
		cfg.OnConfigSync = func(payload []byte) {
			var sc SyncConfig
			if json.Unmarshal(payload, &sc) == nil && sc.SyncAckSeq > 0 {
				select {
				case ackCh <- sc.SyncAckSeq:
				default:
				}
			}
		}
	}
	mgr, err := session.NewClientManager(cfg, nil)
	if err != nil {
		t.Fatalf("[%s] NewClientManager: %v", label, err)
	}
	defer mgr.Close()

	sctx, scancel := context.WithTimeout(context.Background(), 8*time.Second)
	if err := mgr.Start(sctx); err != nil {
		scancel()
		t.Fatalf("[%s] mgr.Start: %v", label, err)
	}
	scancel()

	if checkSyncAck {
		if err := mgr.SendConfigSync([]byte(`{"padding_mode":"balanced","sync_seq":77}`)); err != nil {
			t.Fatalf("[%s] SendConfigSync: %v", label, err)
		}
		select {
		case got := <-ackCh:
			if got != 77 {
				t.Fatalf("[%s] expected SyncAckSeq=77, got %d", label, got)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("[%s] timed out waiting for SyncAckSeq=77", label)
		}
	}

	octx, ocancel := context.WithTimeout(context.Background(), 6*time.Second)
	st, err := mgr.OpenStream(octx, echoHost, echoPort)
	ocancel()
	if err != nil {
		t.Fatalf("[%s] OpenStream: %v", label, err)
	}
	payload := make([]byte, payloadSize)
	_, _ = rand.Read(payload)
	wErrCh := make(chan error, 1)
	go func() {
		if _, werr := st.Write(payload); werr != nil {
			wErrCh <- werr
			return
		}
		wErrCh <- st.CloseWrite()
	}()
	got, rerr := io.ReadAll(st)
	_ = st.Close()
	werr := <-wErrCh
	if rerr != nil || werr != nil || !bytes.Equal(got, payload) {
		t.Fatalf("[%s] echo mismatch: rerr=%v werr=%v got=%d want=%d", label, rerr, werr, len(got), len(payload))
	}
}

// TestV15FullProtocolAndSettingsCompatibilityMatrix proves all 6 protocols (strata, phantom, vortex, helix, ws, h3)
// operate cleanly across all 5 ciphers, all padding/morph/fec/window/striping modes, WireMask, TOTP, PQ levels,
// asymmetric swarm, redundant control, and confirmed SyncAck under -race.
func TestV15FullProtocolAndSettingsCompatibilityMatrix(t *testing.T) {
	const psk = "v15-full-matrix-compat-psk-987654321"
	echoHost, echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srv := NewServer(psk, "v15-matrix-admin", "/ws/sync", true, false, false, []string{"1.1.1.1:53"}, "")
	defer srv.CloseAll()

	// Cleartext HTTP/1.1 + WebSocket test server (supports ws, helix, vortex H1, strata, phantom p-ws, h3->vortex fallback)
	tsrv := httptest.NewServer(srv)
	defer tsrv.Close()
	wsURL := "ws" + strings.TrimPrefix(tsrv.URL, "http") + "/ws/sync"

	// Real H2C server (supports full-duplex HTTP/2 stream-one for Vortex & PHANTOM p-h2!)
	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	h2cSrv := httptest.NewUnstartedServer(srv)
	h2cSrv.Config.Protocols = h2cProtocols
	h2cSrv.Start()
	defer h2cSrv.Close()
	h2cURL := "ws" + strings.TrimPrefix(h2cSrv.URL, "http") + "/ws/sync"

	boolPtr := func(v bool) *bool { return &v }

	// 1. All 7 protocols end-to-end (including confirmed SyncAck on Quanta, Strata, PHANTOM, Vortex, Helix, WS, H3)
	for _, tr := range []string{"quanta", "strata", "phantom", "vortex", "helix", "ws", "h3"} {
		u := wsURL
		if tr == "quanta" || tr == "vortex" || tr == "strata" {
			u = h2cURL
		}
		t.Run("proto_"+tr, func(t *testing.T) {
			runTunnelEchoCheck(t, "proto_"+tr, session.ClientConfig{
				PSK:             psk,
				Carriers:        3,
				Cipher:          "xchacha20-poly1305",
				PQLevel:         "768",
				WindowProfile:   "auto",
				StripedMode:     "smart",
				PaddingMode:     "balanced",
				FECMode:         "auto",
				AsymmetricSwarm: boolPtr(true),
				Endpoints: []carrier.Endpoint{
					{Name: "m-" + tr, URL: u, Transport: tr, WireMask: true, Priority: 0},
				},
			}, echoHost, echoPort, 48*1024, true)
		})
	}

	// 2. All 5 ciphers across both V5 (WS/Strata) and PHANTOM v2.1 (including CipherNone!)
	for _, cip := range []string{"xchacha20-poly1305", "aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "none"} {
		t.Run("cipher_v5_"+cip, func(t *testing.T) {
			runTunnelEchoCheck(t, "cipher_v5_"+cip, session.ClientConfig{
				PSK:           psk,
				Carriers:      2,
				Cipher:        cip,
				PQLevel:       "1024",
				WindowProfile: "auto",
				StripedMode:   "smart",
				FECMode:       "always",
				Endpoints: []carrier.Endpoint{
					{Name: "c-" + cip, URL: h2cURL, Transport: "strata", WireMask: true, Priority: 0},
				},
			}, echoHost, echoPort, 32*1024, false)
		})
		t.Run("cipher_phantom_"+cip, func(t *testing.T) {
			runTunnelEchoCheck(t, "cipher_phantom_"+cip, session.ClientConfig{
				PSK:           psk,
				Carriers:      2,
				Cipher:        cip,
				PQLevel:       "1024",
				WindowProfile: "auto",
				StripedMode:   "striped",
				FECMode:       "always",
				Endpoints: []carrier.Endpoint{
					{Name: "pc-" + cip, URL: wsURL, Transport: "phantom", WireMask: true, Priority: 0},
				},
			}, echoHost, echoPort, 32*1024, false)
		})
		t.Run("cipher_quanta_"+cip, func(t *testing.T) {
			runTunnelEchoCheck(t, "cipher_quanta_"+cip, session.ClientConfig{
				PSK:           psk,
				Carriers:      1,
				Cipher:        cip,
				PQLevel:       "1024",
				WindowProfile: "auto",
				Endpoints: []carrier.Endpoint{
					{Name: "qc-" + cip, URL: h2cURL, Transport: "quanta", Priority: 0},
				},
			}, echoHost, echoPort, 32*1024, false)
		})
	}

	// 3. All Stealth / Striping / Window / Morph / FEC / TOTP / PQ / RedundantCtrl / ALPN combinations
	matrixCases := []struct {
		name string
		cfg  session.ClientConfig
	}{
		{
			name: "quanta_stealth_morph_totp",
			cfg: session.ClientConfig{
				PSK:           psk,
				Carriers:      1,
				Cipher:        "xchacha20-poly1305",
				PQLevel:       "1024",
				PaddingMode:   "stealth",
				MorphMode:     "video",
				TOTPPaths:     true,
				WindowProfile: "gaming",
				Endpoints: []carrier.Endpoint{
					{Name: "q-full", URL: h2cURL, Transport: "quanta", Priority: 0},
				},
			},
		},
		{
			name: "quanta_unsupported_edge_fallback_to_strata",
			cfg: session.ClientConfig{
				PSK:           psk,
				Carriers:      2,
				Cipher:        "xchacha20-poly1305",
				PQLevel:       "768",
				WindowProfile: "auto",
				StripedMode:   "smart",
				Endpoints: []carrier.Endpoint{
					// wsURL is HTTP/1.1-only -> Quanta H2 control probe fails -> seamlessly falls back to Strata!
					{Name: "q-fallback", URL: wsURL, Transport: "quanta", Priority: 0},
				},
			},
		},
		{
			name: "v5_max_window_smart_striped_no_deadlock",
			cfg: session.ClientConfig{
				PSK:           psk,
				Carriers:      3,
				Cipher:        "xchacha20-poly1305",
				PQLevel:       "768",
				WindowProfile: "max",
				StripedMode:   "smart",
				PaddingMode:   "balanced",
				FECMode:       "always",
				Endpoints: []carrier.Endpoint{
					{Name: "max-smart", URL: wsURL, Transport: "ws", WireMask: true, Priority: 0},
				},
			},
		},
		{
			name: "strata_stealth_morph_totp_fec_always",
			cfg: session.ClientConfig{
				PSK:             psk,
				Carriers:        4,
				Cipher:          "xchacha20-poly1305",
				PQLevel:         "1024",
				PaddingMode:     "stealth",
				MorphMode:       "https",
				FECMode:         "always",
				TOTPPaths:       true,
				RedundantCtrl:   true,
				AsymmetricSwarm: boolPtr(true),
				WindowProfile:   "gaming",
				StripedMode:     "striped",
				Endpoints: []carrier.Endpoint{
					{Name: "st-full", URL: h2cURL, Transport: "strata", WireMask: true, Priority: 0},
				},
			},
		},
		{
			name: "phantom_stealth_video_totp_striped_fec",
			cfg: session.ClientConfig{
				PSK:             psk,
				Carriers:        3,
				Cipher:          "aes-256-gcm",
				PQLevel:         "768",
				PaddingMode:     "stealth",
				MorphMode:       "video",
				FECMode:         "always",
				TOTPPaths:       true,
				RedundantCtrl:   true,
				AsymmetricSwarm: boolPtr(true),
				WindowProfile:   "balanced",
				StripedMode:     "striped",
				Endpoints: []carrier.Endpoint{
					{Name: "ph-full", URL: wsURL, Transport: "phantom", WireMask: true, Priority: 0},
				},
			},
		},
		{
			name: "vortex_stream_one_h2c_totp_mask",
			cfg: session.ClientConfig{
				PSK:           psk,
				Carriers:      2,
				Cipher:        "chacha20-poly1305",
				PQLevel:       "off",
				PQEnabled:     boolPtr(false),
				PaddingMode:   "off",
				MorphMode:     "off",
				FECMode:       "off",
				TOTPPaths:     true,
				WindowProfile: "max",
				StripedMode:   "pinned",
				Endpoints: []carrier.Endpoint{
					{Name: "vx-h2c", URL: h2cURL, Transport: "vortex", ALPNMode: "h2", WireMask: true, Priority: 0},
				},
			},
		},
		{
			name: "vortex_h1_split_compat",
			cfg: session.ClientConfig{
				PSK:           psk,
				Carriers:      2,
				Cipher:        "aes-128-gcm",
				PQLevel:       "768",
				PaddingMode:   "balanced",
				MorphMode:     "phantom",
				FECMode:       "auto",
				WindowProfile: "auto",
				StripedMode:   "smart",
				Endpoints: []carrier.Endpoint{
					{Name: "vx-h1", URL: wsURL, Transport: "vortex", ALPNMode: "http/1.1", WireMask: true, Priority: 0},
				},
			},
		},
		{
			name: "helix_v21_budgeted_4_carriers",
			cfg: session.ClientConfig{
				PSK:           psk,
				Carriers:      4,
				Cipher:        "xchacha20-poly1305",
				PQLevel:       "768",
				PaddingMode:   "balanced",
				WindowProfile: "auto",
				StripedMode:   "smart",
				Endpoints: []carrier.Endpoint{
					{Name: "hx-4", URL: wsURL, Transport: "helix", WireMask: true, Priority: 0},
				},
			},
		},
	}
	for _, mc := range matrixCases {
		t.Run(mc.name, func(t *testing.T) {
			runTunnelEchoCheck(t, mc.name, mc.cfg, echoHost, echoPort, 40*1024, false)
		})
	}
}

type delayedChunk struct {
	data      []byte
	deliverAt time.Time
}

// throttledRelay simulates a shared bandwidth bottleneck with chunk-size-independent propagation
// delay across ALL concurrent TCP connections using a shared token bucket + timestamped delivery FIFO.
type throttledRelay struct {
	ln       net.Listener
	upstream string
	rateBps  float64
	oneWay   time.Duration

	mu       sync.Mutex
	dlTokens float64
	dlLast   time.Time
	ulTokens float64
	ulLast   time.Time
	burstCap float64
	closed   atomic.Bool

	dlQueuedBytes     atomic.Int64
	dlPeakQueuedBytes atomic.Int64
	ulQueuedBytes     atomic.Int64
	ulPeakQueuedBytes atomic.Int64
}

type relayBacklogSnap struct {
	DLQueuedBytes     int64
	DLPeakQueuedBytes int64
	ULQueuedBytes     int64
	ULPeakQueuedBytes int64
}

func (r *throttledRelay) ResetPeaks() {
	r.dlPeakQueuedBytes.Store(r.dlQueuedBytes.Load())
	r.ulPeakQueuedBytes.Store(r.ulQueuedBytes.Load())
}

func (r *throttledRelay) BacklogSnapshot() relayBacklogSnap {
	return relayBacklogSnap{
		DLQueuedBytes:     r.dlQueuedBytes.Load(),
		DLPeakQueuedBytes: r.dlPeakQueuedBytes.Load(),
		ULQueuedBytes:     r.ulQueuedBytes.Load(),
		ULPeakQueuedBytes: r.ulPeakQueuedBytes.Load(),
	}
}

func updatePeakInt64(peak *atomic.Int64, cur int64) {
	for {
		old := peak.Load()
		if cur <= old {
			return
		}
		if peak.CompareAndSwap(old, cur) {
			return
		}
	}
}

func startThrottledRelay(t *testing.T, upstream string, mbps float64, oneWay time.Duration) *throttledRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen relay: %v", err)
	}
	rateBps := (mbps * 1e6) / 8.0
	burst := 32 * 1024.0
	if mbps >= 50 {
		burst = 96 * 1024.0
	}
	now := time.Now()
	r := &throttledRelay{
		ln:       ln,
		upstream: upstream,
		rateBps:  rateBps,
		oneWay:   oneWay,
		dlTokens: burst,
		dlLast:   now,
		ulTokens: burst,
		ulLast:   now,
		burstCap: burst,
	}
	go r.acceptLoop()
	return r
}

func (r *throttledRelay) Addr() string { return r.ln.Addr().String() }

func (r *throttledRelay) Close() {
	r.closed.Store(true)
	_ = r.ln.Close()
}

func (r *throttledRelay) takeTokens(isDL bool, n int) {
	rem := float64(n)
	for rem > 0 {
		if r.closed.Load() {
			return
		}
		r.mu.Lock()
		now := time.Now()
		var tokens *float64
		var last *time.Time
		if isDL {
			tokens, last = &r.dlTokens, &r.dlLast
		} else {
			tokens, last = &r.ulTokens, &r.ulLast
		}
		dt := now.Sub(*last).Seconds()
		*last = now
		*tokens += dt * r.rateBps
		if *tokens > r.burstCap {
			*tokens = r.burstCap
		}
		if *tokens >= rem {
			*tokens -= rem
			r.mu.Unlock()
			return
		}
		if *tokens > 0 {
			rem -= *tokens
			*tokens = 0
		}
		wait := time.Duration(rem / r.rateBps * float64(time.Second))
		r.mu.Unlock()
		if wait < 200*time.Microsecond {
			wait = 200 * time.Microsecond
		}
		if wait > 5*time.Millisecond {
			wait = 5 * time.Millisecond
		}
		time.Sleep(wait)
	}
}

func (r *throttledRelay) acceptLoop() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handle(c)
	}
}

func (r *throttledRelay) handle(client net.Conn) {
	defer client.Close()
	up, err := net.DialTimeout("tcp", r.upstream, 3*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	// Shared rate limiter + per-direction timestamped delivery queue: propagation delay is
	// independent of read chunk size (1 KiB and 16 KiB experience identical oneWay latency).
	pipe := func(dst, src net.Conn, isDL bool) {
		q := make(chan delayedChunk, 256)
		stopWriter := make(chan struct{})
		var wwg sync.WaitGroup
		wwg.Add(1)
		go func() {
			defer wwg.Done()
			defer close(stopWriter)
			for ch := range q {
				if wait := time.Until(ch.deliverAt); wait > 0 {
					timer := time.NewTimer(wait)
					<-timer.C
				}
				if isDL {
					r.dlQueuedBytes.Add(-int64(len(ch.data)))
				} else {
					r.ulQueuedBytes.Add(-int64(len(ch.data)))
				}
				if _, werr := dst.Write(ch.data); werr != nil {
					for rem := range q {
						if isDL {
							r.dlQueuedBytes.Add(-int64(len(rem.data)))
						} else {
							r.ulQueuedBytes.Add(-int64(len(rem.data)))
						}
					}
					return
				}
			}
			if tc, ok := dst.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()

		buf := make([]byte, 16*1024)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				r.takeTokens(isDL, n)
				cp := make([]byte, n)
				copy(cp, buf[:n])
				if isDL {
					cur := r.dlQueuedBytes.Add(int64(n))
					updatePeakInt64(&r.dlPeakQueuedBytes, cur)
				} else {
					cur := r.ulQueuedBytes.Add(int64(n))
					updatePeakInt64(&r.ulPeakQueuedBytes, cur)
				}
				chunk := delayedChunk{data: cp, deliverAt: time.Now().Add(r.oneWay)}
				select {
				case q <- chunk:
				case <-stopWriter:
					if isDL {
						r.dlQueuedBytes.Add(-int64(n))
					} else {
						r.ulQueuedBytes.Add(-int64(n))
					}
					close(q)
					wwg.Wait()
					return
				}
			}
			if rerr != nil {
				close(q)
				wwg.Wait()
				return
			}
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pipe(up, client, false)
	}()
	go func() {
		defer wg.Done()
		pipe(client, up, true)
	}()
	wg.Wait()
}

type loadedBenchOpts struct {
	dlBytes          int
	probeInterval    time.Duration
	probeTimeout     time.Duration
	transferDeadline time.Duration
	minProbes        int
	onAfterIdle      func(pingSt net.Conn) // optional fault-injection hook
}

type loadedBenchResult struct {
	openHandleMs   int64
	firstPayloadMs int64
	idleMs         int64
	mbps           float64
	elapsed        time.Duration
	p50LoadedMs    int64
	p95LoadedMs    int64
	maxLoadedMs    int64
	probeSamples   int
	probeErrors    int
	missingReplies int
	firstProbeErr  error
}

// percentileMsFloor computes the smoke-check nearest-rank floor percentile: idx = (n-1)*pct/100.
// NOTE: With small smoke sample counts (e.g. n=5), floor p95 picks the 4th value while maxLoadedMs
// gates the tail separately. Promotion/tuning comparisons must require >= 200 completed probes.
func percentileMsFloor(samples []int64, pct int) int64 {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]int64(nil), samples...)
	slices.Sort(cp)
	idx := (len(cp) - 1) * pct / 100
	return cp[idx]
}

// runLoadedBenchmarkProbe runs simultaneous latency probes during a bulk transfer with strict
// error propagation, per-probe deadlines, minimum sample enforcement, and clean probe teardown.
func runLoadedBenchmarkProbe(
	pingSt net.Conn,
	openDL func(context.Context) (net.Conn, error),
	opts loadedBenchOpts,
) (loadedBenchResult, error) {
	var res loadedBenchResult
	if opts.probeInterval <= 0 {
		opts.probeInterval = 80 * time.Millisecond
	}
	if opts.probeTimeout <= 0 {
		opts.probeTimeout = 1500 * time.Millisecond
	}
	if opts.transferDeadline <= 0 {
		opts.transferDeadline = 12 * time.Second
	}
	if opts.minProbes <= 0 {
		opts.minProbes = 5
	}

	// 1. Idle baseline probe (with explicit deadline).
	pingMsg := []byte("PING-V15")
	replyBuf := make([]byte, len(pingMsg))
	_ = pingSt.SetDeadline(time.Now().Add(opts.probeTimeout))
	tIdle := time.Now()
	if _, err := pingSt.Write(pingMsg); err != nil {
		return res, fmt.Errorf("idle ping write: %w", err)
	}
	if _, err := io.ReadFull(pingSt, replyBuf); err != nil {
		return res, fmt.Errorf("idle ping read: %w", err)
	}
	if !bytes.Equal(replyBuf, pingMsg) {
		return res, fmt.Errorf("idle ping mismatch: got %q want %q", replyBuf, pingMsg)
	}
	res.idleMs = time.Since(tIdle).Milliseconds()
	_ = pingSt.SetDeadline(time.Time{})

	if opts.onAfterIdle != nil {
		opts.onAfterIdle(pingSt)
	}

	// 2. Measure OPEN handle creation separately BEFORE starting the throughput timer.
	tOpen := time.Now()
	octx, ocancel := context.WithTimeout(context.Background(), opts.transferDeadline)
	dlSt, err := openDL(octx)
	ocancel()
	res.openHandleMs = time.Since(tOpen).Milliseconds()
	if err != nil {
		return res, fmt.Errorf("open download stream: %w", err)
	}
	defer dlSt.Close()

	// 3. Start strict loaded probe sampler.
	dlDone := make(chan struct{})
	var pmu sync.Mutex
	var samples []int64
	var probeErrs int
	var missing int
	var firstErr error
	var pingWG sync.WaitGroup
	pingWG.Add(1)
	go func() {
		defer pingWG.Done()
		rb := make([]byte, len(pingMsg))
		for {
			select {
			case <-dlDone:
				return
			default:
			}
			_ = pingSt.SetDeadline(time.Now().Add(opts.probeTimeout))
			tp := time.Now()
			if _, werr := pingSt.Write(pingMsg); werr != nil {
				select {
				case <-dlDone:
					return
				default:
				}
				pmu.Lock()
				probeErrs++
				missing++
				if firstErr == nil {
					firstErr = fmt.Errorf("loaded probe write: %w", werr)
				}
				pmu.Unlock()
				return
			}
			if _, rerr := io.ReadFull(pingSt, rb); rerr != nil {
				select {
				case <-dlDone:
					// Do not silently discard a severely stalled in-flight probe when bulk transfer finishes:
					// record its elapsed wait as a conservative lower-bound latency sample!
					stalledMs := time.Since(tp).Milliseconds()
					if stalledMs > opts.probeInterval.Milliseconds() {
						pmu.Lock()
						samples = append(samples, stalledMs)
						pmu.Unlock()
					}
					return
				default:
				}
				pmu.Lock()
				probeErrs++
				missing++
				if firstErr == nil {
					firstErr = fmt.Errorf("loaded probe read: %w", rerr)
				}
				pmu.Unlock()
				return
			}
			if !bytes.Equal(rb, pingMsg) {
				pmu.Lock()
				probeErrs++
				missing++
				if firstErr == nil {
					firstErr = fmt.Errorf("loaded probe payload mismatch")
				}
				pmu.Unlock()
				return
			}
			ms := time.Since(tp).Milliseconds()
			pmu.Lock()
			samples = append(samples, ms)
			pmu.Unlock()

			timer := time.NewTimer(opts.probeInterval)
			select {
			case <-dlDone:
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()

	// 4. Timed bulk download with strict transfer deadline (capturing real first-useful-payload time).
	_ = dlSt.SetDeadline(time.Now().Add(opts.transferDeadline))
	t0 := time.Now()
	var firstBuf [32 * 1024]byte
	firstN, firstErrRead := dlSt.Read(firstBuf[:])
	if firstN > 0 {
		res.firstPayloadMs = time.Since(tOpen).Milliseconds()
	}
	var gotN int64 = int64(firstN)
	var rerr error = firstErrRead
	if rerr == nil {
		remN, copyErr := io.Copy(io.Discard, dlSt)
		gotN += remN
		rerr = copyErr
	} else if errors.Is(rerr, io.EOF) {
		rerr = nil
	}
	res.elapsed = time.Since(t0)

	// Signal stop AND close blocked probe BEFORE joining its goroutine.
	close(dlDone)
	_ = pingSt.Close()
	pingWG.Wait()

	pmu.Lock()
	res.probeSamples = len(samples)
	res.probeErrors = probeErrs
	res.missingReplies = missing
	res.firstProbeErr = firstErr
	res.p50LoadedMs = percentileMsFloor(samples, 50)
	res.p95LoadedMs = percentileMsFloor(samples, 95)
	res.maxLoadedMs = percentileMsFloor(samples, 100)
	pmu.Unlock()

	if rerr != nil || gotN != int64(opts.dlBytes) {
		return res, fmt.Errorf("download incomplete: err=%v got=%d want=%d", rerr, gotN, opts.dlBytes)
	}
	res.mbps = float64(gotN) * 8.0 / (res.elapsed.Seconds() * 1e6)
	if res.probeErrors > 0 || res.missingReplies > 0 {
		return res, fmt.Errorf("loaded probe failed (errors=%d missing=%d samples=%d): %w",
			res.probeErrors, res.missingReplies, res.probeSamples, res.firstProbeErr)
	}
	if res.probeSamples < opts.minProbes {
		return res, fmt.Errorf("insufficient loaded probe samples: got %d want >= %d", res.probeSamples, opts.minProbes)
	}
	return res, nil
}

// TestThrottledRelayChunkSizeInvariance verifies that throttledRelay's propagation delay and
// rate cap do not depend on write/read chunk size (1 KiB vs 16 KiB).
func TestThrottledRelayChunkSizeInvariance(t *testing.T) {
	echoHost, echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	const oneWay = 20 * time.Millisecond // 40ms nominal RTT
	relay := startThrottledRelay(t, net.JoinHostPort(echoHost, strconv.Itoa(int(echoPort))), 32.0, oneWay)
	defer relay.Close()

	measure := func(chunkSize int) (idleRTT time.Duration, mbps float64) {
		c, err := net.DialTimeout("tcp", relay.Addr(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial relay (%dB): %v", chunkSize, err)
		}
		defer c.Close()

		// Idle RTT: 4 sequential single-chunk echoes.
		req := make([]byte, chunkSize)
		resp := make([]byte, chunkSize)
		var rttSum time.Duration
		for i := 0; i < 4; i++ {
			t0 := time.Now()
			if _, err := c.Write(req); err != nil {
				t.Fatalf("write (%dB): %v", chunkSize, err)
			}
			if _, err := io.ReadFull(c, resp); err != nil {
				t.Fatalf("read (%dB): %v", chunkSize, err)
			}
			rttSum += time.Since(t0)
		}
		idleRTT = rttSum / 4

		// Sustained capacity: 1 MiB written in `chunkSize` slices.
		const total = 1024 * 1024
		done := make(chan error, 1)
		t0 := time.Now()
		go func() {
			rem := total
			for rem > 0 {
				n := chunkSize
				if n > rem {
					n = rem
				}
				if _, err := c.Write(req[:n]); err != nil {
					done <- err
					return
				}
				rem -= n
			}
			done <- nil
		}()
		got, err := io.CopyN(io.Discard, c, total)
		elapsed := time.Since(t0)
		if werr := <-done; werr != nil || err != nil || got != total {
			t.Fatalf("sustained (%dB) failed: werr=%v rerr=%v got=%d", chunkSize, werr, err, got)
		}
		mbps = float64(total) * 8.0 / (elapsed.Seconds() * 1e6)
		return idleRTT, mbps
	}

	rtt1K, mbps1K := measure(1024)
	rtt16K, mbps16K := measure(16 * 1024)
	t.Logf("relay invariance: 1KiB(rtt=%v %.2f Mbps) vs 16KiB(rtt=%v %.2f Mbps)", rtt1K.Round(time.Millisecond), mbps1K, rtt16K.Round(time.Millisecond), mbps16K)

	// Both must reflect ~40ms propagation RTT without chunk-count inflation.
	for name, rtt := range map[string]time.Duration{"1KiB": rtt1K, "16KiB": rtt16K} {
		if rtt < 30*time.Millisecond || rtt > 95*time.Millisecond {
			t.Fatalf("%s idle RTT out of expected 40ms propagation band: %v", name, rtt)
		}
	}
	// Capacity across 1 KiB vs 16 KiB must be within 25% of each other (old per-read sleep collapsed 1 KiB by >10x!).
	if mbps1K < mbps16K*0.75 || mbps16K < mbps1K*0.75 {
		t.Fatalf("chunk-size throughput bias detected: 1KiB=%.2f Mbps vs 16KiB=%.2f Mbps", mbps1K, mbps16K)
	}
}

// TestLoadedProbeGateFailsOnInjectedClosedEcho verifies that closing the echo probe immediately
// after idle measurement while keeping the bulk sink healthy causes the latency gate to FAIL.
func TestLoadedProbeGateFailsOnInjectedClosedEcho(t *testing.T) {
	const dlBytes = 512 * 1024
	sinkHost, sinkPort, stopSink := startBulkSinkTCP(t, dlBytes)
	defer stopSink()
	echoHost, echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()

	pingConn, err := net.DialTimeout("tcp", net.JoinHostPort(echoHost, strconv.Itoa(int(echoPort))), 3*time.Second)
	if err != nil {
		t.Fatalf("dial echo: %v", err)
	}
	defer pingConn.Close()

	res, err := runLoadedBenchmarkProbe(
		pingConn,
		func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(sinkHost, strconv.Itoa(int(sinkPort))))
		},
		loadedBenchOpts{
			dlBytes:          dlBytes,
			probeInterval:    20 * time.Millisecond,
			probeTimeout:     500 * time.Millisecond,
			transferDeadline: 5 * time.Second,
			minProbes:        3,
			onAfterIdle: func(p net.Conn) {
				// Inject silent failure immediately after idle probe while bulk sink stays healthy.
				_ = p.Close()
			},
		},
	)
	if err == nil {
		t.Fatalf("expected loaded probe gate to FAIL when echo stream closed after idle; got nil err (res=%+v)", res)
	}
	if res.probeErrors == 0 && res.probeSamples >= 3 {
		t.Fatalf("expected recorded probe error on closed echo, got res=%+v err=%v", res, err)
	}
}

type observedHTTPReq struct {
	Host          string
	Proto         string
	ProtoMaj      int
	Path          string
	RawQuery      string
	ContentLength int64
	IsUpgrade     bool
	IsProbe       bool
}

type pathObserverHandler struct {
	next http.Handler
	mu   sync.Mutex
	reqs []observedHTTPReq
}

func (h *pathObserverHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	isUp := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	isProbe := r.URL.Query().Get("m") == "p"
	h.mu.Lock()
	h.reqs = append(h.reqs, observedHTTPReq{
		Host:          strings.ToLower(strings.TrimSpace(r.Host)),
		Proto:         r.Proto,
		ProtoMaj:      r.ProtoMajor,
		Path:          r.URL.Path,
		RawQuery:      r.URL.RawQuery,
		ContentLength: r.ContentLength,
		IsUpgrade:     isUp,
		IsProbe:       isProbe,
	})
	h.mu.Unlock()
	h.next.ServeHTTP(w, r)
}

func (h *pathObserverHandler) Reset() {
	h.mu.Lock()
	h.reqs = nil
	h.mu.Unlock()
}

func (h *pathObserverHandler) Snapshot() []observedHTTPReq {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make([]observedHTTPReq, len(h.reqs))
	copy(cp, h.reqs)
	return cp
}

// TestV15SixteenMbpsBottleneckThroughputAndBufferbloat benchmarks all 8 transports (Spectra H2,
// Spectra Split, Quanta, Strata, PHANTOM, Vortex, Helix, WS, and H3 cleartext fallback) over a
// chunk-size-independent 16 Mbps / 40ms RTT relay with strict probe error and sample enforcement.
func TestV15SixteenMbpsBottleneckThroughputAndBufferbloat(t *testing.T) {
	const psk = "v15-16mbps-wifi-benchmark-psk-555"
	const dlBytes = 3500 * 1024 // 3.5 MB (~1.8-2.2s at 16 Mbps -> fits >= 5 sequential probes even at 360ms bloat)

	sinkHost, sinkPort, stopSink := startBulkSinkTCP(t, dlBytes)
	defer stopSink()
	echoHost, echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srv := NewServer(psk, "v15-bench-admin", "/ws/sync", true, false, false, []string{"1.1.1.1:53"}, "")
	defer srv.CloseAll()
	obs := &pathObserverHandler{next: srv}

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	tsrv := httptest.NewUnstartedServer(obs)
	tsrv.Config.Protocols = h2cProtocols
	tsrv.Start()
	defer tsrv.Close()

	upstreamAddr := strings.TrimPrefix(tsrv.URL, "http://")
	relay := startThrottledRelay(t, upstreamAddr, 16.0, 20*time.Millisecond)
	defer relay.Close()
	relayWSURL := "ws://" + relay.Addr() + "/ws/sync"
	relayHTTPURL := "http://" + relay.Addr() + "/ws/sync"
	_, relayPort, _ := net.SplitHostPort(relay.Addr())
	splitDLURL := "http://localhost:" + relayPort + "/ws/sync"

	cases := []struct {
		name           string
		ep             carrier.Endpoint
		cipher         string
		carriers       int
		minMbps        float64
		maxPingMs      int64
		wantPathSubstr string
		wantSplitLegs  bool
	}{
		{
			name:           "spectra_h2_xchacha",
			ep:             carrier.Endpoint{Name: "sp-h2", URL: relayHTTPURL, Transport: "spectra", SpectraMode: "edge", Priority: 0},
			cipher:         "xchacha20-poly1305",
			carriers:       1,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "spectra",
		},
		{
			name: "spectra_split_xchacha",
			ep: carrier.Endpoint{
				Name: "sp-split", URL: relayHTTPURL, Transport: "spectra", SpectraMode: "edge",
				DomainMode: "split", UploadURL: relayHTTPURL, DownloadURL: splitDLURL, Priority: 0,
			},
			cipher:         "xchacha20-poly1305",
			carriers:       1,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "spectra",
			wantSplitLegs:  true,
		},
		{
			name:           "quanta_xchacha_1c",
			ep:             carrier.Endpoint{Name: "q-1c", URL: relayHTTPURL, Transport: "quanta", Priority: 0},
			cipher:         "xchacha20-poly1305",
			carriers:       1,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "quanta",
		},
		{
			name:           "strata_xchacha_4c",
			ep:             carrier.Endpoint{Name: "st-4c", URL: relayWSURL, Transport: "strata", WireMask: true, Priority: 0},
			cipher:         "xchacha20-poly1305",
			carriers:       4,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "strata",
		},
		{
			name:           "phantom_xchacha_3c",
			ep:             carrier.Endpoint{Name: "ph-3c", URL: relayWSURL, Transport: "phantom", WireMask: true, Priority: 0},
			cipher:         "xchacha20-poly1305",
			carriers:       3,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "phantom",
		},
		{
			name:           "vortex_xchacha_2c",
			ep:             carrier.Endpoint{Name: "vx-2c", URL: relayWSURL, Transport: "vortex", WireMask: true, Priority: 0},
			cipher:         "xchacha20-poly1305",
			carriers:       2,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "vortex",
		},
		{
			name:           "helix_xchacha_2c",
			ep:             carrier.Endpoint{Name: "hx-2c", URL: relayWSURL, Transport: "helix", WireMask: true, Priority: 0},
			cipher:         "xchacha20-poly1305",
			carriers:       2,
			minMbps:        6.0,
			maxPingMs:      1200,
			wantPathSubstr: "helix",
		},
		{
			name:           "ws_xchacha_4c",
			ep:             carrier.Endpoint{Name: "ws-4c", URL: relayWSURL, Transport: "ws", WireMask: true, Priority: 0},
			cipher:         "xchacha20-poly1305",
			carriers:       4,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "ws",
		},
		{
			name:           "h3_cleartext_ws_fallback_2c",
			ep:             carrier.Endpoint{Name: "h3-fb", URL: relayWSURL, Transport: "h3", WireMask: true, Priority: 0},
			cipher:         "xchacha20-poly1305",
			carriers:       2,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "h3",
		},
		{
			name:           "ws_none_4c",
			ep:             carrier.Endpoint{Name: "ws-none", URL: relayWSURL, Transport: "ws", WireMask: true, Priority: 0},
			cipher:         "none",
			carriers:       4,
			minMbps:        8.0,
			maxPingMs:      900,
			wantPathSubstr: "ws",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs.Reset()
			relay.ResetPeaks()
			var mem0 runtime.MemStats
			runtime.ReadMemStats(&mem0)
			mgr, err := session.NewClientManager(session.ClientConfig{
				PSK:           psk,
				Carriers:      tc.carriers,
				Cipher:        tc.cipher,
				PQLevel:       "768",
				WindowProfile: "auto",
				StripedMode:   "smart",
				PaddingMode:   "balanced",
				FECMode:       "auto",
				Endpoints:     []carrier.Endpoint{tc.ep},
			}, nil)
			if err != nil {
				t.Fatalf("NewClientManager: %v", err)
			}
			defer mgr.Close()

			sctx, scancel := context.WithTimeout(context.Background(), 8*time.Second)
			if err := mgr.Start(sctx); err != nil {
				scancel()
				t.Fatalf("mgr.Start: %v", err)
			}
			scancel()

			pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
			pingSt, err := mgr.OpenStream(pctx, echoHost, echoPort)
			pcancel()
			if err != nil {
				t.Fatalf("OpenStream(ping): %v", err)
			}
			defer pingSt.Close()

			res, err := runLoadedBenchmarkProbe(
				pingSt,
				func(ctx context.Context) (net.Conn, error) {
					return mgr.OpenStream(ctx, sinkHost, sinkPort)
				},
				loadedBenchOpts{
					dlBytes:          dlBytes,
					probeInterval:    20 * time.Millisecond,
					probeTimeout:     1500 * time.Millisecond,
					transferDeadline: 12 * time.Second,
					minProbes:        5,
				},
			)
			if err != nil {
				t.Fatalf("[%s] benchmark failed: %v (res=%+v)", tc.name, err, res)
			}
			st := mgr.Stats()
			if tc.wantPathSubstr != "" && !strings.Contains(strings.ToLower(st.ActiveTransport), tc.wantPathSubstr) {
				t.Fatalf("[%s] negotiated ActiveTransport=%q does not contain %q", tc.name, st.ActiveTransport, tc.wantPathSubstr)
			}
			if tc.wantSplitLegs {
				em, ok := mgr.SpectraEdgeMetrics()
				if !ok {
					t.Fatalf("[%s] expected active Spectra EdgeMetrics for split verification", tc.name)
				}
				if em.SplitOpensH2+em.SplitOpensH3 < 2 || em.SplitFirstPayloadUs.TotalCount < 2 {
					t.Fatalf("[%s] expected both split legs exercised (opens>=2, firstPayload>=2), got %+v", tc.name, em)
				}
				reqs := obs.Snapshot()
				var sawUploadHost, sawDownloadHost int
				for _, rq := range reqs {
					if strings.HasPrefix(rq.Host, "127.0.0.1:") {
						sawUploadHost++
					} else if strings.HasPrefix(rq.Host, "localhost:") {
						sawDownloadHost++
					}
				}
				if sawUploadHost == 0 || sawDownloadHost == 0 {
					t.Fatalf("[%s] server did not observe both split hosts: 127.0.0.1=%d localhost=%d (reqs=%+v)",
						tc.name, sawUploadHost, sawDownloadHost, reqs)
				}
			} else if strings.HasPrefix(tc.name, "spectra_h2") {
				if em, ok := mgr.SpectraEdgeMetrics(); ok && (em.SplitOpensH2+em.SplitOpensH3) != 0 {
					t.Fatalf("[%s] ordinary spectra_h2 unexpectedly used split opens: %+v", tc.name, em)
				}
			}
			if tc.name == "h3_cleartext_ws_fallback_2c" {
				// On cleartext ws:// URLs, Transport="h3" falls back via DialVortexH3 to Vortex TCP
				// (h2c on /ws/sync/vortex), NOT native QUIC/H3 and NOT WebSocket. Assert the concrete
				// server-observed route and HTTP version honestly.
				reqs := obs.Snapshot()
				var sawVortexTCP, sawH3, sawWS int
				for _, rq := range reqs {
					if rq.ProtoMaj == 3 {
						sawH3++
					}
					if rq.IsUpgrade {
						sawWS++
					}
					if srv.matchTunnelRoute(rq.Path) == "vortex" && (rq.ProtoMaj == 2 || rq.ProtoMaj == 1) {
						sawVortexTCP++
					}
				}
				if sawVortexTCP == 0 || sawH3 != 0 || sawWS != 0 {
					t.Fatalf("[%s] unexpected server-observed cleartext fallback carrier: vortexTCP=%d h3=%d ws=%d (reqs=%+v)",
						tc.name, sawVortexTCP, sawH3, sawWS, reqs)
				}
			}
			logOutlierDiag := func() {
				var mem1 runtime.MemStats
				runtime.ReadMemStats(&mem1)
				gcCount := mem1.NumGC - mem0.NumGC
				gcPauseUs := (mem1.PauseTotalNs - mem0.PauseTotalNs) / 1000
				rb := relay.BacklogSnapshot()
				var cliQ, srvQ carrier.QueueTelemetrySnapshot
				if cs, cerr := mgr.Session(); cerr == nil && cs != nil {
					cliQ = cs.QueueMetricsSnapshot()
					srv.mu.Lock()
					if ss := srv.sessions[cs.ID]; ss != nil && ss.sess != nil {
						srvQ = ss.sess.QueueMetricsSnapshot()
					}
					srv.mu.Unlock()
				}
				t.Logf("[%s] spike-diag: relay(dl_peak=%dB dl_live=%dB ul_peak=%dB) | cli(out_peak=%dB wait_high=%dus wait_bulk=%dus write_high=%dus write_bulk=%dus retx=%dB) | srv(out_peak=%dB wait_high=%dus wait_bulk=%dus write_high=%dus write_bulk=%dus retx=%dB) | sack=%d gc(n=%d pause=%dus)",
					tc.name, rb.DLPeakQueuedBytes, rb.DLQueuedBytes, rb.ULPeakQueuedBytes,
					cliQ.PeakOutstandingBytes, cliQ.EnqueueToWriterHigh.MaxUs, cliQ.EnqueueToWriterBulk.MaxUs, cliQ.SocketWriteHigh.MaxUs, cliQ.SocketWriteBulk.MaxUs, cliQ.RetransmittedBytes,
					srvQ.PeakOutstandingBytes, srvQ.EnqueueToWriterHigh.MaxUs, srvQ.EnqueueToWriterBulk.MaxUs, srvQ.SocketWriteHigh.MaxUs, srvQ.SocketWriteBulk.MaxUs, srvQ.RetransmittedBytes,
					st.SACKRetransmits, gcCount, gcPauseUs)
			}
			t.Logf("[%s] path=%s | %.2f Mbps in %v | open_handle=%dms first_payload=%dms idle=%dms smoke_floor(p50=%d p95=%d max=%d)ms (%d probes, 0 errs) | carriers=%d win=%dKB fecK=%d",
				tc.name, st.ActiveTransport, res.mbps, res.elapsed.Round(time.Millisecond),
				res.openHandleMs, res.firstPayloadMs, res.idleMs, res.p50LoadedMs, res.p95LoadedMs, res.maxLoadedMs, res.probeSamples,
				st.ActiveCarriers, st.WindowBDPBytes/1024, st.FECActiveK)
			if res.maxLoadedMs > 300 {
				logOutlierDiag()
			}
			if res.mbps < tc.minMbps {
				t.Fatalf("[%s] throughput collapsed under 16 Mbps cap: %.2f Mbps (want >= %.1f)", tc.name, res.mbps, tc.minMbps)
			}
			if res.maxLoadedMs > tc.maxPingMs {
				t.Fatalf("[%s] excessive loaded ping bufferbloat: max=%dms p95=%dms (limit=%dms)", tc.name, res.maxLoadedMs, res.p95LoadedMs, tc.maxPingMs)
			}
		})
	}
}

// TestServerStageTelemetryInjectedDelayIsolation verifies real Server.handleTCPStream records
// server-side ServerConnect and UpstreamReply on separate monotonic boundaries without contaminating client stages.
func TestServerStageTelemetryInjectedDelayIsolation(t *testing.T) {
	const psk = "r10-server-stage-telemetry-psk-0123"
	srv := NewServer(psk, "r10-stage-admin", "/ws/sync", true, false, false, []string{"1.1.1.1:53"}, "")
	defer srv.CloseAll()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/sync"

	// Upstream TCP server that injects a 50ms delay ONLY after receiving the request before replying.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen delayed upstream: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [16]byte
				if _, rerr := io.ReadFull(conn, buf[:4]); rerr != nil {
					return
				}
				time.Sleep(50 * time.Millisecond)
				_, _ = conn.Write([]byte("PONG"))
			}(c)
		}
	}()
	upHost, upPortStr, _ := net.SplitHostPort(ln.Addr().String())
	upPort, _ := strconv.Atoi(upPortStr)

	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:       psk,
		Carriers:  1,
		Endpoints: []carrier.Endpoint{{Name: "ws-stage", URL: wsURL, Transport: "ws"}},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()

	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := mgr.Start(sctx); err != nil {
		scancel()
		t.Fatalf("mgr.Start: %v", err)
	}
	scancel()

	st, err := mgr.OpenStream(context.Background(), upHost, uint16(upPort))
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := st.Write([]byte("PING")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	resp := make([]byte, 4)
	if _, err := io.ReadFull(st, resp); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = st.Close()
	if string(resp) != "PONG" {
		t.Fatalf("resp=%q want PONG", resp)
	}

	// Inspect server-side session telemetry directly.
	var srvSnap carrier.QueueTelemetrySnapshot
	var found bool
	srv.mu.Lock()
	for _, ss := range srv.sessions {
		if ss != nil && ss.sess != nil {
			srvSnap = ss.sess.QueueMetricsSnapshot()
			found = true
			break
		}
	}
	srv.mu.Unlock()
	if !found {
		t.Fatal("expected active server session")
	}
	if !srvSnap.ServerConnect.Available || !srvSnap.UpstreamReply.Available {
		t.Fatalf("expected server upstream stages available: %+v", srvSnap)
	}
	if srvSnap.ClientAdmission.Available || srvSnap.FirstUsefulReply.Available || srvSnap.TUNBacklog.Available {
		t.Fatalf("expected client/TUN stages unavailable on server session: %+v", srvSnap)
	}
	if srvSnap.ServerConnect.Count < 1 || srvSnap.ServerConnect.LastUs > 20_000 {
		t.Fatalf("expected fast loopback ServerConnect (<20ms), got %+v", srvSnap.ServerConnect)
	}
	if srvSnap.UpstreamReply.Count < 1 || srvSnap.UpstreamReply.LastUs < 40_000 {
		t.Fatalf("expected injected 50ms delay in UpstreamReply (>=40ms), got %+v", srvSnap.UpstreamReply)
	}
}

func generateLoopbackTestTLS(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        cert,
	}
	return tlsCert, pool
}

// TestNativeHTTP3AndSplitDomainPathVerification verifies real negotiated HTTP/3.0 over UDP/QUIC
// (using an ephemeral loopback CA with full TLS verification) for Vortex H3, Spectra Edge H3,
// Spectra Split-Domain H3 (asserting concrete server-observed requests on both upload and download
// hosts), and Quanta H3.
func TestNativeHTTP3AndSplitDomainPathVerification(t *testing.T) {
	const psk = "r12-native-h3-split-verify-psk-0123"
	echoHost, echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srv := NewServer(psk, "r12-h3-admin", "/ws/sync", true, false, false, []string{"1.1.1.1:53"}, "")
	defer srv.CloseAll()
	obs := &pathObserverHandler{next: srv}

	tlsCert, rootPool := generateLoopbackTestTLS(t)
	carrier.SetExtraRootCAsForTesting(rootPool)
	t.Cleanup(func() { carrier.SetExtraRootCAsForTesting(nil) })

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	qtr := &quic.Transport{Conn: udpConn}
	h3TLS := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	qln, err := qtr.ListenEarly(h3TLS, &quic.Config{
		MaxIdleTimeout:     30 * time.Second,
		EnableDatagrams:    true,
		MaxIncomingStreams: 256,
	})
	if err != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		t.Fatalf("ListenEarly: %v", err)
	}
	h3Srv := &http3.Server{
		Handler:         obs,
		EnableDatagrams: true,
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = h3Srv.ServeListener(qln)
	}()
	t.Cleanup(func() {
		_ = h3Srv.Close()
		_ = qln.Close()
		_ = qtr.Close()
		_ = udpConn.Close()
		<-serveDone
	})

	_, portStr, err := net.SplitHostPort(udpConn.LocalAddr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	ipURL := "https://127.0.0.1:" + portStr + "/ws/sync"
	localURL := "https://localhost:" + portStr + "/ws/sync"

	cases := []struct {
		name           string
		ep             carrier.Endpoint
		wantRoute      string
		wantSplitHosts bool
	}{
		{
			name:      "vortex_native_h3",
			ep:        carrier.Endpoint{Name: "h3-vtx", URL: ipURL, Transport: "h3", ALPNMode: "h3", WireMask: true},
			wantRoute: "vortex",
		},
		{
			name:      "spectra_edge_native_h3",
			ep:        carrier.Endpoint{Name: "sp-h3", URL: ipURL, Transport: "spectra", SpectraMode: "edge", ALPNMode: "h3"},
			wantRoute: "spectra",
		},
		{
			name: "spectra_split_native_h3",
			ep: carrier.Endpoint{
				Name: "sp-split-h3", URL: ipURL, Transport: "spectra", SpectraMode: "edge", ALPNMode: "h3",
				DomainMode: "split", UploadURL: ipURL, DownloadURL: localURL,
			},
			wantRoute:      "spectra",
			wantSplitHosts: true,
		},
		{
			name:      "quanta_native_h3",
			ep:        carrier.Endpoint{Name: "qn-h3", URL: ipURL, Transport: "quanta", ALPNMode: "h3"},
			wantRoute: "quanta",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs.Reset()
			mgr, err := session.NewClientManager(session.ClientConfig{
				PSK:       psk,
				Carriers:  1,
				Cipher:    "xchacha20-poly1305",
				PQLevel:   "768",
				Endpoints: []carrier.Endpoint{tc.ep},
			}, nil)
			if err != nil {
				t.Fatalf("NewClientManager: %v", err)
			}
			defer mgr.Close()

			sctx, scancel := context.WithTimeout(context.Background(), 6*time.Second)
			if err := mgr.Start(sctx); err != nil {
				scancel()
				t.Fatalf("mgr.Start: %v", err)
			}
			scancel()

			octx, ocancel := context.WithTimeout(context.Background(), 5*time.Second)
			st, err := mgr.OpenStream(octx, echoHost, echoPort)
			ocancel()
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			msg := []byte("HELLO-NATIVE-H3-" + tc.name)
			if _, err := st.Write(msg); err != nil {
				_ = st.Close()
				t.Fatalf("Write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(st, got); err != nil {
				_ = st.Close()
				t.Fatalf("ReadFull: %v", err)
			}
			_ = st.Close()
			if !bytes.Equal(got, msg) {
				t.Fatalf("echo mismatch: got %q want %q", got, msg)
			}

			reqs := obs.Snapshot()
			var h3Matches, nonH3, ipHostH3, localHostH3 int
			for _, rq := range reqs {
				if rq.ProtoMaj == 3 {
					if srv.matchTunnelRoute(rq.Path) == tc.wantRoute {
						h3Matches++
					}
					if strings.HasPrefix(rq.Host, "127.0.0.1:") {
						ipHostH3++
					} else if strings.HasPrefix(rq.Host, "localhost:") {
						localHostH3++
					}
				} else {
					nonH3++
				}
			}
			if h3Matches == 0 || nonH3 != 0 {
				t.Fatalf("[%s] expected pure negotiated HTTP/3.0 on route=%s: h3Matches=%d nonH3=%d reqs=%+v",
					tc.name, tc.wantRoute, h3Matches, nonH3, reqs)
			}
			if tc.wantSplitHosts {
				if ipHostH3 == 0 || localHostH3 == 0 {
					t.Fatalf("[%s] expected server-observed HTTP/3.0 on BOTH split hosts: 127.0.0.1=%d localhost=%d reqs=%+v",
						tc.name, ipHostH3, localHostH3, reqs)
				}
				if em, ok := mgr.SpectraEdgeMetrics(); !ok || em.SplitOpensH3 < 1 {
					t.Fatalf("[%s] expected Spectra SplitOpensH3 >= 1, got ok=%v em=%+v", tc.name, ok, em)
				}
			}
			t.Logf("[%s] verified server-observed HTTP/3.0 (matches=%d ipHost=%d localHost=%d nonH3=%d, ActiveTransport=%s)",
				tc.name, h3Matches, ipHostH3, localHostH3, nonH3, mgr.Stats().ActiveTransport)
		})
	}
}
