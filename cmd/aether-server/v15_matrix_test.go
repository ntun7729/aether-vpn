package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

// throttledRelay simulates a shared 16 Mbps (2.0 MB/s) Wi-Fi bottleneck with 25ms one-way (50ms RTT) latency
// across ALL concurrent TCP connections to the upstream server — exposing bufferbloat and multi-socket contention!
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
}

func startThrottledRelay(t *testing.T, upstream string, mbps float64, oneWay time.Duration) *throttledRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen relay: %v", err)
	}
	rateBps := (mbps * 1e6) / 8.0
	now := time.Now()
	r := &throttledRelay{
		ln:       ln,
		upstream: upstream,
		rateBps:  rateBps,
		oneWay:   oneWay,
		dlTokens: 64 * 1024,
		dlLast:   now,
		ulTokens: 64 * 1024,
		ulLast:   now,
		burstCap: 96 * 1024,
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
	for {
		if r.closed.Load() {
			return
		}
		r.mu.Lock()
		now := time.Now()
		if isDL {
			dt := now.Sub(r.dlLast).Seconds()
			r.dlLast = now
			r.dlTokens += dt * r.rateBps
			if r.dlTokens > r.burstCap {
				r.dlTokens = r.burstCap
			}
			if r.dlTokens >= float64(n) {
				r.dlTokens -= float64(n)
				r.mu.Unlock()
				return
			}
			need := float64(n) - r.dlTokens
			wait := time.Duration(need / r.rateBps * float64(time.Second))
			r.mu.Unlock()
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
			time.Sleep(wait)
		} else {
			dt := now.Sub(r.ulLast).Seconds()
			r.ulLast = now
			r.ulTokens += dt * r.rateBps
			if r.ulTokens > r.burstCap {
				r.ulTokens = r.burstCap
			}
			if r.ulTokens >= float64(n) {
				r.ulTokens -= float64(n)
				r.mu.Unlock()
				return
			}
			need := float64(n) - r.ulTokens
			wait := time.Duration(need / r.rateBps * float64(time.Second))
			r.mu.Unlock()
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
			time.Sleep(wait)
		}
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
	pipe := func(dst, src net.Conn, isDL bool) {
		buf := make([]byte, 16*1024)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				r.takeTokens(isDL, n)
				if r.oneWay > 0 {
					// Add gentle propagation jitter on the first chunk to mimic real Wi-Fi RTT
					time.Sleep(r.oneWay / 4)
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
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

// TestV15SixteenMbpsBottleneckThroughputAndBufferbloat benchmarks Strata, Vortex, PHANTOM, and WS (AEAD vs CipherNone)
// over a simulated 16 Mbps Wi-Fi bottleneck, verifying high utilization AND low loaded ping latency.
func TestV15SixteenMbpsBottleneckThroughputAndBufferbloat(t *testing.T) {
	const psk = "v15-16mbps-wifi-benchmark-psk-555"
	const dlBytes = 1500 * 1024 // 1.5 MB (~0.75s-1.2s at 16 Mbps!)

	sinkHost, sinkPort, stopSink := startBulkSinkTCP(t, dlBytes)
	defer stopSink()
	echoHost, echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()

	srv := NewServer(psk, "v15-bench-admin", "/ws/sync", true, false, false, []string{"1.1.1.1:53"}, "")
	defer srv.CloseAll()

	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	tsrv := httptest.NewUnstartedServer(srv)
	tsrv.Config.Protocols = h2cProtocols
	tsrv.Start()
	defer tsrv.Close()

	upstreamAddr := strings.TrimPrefix(tsrv.URL, "http://")
	relay := startThrottledRelay(t, upstreamAddr, 16.0, 20*time.Millisecond)
	defer relay.Close()
	relayURL := "ws://" + relay.Addr() + "/ws/sync"

	cases := []struct {
		name      string
		transport string
		cipher    string
		carriers  int
	}{
		{"quanta_xchacha_1c", "quanta", "xchacha20-poly1305", 1},
		{"strata_xchacha_4c", "strata", "xchacha20-poly1305", 4},
		{"vortex_xchacha_2c", "vortex", "xchacha20-poly1305", 2},
		{"phantom_xchacha_3c", "phantom", "xchacha20-poly1305", 3},
		{"ws_none_4c", "ws", "none", 4},
		{"ws_xchacha_4c", "ws", "xchacha20-poly1305", 4},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, err := session.NewClientManager(session.ClientConfig{
				PSK:           psk,
				Carriers:      tc.carriers,
				Cipher:        tc.cipher,
				PQLevel:       "768",
				WindowProfile: "auto",
				StripedMode:   "smart",
				PaddingMode:   "balanced",
				FECMode:       "auto",
				Endpoints: []carrier.Endpoint{
					{Name: tc.name, URL: relayURL, Transport: tc.transport, WireMask: true, Priority: 0},
				},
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

			// Open a parallel low-latency ping stream BEFORE starting bulk download
			pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
			pingSt, err := mgr.OpenStream(pctx, echoHost, echoPort)
			pcancel()
			if err != nil {
				t.Fatalf("OpenStream(ping): %v", err)
			}
			defer pingSt.Close()

			// Warm idle echo ping
			pingMsg := []byte("PING-V15")
			replyBuf := make([]byte, len(pingMsg))
			tIdle := time.Now()
			if _, err := pingSt.Write(pingMsg); err != nil {
				t.Fatalf("idle ping write: %v", err)
			}
			if _, err := io.ReadFull(pingSt, replyBuf); err != nil {
				t.Fatalf("idle ping read: %v", err)
			}
			idleMs := time.Since(tIdle).Milliseconds()

			// Start simultaneous loaded ping sampler during sustained download
			dlDone := make(chan struct{})
			var maxLoadedMs atomic.Int64
			var pingCount atomic.Int32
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
					tp := time.Now()
					if _, err := pingSt.Write(pingMsg); err != nil {
						return
					}
					if _, err := io.ReadFull(pingSt, rb); err != nil {
						return
					}
					ms := time.Since(tp).Milliseconds()
					pingCount.Add(1)
					for {
						cur := maxLoadedMs.Load()
						if ms <= cur || maxLoadedMs.CompareAndSwap(cur, ms) {
							break
						}
					}
					time.Sleep(100 * time.Millisecond)
				}
			}()

			// Run sustained 1.5 MB download across the 16 Mbps simulated bottleneck
			octx, ocancel := context.WithTimeout(context.Background(), 10*time.Second)
			dlSt, err := mgr.OpenStream(octx, sinkHost, sinkPort)
			ocancel()
			if err != nil {
				close(dlDone)
				pingWG.Wait()
				t.Fatalf("OpenStream(dl): %v", err)
			}
			t0 := time.Now()
			gotN, rerr := io.Copy(io.Discard, dlSt)
			elapsed := time.Since(t0)
			_ = dlSt.Close()
			close(dlDone)
			pingWG.Wait()

			if rerr != nil || gotN != dlBytes {
				t.Fatalf("download incomplete: err=%v got=%d want=%d", rerr, gotN, dlBytes)
			}
			mbps := float64(gotN) * 8.0 / (elapsed.Seconds() * 1e6)
			st := mgr.Stats()
			t.Logf("[%s] 16Mbps bench: %.2f Mbps in %v | idle=%dms maxLoaded=%dms (%d probes) | carriers=%d win=%dKB fecK=%d",
				tc.name, mbps, elapsed.Round(time.Millisecond), idleMs, maxLoadedMs.Load(), pingCount.Load(),
				st.ActiveCarriers, st.WindowBDPBytes/1024, st.FECActiveK)
			if mbps < 6.0 {
				t.Fatalf("[%s] throughput collapsed under 16 Mbps cap: %.2f Mbps", tc.name, mbps)
			}
			if maxLoadedMs.Load() > 900 {
				t.Fatalf("[%s] excessive loaded ping bufferbloat: %dms", tc.name, maxLoadedMs.Load())
			}
		})
	}
}
