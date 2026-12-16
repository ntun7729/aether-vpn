package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/session"
)

const (
	benchPSK      = "r12-seekbench-reproducible-psk-012345"
	benchAdminKey = "r12-seekbench-admin"
	benchPath     = "/ws/sync"
)

// CellResult stores unabridged raw timing samples and metrics for one benchmark execution.
type CellResult struct {
	BuildSHA           string  `json:"build_sha,omitempty"`
	Kind               string  `json:"kind"` // "matrix4" or "transports8"
	Profile            string  `json:"profile"`
	RateMbps           int     `json:"rate_mbps"`
	RTTMs              int     `json:"rtt_ms"`
	LossPct            float64 `json:"loss_pct"`
	Seed               int     `json:"seed"`
	Rep                int     `json:"rep"`
	OrderIdx           int     `json:"order_idx"`
	Cell               string  `json:"cell"`
	LowatKB            int     `json:"lowat_kb"`
	IW10               bool    `json:"iw10"`
	Transport          string  `json:"transport"`
	Carriers           int     `json:"carriers"`
	NegotiatedProto    string  `json:"negotiated_proto,omitempty"`
	ExpectedProto      string  `json:"expected_proto,omitempty"`
	NetemPacketsShaped int64   `json:"netem_packets_shaped"`
	SetupError         string  `json:"setup_error,omitempty"`

	LowatConfigured int   `json:"lowat_configured_bytes"`
	LowatEffective  int   `json:"lowat_effective_bytes"`
	LowatSetErrors  int64 `json:"lowat_set_errors"`
	IW10Effective   bool  `json:"iw10_effective"`
	ServerStatsOK   bool  `json:"server_stats_ok"`

	DLMbps     float64 `json:"dl_mbps"`
	DLRPCMs    []int64 `json:"dl_rpc_ms"`
	DLRPCOpenE int     `json:"dl_rpc_open_errs"`
	DLRPCErrs  int     `json:"dl_rpc_errs"`

	Seek256TTFBMs        []int64 `json:"seek256_ttfb_ms"`
	Seek256DoneMs        []int64 `json:"seek256_done_ms"`
	Seek256CloseMs       []int64 `json:"seek256_close_ms,omitempty"`
	Seek256OpenMs        []int64 `json:"seek256_open_ms,omitempty"`
	Seek256ReplaceTTFBMs []int64 `json:"seek256_replace_ttfb_ms,omitempty"`
	Seek256ReplaceDoneMs []int64 `json:"seek256_replace_done_ms,omitempty"`
	Seek256OpenE         int     `json:"seek256_open_errs"`
	Seek256ReadE         int     `json:"seek256_read_errs"`

	Seek1MTTFBMs        []int64 `json:"seek1m_ttfb_ms"`
	Seek1MDoneMs        []int64 `json:"seek1m_done_ms"`
	Seek1MCloseMs       []int64 `json:"seek1m_close_ms,omitempty"`
	Seek1MOpenMs        []int64 `json:"seek1m_open_ms,omitempty"`
	Seek1MReplaceTTFBMs []int64 `json:"seek1m_replace_ttfb_ms,omitempty"`
	Seek1MReplaceDoneMs []int64 `json:"seek1m_replace_done_ms,omitempty"`
	Seek1MOpenE         int     `json:"seek1m_open_errs"`
	Seek1MReadE         int     `json:"seek1m_read_errs"`

	Sim4TTFBMs        []int64 `json:"sim4_ttfb_ms"`
	Sim4DoneMs        []int64 `json:"sim4_done_ms"`
	Sim4CloseMs       []int64 `json:"sim4_close_ms,omitempty"`
	Sim4ReplaceTTFBMs []int64 `json:"sim4_replace_ttfb_ms,omitempty"`
	Sim4Errs          int     `json:"sim4_errs"`

	ULStartupAttempted  int     `json:"ul_startup_attempted"`
	ULStartupMs         []int64 `json:"ul_startup_ms"`
	ULStartupErrs       int     `json:"ul_startup_errs"`
	ULStartupTimeouts   int     `json:"ul_startup_timeout_errs"`
	ULMbps        float64 `json:"ul_mbps"`
	ULRPCMs       []int64 `json:"ul_rpc_ms"`
	ULRPCOpenE    int     `json:"ul_rpc_open_errs"`
	ULRPCErrs     int     `json:"ul_rpc_errs"`

	Img36TenthMs int64 `json:"img36_10th_ms"`
	Img36DoneMs  int64 `json:"img36_36th_ms"`
	Img36Errs    int   `json:"img36_errs"`

	SplitOpensH2 uint64 `json:"split_opens_h2,omitempty"`

	ClientCPUMs  int64   `json:"client_cpu_ms"`
	ServerCPUMs  int64   `json:"server_cpu_ms"`
	ClientHeapMB float64 `json:"client_heap_mb"`
	ServerMemMB  float64 `json:"server_mem_mb"`
	WallSec      float64 `json:"wall_sec"`
}

// upstreamBenchServer provides deterministic zero-overhead loopback upstream targets:
//   - echoHost:echoPort: 1:1 echo server for interactive RPC probes
//   - dataHost:dataPort: framing protocol on first 4 bytes:
//       mode 0x00xxxxxx: download N bytes (server writes N random-seeded bytes and closes)
//       mode 0x40000000: continuous download stream until client closes
//       mode 0x80000000: upload startup probe (server replies "OKAY" immediately and closes)
//       mode 0xC0000000: continuous steady-state upload sink (server replies "OKAY" once ready,
//                        then drains bytes and counts them into ulRecvBytes while ulMeasuring is true)
type upstreamBenchServer struct {
	echoLn net.Listener
	dataLn net.Listener

	echoHost string
	echoPort uint16
	dataHost string
	dataPort uint16

	chunk64 []byte

	ulMeasuring atomic.Bool
	ulRecvBytes atomic.Int64
	ulTotalRecv atomic.Int64
}

func startUpstreamBenchServer() (*upstreamBenchServer, error) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	dataLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = echoLn.Close()
		return nil, err
	}
	eh, epStr, _ := net.SplitHostPort(echoLn.Addr().String())
	ep, _ := strconv.Atoi(epStr)
	dh, dpStr, _ := net.SplitHostPort(dataLn.Addr().String())
	dp, _ := strconv.Atoi(dpStr)

	u := &upstreamBenchServer{
		echoLn:   echoLn,
		dataLn:   dataLn,
		echoHost: eh,
		echoPort: uint16(ep),
		dataHost: dh,
		dataPort: uint16(dp),
		chunk64:  make([]byte, 64*1024),
	}
	_, _ = rand.Read(u.chunk64)

	go u.serveEcho()
	go u.serveData()
	return u, nil
}

func (u *upstreamBenchServer) Close() {
	_ = u.echoLn.Close()
	_ = u.dataLn.Close()
}

func (u *upstreamBenchServer) serveEcho() {
	for {
		c, err := u.echoLn.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			buf := make([]byte, 4096)
			for {
				n, rerr := conn.Read(buf)
				if n > 0 {
					if _, werr := conn.Write(buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		}(c)
	}
}

func (u *upstreamBenchServer) serveData() {
	for {
		c, err := u.dataLn.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			var hdr [4]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			code := binary.BigEndian.Uint32(hdr[:])
			switch code & 0xC0000000 {
			case 0x00000000: // sized download
				rem := int(code)
				for rem > 0 {
					n := len(u.chunk64)
					if n > rem {
						n = rem
					}
					nw, werr := conn.Write(u.chunk64[:n])
					rem -= nw
					if werr != nil {
						return
					}
				}
			case 0x40000000: // continuous background download stream
				for {
					if _, werr := conn.Write(u.chunk64); werr != nil {
						return
					}
				}
			case 0x80000000: // upload startup probe
				_, _ = conn.Write([]byte("OKAY"))
			case 0xC0000000: // continuous steady-state upload sink
				if _, werr := conn.Write([]byte("OKAY")); werr != nil {
					return
				}
				buf := make([]byte, 64*1024)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						u.ulTotalRecv.Add(int64(n))
						if u.ulMeasuring.Load() {
							u.ulRecvBytes.Add(int64(n))
						}
					}
					if rerr != nil {
						return
					}
				}
			}
		}(c)
	}
}

func procCPUMsSelf() int64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return (ru.Utime.Sec+ru.Stime.Sec)*1000 + (ru.Utime.Usec+ru.Stime.Usec)/1000
}

func procCPUMsPID(pid int) int64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	rp := bytes.LastIndexByte(b, ')')
	if rp < 0 || rp+2 >= len(b) {
		return 0
	}
	fields := strings.Fields(string(b[rp+2:]))
	if len(fields) < 13 {
		return 0
	}
	utime, _ := strconv.ParseInt(fields[11], 10, 64)
	stime, _ := strconv.ParseInt(fields[12], 10, 64)
	// Linux USER_HZ is 100 ticks/sec => 10 ms per tick.
	return (utime + stime) * 10
}

func waitTCPReady(addr string, timeout time.Duration) error {
	dl := time.Now().Add(timeout)
	for time.Now().Before(dl) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", addr)
}

type serverStatsResp struct {
	MemAllocMB      float64 `json:"mem_alloc_mb"`
	FirstChunkIW10  bool    `json:"first_chunk_iw10"`
	TCPNotsentLowat struct {
		Supported       bool   `json:"supported"`
		ConfiguredBytes int    `json:"configured_bytes"`
		EffectiveBytes  int    `json:"effective_bytes"`
		SampledConns    uint64 `json:"sampled_conns"`
		SetErrors       uint64 `json:"set_errors"`
	} `json:"tcp_notsent_lowat"`
}

func fetchServerStats(port int) (serverStatsResp, error) {
	var out serverStatsResp
	cli := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/api/stats", port), nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("X-Admin-Key", benchAdminKey)
	resp, err := cli.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("stats HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

func startServerProcess(srvBin string, port int, lowatKB int, iw10 bool) (*exec.Cmd, error) {
	iwVal := "0"
	if iw10 {
		iwVal = "1"
	}
	cmd := exec.Command(srvBin)
	cmd.Env = append(os.Environ(),
		"AETHER_PSK="+benchPSK,
		"ADMIN_KEY="+benchAdminKey,
		"PORT="+strconv.Itoa(port),
		"TUNNEL_PATH="+benchPath,
		"ALLOW_PRIVATE=true",
		"ADBLOCK_SNI=false",
		"BLOCK_DOT=false",
		"UPSTREAM_DNS=127.0.0.1:53",
		"TCP_NOTSENT_LOWAT_KB="+strconv.Itoa(lowatKB),
		"AETHER_FIRST_CHUNK_IW10="+iwVal,
	)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if err := waitTCPReady(fmt.Sprintf("127.0.0.1:%d", port), 10*time.Second); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	return cmd, nil
}

func stopServerProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

func isNativeH3Transport(tr string) bool {
	return tr == "h3_native" || tr == "spectra_h3" || tr == "quanta_h3"
}

func newBenchManager(port int, udpPort int, transport string, carriers int) (*session.ClientManager, error) {
	httpURL := fmt.Sprintf("http://127.0.0.1:%d%s", port, benchPath)
	wsURL := fmt.Sprintf("ws://127.0.0.1:%d%s", port, benchPath)
	localHTTPURL := fmt.Sprintf("http://localhost:%d%s", port, benchPath)
	h3URL := fmt.Sprintf("https://127.0.0.1:%d%s", udpPort, benchPath)

	var ep carrier.Endpoint
	switch transport {
	case "spectra":
		ep = carrier.Endpoint{Name: "sp-h2", URL: httpURL, Transport: "spectra", SpectraMode: "edge"}
	case "spectra_split":
		ep = carrier.Endpoint{
			Name: "sp-split", URL: httpURL, Transport: "spectra", SpectraMode: "edge",
			DomainMode: "split", UploadURL: httpURL, DownloadURL: localHTTPURL,
		}
	case "quanta":
		ep = carrier.Endpoint{Name: "qn-h2", URL: httpURL, Transport: "quanta"}
	case "h3_native":
		ep = carrier.Endpoint{Name: "h3-nat", URL: h3URL, Transport: "h3", ALPNMode: "h3", WireMask: true}
	case "spectra_h3":
		ep = carrier.Endpoint{Name: "sp-h3", URL: h3URL, Transport: "spectra", SpectraMode: "edge", ALPNMode: "h3"}
	case "quanta_h3":
		ep = carrier.Endpoint{Name: "qn-h3", URL: h3URL, Transport: "quanta", ALPNMode: "h3"}
	case "strata":
		ep = carrier.Endpoint{Name: "st", URL: wsURL, Transport: "strata", WireMask: true}
	case "phantom":
		ep = carrier.Endpoint{Name: "ph", URL: wsURL, Transport: "phantom", WireMask: true}
	case "vortex":
		ep = carrier.Endpoint{Name: "vx", URL: wsURL, Transport: "vortex", WireMask: true}
	case "helix":
		ep = carrier.Endpoint{Name: "hx", URL: wsURL, Transport: "helix", WireMask: true}
	case "ws":
		ep = carrier.Endpoint{Name: "ws", URL: wsURL, Transport: "ws", WireMask: true}
	case "h3_fallback":
		ep = carrier.Endpoint{Name: "h3-fb", URL: wsURL, Transport: "h3", WireMask: true}
	default:
		return nil, fmt.Errorf("unknown transport %q", transport)
	}

	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:           benchPSK,
		Carriers:      carriers,
		Cipher:        "xchacha20-poly1305",
		PQLevel:       "768",
		WindowProfile: "auto",
		StripedMode:   "smart",
		PaddingMode:   "balanced",
		FECMode:       "auto",
		Endpoints:     []carrier.Endpoint{ep},
	}, nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err = mgr.Start(ctx)
	cancel()
	if err != nil {
		_ = mgr.Close()
		return nil, err
	}
	return mgr, nil
}

type seekSample struct {
	CloseMs       int64
	OpenMs        int64 // user-facing time from before Close() to OpenStream return
	UserTTFBMs    int64 // user-facing time from before Close() to first authenticated byte
	ReplaceTTFBMs int64 // replacement-only TTFB from after Close()
	UserDoneMs    int64 // user-facing time from before Close() to full payload completion
	ReplaceDoneMs int64 // replacement-only completion from after Close()
}

// measureSeekCancelAndReplace starts a single monotonic timer BEFORE closing the canceled
// stream so cancellation stalls are always captured in user-facing TTFB and completion while
// also preserving replacement-only timings separately for diagnosis.
func measureSeekCancelAndReplace(
	closeOld func() error,
	openAndFetch func() (openMs, ttfbMs, doneMs int64, isOpenErr bool, err error),
) (seekSample, bool, error) {
	tStart := carrier.MonotonicNowNs()
	if closeOld != nil {
		_ = closeOld()
	}
	tAfterClose := carrier.MonotonicNowNs()
	closeMs := (tAfterClose - tStart) / int64(time.Millisecond)
	if closeMs < 0 {
		closeMs = 0
	}
	repOpenMs, repTTFBMs, repDoneMs, isOpenErr, err := openAndFetch()
	if err != nil {
		return seekSample{CloseMs: closeMs}, isOpenErr, err
	}
	return seekSample{
		CloseMs:       closeMs,
		OpenMs:        closeMs + repOpenMs,
		UserTTFBMs:    closeMs + repTTFBMs,
		ReplaceTTFBMs: repTTFBMs,
		UserDoneMs:    closeMs + repDoneMs,
		ReplaceDoneMs: repDoneMs,
	}, false, nil
}

func fetchSized(mgr *session.ClientManager, host string, port uint16, sz int, timeout time.Duration) (openMs, ttfbMs, doneMs int64, openErr bool, err error) {
	t0 := carrier.MonotonicNowNs()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	st, oerr := mgr.OpenStream(ctx, host, port)
	cancel()
	if oerr != nil {
		return 0, 0, 0, true, oerr
	}
	openMs = (carrier.MonotonicNowNs() - t0) / int64(time.Millisecond)
	if openMs < 0 {
		openMs = 0
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(timeout))
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(sz))
	if _, werr := st.Write(hdr[:]); werr != nil {
		return openMs, 0, 0, false, werr
	}
	_ = st.CloseWrite()
	buf := make([]byte, 32*1024)
	got := 0
	first := true
	for got < sz {
		n, rerr := st.Read(buf)
		if n > 0 {
			if first {
				ttfbMs = (carrier.MonotonicNowNs() - t0) / int64(time.Millisecond)
				if ttfbMs < 0 {
					ttfbMs = 0
				}
				first = false
			}
			got += n
		}
		if rerr != nil {
			if rerr == io.EOF && got == sz {
				break
			}
			doneMs = (carrier.MonotonicNowNs() - t0) / int64(time.Millisecond)
			return openMs, ttfbMs, doneMs, false, rerr
		}
	}
	doneMs = (carrier.MonotonicNowNs() - t0) / int64(time.Millisecond)
	if doneMs < 0 {
		doneMs = 0
	}
	return openMs, ttfbMs, doneMs, false, nil
}

func runInteractiveRPCs(mgr *session.ClientManager, echoHost string, echoPort uint16, streams, perStream int, tag string) (samples []int64, openErrs, ioErrs int) {
	var mu sync.Mutex
	var oErr, rErr atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			st, err := mgr.OpenStream(ctx, echoHost, echoPort)
			cancel()
			if err != nil {
				oErr.Add(1)
				return
			}
			defer st.Close()
			msg := []byte(fmt.Sprintf("%s-%02d", tag, idx))
			rb := make([]byte, len(msg))
			for p := 0; p < perStream; p++ {
				_ = st.SetDeadline(time.Now().Add(10 * time.Second))
				t0 := time.Now()
				if _, werr := st.Write(msg); werr != nil {
					rErr.Add(1)
					return
				}
				if _, rerr := io.ReadFull(st, rb); rerr != nil {
					rErr.Add(1)
					return
				}
				ms := time.Since(t0).Milliseconds()
				mu.Lock()
				samples = append(samples, ms)
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	return samples, int(oErr.Load()), int(rErr.Load())
}

type seekBatchResult struct {
	TTFBMs        []int64
	DoneMs        []int64
	CloseMs       []int64
	OpenMs        []int64
	ReplaceTTFBMs []int64
	ReplaceDoneMs []int64
	OpenErrs      int
	ReadErrs      int
}

func runSeekBatch(mgr *session.ClientManager, host string, port uint16, targetCount, workers, abortSz, abortAt, fetchSz int) seekBatchResult {
	var out seekBatchResult
	if targetCount <= 0 {
		return out
	}
	var mu sync.Mutex
	var completed atomic.Int32
	var attempts atomic.Int32
	var oErr, rErr atomic.Int32
	maxAttempts := int32(targetCount + max(20, targetCount/4))

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			abortBuf := make([]byte, abortAt)
			for {
				if completed.Load() >= int32(targetCount) {
					return
				}
				if attempts.Add(1) > maxAttempts {
					return
				}
				// 1) Start an active download segment and read abortAt bytes before canceling.
				actx, acancel := context.WithTimeout(context.Background(), 20*time.Second)
				ast, aerr := mgr.OpenStream(actx, host, port)
				acancel()
				if aerr != nil {
					oErr.Add(1)
					continue
				}
				_ = ast.SetDeadline(time.Now().Add(20 * time.Second))
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(abortSz))
				if _, werr := ast.Write(hdr[:]); werr != nil {
					_ = ast.Close()
					rErr.Add(1)
					continue
				}
				_ = ast.CloseWrite()
				if _, rerr := io.ReadFull(ast, abortBuf); rerr != nil {
					_ = ast.Close()
					rErr.Add(1)
					continue
				}

				// 2) Start monotonic timer BEFORE Close() so cancellation latency is included
				// in user-facing TTFB & completion while keeping replacement-only timings separate.
				sample, isOpenErr, serr := measureSeekCancelAndReplace(
					func() error { return ast.Close() },
					func() (int64, int64, int64, bool, error) {
						return fetchSized(mgr, host, port, fetchSz, 30*time.Second)
					},
				)
				if serr != nil {
					if isOpenErr {
						oErr.Add(1)
					} else {
						rErr.Add(1)
					}
					continue
				}
				mu.Lock()
				if len(out.TTFBMs) < targetCount {
					out.TTFBMs = append(out.TTFBMs, sample.UserTTFBMs)
					out.DoneMs = append(out.DoneMs, sample.UserDoneMs)
					out.CloseMs = append(out.CloseMs, sample.CloseMs)
					out.OpenMs = append(out.OpenMs, sample.OpenMs)
					out.ReplaceTTFBMs = append(out.ReplaceTTFBMs, sample.ReplaceTTFBMs)
					out.ReplaceDoneMs = append(out.ReplaceDoneMs, sample.ReplaceDoneMs)
					completed.Add(1)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	out.OpenErrs = int(oErr.Load())
	out.ReadErrs = int(rErr.Load())
	return out
}

// readNetemShapedPackets sums packet counters across netem qdiscs (handles 20: and 30:) on lo.
func readNetemShapedPackets() int64 {
	b, err := exec.Command("tc", "-s", "qdisc", "show", "dev", "lo").Output()
	if err != nil {
		return 0
	}
	var total int64
	inNetem := false
	for _, line := range strings.Split(string(b), "\n") {
		tr := strings.TrimSpace(line)
		if strings.HasPrefix(tr, "qdisc netem ") {
			inNetem = true
			continue
		}
		if strings.HasPrefix(tr, "qdisc ") {
			inNetem = false
			continue
		}
		if inNetem && strings.HasPrefix(tr, "Sent ") {
			fields := strings.Fields(tr)
			// Format: "Sent <bytes> bytes <pkts> pkt ..."
			for i := 0; i+1 < len(fields); i++ {
				if fields[i+1] == "pkt" {
					if pkts, perr := strconv.ParseInt(fields[i], 10, 64); perr == nil {
						total += pkts
					}
					break
				}
			}
		}
	}
	return total
}

func runSingleCell(
	srvBin string,
	buildSHA string,
	port int,
	udpPort int,
	up *upstreamBenchServer,
	kind, profile string,
	rateMbps, rttMs int,
	lossPct float64,
	seed, rep, orderIdx int,
	cell string,
	lowatKB int,
	iw10 bool,
	transport string,
	expectedProto string,
	carriers int,
	seeks256, seeks1M, sim4Count, seekWorkers int,
	minSteadySec float64,
) (CellResult, error) {
	res := CellResult{
		BuildSHA:      buildSHA,
		Kind:          kind,
		Profile:       profile,
		RateMbps:      rateMbps,
		RTTMs:         rttMs,
		LossPct:       lossPct,
		Seed:          seed,
		Rep:           rep,
		OrderIdx:      orderIdx,
		Cell:          cell,
		LowatKB:       lowatKB,
		IW10:          iw10,
		Transport:     transport,
		ExpectedProto: expectedProto,
		Carriers:      carriers,
	}

	wallT0 := time.Now()
	carrier.EvictSharedH2All()

	srvCmd, err := startServerProcess(srvBin, port, lowatKB, iw10)
	if err != nil {
		res.SetupError = err.Error()
		return res, fmt.Errorf("start server: %w", err)
	}
	defer stopServerProcess(srvCmd)

	// Read netem counter AFTER waitTCPReady completes so readiness probe packets are excluded.
	pktsBefore := readNetemShapedPackets()

	var h3Proxy *nativeH3EdgeProxy
	if isNativeH3Transport(transport) {
		h3Proxy, err = startNativeH3EdgeProxy(udpPort, port)
		if err != nil {
			res.SetupError = err.Error()
			return res, fmt.Errorf("start native H3 edge proxy: %w", err)
		}
		defer h3Proxy.Close()
	}

	mgr, err := newBenchManager(port, udpPort, transport, carriers)
	if err != nil {
		res.SetupError = err.Error()
		return res, fmt.Errorf("start manager(%s): %w", transport, err)
	}
	defer mgr.Close()

	cpuCli0 := procCPUMsSelf()
	cpuSrv0 := procCPUMsPID(srvCmd.Process.Pid)

	// === PHASE 1: Sustained Download Congestion + 200 Interactive RPCs ===
	dlStop := make(chan struct{})
	var dlBytes atomic.Int64
	var dlMeasure atomic.Bool
	var dlWarm atomic.Int64
	dlReady := make(chan struct{})
	var dlReadyOnce sync.Once
	var dlWG sync.WaitGroup
	dlWG.Add(1)
	go func() {
		defer dlWG.Done()
		buf := make([]byte, 32*1024)
		for {
			select {
			case <-dlStop:
				return
			default:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			st, oerr := mgr.OpenStream(ctx, up.dataHost, up.dataPort)
			cancel()
			if oerr != nil {
				select {
				case <-dlStop:
					return
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], 0x40000000)
			if _, werr := st.Write(hdr[:]); werr != nil {
				_ = st.Close()
				continue
			}
			_ = st.CloseWrite()
			doneWatcher := make(chan struct{})
			go func(c io.Closer) {
				select {
				case <-dlStop:
					_ = c.Close()
				case <-doneWatcher:
				}
			}(st)
			for {
				n, rerr := st.Read(buf)
				if n > 0 {
					if dlWarm.Add(int64(n)) >= 128*1024 {
						dlReadyOnce.Do(func() { close(dlReady) })
					}
					if dlMeasure.Load() {
						dlBytes.Add(int64(n))
					}
				}
				if rerr != nil {
					break
				}
			}
			close(doneWatcher)
			_ = st.Close()
		}
	}()

	select {
	case <-dlReady:
	case <-time.After(10 * time.Second):
	}
	time.Sleep(300 * time.Millisecond)

	tDL0 := time.Now()
	dlMeasure.Store(true)
	res.DLRPCMs, res.DLRPCOpenE, res.DLRPCErrs = runInteractiveRPCs(mgr, up.echoHost, up.echoPort, 4, 50, "RPC-DL")
	if rem := time.Duration(minSteadySec*float64(time.Second)) - time.Since(tDL0); rem > 0 {
		time.Sleep(rem)
	}
	dlMeasure.Store(false)
	dlElapsed := time.Since(tDL0)
	res.DLMbps = float64(dlBytes.Load()) * 8.0 / (dlElapsed.Seconds() * 1e6)

	// === PHASE 2: Rapid Repeated Seeking (256 KiB & 1 MiB) + Sim4 Cancellation under DL Congestion ===
	s256 := runSeekBatch(mgr, up.dataHost, up.dataPort, seeks256, seekWorkers, 2*1024*1024, 32*1024, 256*1024)
	res.Seek256TTFBMs = s256.TTFBMs
	res.Seek256DoneMs = s256.DoneMs
	res.Seek256CloseMs = s256.CloseMs
	res.Seek256OpenMs = s256.OpenMs
	res.Seek256ReplaceTTFBMs = s256.ReplaceTTFBMs
	res.Seek256ReplaceDoneMs = s256.ReplaceDoneMs
	res.Seek256OpenE = s256.OpenErrs
	res.Seek256ReadE = s256.ReadErrs

	s1m := runSeekBatch(mgr, up.dataHost, up.dataPort, seeks1M, seekWorkers, 2*1024*1024, 32*1024, 1024*1024)
	res.Seek1MTTFBMs = s1m.TTFBMs
	res.Seek1MDoneMs = s1m.DoneMs
	res.Seek1MCloseMs = s1m.CloseMs
	res.Seek1MOpenMs = s1m.OpenMs
	res.Seek1MReplaceTTFBMs = s1m.ReplaceTTFBMs
	res.Seek1MReplaceDoneMs = s1m.ReplaceDoneMs
	res.Seek1MOpenE = s1m.OpenErrs
	res.Seek1MReadE = s1m.ReadErrs

	// Simultaneous 4-connection cancellation -> immediate 256 KiB seek (timed from before Close).
	for repIdx := 0; repIdx < sim4Count; repIdx++ {
		var aborts [4]*session.Stream
		var setupFails atomic.Int32
		var awg sync.WaitGroup
		for k := 0; k < 4; k++ {
			awg.Add(1)
			go func(idx int) {
				defer awg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				ast, oerr := mgr.OpenStream(ctx, up.dataHost, up.dataPort)
				cancel()
				if oerr != nil {
					setupFails.Add(1)
					return
				}
				_ = ast.SetDeadline(time.Now().Add(15 * time.Second))
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(2*1024*1024))
				if _, werr := ast.Write(hdr[:]); werr != nil {
					_ = ast.Close()
					setupFails.Add(1)
					return
				}
				_ = ast.CloseWrite()
				tmp := make([]byte, 32*1024)
				if _, rerr := io.ReadFull(ast, tmp); rerr != nil {
					_ = ast.Close()
					setupFails.Add(1)
					return
				}
				aborts[idx] = ast
			}(k)
		}
		awg.Wait()
		if setupFails.Load() > 0 {
			for _, ast := range aborts {
				if ast != nil {
					_ = ast.Close()
				}
			}
			res.Sim4Errs++
			continue
		}
		sample, _, serr := measureSeekCancelAndReplace(
			func() error {
				for _, ast := range aborts {
					if ast != nil {
						_ = ast.Close()
					}
				}
				return nil
			},
			func() (int64, int64, int64, bool, error) {
				return fetchSized(mgr, up.dataHost, up.dataPort, 256*1024, 25*time.Second)
			},
		)
		if serr != nil {
			res.Sim4Errs++
		} else {
			res.Sim4TTFBMs = append(res.Sim4TTFBMs, sample.UserTTFBMs)
			res.Sim4DoneMs = append(res.Sim4DoneMs, sample.UserDoneMs)
			res.Sim4CloseMs = append(res.Sim4CloseMs, sample.CloseMs)
			res.Sim4ReplaceTTFBMs = append(res.Sim4ReplaceTTFBMs, sample.ReplaceTTFBMs)
		}
	}

	// Cleanly stop DL congestion and drain queues before UL phase.
	close(dlStop)
	dlWG.Wait()
	time.Sleep(350 * time.Millisecond)

	// === PHASE 3a: Upload Startup Latency (Measured Separately) ===
	isTimeoutErr := func(err error) bool {
		if err == nil {
			return false
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return true
		}
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}
	res.ULStartupAttempted = 5
	for i := 0; i < 5; i++ {
		t0 := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		st, oerr := mgr.OpenStream(ctx, up.dataHost, up.dataPort)
		cancel()
		if oerr != nil {
			if isTimeoutErr(oerr) {
				res.ULStartupTimeouts++
			} else {
				res.ULStartupErrs++
			}
			continue
		}
		_ = st.SetDeadline(time.Now().Add(15 * time.Second))
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 0x80000000)
		if _, werr := st.Write(hdr[:]); werr != nil {
			_ = st.Close()
			if isTimeoutErr(werr) {
				res.ULStartupTimeouts++
			} else {
				res.ULStartupErrs++
			}
			continue
		}
		_ = st.CloseWrite()
		var okBuf [4]byte
		if _, rerr := io.ReadFull(st, okBuf[:]); rerr != nil || string(okBuf[:]) != "OKAY" {
			_ = st.Close()
			if isTimeoutErr(rerr) {
				res.ULStartupTimeouts++
			} else {
				res.ULStartupErrs++
			}
			continue
		}
		res.ULStartupMs = append(res.ULStartupMs, time.Since(t0).Milliseconds())
		_ = st.Close()
	}

	// === PHASE 3b: Sustained Steady-State Upload Congestion (Server-Received Bytes) + 200 RPCs ===
	up.ulMeasuring.Store(false)
	up.ulRecvBytes.Store(0)
	baseTotalUL := up.ulTotalRecv.Load()

	ulStop := make(chan struct{})
	var ulWG sync.WaitGroup
	ulChunk := make([]byte, 32*1024)
	_, _ = rand.Read(ulChunk)
	for w := 0; w < 2; w++ {
		ulWG.Add(1)
		go func() {
			defer ulWG.Done()
			for {
				select {
				case <-ulStop:
					return
				default:
				}
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				st, oerr := mgr.OpenStream(ctx, up.dataHost, up.dataPort)
				cancel()
				if oerr != nil {
					select {
					case <-ulStop:
						return
					case <-time.After(100 * time.Millisecond):
						continue
					}
				}
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], 0xC0000000)
				if _, werr := st.Write(hdr[:]); werr != nil {
					_ = st.Close()
					continue
				}
				var rdy [4]byte
				_ = st.SetReadDeadline(time.Now().Add(15 * time.Second))
				if _, rerr := io.ReadFull(st, rdy[:]); rerr != nil || string(rdy[:]) != "OKAY" {
					_ = st.Close()
					continue
				}
				_ = st.SetReadDeadline(time.Time{})
				doneWatcher := make(chan struct{})
				go func(c io.Closer) {
					select {
					case <-ulStop:
						_ = c.Close()
					case <-doneWatcher:
					}
				}(st)
				for {
					select {
					case <-ulStop:
						goto closeUL
					default:
					}
					if _, werr := st.Write(ulChunk); werr != nil {
						goto closeUL
					}
				}
			closeUL:
				close(doneWatcher)
				_ = st.Close()
			}
		}()
	}

	// Wait until the upstream sink has actually received >= 64 KiB of steady-state UL data.
	warmDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(warmDeadline) {
		if up.ulTotalRecv.Load()-baseTotalUL >= 64*1024 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)

	tUL0 := time.Now()
	up.ulRecvBytes.Store(0)
	up.ulMeasuring.Store(true)
	res.ULRPCMs, res.ULRPCOpenE, res.ULRPCErrs = runInteractiveRPCs(mgr, up.echoHost, up.echoPort, 4, 50, "RPC-UL")
	if rem := time.Duration(minSteadySec*float64(time.Second)) - time.Since(tUL0); rem > 0 {
		time.Sleep(rem)
	}
	up.ulMeasuring.Store(false)
	ulElapsed := time.Since(tUL0)
	res.ULMbps = float64(up.ulRecvBytes.Load()) * 8.0 / (ulElapsed.Seconds() * 1e6)

	// Cleanly stop UL congestion and drain queues before 36-image burst!
	close(ulStop)
	ulWG.Wait()
	time.Sleep(450 * time.Millisecond)

	// === PHASE 4: 36-Image Web Page Burst (Deterministic Sizes, 6 Concurrent Workers) ===
	imgRNG := mathrand.New(mathrand.NewPCG(1337, 4242))
	imgSizes := make([]int, 36)
	for i := range imgSizes {
		imgSizes[i] = (18 + imgRNG.IntN(47)) * 1024 // 18 KiB .. 64 KiB
	}
	jobs := make(chan int, 36)
	for _, sz := range imgSizes {
		jobs <- sz
	}
	close(jobs)

	var imgMu sync.Mutex
	var imgTimes []int64
	var imgErrs atomic.Int32
	imgT0 := time.Now()
	var imgWG sync.WaitGroup
	for w := 0; w < 6; w++ {
		imgWG.Add(1)
		go func() {
			defer imgWG.Done()
			for sz := range jobs {
				_, _, _, _, ferr := fetchSized(mgr, up.dataHost, up.dataPort, sz, 25*time.Second)
				if ferr != nil {
					imgErrs.Add(1)
					continue
				}
				ms := time.Since(imgT0).Milliseconds()
				imgMu.Lock()
				imgTimes = append(imgTimes, ms)
				imgMu.Unlock()
			}
		}()
	}
	imgWG.Wait()
	slices.Sort(imgTimes)
	res.Img36Errs = int(imgErrs.Load())
	if len(imgTimes) >= 10 {
		res.Img36TenthMs = imgTimes[9]
	}
	if len(imgTimes) > 0 {
		res.Img36DoneMs = imgTimes[len(imgTimes)-1]
	}

	if transport == "spectra_split" {
		if em, ok := mgr.SpectraEdgeMetrics(); ok {
			res.SplitOpensH2 = em.SplitOpensH2
		}
	}

	if h3Proxy != nil {
		if h3Proxy.h3Reqs.Load() > 0 && h3Proxy.nonH3Reqs.Load() == 0 {
			res.NegotiatedProto = "HTTP/3.0"
		} else {
			res.NegotiatedProto = fmt.Sprintf("H3=%d,nonH3=%d", h3Proxy.h3Reqs.Load(), h3Proxy.nonH3Reqs.Load())
		}
	} else {
		res.NegotiatedProto = mgr.Stats().ActiveTransport
	}
	if pktsAfter := readNetemShapedPackets(); pktsAfter > pktsBefore {
		res.NetemPacketsShaped = pktsAfter - pktsBefore
	}

	// Capture server stats + TCP_NOTSENT_LOWAT & IW10 effective status + resource deltas.
	if st, serr := fetchServerStats(port); serr == nil {
		res.ServerStatsOK = true
		res.LowatConfigured = st.TCPNotsentLowat.ConfiguredBytes
		res.LowatEffective = st.TCPNotsentLowat.EffectiveBytes
		res.LowatSetErrors = int64(st.TCPNotsentLowat.SetErrors)
		res.IW10Effective = st.FirstChunkIW10
		res.ServerMemMB = st.MemAllocMB
	} else {
		res.ServerStatsOK = false
		if res.SetupError == "" {
			res.SetupError = fmt.Sprintf("fetchServerStats: %v", serr)
		}
	}
	res.ClientCPUMs = procCPUMsSelf() - cpuCli0
	res.ServerCPUMs = procCPUMsPID(srvCmd.Process.Pid) - cpuSrv0
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	res.ClientHeapMB = float64(ms.HeapInuse) / (1024 * 1024)
	res.WallSec = time.Since(wallT0).Seconds()
	return res, nil
}

func pctInt64(xs []int64, p int) int64 {
	if len(xs) == 0 {
		return 0
	}
	cp := append([]int64(nil), xs...)
	slices.Sort(cp)
	idx := (len(cp)*p + 99) / 100 - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func main() {
	var (
		srvBin        = flag.String("server-bin", "", "path to prebuilt aether-server binary")
		buildSHA      = flag.String("build-sha", "", "git commit SHA of the tested binary")
		port          = flag.Int("port", 19443, "fixed non-ephemeral TCP server port")
		udpPort       = flag.Int("udp-port", 19444, "fixed non-ephemeral UDP port for native H3 proxy")
		kind          = flag.String("kind", "matrix4", "benchmark kind label (matrix4 or transports8)")
		profile       = flag.String("profile", "100m_60ms", "profile label")
		rateMbps      = flag.Int("rate", 100, "netem rate Mbps (metadata)")
		rttMs         = flag.Int("rtt", 60, "netem RTT ms (metadata)")
		lossPct       = flag.Float64("loss", 0, "netem packet loss % (metadata)")
		seed          = flag.Int("seed", 424242, "tc netem seed (metadata)")
		rep           = flag.Int("rep", 1, "repetition number")
		orderIdx      = flag.Int("order-idx", 0, "execution order index within repetition")
		cell          = flag.String("cell", "C0_BASE", "cell name")
		lowatKB       = flag.Int("lowat-kb", 0, "TCP_NOTSENT_LOWAT_KB for server")
		iw10          = flag.Bool("iw10", false, "AETHER_FIRST_CHUNK_IW10 for server")
		transport     = flag.String("transport", "spectra", "transport name")
		expectedProto = flag.String("expected-proto", "", "optional expected negotiated protocol string")
		carriers      = flag.Int("carriers", 1, "carrier count")
		seeks256      = flag.Int("seeks256", 100, "completed 256 KiB seeks per run")
		seeks1M       = flag.Int("seeks1m", 100, "completed 1 MiB seeks per run")
		sim4Count     = flag.Int("sim4", 10, "simultaneous 4-conn cancel seeks per run")
		seekWorkers   = flag.Int("seek-workers", 4, "concurrent seek workers")
		minSteadySec  = flag.Float64("steady-sec", 2.5, "minimum steady-state DL/UL measurement window in seconds")
		outJSONL      = flag.String("out", "", "optional path to append raw CellResult JSON line")
	)
	flag.Parse()

	if *srvBin == "" {
		fmt.Fprintln(os.Stderr, "error: -server-bin is required")
		os.Exit(2)
	}

	up, err := startUpstreamBenchServer()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error starting upstream server: %v\n", err)
		os.Exit(1)
	}
	defer up.Close()

	res, err := runSingleCell(
		*srvBin, *buildSHA, *port, *udpPort, up, *kind, *profile, *rateMbps, *rttMs, *lossPct,
		*seed, *rep, *orderIdx, *cell, *lowatKB, *iw10, *transport, *expectedProto, *carriers,
		*seeks256, *seeks1M, *sim4Count, *seekWorkers, *minSteadySec,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cell failed: %v\n", err)
		os.Exit(1)
	}

	if *outJSONL != "" {
		f, ferr := os.OpenFile(*outJSONL, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if ferr != nil {
			fmt.Fprintf(os.Stderr, "open out file: %v\n", ferr)
			os.Exit(1)
		}
		enc := json.NewEncoder(f)
		if eerr := enc.Encode(res); eerr != nil {
			_ = f.Close()
			fmt.Fprintf(os.Stderr, "encode out file: %v\n", eerr)
			os.Exit(1)
		}
		_ = f.Close()
	}

	fmt.Printf("[%s] prof=%s loss=%.1f%% seed=%d rep=%d cell=%s tr=%s lowat(cfg=%d,eff=%d,err=%d) | DL=%.2fMbps RPC(p50=%d p95=%d err=%d/%d) | S256(n=%d p50=%d p95=%d max=%d done95=%d err=%d/%d) | S1M(n=%d p50=%d p95=%d max=%d done95=%d err=%d/%d) | Sim4(n=%d p95=%d err=%d) | UL_start(p95=%d err=%d) UL=%.2fMbps RPC(p50=%d p95=%d err=%d/%d) | 36img(10th=%d 36th=%d err=%d) | CPU(cli=%dms srv=%dms) Heap=%.1fMB SrvMem=%.1fMB wall=%.1fs\n",
		res.Kind, res.Profile, res.LossPct, res.Seed, res.Rep, res.Cell, res.Transport,
		res.LowatConfigured, res.LowatEffective, res.LowatSetErrors,
		res.DLMbps, pctInt64(res.DLRPCMs, 50), pctInt64(res.DLRPCMs, 95), res.DLRPCOpenE, res.DLRPCErrs,
		len(res.Seek256TTFBMs), pctInt64(res.Seek256TTFBMs, 50), pctInt64(res.Seek256TTFBMs, 95), pctInt64(res.Seek256TTFBMs, 100), pctInt64(res.Seek256DoneMs, 95), res.Seek256OpenE, res.Seek256ReadE,
		len(res.Seek1MTTFBMs), pctInt64(res.Seek1MTTFBMs, 50), pctInt64(res.Seek1MTTFBMs, 95), pctInt64(res.Seek1MTTFBMs, 100), pctInt64(res.Seek1MDoneMs, 95), res.Seek1MOpenE, res.Seek1MReadE,
		len(res.Sim4TTFBMs), pctInt64(res.Sim4TTFBMs, 95), res.Sim4Errs,
		pctInt64(res.ULStartupMs, 95), res.ULStartupErrs, res.ULMbps, pctInt64(res.ULRPCMs, 50), pctInt64(res.ULRPCMs, 95), res.ULRPCOpenE, res.ULRPCErrs,
		res.Img36TenthMs, res.Img36DoneMs, res.Img36Errs,
		res.ClientCPUMs, res.ServerCPUMs, res.ClientHeapMB, res.ServerMemMB, res.WallSec,
	)
}
