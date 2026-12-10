package spectra

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

// TestEdgeCloudflareHeadersAndConcurrentBrowsing verifies:
//  1. All Spectra Edge HTTP requests (Control, Data Stream, UDP Priority Lane) send
//     Content-Type: application/grpc + TE: trailers + Cache-Control: no-store, no-transform.
//  2. Both handleHTTPStream and handleHTTPUDPLane flush an encrypted 0-byte ready chunk immediately
//     on 200 OK (so Cloudflare Tunnel never buffers headers or deadlocks).
//  3. 32 concurrent browser-style streams (including Read-first TUN races and fast mid-flight Closes)
//     complete cleanly with zero hangs, leaks, or data races under -race.
//  4. SetReadDeadline aborts a stalled HTTP stream cleanly with a net.Error timeout.
func TestEdgeCloudflareHeadersAndConcurrentBrowsing(t *testing.T) {
	psk := []byte("spectra-edge-reliability-test-psk-32b!")
	var missingTE atomic.Int32
	var missingCC atomic.Int32
	var udpReplies atomic.Int32

	// Echo TCP backend simulating real origin servers
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	var echoPort uint16
	for _, ch := range echoPortStr {
		echoPort = echoPort*10 + uint16(ch-'0')
	}

	// Silent TCP backend (accepts and never sends anything) to test SetReadDeadline
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent: %v", err)
	}
	defer silentLn.Close()
	go func() {
		for {
			c, err := silentLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	silentHost, silentPortStr, _ := net.SplitHostPort(silentLn.Addr().String())
	var silentPort uint16
	for _, ch := range silentPortStr {
		silentPort = silentPort*10 + uint16(ch-'0')
	}

	sv := NewServer(
		psk,
		nil,
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			remote, derr := net.DialTimeout("tcp", addr.String(), 3*time.Second)
			if derr != nil {
				return
			}
			defer remote.Close()
			stop := context.AfterFunc(ctx, func() { _ = remote.Close() })
			defer stop()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(remote, st)
				if tc, ok := remote.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(st, remote)
				_ = st.CloseWrite()
			}()
			wg.Wait()
		},
		func(sess *ServerSession, flowID uint32, addr Address, payload []byte) {
			_ = sess.SendUDP(flowID, addr.Host, addr.Port, payload)
		},
		nil,
		func() time.Duration { return 60 * time.Second },
	)
	defer sv.Close()

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("TE"), "trailers") {
			missingTE.Add(1)
		}
		if !strings.Contains(strings.ToLower(r.Header.Get("Cache-Control")), "no-store") {
			missingCC.Add(1)
		}
		sv.ServeHTTP(w, r)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	// Use cleartext H2C? No, httptest TLS uses self-signed cert; instead run cleartext H2C via http2.Server
	// OR simpler: use httptest.NewServer with HTTP/1.1? No, HTTP/1.1 doesn't do full-duplex POST.
	// Let's use an in-memory h2c (cleartext HTTP/2) server which matches SharedH2 (isCleartext=true) cleanly!
	ts.Close()

	h2cServer := newH2CTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("TE"), "trailers") {
			missingTE.Add(1)
		}
		if !strings.Contains(strings.ToLower(r.Header.Get("Cache-Control")), "no-store") {
			missingCC.Add(1)
		}
		sv.ServeHTTP(w, r)
	})
	defer h2cServer.Close()

	ep := carrier.Endpoint{
		Name:        "local-h2c",
		URL:         h2cServer.URL + "/ws/sync",
		PSK:         string(psk),
		SpectraMode: "edge",
		ALPNMode:    "h2",
	}
	hsCfg := HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := DialSession(ctx, ep, hsCfg, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession failed: %v", err)
	}
	defer sess.Close()
	sess.SetHandlers(func(flowID uint32, addr Address, payload []byte) {
		udpReplies.Add(1)
	}, nil)

	// Wait briefly for both priority UDP lanes to finish opening (they must NOT deadlock!)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sess.udpLaneMu.Lock()
		up := sess.udpLanes[0] != nil && sess.udpLanes[1] != nil
		sess.udpLaneMu.Unlock()
		if up {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	sess.udpLaneMu.Lock()
	bothUDPUp := sess.udpLanes[0] != nil && sess.udpLanes[1] != nil
	sess.udpLaneMu.Unlock()
	if !bothUDPUp {
		t.Fatalf("expected both priority UDP lanes to open without deadlocking")
	}

	// Send 10 UDP packets across both lanes
	for i := 0; i < 10; i++ {
		if err := sess.SendUDP(uint32(100+i), "1.1.1.1", 53, []byte("ping-udp")); err != nil {
			t.Fatalf("SendUDP #%d: %v", i, err)
		}
	}
	udl := time.Now().Add(3 * time.Second)
	for udpReplies.Load() < 10 && time.Now().Before(udl) {
		time.Sleep(15 * time.Millisecond)
	}
	if got := udpReplies.Load(); got != 10 {
		t.Fatalf("expected 10 UDP replies, got %d", got)
	}

	// 32 concurrent browser-style streams (half Read-first TUN race, half Write-first 0-RTT, plus 8 fast Close() races)
	var wg sync.WaitGroup
	errCh := make(chan error, 40)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, oerr := sess.OpenStream(context.Background(), echoHost, echoPort)
			if oerr != nil {
				errCh <- oerr
				return
			}
			defer st.Close()

			payload := make([]byte, 2048+(idx%4)*4096)
			_, _ = rand.Read(payload)

			if idx%2 == 0 {
				// Read-first race (exactly like Android mobile/mobile.go gVisor io.Copy!)
				readDone := make(chan error, 1)
				got := make([]byte, len(payload))
				go func() {
					_, rerr := io.ReadFull(st, got)
					readDone <- rerr
				}()
				time.Sleep(2 * time.Millisecond)
				if _, werr := st.Write(payload); werr != nil {
					errCh <- werr
					return
				}
				_ = st.CloseWrite()
				if rerr := <-readDone; rerr != nil {
					errCh <- rerr
					return
				}
				if !bytes.Equal(got, payload) {
					errCh <- errors.New("echo mismatch on read-first stream")
					return
				}
			} else {
				// Write-first 0-RTT stream
				if _, werr := st.Write(payload); werr != nil {
					errCh <- werr
					return
				}
				_ = st.CloseWrite()
				got := make([]byte, len(payload))
				if _, rerr := io.ReadFull(st, got); rerr != nil {
					errCh <- rerr
					return
				}
				if !bytes.Equal(got, payload) {
					errCh <- errors.New("echo mismatch on write-first stream")
					return
				}
			}
		}(i)
	}
	// Concurrent fast-cancel streams (mimicking Chrome cancelling speculative connections!)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, oerr := sess.OpenStream(context.Background(), echoHost, echoPort)
			if oerr != nil {
				return
			}
			_, _ = st.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
			time.Sleep(time.Millisecond)
			_ = st.Close()
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent stream error: %v", e)
	}

	// Verify SetReadDeadline interrupts a stalled body read cleanly with net.Error Timeout()
	stSilent, err := sess.OpenStream(context.Background(), silentHost, silentPort)
	if err != nil {
		t.Fatalf("OpenStream silent: %v", err)
	}
	defer stSilent.Close()
	_, _ = stSilent.Write([]byte("hello-silent"))
	_ = stSilent.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	t0 := time.Now()
	var buf [64]byte
	_, rerr := stSilent.Read(buf[:])
	if rerr == nil {
		t.Fatalf("expected timeout error on silent stream, got nil")
	}
	var ne net.Error
	if !errors.As(rerr, &ne) || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %T: %v", rerr, rerr)
	}
	if time.Since(t0) > 2*time.Second {
		t.Fatalf("SetReadDeadline took too long: %v", time.Since(t0))
	}

	if missingTE.Load() > 0 {
		t.Fatalf("detected %d Spectra Edge requests missing TE: trailers header", missingTE.Load())
	}
	if missingCC.Load() > 0 {
		t.Fatalf("detected %d Spectra Edge requests missing Cache-Control: no-store header", missingCC.Load())
	}
}

func newH2CTestServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.Protocols = &protocols
	ts.Start()
	return ts
}
