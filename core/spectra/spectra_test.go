package spectra

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

func TestZeroMagicEnvelopeAndReplayRejection(t *testing.T) {
	psk := []byte("spectra-unit-test-psk-0123456789abcdef")
	replay := NewReplayCache(256, time.Minute)

	wire, st, err := BuildClientControlEnvelope(HandshakeConfig{
		PSK:        psk,
		CipherID:   acrypto.CipherXChaCha20,
		PQLevel:    "1024",
		DirectMode: true,
	}, ModeNewSession, [16]byte{}, [32]byte{})
	if err != nil {
		t.Fatalf("BuildClientControlEnvelope: %v", err)
	}
	// Verify zero static magic bytes ("QU1", "QS1", "SP1", etc.)
	if bytes.Contains(wire, []byte("SP1")) || bytes.Contains(wire, []byte("QU1")) {
		t.Fatal("envelope leaked static plaintext magic bytes")
	}

	plain, nonce, err := ReadEnvelope(bytes.NewReader(wire), psk, "spectra-v1-open-c2s", replay)
	if err != nil {
		t.Fatalf("ReadEnvelope first open failed: %v", err)
	}
	req, err := ParseClientControlEnvelope(psk, plain, nonce)
	if err != nil {
		t.Fatalf("ParseClientControlEnvelope: %v", err)
	}
	if req.SessionID != st.SessionID || req.PQLevel != "1024" {
		t.Fatalf("decoded mismatch: sid=%x pq=%s", req.SessionID, req.PQLevel)
	}

	// Replay MUST be rejected
	if _, _, err := ReadEnvelope(bytes.NewReader(wire), psk, "spectra-v1-open-c2s", replay); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Tampered byte MUST fail authentication
	tampered := append([]byte(nil), wire...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, _, err := ReadEnvelope(bytes.NewReader(tampered), psk, "spectra-v1-open-c2s", nil); err != ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed on tamper, got %v", err)
	}
}

func TestDatagramCompactFlowTableRoundTrip(t *testing.T) {
	txFT := NewFlowTable()
	rxFT := NewFlowTable()
	addr := Address{Host: "8.8.8.8", Port: 53}

	// First packet carries full address
	full1 := txFT.ShouldUseFullAddr(42, addr)
	if !full1 {
		t.Fatal("expected first packet to send full address")
	}
	p1, err := EncodeDatagram(42, addr, []byte("dns-q1"), full1)
	if err != nil {
		t.Fatalf("EncodeDatagram 1: %v", err)
	}
	fid, gotAddr, pay, err := DecodeDatagram(p1, rxFT)
	if err != nil || fid != 42 || gotAddr != addr || string(pay) != "dns-q1" {
		t.Fatalf("DecodeDatagram 1 mismatch: fid=%d addr=%v pay=%q err=%v", fid, gotAddr, pay, err)
	}

	// Second packet uses compact 5-byte header!
	full2 := txFT.ShouldUseFullAddr(42, addr)
	if full2 {
		t.Fatal("expected second packet to use compact 5-byte header")
	}
	p2, err := EncodeDatagram(42, addr, []byte("game-tick"), full2)
	if err != nil {
		t.Fatalf("EncodeDatagram 2: %v", err)
	}
	if len(p2) != 5+len("game-tick") {
		t.Fatalf("expected 5B compact overhead, got %d bytes total", len(p2))
	}
	fid2, gotAddr2, pay2, err := DecodeDatagram(p2, rxFT)
	if err != nil || fid2 != 42 || gotAddr2 != addr || string(pay2) != "game-tick" {
		t.Fatalf("DecodeDatagram 2 mismatch: fid=%d addr=%v pay=%q err=%v", fid2, gotAddr2, pay2, err)
	}
}

func TestDirectQUICStreamsZeroCopyAndUnreliableDatagrams(t *testing.T) {
	psk := []byte("spectra-direct-quic-test-psk-0123456789")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	udpEchoCh := make(chan string, 1)
	srv := NewServer(
		psk,
		nil,
		func(sctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			_, _ = io.Copy(st, st)
		},
		func(sess *ServerSession, flowID uint32, addr Address, payload []byte) {
			_ = sess.SendUDP(flowID, addr.Host, addr.Port, append([]byte("pong:"), payload...))
		},
		nil,
		nil,
	)
	defer srv.Close()

	qAddr, err := srv.StartDirectQUIC(ctx, "127.0.0.1:0", "www.microsoft.com")
	if err != nil {
		t.Fatalf("StartDirectQUIC: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(qAddr.String())
	portNum, _ := strconv.Atoi(portStr)

	ep := carrier.Endpoint{
		Name:           "direct-quic",
		URL:            "https://127.0.0.1:" + portStr,
		Transport:      "spectra",
		SpectraMode:    "direct",
		DirectPort:     portNum,
		DirectZeroCopy: true,
		RealitySNI:     "www.microsoft.com",
	}
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:            psk,
		CipherID:       acrypto.CipherXChaCha20,
		PQLevel:        "1024",
		DirectMode:     true,
		DirectZeroCopy: true,
		DatagramCap:    true,
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession Direct QUIC: %v", err)
	}
	defer cs.Close()

	stStats := cs.Stats(0)
	if stStats.Transport != "spectra-quic" || stStats.UDPMode != "datagram" || !stStats.PQActive || !stStats.ZeroCopyActive {
		t.Fatalf("unexpected direct QUIC stats: %+v", stStats)
	}

	// Test RFC 9221 unreliable UDP datagrams!
	cs.SetHandlers(func(flowID uint32, addr Address, payload []byte) {
		udpEchoCh <- string(payload)
	}, nil)
	if err := cs.SendUDP(7, "1.1.1.1", 53, []byte("hello-dgram")); err != nil {
		t.Fatalf("SendUDP: %v", err)
	}
	select {
	case got := <-udpEchoCh:
		if got != "pong:hello-dgram" {
			t.Fatalf("unexpected datagram reply: %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RFC 9221 datagram reply")
	}

	// Test 1:1 TCP stream + Vision opening padding + Direct Zero-Copy transition!
	st, err := cs.OpenStream(ctx, "example.com", 443)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	for i := 0; i < VisionOpeningPackets+2; i++ {
		msg := []byte{0x17, 0x03, 0x03, 0x00, 0x05, 'h', 'e', 'l', 'l', byte('0' + i)}
		if _, err := st.Write(msg); err != nil {
			t.Fatalf("stream write %d: %v", i, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("stream read %d: %v", i, err)
		}
		if !bytes.Equal(buf, msg) {
			t.Fatalf("stream echo %d mismatch: got %x want %x", i, buf, msg)
		}
	}
}

func TestRealityActiveProbeSpliceAndAuthSession(t *testing.T) {
	psk := []byte("spectra-reality-test-psk-0123456789abcd")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Local mock cover website (simulating www.microsoft.com:443)
	coverSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("REAL-COVER-SITE-OK"))
	}))
	defer coverSrv.Close()
	coverAddr := coverSrv.Listener.Addr().String()

	srv := NewServer(
		psk,
		nil,
		func(sctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			_, _ = io.Copy(st, st)
		},
		nil,
		nil,
		nil,
	)
	defer srv.Close()

	rAddr, err := srv.StartDirectReality(ctx, "127.0.0.1:0", coverAddr, "example.com")
	if err != nil {
		t.Fatalf("StartDirectReality: %v", err)
	}

	// 1. Unauthorized active probe MUST be spliced verbatim to coverSrv!
	probeClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := probeClient.Get("https://" + rAddr.String() + "/")
	if err != nil {
		t.Fatalf("active probe splice failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "REAL-COVER-SITE-OK" {
		t.Fatalf("expected spliced cover response, got %q", string(body))
	}

	// 2. Authenticated Spectra client connects over REALITY H2!
	_, portStr, _ := net.SplitHostPort(rAddr.String())
	portNum, _ := strconv.Atoi(portStr)
	ep := carrier.Endpoint{
		Name:        "direct-reality",
		URL:         "https://127.0.0.1:" + portStr,
		Transport:   "spectra",
		SpectraMode: "direct",
		DirectPort:  portNum,
		RealitySNI:  "example.com",
	}
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:        psk,
		CipherID:   acrypto.CipherXChaCha20,
		PQLevel:    "768",
		DirectMode: true,
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession REALITY: %v", err)
	}
	defer cs.Close()
	if cs.Stats(0).Transport != "spectra-reality" {
		t.Fatalf("expected spectra-reality, got %s", cs.Stats(0).Transport)
	}
}

func TestEdgeH2StreamsPriorityUDPAndDecoy(t *testing.T) {
	psk := []byte("spectra-edge-h2-test-psk-0123456789abcd")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	srv := NewServer(
		psk,
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>decoy</html>"))
		},
		func(sctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			_, _ = io.Copy(st, st)
		},
		func(sess *ServerSession, flowID uint32, addr Address, payload []byte) {
			_ = sess.SendUDP(flowID, addr.Host, addr.Port, append([]byte("edge-udp:"), payload...))
		},
		nil,
		nil,
	)
	defer srv.Close()

	h2s := &http2.Server{}
	ts := httptest.NewUnstartedServer(h2c.NewHandler(srv, h2s))
	ts.Start()
	defer ts.Close()

	// Unauthenticated GET/POST must receive decoy HTML
	resp, err := http.Get(ts.URL + RotatingEdgePaths[0])
	if err != nil {
		t.Fatalf("decoy GET: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !bytes.Contains(b, []byte("decoy")) {
		t.Fatalf("expected decoy HTML, got %q", string(b))
	}

	ep := carrier.Endpoint{
		Name:        "edge-h2",
		URL:         ts.URL,
		Transport:   "spectra",
		SpectraMode: "edge",
	}
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "1024",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession Edge H2: %v", err)
	}
	defer cs.Close()

	udpCh := make(chan string, 1)
	cs.SetHandlers(func(flowID uint32, addr Address, payload []byte) {
		udpCh <- string(payload)
	}, nil)

	st, err := cs.OpenStream(ctx, "example.org", 443)
	if err != nil {
		t.Fatalf("Edge OpenStream: %v", err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("hello-edge-spectra")); err != nil {
		t.Fatalf("Edge Write: %v", err)
	}
	buf := make([]byte, len("hello-edge-spectra"))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("Edge Read: %v", err)
	}
	if string(buf) != "hello-edge-spectra" {
		t.Fatalf("Edge echo mismatch: %q", string(buf))
	}

	if err := cs.SendUDP(99, "9.9.9.9", 53, []byte("ping")); err != nil {
		t.Fatalf("Edge SendUDP: %v", err)
	}
	select {
	case got := <-udpCh:
		if got != "edge-udp:ping" {
			t.Fatalf("unexpected Edge UDP reply: %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Edge priority UDP reply")
	}
}

func TestDirectQUICConcurrentReadBeforeOpenCompletes(t *testing.T) {
	psk := []byte("spectra-direct-quic-read-race-psk-01234")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv := NewServer(
		psk,
		nil,
		func(sctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			if addr.Host == "server-speaks-first.local" {
				_, _ = st.Write([]byte("HELLO-FROM-SERVER-FIRST"))
				_ = st.CloseWrite()
				return
			}
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
		nil,
		nil,
		nil,
	)
	defer srv.Close()

	qAddr, err := srv.StartDirectQUIC(ctx, "127.0.0.1:0", "www.microsoft.com")
	if err != nil {
		t.Fatalf("StartDirectQUIC: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(qAddr.String())
	portNum, _ := strconv.Atoi(portStr)

	ep := carrier.Endpoint{
		Name:           "direct-quic-race",
		URL:            "https://127.0.0.1:" + portStr,
		Transport:      "spectra",
		SpectraMode:    "direct",
		DirectPort:     portNum,
		DirectZeroCopy: true,
		RealitySNI:     "www.microsoft.com",
	}
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:            psk,
		CipherID:       acrypto.CipherXChaCha20,
		PQLevel:        "768",
		DirectMode:     true,
		DirectZeroCopy: true,
		DatagramCap:    true,
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession Direct QUIC: %v", err)
	}
	defer cs.Close()

	// Subcase 1: Server-speaks-first (Read called before openTimer triggers ensureOpened).
	st1, err := cs.OpenStream(ctx, "server-speaks-first.local", 22)
	if err != nil {
		t.Fatalf("OpenStream server-first: %v", err)
	}
	defer st1.Close()
	_ = st1.SetReadDeadline(time.Now().Add(2 * time.Second))
	got1, err := io.ReadAll(st1)
	if err != nil || string(got1) != "HELLO-FROM-SERVER-FIRST" {
		t.Fatalf("server-speaks-first failed: err=%v got=%q", err, string(got1))
	}

	// Subcase 2: Concurrent Read + Write (SOCKS5 / HTTP CONNECT splice pattern).
	st2, err := cs.OpenStream(ctx, "echo.local", 443)
	if err != nil {
		t.Fatalf("OpenStream echo: %v", err)
	}
	defer st2.Close()
	_ = st2.SetReadDeadline(time.Now().Add(2 * time.Second))

	payload := bytes.Repeat([]byte("DIRECT-QUIC-SPLICE-ECHO-"), 2048) // 48 KiB
	readDone := make(chan struct {
		data []byte
		err  error
	}, 1)
	go func() {
		d, rerr := io.ReadAll(st2)
		readDone <- struct {
			data []byte
			err  error
		}{d, rerr}
	}()
	// Yield briefly so Read enters before ensureOpened runs.
	time.Sleep(2 * time.Millisecond)
	if _, err := st2.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := st2.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	res := <-readDone
	if res.err != nil || !bytes.Equal(res.data, payload) {
		t.Fatalf("concurrent echo failed: err=%v got=%d want=%d", res.err, len(res.data), len(payload))
	}
}
