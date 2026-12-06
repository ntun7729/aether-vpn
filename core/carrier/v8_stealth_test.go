package carrier

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestSNIRecordSplittingHandshakeCompatibility proves that splitting a TLS 1.3 ClientHello right
// across the SNI hostname boundary into multiple RFC 8446 TLS records completes a real Go crypto/tls
// handshake while hiding the contiguous SNI string from any single TLS record!
func TestSNIRecordSplittingHandshakeCompatibility(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "stealth-sni.example.test"},
		DNSNames:     []string{"stealth-sni.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	// Inspect raw bytes written by fragConn before they reach the TLS server
	var captured []byte
	var capErr error
	spyClient := &captureConn{Conn: cRaw, onWrite: func(b []byte) {
		if len(captured) < 4096 {
			captured = append(captured, b...)
		}
	}}

	srvDone := make(chan string, 1)
	go func() {
		srvTLS := tls.Server(sRaw, &tls.Config{Certificates: []tls.Certificate{cert}})
		if err := srvTLS.Handshake(); err != nil {
			capErr = err
			srvDone <- ""
			return
		}
		srvDone <- srvTLS.ConnectionState().ServerName
		_ = srvTLS.Close()
	}()

	wrapped := wrapTLSFragmentWithOptions(spyClient, "record", 0, true)
	cliTLS := tls.Client(wrapped, &tls.Config{
		ServerName:         "stealth-sni.example.test",
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
	})
	if err := cliTLS.Handshake(); err != nil {
		t.Fatalf("TLS handshake with SNI record splitting failed: %v (srvErr=%v)", err, capErr)
	}
	_ = cliTLS.Close()

	gotSNI := <-srvDone
	if gotSNI != "stealth-sni.example.test" {
		t.Fatalf("server saw SNI %q, want stealth-sni.example.test", gotSNI)
	}

	// Verify the full contiguous hostname does NOT appear intact inside any single TLS record!
	if bytes.Contains(captured, []byte("stealth-sni.example.test")) {
		t.Fatal("SNI hostname appeared contiguously in captured wire bytes — record split did not split SNI!")
	}
}

type captureConn struct {
	net.Conn
	onWrite func([]byte)
}

func (c *captureConn) Write(p []byte) (int, error) {
	c.onWrite(p)
	return c.Conn.Write(p)
}

// TestFrameBufPoolRoundTrip verifies AcquireFrameBuf/ReleaseFrameBuf reuse & safety.
func TestFrameBufPoolRoundTrip(t *testing.T) {
	b := AcquireFrameBuf(4096)
	if cap(b) != FrameBufCap || len(b) != 0 {
		t.Fatalf("unexpected pooled buf: len=%d cap=%d", len(b), cap(b))
	}
	b = append(b, []byte("hello-pool")...)
	ReleaseFrameBuf(b)

	// Releasing non-pooled small buffer must be a safe no-op
	small := make([]byte, 32)
	ReleaseFrameBuf(small)
}

// TestTurboWireMaskRoundTrip verifies PSK-derived ChaCha20 outer frame masking on TurboCarrier/TurboServerCarrier.
func TestTurboWireMaskRoundTrip(t *testing.T) {
	const psk = "v800-wire-mask-psk"
	var srvCarrier *TurboServerCarrier
	srvReady := make(chan struct{})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if r.Method == http.MethodPost {
			<-srvReady
			q := r.URL.Query()
			seq, _ := strconv.ParseUint(q.Get("seq"), 10, 64)
			express := q.Get("e") == "1"
			xmSeq, _ := strconv.ParseUint(q.Get("xm"), 10, 64)
			if err := srvCarrier.FeedPostBodyExpress(r.Context(), r.Body, seq, express, xmSeq); err != nil {
				w.WriteHeader(http.StatusGone)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		flusher := w.(http.Flusher)
		tc := NewTurboServerCarrier(r.Context(), w, flusher, Endpoint{Transport: "xhttp"}, ProfileXHTTP, false)
		if r.URL.Query().Get("xm") != "1" || !tc.EnableWireMask([]byte(psk), id) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		srvCarrier = tc
		close(srvReady)
		w.Header().Set("Content-Type", ProfileXHTTP.ContentType)
		w.Header().Set("X-Wire-Mask", "1")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		tc.StartDownlink()
		defer tc.WaitWriter()

		for i := 0; i < 6; i++ {
			pkt, err := tc.ReadPacket()
			if err != nil {
				return
			}
			_ = tc.WritePacket(append([]byte("echo:"), pkt...))
		}
		time.Sleep(100 * time.Millisecond)
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ep := Endpoint{
		Name:      "mask-test",
		URL:       strings.Replace(ts.URL, "http://", "http://", 1) + "/ws/sync",
		Transport: "xhttp",
		WireMask:  true,
		PSK:       psk,
	}
	cli, err := DialXHTTP(ctx, ep, 4*time.Second)
	if err != nil {
		t.Fatalf("DialXHTTP with WireMask failed: %v", err)
	}
	defer cli.Close()

	// Verify BOTH initial POST, multiple Express POSTs (#1..#4 with unique xm=1..4!), AND Bulk POSTs succeed!
	for i := 0; i < 6; i++ {
		msg := "secret-masked-payload-" + strconv.Itoa(i)
		high := i < 4
		if err := cli.WritePacketPriority([]byte(msg), high); err != nil {
			t.Fatalf("WritePacket %d: %v", i, err)
		}
		// Small gap so Express POSTs dispatch as distinct HTTP POSTs (regression test for duplicate &xm=1&xm=2 bug!)
		time.Sleep(15 * time.Millisecond)
	}
	seen := make(map[string]bool)
	for i := 0; i < 6; i++ {
		got, err := cli.ReadPacket()
		if err != nil {
			t.Fatalf("ReadPacket %d: %v", i, err)
		}
		seen[string(got)] = true
	}
	for i := 0; i < 6; i++ {
		want := "echo:secret-masked-payload-" + strconv.Itoa(i)
		if !seen[want] {
			t.Fatalf("missing masked echo %q (got %v)", want, seen)
		}
	}
}

func TestUTLSSessionResumptionNoPanic(t *testing.T) {
	// Verify repeated uTLS handshakes with utlsSessionCache populated never panic on
	// missing PreSharedKeyExtension (regression test for PreferSkipResumptionOnNilExtension).
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "resumption.test"},
		DNSNames:     []string{"resumption.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				sc := tls.Server(raw, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
				})
				if err := sc.Handshake(); err != nil {
					return
				}
				_, _ = sc.Write([]byte("ok"))
			}(c)
		}
	}()

	// Populate utlsSessionCache with a real ticket and immediately re-dial across all presets.
	for _, fp := range []string{"chrome", "chrome", "firefox", "safari", "ios", "randomized"} {
		raw, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatalf("dial (%s): %v", fp, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		// Note: dialUTLSWithOptions verifies cert unless server matches; here we only verify no panic
		// before/during ClientHello build & handshake with cached tickets.
		conn, _ := dialUTLSWithOptions(ctx, raw, "resumption.test", fp, "off", 0, false, nil)
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
	}
}
