package quanta

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

func genQuantaInspectorTestTLS(t *testing.T) (tls.Certificate, *x509.CertPool, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"main.local.test", "ul.local.test", "dl.local.test"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return cert, pool, certPEM
}

func startDualH3H2QuantaServer(t *testing.T, psk []byte) (addr string, srv *Server, cleanup func()) {
	t.Helper()
	srv = NewServer(psk, nil, func(ctx context.Context, sess *ServerSession, st *Stream, target Address) {
		defer st.Close()
		buf := make([]byte, 4096)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				if _, werr := st.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}, nil, nil, nil)

	tlsCert, rootPool, _ := genQuantaInspectorTestTLS(t)
	carrier.SetExtraRootCAsForTesting(rootPool)

	var (
		tcpLn   net.Listener
		udpConn *net.UDPConn
		err     error
	)
	for attempt := 0; attempt < 32; attempt++ {
		tcpLn, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		tcpAddr := tcpLn.Addr().(*net.TCPAddr)
		udpConn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: tcpAddr.Port})
		if err == nil {
			addr = tcpAddr.String()
			break
		}
		_ = tcpLn.Close()
		tcpLn = nil
	}
	if tcpLn == nil || udpConn == nil {
		srv.CloseAll()
		carrier.SetExtraRootCAsForTesting(nil)
		t.Fatalf("failed to bind matched TCP+UDP loopback port: %v", err)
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
		_ = tcpLn.Close()
		_ = qtr.Close()
		_ = udpConn.Close()
		srv.CloseAll()
		carrier.SetExtraRootCAsForTesting(nil)
		t.Fatalf("ListenEarly: %v", err)
	}
	h3Srv := &http3.Server{Handler: srv, EnableDatagrams: true}
	h3Done := make(chan struct{})
	go func() {
		defer close(h3Done)
		_ = h3Srv.ServeListener(qln)
	}()

	h2Srv := &http.Server{
		Handler: srv,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2"},
		},
	}
	_ = http2.ConfigureServer(h2Srv, &http2.Server{})
	go func() { _ = h2Srv.Serve(tls.NewListener(tcpLn, h2Srv.TLSConfig)) }()

	cleanup = func() {
		_ = h3Srv.Close()
		_ = qln.Close()
		_ = qtr.Close()
		_ = udpConn.Close()
		<-h3Done
		_ = h2Srv.Close()
		_ = tcpLn.Close()
		srv.CloseAll()
		carrier.SetExtraRootCAsForTesting(nil)
	}
	return addr, srv, cleanup
}

func findQuantaConnRecord(recs []ConnRecord, host string, port uint16) (ConnRecord, bool) {
	for _, r := range recs {
		if r.Host == host && r.Port == port {
			return r, true
		}
	}
	return ConnRecord{}, false
}

func TestQuantaConnInspectorActualDataTransportAndFallback(t *testing.T) {
	psk := []byte("quanta-inspector-transport-test-psk-0123456")
	addr, _, cleanup := startDualH3H2QuantaServer(t, psk)
	defer cleanup()

	ep := carrier.Endpoint{
		Name:        "quanta-inspector-dual",
		URL:         "https://" + addr + "/ws/sync",
		Transport:   "quanta",
		OuterPolicy: "adaptive",
		ALPNMode:    "auto",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()
	off := false
	cs.SetShadowProbeOverride(&off)

	if got := cs.ActiveTransport(); got != "quanta-h3" {
		t.Fatalf("expected H3 control transport, got %q", got)
	}

	stopPoll := make(chan struct{})
	var pollWG sync.WaitGroup
	pollWG.Add(1)
	go func() {
		defer pollWG.Done()
		for {
			select {
			case <-stopPoll:
				return
			default:
				_ = cs.RecentConns()
				time.Sleep(time.Millisecond)
			}
		}
	}()
	defer func() {
		close(stopPoll)
		pollWG.Wait()
	}()

	// 1. H3 control + H3 dial failure -> H2 fallback!
	cs.acquireH3LaneFn = func(ctx context.Context, ep carrier.Endpoint, host, port string, timeout time.Duration, maxStreams, lane int) (*carrier.SharedH3Lease, error) {
		return nil, errors.New("simulated h3 data dial failure")
	}

	stFB, err := cs.OpenStream(ctx, "fallback-h2.test", 443)
	if err != nil {
		t.Fatalf("OpenStream(fallback): %v", err)
	}
	if rec, ok := findQuantaConnRecord(cs.RecentConns(), "fallback-h2.test", 443); !ok {
		t.Fatal("missing ConnRecord for fallback-h2.test")
	} else if rec.Transport != "pending" || rec.ControlTransport != "quanta-h3" {
		t.Fatalf("initial ConnRecord = %+v, want Transport=\"pending\" ControlTransport=\"quanta-h3\"", rec)
	}
	if _, err := stFB.Write([]byte("ping-fb")); err != nil {
		t.Fatalf("Write(fallback): %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(stFB, buf); err != nil {
		t.Fatalf("ReadFull(fallback): %v", err)
	}
	if rec, ok := findQuantaConnRecord(cs.RecentConns(), "fallback-h2.test", 443); !ok || rec.Transport != "quanta-h2" || rec.ControlTransport != "quanta-h3" {
		t.Fatalf("after H3->H2 fallback: got %+v (ok=%v), want Transport=\"quanta-h2\" ControlTransport=\"quanta-h3\"", rec, ok)
	}

	// 2. Inverse: H2 control + H3 data simultaneously with stFB still open!
	cs.acquireH3LaneFn = nil
	cs.hybridBrain.ResetForGeneration(cs.netGen.Add(1))
	cs.hybridBrain.RecordThroughput(true, 90*1024*1024/8, time.Second)
	cs.hybridBrain.RecordThroughput(false, 5*1024*1024/8, time.Second)
	cs.activeTransport.Store("quanta-h2")

	stH3, err := cs.OpenStream(ctx, "h3-on-h2.test", 8443)
	if err != nil {
		t.Fatalf("OpenStream(h3): %v", err)
	}
	if _, err := stH3.Write([]byte("ping-h3")); err != nil {
		t.Fatalf("Write(h3): %v", err)
	}
	if _, err := io.ReadFull(stH3, buf); err != nil {
		t.Fatalf("ReadFull(h3): %v", err)
	}

	recs := cs.RecentConns()
	rFB, okFB := findQuantaConnRecord(recs, "fallback-h2.test", 443)
	rH3, okH3 := findQuantaConnRecord(recs, "h3-on-h2.test", 8443)
	if !okFB || rFB.Transport != "quanta-h2" || rFB.ControlTransport != "quanta-h3" {
		t.Fatalf("simultaneous fallback H2 record mismatch: %+v (ok=%v)", rFB, okFB)
	}
	if !okH3 || rH3.Transport != "quanta-h3" || rH3.ControlTransport != "quanta-h2" {
		t.Fatalf("simultaneous H3 record mismatch: %+v (ok=%v)", rH3, okH3)
	}
	_ = stFB.Close()
	_ = stH3.Close()
}

func TestQuantaConnInspectorSplitUploadDownloadFields(t *testing.T) {
	psk := []byte("quanta-inspector-split-test-psk-0123456789")
	addr, _, cleanup := startDualH3H2QuantaServer(t, psk)
	defer cleanup()

	_, port, _ := net.SplitHostPort(addr)
	ep := carrier.Endpoint{
		Name:        "quanta-inspector-split",
		URL:         "https://main.local.test:" + port + "/ws/sync",
		DomainMode:  "split",
		UploadURL:   "https://ul.local.test:" + port + "/ws/sync",
		DownloadURL: "https://dl.local.test:" + port + "/ws/sync",
		ResolveIP:   "127.0.0.1",
		Transport:   "quanta",
		OuterPolicy: "adaptive",
		ALPNMode:    "auto",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession(split): %v", err)
	}
	defer cs.Close()
	off := false
	cs.SetShadowProbeOverride(&off)

	cs.hybridBrain.RecordThroughput(false, 85*1024*1024/8, time.Second)
	cs.hybridBrain.RecordThroughput(true, 4*1024*1024/8, time.Second)

	st, err := cs.OpenStream(ctx, "quanta-split.test", 443)
	if err != nil {
		t.Fatalf("OpenStream(split): %v", err)
	}
	if _, err := st.Write([]byte("hello-qsplit")); err != nil {
		t.Fatalf("Write(split): %v", err)
	}
	buf := make([]byte, 12)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("ReadFull(split): %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var rec ConnRecord
	var ok bool
	for time.Now().Before(deadline) {
		rec, ok = findQuantaConnRecord(cs.RecentConns(), "quanta-split.test", 443)
		if ok && rec.UploadTransport != "" && rec.DownloadTransport != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ok || rec.UploadTransport != "quanta-h3" || rec.DownloadTransport != "quanta-h2" {
		t.Fatalf("split ConnRecord mismatch: %+v (ok=%v), want UploadTransport=\"quanta-h3\" DownloadTransport=\"quanta-h2\"", rec, ok)
	}
	if rec.Transport != "quanta-ul:h3/dl:h2" {
		t.Fatalf("split ConnRecord summary Transport = %q, want \"quanta-ul:h3/dl:h2\"", rec.Transport)
	}
	_ = st.Close()
}

func TestQuantaServerCountersDistinguishDataFromShadowProbes(t *testing.T) {
	psk := []byte("quanta-probe-vs-data-attr-test-psk-01234567")
	addr, srv, cleanup := startDualH3H2QuantaServer(t, psk)
	defer cleanup()

	ep := carrier.Endpoint{
		Name:        "quanta-attr-dual",
		URL:         "https://" + addr + "/ws/sync",
		Transport:   "quanta",
		OuterPolicy: "adaptive",
		ALPNMode:    "auto",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()
	off := false
	cs.SetShadowProbeOverride(&off)

	// Force data transfer on H2 while running an H3 background shadow probe.
	cs.hybridBrain.RecordThroughput(false, 90*1024*1024/8, time.Second)
	cs.hybridBrain.RecordThroughput(true, 5*1024*1024/8, time.Second)

	before := srv.RequestCounters()
	st, err := cs.OpenStream(ctx, "qdata-h2.test", 443)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	cs.runShadowProbe(ctx, cs.netGen.Load(), true)
	_ = st.Close()

	after := srv.RequestCounters()
	dDataH2 := after.DataH2 - before.DataH2
	dDataH3 := after.DataH3 - before.DataH3
	dProbeH3 := after.ProbeH3 - before.ProbeH3
	dProbeH2 := after.ProbeH2 - before.ProbeH2
	if dDataH2 != 1 || dDataH3 != 0 || dProbeH3 != 1 || dProbeH2 != 0 {
		t.Fatalf("server attribution mismatch: data(h2=%d,h3=%d) probe(h2=%d,h3=%d), want data(1,0) probe(0,1)",
			dDataH2, dDataH3, dProbeH2, dProbeH3)
	}
}
