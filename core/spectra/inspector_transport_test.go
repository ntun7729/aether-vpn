package spectra

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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

func genInspectorTestTLS(t *testing.T) (tls.Certificate, *x509.CertPool, []byte) {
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

func startDualH3H2SpectraServer(t *testing.T, psk []byte) (addr string, srv *Server, closeH3 func(), cleanup func()) {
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

	tlsCert, rootPool, _ := genInspectorTestTLS(t)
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
		srv.Close()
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
		srv.Close()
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

	var closeH3Once sync.Once
	closeH3 = func() {
		closeH3Once.Do(func() {
			_ = h3Srv.Close()
			_ = qln.Close()
			_ = qtr.Close()
			_ = udpConn.Close()
			<-h3Done
		})
	}
	cleanup = func() {
		closeH3()
		_ = h2Srv.Close()
		_ = tcpLn.Close()
		srv.Close()
		carrier.SetExtraRootCAsForTesting(nil)
	}
	return addr, srv, closeH3, cleanup
}

func findConnRecord(recs []ConnRecord, host string, port uint16) (ConnRecord, bool) {
	for _, r := range recs {
		if r.Host == host && r.Port == port {
			return r, true
		}
	}
	return ConnRecord{}, false
}

func TestSpectraConnInspectorActualDataTransportAndMixedTransfers(t *testing.T) {
	psk := []byte("spectra-inspector-transport-test-psk-012345")
	addr, _, closeH3, cleanup := startDualH3H2SpectraServer(t, psk)
	defer cleanup()

	ep := carrier.Endpoint{
		Name:        "inspector-dual",
		URL:         "https://" + addr + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: "adaptive",
		ALPNMode:    "auto",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 800*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()
	off := false
	cs.SetShadowProbeOverride(&off)

	if got, _ := cs.activeTransport.Load().(string); got != "spectra-h3" {
		t.Fatalf("expected H3 control transport, got %q", got)
	}

	// Concurrent reader polling RecentConns throughout to prove synchronization under -race.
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

	// 1. H3 control + H2 data: seed brain so H2 clearly beats H3.
	cs.hybridBrain.RecordThroughput(false, 80*1024*1024/8, time.Second)
	cs.hybridBrain.RecordThroughput(true, 4*1024*1024/8, time.Second)

	stH2, err := cs.OpenStream(ctx, "h2-on-h3-ctrl.test", 443)
	if err != nil {
		t.Fatalf("OpenStream(h2): %v", err)
	}
	// Immediately after OpenStream (before write/read triggers data open), transport must be "pending".
	if rec, ok := findConnRecord(cs.RecentConns(), "h2-on-h3-ctrl.test", 443); !ok {
		t.Fatal("missing ConnRecord for h2-on-h3-ctrl.test")
	} else if rec.Transport != "pending" || rec.ControlTransport != "spectra-h3" {
		t.Fatalf("initial ConnRecord = %+v, want Transport=\"pending\" ControlTransport=\"spectra-h3\"", rec)
	}
	if _, err := stH2.Write([]byte("ping-h2")); err != nil {
		t.Fatalf("Write(h2): %v", err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(stH2, buf); err != nil {
		t.Fatalf("ReadFull(h2): %v", err)
	}
	if rec, ok := findConnRecord(cs.RecentConns(), "h2-on-h3-ctrl.test", 443); !ok || rec.Transport != "spectra-h2" || rec.ControlTransport != "spectra-h3" {
		t.Fatalf("after H2 data open on H3 control: got %+v (ok=%v), want Transport=\"spectra-h2\" ControlTransport=\"spectra-h3\"", rec, ok)
	}

	// 2. Simultaneous mixed transfer: keep stH2 open, switch brain so H3 wins, and simulate H2 control + H3 data (the inverse!).
	cs.hybridBrain.ResetForGeneration(cs.netGen.Add(1))
	cs.hybridBrain.RecordThroughput(true, 90*1024*1024/8, time.Second)
	cs.hybridBrain.RecordThroughput(false, 5*1024*1024/8, time.Second)
	cs.activeTransport.Store("spectra-h2")

	stH3, err := cs.OpenStream(ctx, "h3-on-h2-ctrl.test", 8443)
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
	rH2, ok2 := findConnRecord(recs, "h2-on-h3-ctrl.test", 443)
	rH3, ok3 := findConnRecord(recs, "h3-on-h2-ctrl.test", 8443)
	if !ok2 || rH2.Transport != "spectra-h2" || rH2.ControlTransport != "spectra-h3" {
		t.Fatalf("simultaneous H2 record mismatch: %+v (ok=%v)", rH2, ok2)
	}
	if !ok3 || rH3.Transport != "spectra-h3" || rH3.ControlTransport != "spectra-h2" {
		t.Fatalf("simultaneous H3 record (on H2 control) mismatch: %+v (ok=%v)", rH3, ok3)
	}
	_ = stH2.Close()
	_ = stH3.Close()

	// 3. H3 dial failure -> H2 fallback: tear down H3 listener and evict shared H3 pool, keep brain preferring H3.
	cs.activeTransport.Store("spectra-h3")
	closeH3()
	carrier.EvictSharedH3All()

	stFB, err := cs.OpenStream(ctx, "fallback-after-h3-fail.test", 443)
	if err != nil {
		t.Fatalf("OpenStream(fallback): %v", err)
	}
	if _, err := stFB.Write([]byte("ping-fb")); err != nil {
		t.Fatalf("Write(fallback): %v", err)
	}
	if _, err := io.ReadFull(stFB, buf); err != nil {
		t.Fatalf("ReadFull(fallback): %v", err)
	}
	if rec, ok := findConnRecord(cs.RecentConns(), "fallback-after-h3-fail.test", 443); !ok || rec.Transport != "spectra-h2" || rec.ControlTransport != "spectra-h3" {
		t.Fatalf("after H3 dial fail -> H2 fallback: got %+v (ok=%v), want Transport=\"spectra-h2\" ControlTransport=\"spectra-h3\"", rec, ok)
	}
	_ = stFB.Close()
}

func TestSpectraConnInspectorSplitUploadDownloadFields(t *testing.T) {
	psk := []byte("spectra-inspector-split-test-psk-0123456789")
	addr, _, _, cleanup := startDualH3H2SpectraServer(t, psk)
	defer cleanup()

	_, port, _ := net.SplitHostPort(addr)
	ep := carrier.Endpoint{
		Name:        "inspector-split",
		URL:         "https://main.local.test:" + port + "/ws/sync",
		DomainMode:  "split",
		UploadURL:   "https://ul.local.test:" + port + "/ws/sync",
		DownloadURL: "https://dl.local.test:" + port + "/ws/sync",
		ResolveIP:   "127.0.0.1",
		Transport:   "spectra",
		SpectraMode: "edge",
		OuterPolicy: "adaptive",
		ALPNMode:    "auto",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cs, err := DialSession(ctx, ep, HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}, 800*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("DialSession(split): %v", err)
	}
	defer cs.Close()
	off := false
	cs.SetShadowProbeOverride(&off)

	// Force DL onto H2 via brain while UL stays on H3 (split UL uses H3 when useH3=true).
	cs.hybridBrain.RecordThroughput(false, 85*1024*1024/8, time.Second)
	cs.hybridBrain.RecordThroughput(true, 4*1024*1024/8, time.Second)

	st, err := cs.OpenStream(ctx, "split-ul-h3-dl-h2.test", 443)
	if err != nil {
		t.Fatalf("OpenStream(split): %v", err)
	}
	if _, err := st.Write([]byte("hello-split")); err != nil {
		t.Fatalf("Write(split): %v", err)
	}
	buf := make([]byte, 11)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("ReadFull(split): %v", err)
	}

	// Wait briefly for both split legs' HTTP 200 headers to update the record.
	deadline := time.Now().Add(2 * time.Second)
	var rec ConnRecord
	var ok bool
	for time.Now().Before(deadline) {
		rec, ok = findConnRecord(cs.RecentConns(), "split-ul-h3-dl-h2.test", 443)
		if ok && rec.UploadTransport != "" && rec.DownloadTransport != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ok || rec.UploadTransport != "spectra-h3" || rec.DownloadTransport != "spectra-h2" {
		t.Fatalf("split ConnRecord mismatch: %+v (ok=%v), want UploadTransport=\"spectra-h3\" DownloadTransport=\"spectra-h2\"", rec, ok)
	}
	if rec.Transport != "spectra-ul:h3/dl:h2" {
		t.Fatalf("split ConnRecord summary Transport = %q, want \"spectra-ul:h3/dl:h2\"", rec.Transport)
	}
	_ = st.Close()
}

func TestSpectraServerCountersDistinguishDataFromShadowProbes(t *testing.T) {
	psk := []byte("spectra-probe-vs-data-attr-test-psk-0123456")
	addr, srv, _, cleanup := startDualH3H2SpectraServer(t, psk)
	defer cleanup()

	ep := carrier.Endpoint{
		Name:        "attr-dual",
		URL:         "https://" + addr + "/ws/sync",
		Transport:   "spectra",
		SpectraMode: "edge",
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

	// Force data transfer on H3 while explicitly running an H2 background shadow probe.
	cs.hybridBrain.RecordThroughput(true, 90*1024*1024/8, time.Second)
	cs.hybridBrain.RecordThroughput(false, 5*1024*1024/8, time.Second)

	before := srv.RequestCounters()
	st, err := cs.OpenStream(ctx, "data-h3.test", 443)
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
	// Fire an H2 background shadow probe while the H3 data transfer occurred.
	cs.runShadowProbe(ctx, cs.netGen.Load(), false)
	_ = st.Close()

	after := srv.RequestCounters()
	dDataH3 := after.DataH3 - before.DataH3
	dDataH2 := after.DataH2 - before.DataH2
	dProbeH2 := after.ProbeH2 - before.ProbeH2
	dProbeH3 := after.ProbeH3 - before.ProbeH3
	if dDataH3 != 1 || dDataH2 != 0 || dProbeH2 != 1 || dProbeH3 != 0 {
		t.Fatalf("server attribution mismatch: data(h3=%d,h2=%d) probe(h3=%d,h2=%d), want data(1,0) probe(0,1)",
			dDataH3, dDataH2, dProbeH3, dProbeH2)
	}
}
