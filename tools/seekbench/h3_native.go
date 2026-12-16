package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/aether-vpn/aether/core/carrier"
)

// nativeH3EdgeProxy listens on real UDP/QUIC HTTP/3 with an ephemeral loopback SAN certificate
// (verified via carrier.SetExtraRootCAsForTesting) and streams requests unbuffered to the local
// aether-server h2c backend, recording observed HTTP/3.0 vs non-H3 request counts.
type nativeH3EdgeProxy struct {
	udpConn *net.UDPConn
	qtr     *quic.Transport
	qln     *quic.EarlyListener
	h3Srv   *http3.Server
	done    chan struct{}

	h3Reqs    atomic.Int64
	nonH3Reqs atomic.Int64
}

func generateLoopbackH3TLS() (tls.Certificate, *x509.CertPool, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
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
		return tls.Certificate{}, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        cert,
	}, pool, nil
}

func startNativeH3EdgeProxy(udpPort int, backendTCPPort int) (*nativeH3EdgeProxy, error) {
	tlsCert, rootPool, err := generateLoopbackH3TLS()
	if err != nil {
		return nil, err
	}
	carrier.SetExtraRootCAsForTesting(rootPool)

	target, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", backendTCPPort))
	if err != nil {
		carrier.SetExtraRootCAsForTesting(nil)
		return nil, err
	}
	h2cProto := new(http.Protocols)
	h2cProto.SetUnencryptedHTTP2(true)
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.FlushInterval = -1
	rp.ErrorLog = log.New(io.Discard, "", 0)
	rp.Transport = &http.Transport{
		Protocols:          h2cProto,
		DisableCompression: true,
		MaxIdleConns:       64,
		MaxIdleConnsPerHost: 64,
	}

	px := &nativeH3EdgeProxy{done: make(chan struct{})}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 3 {
			px.h3Reqs.Add(1)
		} else {
			px.nonH3Reqs.Add(1)
		}
		rp.ServeHTTP(w, r)
	})

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort})
	if err != nil {
		carrier.SetExtraRootCAsForTesting(nil)
		return nil, err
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
		carrier.SetExtraRootCAsForTesting(nil)
		return nil, err
	}
	h3Srv := &http3.Server{
		Handler:         handler,
		EnableDatagrams: true,
	}
	px.udpConn = udpConn
	px.qtr = qtr
	px.qln = qln
	px.h3Srv = h3Srv
	go func() {
		defer close(px.done)
		_ = h3Srv.ServeListener(qln)
	}()
	return px, nil
}

func (p *nativeH3EdgeProxy) Addr() string {
	if p == nil || p.udpConn == nil {
		return ""
	}
	return p.udpConn.LocalAddr().String()
}

func (p *nativeH3EdgeProxy) Close() {
	if p == nil {
		return
	}
	_ = p.h3Srv.Close()
	_ = p.qln.Close()
	_ = p.qtr.Close()
	_ = p.udpConn.Close()
	<-p.done
	carrier.SetExtraRootCAsForTesting(nil)
}
