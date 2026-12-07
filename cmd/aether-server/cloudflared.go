package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// startLocalH2Listener opens a loopback-only ephemeral TLS 1.3 + HTTP/2 server (default 127.0.0.1:8443)
// so an embedded cloudflared sidecar can use http2Origin=true against localhost with zero disk certs.
func startLocalH2Listener(handler http.Handler, h2s *http2.Server, debugLogs bool) *http.Server {
	addr := strings.TrimSpace(os.Getenv("INTERNAL_H2_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	cert, err := generateLoopbackCert()
	if err != nil {
		return nil
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	s := &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	if debugLogs {
		s.ErrorLog = nil
	}
	_ = http2.ConfigureServer(s, h2s)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil
	}
	go func() {
		if debugLogs {
			log.Printf("[service] internal loopback TLS+H2 listening on %s", addr)
		}
		_ = s.Serve(tls.NewListener(ln, tlsCfg))
	}()
	return s
}

func generateLoopbackCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

// startCloudflaredSupervisor runs the embedded cloudflared tunnel connector silently when CF_TUNNEL_TOKEN is set.
// Passes TUNNEL_TOKEN strictly via child process environment (never CLI args) and discards stdout/stderr in production.
func startCloudflaredSupervisor(ctx context.Context, token string, debugLogs bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	binPath, err := exec.LookPath("cloudflared")
	if err != nil {
		if _, serr := os.Stat("/usr/local/bin/cloudflared"); serr == nil {
			binPath = "/usr/local/bin/cloudflared"
		} else {
			return
		}
	}
	proto := strings.ToLower(strings.TrimSpace(os.Getenv("CF_TUNNEL_PROTOCOL")))
	switch proto {
	case "quic", "http2", "auto":
	default:
		proto = "auto"
	}

	go func() {
		backoff := 2 * time.Second
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			cmd := exec.CommandContext(
				ctx,
				binPath,
				"tunnel",
				"--no-autoupdate",
				"--protocol", proto,
				"--grace-period", "10s",
				"--metrics", "127.0.0.1:0",
				"run",
			)
			// Clean child env: inject TUNNEL_TOKEN + generous Go heap, never inherit AETHER_PSK / ADMIN_KEY!
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				"HOME=/tmp",
				"GOMEMLIMIT=160MiB",
				"TUNNEL_TOKEN=" + token,
			}
			if debugLogs {
				cmd.Stdout = os.Stdout
				cmd.Stderr = os.Stderr
			} else {
				cmd.Stdout = io.Discard
				cmd.Stderr = io.Discard
			}
			started := time.Now()
			_ = cmd.Run()
			if ctx.Err() != nil {
				return
			}
			if time.Since(started) > 30*time.Second {
				backoff = 2 * time.Second
			}
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			if backoff < 15*time.Second {
				backoff *= 2
				if backoff > 15*time.Second {
					backoff = 15 * time.Second
				}
			}
		}
	}()
}
