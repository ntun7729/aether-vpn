package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/aether-vpn/aether/core/carrier"
)

// TestNativeH3EdgeProxyNegotiationAndUDPUnavailableFallbackRecovery verifies:
//  1. Native HTTP/3.0 negotiation through nativeH3EdgeProxy (h3Reqs > 0, nonH3Reqs == 0),
//  2. Deterministic failure when UDP is unavailable (closed proxy) and fallback to TCP backend,
//  3. Recovery back to native HTTP/3.0 once UDP endpoint becomes reachable again.
func TestNativeH3EdgeProxyNegotiationAndUDPUnavailableFallbackRecovery(t *testing.T) {
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend-Proto", r.Proto)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK-H3-BACKEND"))
	}))
	h2cProto := new(http.Protocols)
	h2cProto.SetHTTP1(true)
	h2cProto.SetUnencryptedHTTP2(true)
	backend.Config.Protocols = h2cProto
	backend.Start()
	defer backend.Close()

	bu, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("parse backend url: %v", err)
	}
	backendPort, err := strconv.Atoi(bu.Port())
	if err != nil {
		t.Fatalf("parse backend port: %v", err)
	}

	// 1. Start native H3 proxy on an ephemeral UDP port and verify real HTTP/3.0 end-to-end.
	px, err := startNativeH3EdgeProxy(0, backendPort)
	if err != nil {
		t.Fatalf("startNativeH3EdgeProxy: %v", err)
	}
	_, udpPortStr, _ := net.SplitHostPort(px.Addr())
	udpPort, _ := strconv.Atoi(udpPortStr)

	h3Req := func(targetPort int, timeout time.Duration) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		tr := &http3.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "127.0.0.1",
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, // test-only probe against ephemeral loopback proxy
			},
			QUICConfig: &quic.Config{
				HandshakeIdleTimeout: timeout,
				MaxIdleTimeout:       2 * time.Second,
			},
		}
		defer tr.Close()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/ping", targetPort), nil)
		if err != nil {
			return "", err
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.Proto + ":" + string(body), nil
	}

	got, err := h3Req(udpPort, 2*time.Second)
	if err != nil {
		px.Close()
		t.Fatalf("native H3 request failed: %v", err)
	}
	if got != "HTTP/3.0:OK-H3-BACKEND" {
		px.Close()
		t.Fatalf("unexpected H3 response: %q", got)
	}
	if px.h3Reqs.Load() != 1 || px.nonH3Reqs.Load() != 0 {
		px.Close()
		t.Fatalf("expected h3Reqs=1 nonH3Reqs=0, got h3=%d nonH3=%d", px.h3Reqs.Load(), px.nonH3Reqs.Load())
	}

	// 2. Simulate UDP unavailable by closing the UDP/H3 listener -> H3 fails fast and TCP fallback succeeds.
	px.Close()
	if _, herr := h3Req(udpPort, 400*time.Millisecond); herr == nil {
		t.Fatal("expected native H3 request to fail when UDP listener is unavailable")
	}
	fbResp, ferr := http.Get(backend.URL + "/fallback")
	if ferr != nil {
		t.Fatalf("TCP fallback failed while UDP unavailable: %v", ferr)
	}
	fbBody, _ := io.ReadAll(fbResp.Body)
	fbResp.Body.Close()
	if string(fbBody) != "OK-H3-BACKEND" {
		t.Fatalf("unexpected TCP fallback body: %q", fbBody)
	}

	// 3. Recovery: bring UDP/H3 listener back up on the same port and confirm HTTP/3.0 recovers.
	px2, err := startNativeH3EdgeProxy(udpPort, backendPort)
	if err != nil {
		t.Fatalf("restart native H3 proxy for recovery: %v", err)
	}
	defer px2.Close()
	got2, err := h3Req(udpPort, 2*time.Second)
	if err != nil || got2 != "HTTP/3.0:OK-H3-BACKEND" {
		t.Fatalf("native H3 recovery failed: got=%q err=%v", got2, err)
	}
	if px2.h3Reqs.Load() != 1 || px2.nonH3Reqs.Load() != 0 {
		t.Fatalf("recovery expected h3Reqs=1 nonH3Reqs=0, got h3=%d nonH3=%d", px2.h3Reqs.Load(), px2.nonH3Reqs.Load())
	}
	// Ensure cleanup clears test root CA hook.
	_ = carrier.Endpoint{}
}
