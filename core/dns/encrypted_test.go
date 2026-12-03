package dns

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEncryptedDoHQueryAndParseAnswerIPs(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		q, err := io.ReadAll(r.Body)
		if err != nil || len(q) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := BuildAResponse(q, net.IPv4(1, 2, 3, 4), 60)
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	}))
	defer ts.Close()

	// Temporarily point dohHTTPClient to test TLS server's client
	origClient := dohHTTPClient
	dohHTTPClient = ts.Client()
	defer func() { dohHTTPClient = origClient }()

	q, err := BuildSimpleQuery(0x7788, "example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	wire, err := QueryUpstream(ctx, ts.URL+"/dns-query", q)
	if err != nil {
		t.Fatalf("QueryUpstream DoH failed: %v", err)
	}
	ips := ParseAnswerIPs(wire)
	if len(ips) != 1 || ips[0].String() != "1.2.3.4" {
		t.Fatalf("unexpected parsed IPs: %v", ips)
	}

	if norm, host, ok := ValidateUpstreamHost("https://dns.nextdns.io/abc123"); !ok || host != "dns.nextdns.io" || norm != "https://dns.nextdns.io/abc123" {
		t.Fatalf("ValidateUpstreamHost DoH failed: norm=%q host=%q ok=%v", norm, host, ok)
	}
	if norm, host, ok := ValidateUpstreamHost("tls://1.1.1.1"); !ok || host != "1.1.1.1" || norm != "tls://1.1.1.1:853" {
		t.Fatalf("ValidateUpstreamHost DoT failed: norm=%q host=%q ok=%v", norm, host, ok)
	}
}
