package carrier

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestProbeHealthyIPsFiltersUnreachableAndPenalizes(t *testing.T) {
	ClearCleanDomainCache()
	defer ClearCleanDomainCache()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// 192.0.2.1 (TEST-NET-1, RFC 5737) is non-routable/unreachable; 127.0.0.1 is healthy.
	out := probeHealthyIPs(context.Background(), []string{"192.0.2.1", "127.0.0.1"}, port, "")
	if len(out) != 1 || out[0] != "127.0.0.1" {
		t.Fatalf("expected only healthy [127.0.0.1], got %v", out)
	}
	if !isIPPenalized("192.0.2.1", time.Now()) {
		t.Fatalf("expected unreachable IP 192.0.2.1 to be penalized")
	}
	if isIPPenalized("127.0.0.1", time.Now()) {
		t.Fatalf("expected healthy IP 127.0.0.1 not to be penalized")
	}
}

func TestPickHealthyIPSkipsPenalizedIP(t *testing.T) {
	ClearCleanDomainCache()
	defer ClearCleanDomainCache()

	ent := &cleanDomainEntry{
		ips:       []string{"104.21.76.76", "172.67.191.26"},
		expiresAt: time.Now().Add(time.Minute),
	}
	ReportCleanIPFailure("104.21.76.76:443")
	for i := 0; i < 6; i++ {
		if got := pickHealthyIP(ent); got != "172.67.191.26" {
			t.Fatalf("iter %d: expected healthy IP 172.67.191.26, got %s", i, got)
		}
	}
	ReportCleanIPSuccess("104.21.76.76")
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		seen[pickHealthyIP(ent)] = true
	}
	if !seen["104.21.76.76"] || !seen["172.67.191.26"] {
		t.Fatalf("expected both IPs eligible after success, saw %v", seen)
	}
}

func TestResolveEndpointDialAddrSkipsLiteralsAndLocalhost(t *testing.T) {
	ep := Endpoint{Name: "local", URL: "https://127.0.0.1:443/ws/sync"}
	if got := ResolveEndpointDialAddr(context.Background(), ep, "127.0.0.1", "443"); got != "" {
		t.Fatalf("expected empty override for IP literal, got %q", got)
	}
	if got := ResolveEndpointDialAddr(context.Background(), ep, "localhost", "443"); got != "" {
		t.Fatalf("expected empty override for localhost, got %q", got)
	}
}
