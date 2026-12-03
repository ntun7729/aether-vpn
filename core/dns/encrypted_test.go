package dns

import (
	"context"
	"testing"
	"time"
)

func TestRestrictPrivateUpstreamsBlocksLoopback(t *testing.T) {
	SetRestrictPrivateUpstreams(true)
	defer SetRestrictPrivateUpstreams(false)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Loopback IPv4, IPv6, and localhost must all be refused before opening a socket.
	for _, target := range []string{"127.0.0.1:443", "169.254.169.254:80", "[::1]:443", "localhost:443"} {
		conn, err := dialUpstreamGuarded(ctx, "tcp", target, 2*time.Second)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected SSRF private upstream %q to be blocked, but dial succeeded", target)
		}
	}

	// DoH query targeting loopback must fail immediately via guarded dialer.
	if _, err := queryDoH(ctx, "https://127.0.0.1/dns-query", []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("expected DoH query against 127.0.0.1 to fail when private upstreams are restricted")
	}
}
