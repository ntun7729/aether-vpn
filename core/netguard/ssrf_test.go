package netguard

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestIsBlockedIPComprehensive(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254", // cloud metadata
		"100.64.0.1",      // CGNAT
		"0.0.0.0",
		"0.1.2.3",
		"192.0.0.1",       // IETF protocol assignments
		"192.0.2.1",       // TEST-NET-1
		"198.18.0.1",      // FakeIP / benchmarking
		"198.19.255.254",  // FakeIP upper bound
		"198.51.100.5",    // TEST-NET-2
		"203.0.113.9",     // TEST-NET-3
		"224.0.0.1",       // multicast
		"240.0.0.1",       // reserved
		"255.255.255.255", // broadcast
		"::1",
		"::",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"ff02::1",
		"::ffff:127.0.0.1",       // IPv4-mapped loopback
		"::ffff:169.254.169.254", // IPv4-mapped metadata
		"::127.0.0.1",            // deprecated IPv4-compatible ::/96
		"64:ff9b::127.0.0.1",     // NAT64 well-known prefix
		"64:ff9b:1::10.0.0.1",    // NAT64 local-use prefix
		"100::1",                 // RFC 6666 discard-only
		"2001:db8::1",            // documentation
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", s)
		}
		if !IsBlockedIP(ip) {
			t.Errorf("expected %s to be BLOCKED, but IsBlockedIP returned false", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"104.16.132.229",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", s)
		}
		if IsBlockedIP(ip) {
			t.Errorf("expected public IP %s to be ALLOWED, but IsBlockedIP returned true", s)
		}
	}
}

func TestResolveAllAndValidate(t *testing.T) {
	ctx := context.Background()

	// Bracketed IPv6 literal blocked & allowed
	g := &Guard{}
	if _, err := g.ResolveAllAndValidate(ctx, "[::1]"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for [::1], got %v", err)
	}
	if _, err := g.ResolveAllAndValidate(ctx, "[64:ff9b::7f00:1]"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for bracketed NAT64, got %v", err)
	}
	ips, err := g.ResolveAllAndValidate(ctx, "[2606:4700:4700::1111]")
	if err != nil || len(ips) != 1 {
		t.Fatalf("expected public bracketed IPv6 allowed, got ips=%v err=%v", ips, err)
	}

	// DNS rebinding / mixed public + private answer MUST be rejected
	gRebind := &Guard{
		LookupFn: func(_ context.Context, _ string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("10.0.0.5")}, nil
		},
	}
	if _, err := gRebind.ResolveAllAndValidate(ctx, "evil.example"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for mixed public+private DNS answer, got %v", err)
	}

	// IPv4-first ordering
	gDual := &Guard{
		LookupFn: func(_ context.Context, _ string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("2606:4700:4700::1111"), net.ParseIP("1.1.1.1")}, nil
		},
	}
	ordered, err := gDual.ResolveAllAndValidate(ctx, "dual.example")
	if err != nil || len(ordered) != 2 || ordered[0].To4() == nil {
		t.Fatalf("expected IPv4-first ordering, got %v err=%v", ordered, err)
	}
}
