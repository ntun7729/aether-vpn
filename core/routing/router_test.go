package routing

import (
	"net/netip"
	"testing"
)

func TestRouterPrecedenceAndMatching(t *testing.T) {
	r := New(Config{
		DirectDomains: []string{"example.com", "local.lan, *.mybank.com", "full:exact.only.org"},
		ProxyDomains:  []string{"api.example.com", "blocked-override.test"},
		BlockDomains:  []string{"ads.api.example.com", "telemetry.mybank.com"},
		DirectCIDRs:   []string{"10.0.0.0/8", "192.168.1.50", "2001:db8::/32"},
		ProxyCIDRs:    []string{"10.10.0.0/16"},
		BlockCIDRs:    []string{"10.10.10.10/32"},
	})
	if r == nil || !r.HasRules() {
		t.Fatal("expected non-nil router with rules")
	}

	// Domain precedence: BLOCK > PROXY > DIRECT > DEFAULT
	cases := []struct {
		host string
		ip   string
		want Action
	}{
		{"example.com", "", ActionDirect},
		{"www.example.com", "", ActionDirect},
		{"api.example.com", "", ActionProxy},            // proxy overrides direct parent
		{"v2.api.example.com", "", ActionProxy},         // subdomain of proxy
		{"ads.api.example.com", "", ActionBlock},        // block overrides proxy + direct
		{"x.ads.api.example.com", "", ActionBlock},      // subdomain of block
		{"app.mybank.com", "", ActionDirect},            // wildcard *.mybank.com
		{"telemetry.mybank.com", "", ActionBlock},       // block overrides direct
		{"exact.only.org", "", ActionDirect},            // exact match
		{"sub.exact.only.org", "", ActionDefault},       // full: does NOT match subdomain
		{"google.com", "", ActionDefault},               // unmatched
		{"", "10.0.0.5", ActionDirect},                  // CIDR direct
		{"", "10.10.1.5", ActionProxy},                  // CIDR proxy overrides direct
		{"", "10.10.10.10", ActionBlock},                // CIDR block overrides proxy+direct
		{"", "192.168.1.50", ActionDirect},              // single IP /32
		{"", "192.168.1.51", ActionDefault},             // outside /32
		{"", "2001:db8::1", ActionDirect},               // IPv6 CIDR
		{"www.example.com", "10.10.10.10", ActionBlock}, // IP block overrides domain direct
		{"www.example.com", "10.10.1.5", ActionProxy},   // IP proxy overrides domain direct
	}
	for _, tc := range cases {
		if got := r.Match(tc.host, tc.ip); got != tc.want {
			t.Errorf("Match(%q, %q) = %s, want %s", tc.host, tc.ip, got, tc.want)
		}
	}

	if got := r.MatchIP(netip.MustParseAddr("::ffff:10.10.10.10")); got != ActionBlock {
		t.Errorf("expected IPv4-mapped IPv6 to match IPv4 block CIDR, got %s", got)
	}

	// Empty config returns nil (zero overhead)
	if empty := New(Config{}); empty != nil {
		t.Fatalf("expected nil router for empty config, got %+v", empty)
	}
}
