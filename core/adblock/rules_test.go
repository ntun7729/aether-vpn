package adblock

import "testing"

func TestCustomBlocklistAndAllowlistPrecedence(t *testing.T) {
	block := ParseDomainList([]string{"tracker.custom.example, *.ads.local-test.org", "#comment", "invalid"})
	allow := ParseDomainList([]string{"analytics.google.com", "safe.tracker.custom.example"})

	b := NewWithRules(true, block, allow)
	if !b.IsBlocked("sub.tracker.custom.example") {
		t.Fatal("expected custom blocked subdomain to be blocked")
	}
	if !b.IsBlocked("ads.local-test.org") {
		t.Fatal("expected wildcard-trimmed custom domain to be blocked")
	}
	if b.IsBlocked("safe.tracker.custom.example") {
		t.Fatal("allowlist should override custom blocklist")
	}
	if b.IsBlocked("analytics.google.com") || b.IsBlocked("sub.analytics.google.com") {
		t.Fatal("allowlist should override default built-in blocklist")
	}
	if !b.IsBlocked("doubleclick.net") {
		t.Fatal("non-allowlisted default blocked domain should remain blocked")
	}
}
