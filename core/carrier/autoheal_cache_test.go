package carrier

import (
	"testing"
	"time"
)

// F-26 regression: IsAutoHealEligible & collectAutoHealCandidates must match cleanDomainCache keys ("host|port|bindIface").
func TestAutoHealMatchesCleanDomainCacheCompositeKey(t *testing.T) {
	host := "cf-autoheal-regression.example.com"
	cleanDomainMu.Lock()
	cleanDomainCache[host+"|443|"] = &cleanDomainEntry{
		ips:       []string{"104.16.132.229"},
		expiresAt: time.Now().Add(time.Hour),
	}
	delete(cleanDomainCache, host)
	cleanDomainMu.Unlock()
	defer func() {
		cleanDomainMu.Lock()
		delete(cleanDomainCache, host+"|443|")
		cleanDomainMu.Unlock()
	}()

	ep := Endpoint{URL: "https://" + host + "/ws/sync"}
	if !IsAutoHealEligible(ep) {
		t.Fatalf("expected IsAutoHealEligible=true for Cloudflare Anycast host cached under '%s|443|'", host)
	}
	cands := collectAutoHealCandidates(host, "", 8)
	found := false
	for _, ip := range cands {
		if ip == "104.16.132.229" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected collectAutoHealCandidates to include cached clean IP 104.16.132.229, got %v", cands)
	}
}
