package carrier

import (
	"context"
	"testing"
)

func TestProbeBetterCleanIPHysteresisAndDeadFailover(t *testing.T) {
	ClearCleanDomainCache()
	ep := Endpoint{
		URL:       "wss://cdn.example.com/ws/sync",
		ResolveIP: "104.16.132.10",
	}
	if !IsAutoHealEligible(ep) {
		t.Fatal("expected Cloudflare Anycast endpoint to be auto-heal eligible")
	}
	if IsAutoHealEligible(Endpoint{URL: "wss://app.up.railway.app/ws/sync"}) {
		t.Fatal("direct Railway PaaS endpoint should not be auto-heal eligible")
	}

	// Case 1: Candidate only slightly faster (210ms vs 250ms = 16% improvement) -> must NOT flap.
	_, _, ok := ProbeBetterCleanIP(context.Background(), ep, "104.16.132.10", 250, false,
		func(ctx context.Context, ip, port, sni, bindIface string) (int64, bool) {
			return 210, true
		})
	if ok {
		t.Fatal("expected anti-flap hysteresis to reject <30% RTT improvement")
	}

	// Case 2: Candidate >30% faster AND >=35ms lower (80ms vs 260ms) -> MUST swap.
	bestIP, bestRTT, ok := ProbeBetterCleanIP(context.Background(), ep, "104.16.132.10", 260, false,
		func(ctx context.Context, ip, port, sni, bindIface string) (int64, bool) {
			if ip == "104.16.132.10" {
				t.Errorf("should exclude current IP from candidates")
			}
			return 80, true
		})
	if !ok || bestIP == "" || bestRTT != 80 {
		t.Fatalf("expected faster candidate swap, got ip=%q rtt=%d ok=%v", bestIP, bestRTT, ok)
	}

	// Case 3: forcedDead=true -> accept any healthy IP even if RTT is 240ms.
	bestIP, bestRTT, ok = ProbeBetterCleanIP(context.Background(), ep, "104.16.132.10", 260, true,
		func(ctx context.Context, ip, port, sni, bindIface string) (int64, bool) {
			return 240, true
		})
	if !ok || bestIP == "" || bestRTT != 240 {
		t.Fatalf("expected forcedDead swap, got ip=%q rtt=%d ok=%v", bestIP, bestRTT, ok)
	}
}
