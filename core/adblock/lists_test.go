package adblock

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseFilterListFormats(t *testing.T) {
	raw := `
# HaGeZi / OISD / Hosts / ABP mixed sample
! Comment line
[Adblock Plus 2.0]
0.0.0.0 localhost
127.0.0.1 broadcasthost
0.0.0.0 ads.alpha.example # inline comment
127.0.0.1 tracker.beta.example
||telemetry.gamma.example^
||cdn.delta.example^$third-party
@@||allowed.gamma.example^
||pathonly.example/ads.js^
*.wildcard.epsilon.example
.dotprefix.zeta.example
bare.eta.example
example.com##.ad-banner
/regex-rule/
`
	doms := ParseFilterList(strings.NewReader(raw), 1000)
	got := make(map[string]bool, len(doms))
	for _, d := range doms {
		got[d] = true
	}

	want := []string{
		"ads.alpha.example",
		"tracker.beta.example",
		"telemetry.gamma.example",
		"cdn.delta.example",
		"wildcard.epsilon.example",
		"dotprefix.zeta.example",
		"bare.eta.example",
	}
	for _, w := range want {
		if !got[w] {
			t.Fatalf("expected domain %q to be parsed, got=%v", w, doms)
		}
	}
	for _, bad := range []string{"localhost", "broadcasthost", "allowed.gamma.example", "pathonly.example", "example.com"} {
		if got[bad] {
			t.Fatalf("did not expect %q in parsed domains", bad)
		}
	}
}

func TestListManagerFetchAndAllowOverride(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("||ads.customtest.org^\n0.0.0.0 metrics.customtest.org\n"))
	}))
	defer srv.Close()

	lm := NewListManager(srv.Client(), nil)
	lm.Configure(PresetOff, []string{srv.URL + "/list.txt"}, nil, []string{"metrics.customtest.org"}, false)
	if err := lm.RefreshNow(context.Background()); err != nil {
		t.Fatalf("RefreshNow failed: %v", err)
	}

	b := lm.Blocker()
	if b == nil || !b.Enabled() {
		t.Fatalf("expected active blocker after custom list fetch")
	}
	if !b.IsBlocked("sub.ads.customtest.org") {
		t.Fatalf("expected sub.ads.customtest.org to be blocked")
	}
	if b.IsBlocked("metrics.customtest.org") {
		t.Fatalf("expected allowlisted metrics.customtest.org to bypass blocklist")
	}

	lm.RecordBlocked("sub.ads.customtest.org")
	lm.RecordBlocked("sub.ads.customtest.org")
	st := lm.Stats()
	if st.BlockedTotal != 2 || st.DomainCount < 2 || len(st.TopBlocked) == 0 || st.TopBlocked[0].Domain != "sub.ads.customtest.org" {
		t.Fatalf("unexpected ListStats: %+v", st)
	}
}
