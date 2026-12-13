package transportpolicy

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestResolveAcceptanceMatrix(t *testing.T) {
	t.Run("spectra_preset_with_node_quanta_override", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			NodeTransport:    "quanta",
			URL:              "https://edge.example.com/ws/sync",
		})
		if !p.Valid {
			t.Fatalf("expected valid plan, got err=%s (%s)", p.ErrorCode, p.ErrorMessage)
		}
		if p.Engine != "quanta" || p.EngineSource != "node" || !p.NodeOverridesProfile {
			t.Fatalf("expected node quanta override, got engine=%q source=%q override=%v", p.Engine, p.EngineSource, p.NodeOverridesProfile)
		}
		if !slices.Contains(p.Warnings, WarnNodeOverridesProfile) {
			t.Fatalf("expected warning %q, got %v", WarnNodeOverridesProfile, p.Warnings)
		}
	})

	t.Run("edge_require_h3_forbids_h2", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			OuterPolicy:      OuterRequireH3,
			URL:              "https://edge.example.com/ws/sync",
		})
		if !p.Valid {
			t.Fatalf("expected valid plan, got %s", p.ErrorCode)
		}
		if p.Mode != SpectraEdge || !p.RequireH3 || !p.AllowH3 || p.AllowH2 {
			t.Fatalf("unexpected require_h3 plan: %+v", p)
		}
		if !slices.Equal(p.AllowedOuter, []string{"h3"}) {
			t.Fatalf("expected AllowedOuter=[h3], got %v", p.AllowedOuter)
		}
		if !slices.Equal(p.CandidateTryH3(), []bool{true}) {
			t.Fatalf("expected CandidateTryH3=[true], got %v", p.CandidateTryH3())
		}
		if p.AllowsH2Fallback() {
			t.Fatal("require_h3 must never allow H2 fallback")
		}
	})

	t.Run("edge_require_h3_rejected_on_tcp_only_paas_or_cleartext", func(t *testing.T) {
		p1 := Resolve(Input{
			ProfileTransport:  "spectra",
			SpectraMode:       "edge",
			OuterPolicy:       OuterRequireH3,
			URL:               "https://my-app.up.railway.app/ws/sync",
			DirectTCPOnlyPaaS: true,
		})
		if p1.Valid || p1.ErrorCode != ErrCodeH3Unavailable {
			t.Fatalf("expected invalid %s on TCP-only PaaS, got valid=%v code=%q", ErrCodeH3Unavailable, p1.Valid, p1.ErrorCode)
		}

		p2 := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			OuterPolicy:      OuterRequireH3,
			URL:              "http://127.0.0.1:8080/ws/sync",
			IsCleartext:      true,
		})
		if p2.Valid || p2.ErrorCode != ErrCodeH3Unavailable {
			t.Fatalf("expected invalid %s on cleartext, got valid=%v code=%q", ErrCodeH3Unavailable, p2.Valid, p2.ErrorCode)
		}
	})

	t.Run("edge_prefer_h3_allows_h2_fallback", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			OuterPolicy:      OuterPreferH3,
			URL:              "https://edge.example.com/ws/sync",
		})
		if !p.Valid {
			t.Fatalf("expected valid plan, got %s", p.ErrorCode)
		}
		if !slices.Equal(p.AllowedOuter, []string{"h3", "h2"}) {
			t.Fatalf("expected [h3 h2], got %v", p.AllowedOuter)
		}
		if !slices.Equal(p.CandidateTryH3(), []bool{true, false}) {
			t.Fatalf("expected [true false], got %v", p.CandidateTryH3())
		}
		if !p.AllowsH2Fallback() || !p.AllowsH3Probe() {
			t.Fatalf("prefer_h3 must allow both H3 probe and H2 fallback: %+v", p)
		}
	})

	t.Run("edge_require_h2_forbids_h3_probes", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			OuterPolicy:      OuterRequireH2,
			URL:              "https://edge.example.com/ws/sync",
		})
		if !p.Valid {
			t.Fatalf("expected valid plan, got %s", p.ErrorCode)
		}
		if !p.RequireH2 || p.AllowH3 || !p.AllowH2 || p.AllowsH3Probe() {
			t.Fatalf("require_h2 must forbid H3 probes: %+v", p)
		}
		if !slices.Equal(p.CandidateTryH3(), []bool{false}) {
			t.Fatalf("expected [false], got %v", p.CandidateTryH3())
		}
	})

	t.Run("legacy_alpn_h3_warns_and_prefers_h3_consistently", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			LegacyALPNMode:   "h3",
			URL:              "https://edge.example.com/ws/sync",
		})
		if !p.Valid {
			t.Fatalf("expected valid legacy h3 plan, got %s", p.ErrorCode)
		}
		if p.OuterPolicy != OuterPreferH3 {
			t.Fatalf("expected legacy h3 -> prefer_h3, got %q", p.OuterPolicy)
		}
		if !slices.Contains(p.Warnings, WarnLegacyH3Ambiguous) {
			t.Fatalf("expected warning %q, got %v", WarnLegacyH3Ambiguous, p.Warnings)
		}
		if !slices.Equal(p.CandidateTryH3(), []bool{true, false}) {
			t.Fatalf("expected [true false], got %v", p.CandidateTryH3())
		}
	})

	t.Run("spectra_and_quanta_reject_http1_only", func(t *testing.T) {
		for _, eng := range []string{"spectra", "quanta"} {
			p := Resolve(Input{
				ProfileTransport: eng,
				LegacyALPNMode:   "http/1.1",
				URL:              "https://edge.example.com/ws/sync",
			})
			if p.Valid || p.ErrorCode != ErrCodeIncompatibleHTTP1 {
				t.Fatalf("%s + http/1.1: expected invalid %s, got valid=%v code=%q", eng, ErrCodeIncompatibleHTTP1, p.Valid, p.ErrorCode)
			}
		}
	})

	t.Run("direct_plus_split_and_equal_split_hosts_rejected", func(t *testing.T) {
		pDirect := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "direct",
			DomainMode:       "split",
			URL:              "https://main.example.com/ws/sync",
			UploadURL:        "https://up.example.com/ws/sync",
			DownloadURL:      "https://dl.example.com/ws/sync",
		})
		if pDirect.Valid || pDirect.ErrorCode != ErrCodeInvalidDirectSplit {
			t.Fatalf("direct+split: expected %s, got valid=%v code=%q", ErrCodeInvalidDirectSplit, pDirect.Valid, pDirect.ErrorCode)
		}

		pEqual := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			DomainMode:       "split",
			URL:              "https://same.example.com/ws/sync",
			UploadURL:        "https://same.example.com/ul",
			DownloadURL:      "https://same.example.com/dl",
		})
		if pEqual.Valid || pEqual.ErrorCode != ErrCodeInvalidSplitHosts {
			t.Fatalf("equal split hosts: expected %s, got valid=%v code=%q", ErrCodeInvalidSplitHosts, pEqual.Valid, pEqual.ErrorCode)
		}
	})

	t.Run("split_with_one_omitted_leg_inherits_main_and_marks_unverified", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "auto",
			DomainMode:       "split",
			URL:              "https://main.example.com/ws/sync",
			DownloadURL:      "https://dl.example.com/ws/sync",
		})
		if !p.Valid {
			t.Fatalf("expected valid split with inherited main, got %s (%s)", p.ErrorCode, p.ErrorMessage)
		}
		if !p.SplitActive || p.Mode != SpectraEdge {
			t.Fatalf("expected active split forcing auto->edge, got split=%v mode=%q", p.SplitActive, p.Mode)
		}
		if p.SplitUploadHost != "main.example.com" || p.SplitDownloadHost != "dl.example.com" {
			t.Fatalf("unexpected resolved split hosts: ul=%q dl=%q", p.SplitUploadHost, p.SplitDownloadHost)
		}
		if p.SplitPairStatus != SplitPairUnverified {
			t.Fatalf("expected pair status %q, got %q", SplitPairUnverified, p.SplitPairStatus)
		}
		if !slices.Contains(p.Warnings, WarnSplitInheritedMain) || !slices.Contains(p.Warnings, WarnSplitPairUnverified) {
			t.Fatalf("expected split warnings, got %v", p.Warnings)
		}
	})

	t.Run("app_udp443_decoupled_from_outer_h3", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			OuterPolicy:      OuterRequireH3,
			URL:              "https://edge.example.com/ws/sync",
			AppUDP443Mode:    "auto",
			NativeDatagrams:  false,
		})
		if !p.Valid || !p.AllowH3 {
			t.Fatalf("expected valid outer H3 plan: %+v", p)
		}
		if p.AppUDP443Effective != "filter_tcp" {
			t.Fatalf("expected app UDP/443 filtered to TCP without native datagrams, got %q", p.AppUDP443Effective)
		}

		pNative := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "direct",
			URL:              "https://vps.example.com/ws/sync",
			AppUDP443Mode:    "auto",
			NativeDatagrams:  true,
		})
		if pNative.AppUDP443Effective != "pass" {
			t.Fatalf("expected app UDP/443 pass with native datagrams, got %q", pNative.AppUDP443Effective)
		}

		// Android "full" quic_mode must resolve to "pass" even without native datagrams.
		pFull := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			URL:              "https://edge.example.com/ws/sync",
			AppUDP443Mode:    "full",
			NativeDatagrams:  false,
		})
		if pFull.AppUDP443Effective != "pass" {
			t.Fatalf("expected Android app UDP/443 mode 'full' to resolve to 'pass', got %q", pFull.AppUDP443Effective)
		}
	})

	t.Run("unknown_nonempty_outer_policy_emits_warning", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			OuterPolicy:      "bogus_policy",
			URL:              "https://edge.example.com/ws/sync",
		})
		if !p.Valid {
			t.Fatalf("expected fallback valid plan for unknown outer_policy, got %s", p.ErrorCode)
		}
		if !slices.Contains(p.Warnings, WarnUnknownOuterPolicy) {
			t.Fatalf("expected warning %q for unknown outer_policy, got %v", WarnUnknownOuterPolicy, p.Warnings)
		}
	})

	t.Run("spectra_marks_fec_and_redundant_ctrl_inactive", func(t *testing.T) {
		p := Resolve(Input{
			ProfileTransport: "spectra",
			SpectraMode:      "edge",
			URL:              "https://edge.example.com/ws/sync",
			FECMode:          "always",
			RedundantCtrl:    true,
		})
		if !p.Valid {
			t.Fatalf("expected valid plan, got %s", p.ErrorCode)
		}
		if !slices.Contains(p.InactiveSettings, "fec_mode") || !slices.Contains(p.InactiveSettings, "redundant_ctrl") {
			t.Fatalf("expected fec_mode and redundant_ctrl inactive on spectra, got %v", p.InactiveSettings)
		}
	})

	t.Run("monotonic_revision_guard", func(t *testing.T) {
		if AcceptRevision(20, 19) {
			t.Fatal("late revision 19 must not roll back active revision 20")
		}
		if AcceptRevision(20, 20) {
			t.Fatal("duplicate revision 20 must not republish")
		}
		if !AcceptRevision(20, 21) {
			t.Fatal("newer revision 21 must be accepted")
		}
	})

	t.Run("json_resolve_roundtrip", func(t *testing.T) {
		rawIn, err := json.Marshal(Input{
			ProfileTransport:  "spectra",
			SpectraMode:       "edge",
			OuterPolicy:       OuterPreferH3,
			URL:               "https://edge.example.com/ws/sync",
			Revision:          20,
			NetworkGeneration: 8,
		})
		if err != nil {
			t.Fatal(err)
		}
		rawOut, err := ResolveJSON(rawIn)
		if err != nil {
			t.Fatalf("ResolveJSON failed: %v", err)
		}
		var out Plan
		if err := json.Unmarshal(rawOut, &out); err != nil {
			t.Fatalf("unmarshal plan failed: %v", err)
		}
		if !out.Valid || out.Revision != 20 || out.NetworkGeneration != 8 || out.OuterPolicy != OuterPreferH3 {
			t.Fatalf("unexpected JSON plan: %+v", out)
		}
	})
}
