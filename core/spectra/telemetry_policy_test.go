package spectra

import (
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

func TestResolveSpectraLegPlanEnforcement(t *testing.T) {
	ep := carrier.Endpoint{
		URL:         "https://edge.example.com/ws/sync",
		OuterPolicy: "require_h3",
	}
	mainPlan := transportpolicy.Resolve(transportpolicy.Input{
		ProfileTransport: "spectra",
		OuterPolicy:      "require_h3",
		URL:              ep.URL,
	})
	plan := resolveSpectraLegPlan(mainPlan, ep, "edge.example.com", false)
	if !plan.Valid || !plan.RequireH3 || plan.AllowsH2Fallback() {
		t.Fatalf("expected https non-PaaS leg to allow strict require_h3 without H2 fallback, got %+v", plan)
	}

	// TCP-only PaaS split leg must reject require_h3 cleanly instead of silently downgrading.
	paasEp := carrier.Endpoint{URL: "https://edge.up.railway.app/ws/sync", OuterPolicy: "require_h3"}
	paasPlan := resolveSpectraLegPlan(mainPlan, paasEp, "edge.up.railway.app", false)
	if paasPlan.Valid {
		t.Fatalf("expected railway.app leg to reject require_h3, got %+v", paasPlan)
	}

	// Cleartext split leg must reject require_h3 cleanly.
	clearEp := carrier.Endpoint{URL: "http://127.0.0.1:8080/ws/sync", OuterPolicy: "require_h3"}
	clearPlan := resolveSpectraLegPlan(mainPlan, clearEp, "127.0.0.1", true)
	if clearPlan.Valid {
		t.Fatalf("expected cleartext leg to reject require_h3, got %+v", clearPlan)
	}

	// require_h2 must disallow H3 probes.
	epH2 := carrier.Endpoint{URL: "https://edge.example.com/ws/sync", OuterPolicy: "require_h2"}
	mainH2 := transportpolicy.Resolve(transportpolicy.Input{ProfileTransport: "spectra", OuterPolicy: "require_h2", URL: epH2.URL})
	planH2 := resolveSpectraLegPlan(mainH2, epH2, "edge.example.com", false)
	if !planH2.Valid || !planH2.RequireH2 || planH2.AllowsH3Probe() {
		t.Fatalf("expected strict RequireH2 with no H3 probes, got %+v", planH2)
	}
}

func TestClientSessionStatsTruthfulLiveTransport(t *testing.T) {
	s := &ClientSession{
		ep:          carrier.Endpoint{Name: "cf-edge", URL: "https://edge.example.com/ws/sync", OuterPolicy: "adaptive"},
		host:        "edge.example.com",
		hybridBrain: carrier.NewHybridTransportBrain(),
	}
	s.activeTransport.Store("spectra-h3")
	s.udpMode.Store("priority-lane")
	s.useH3.Store(true)

	// Idle with zero active streams: must report "idle", never stale active transport.
	st := s.Stats(0)
	if st.DataTransport != "idle" {
		t.Fatalf("idle DataTransport = %q, want idle", st.DataTransport)
	}
	if st.Transport != "spectra-h3" {
		t.Fatalf("Transport = %q, want spectra-h3", st.Transport)
	}

	// Active H3 + H2 simultaneously -> "h3+h2"
	s.laneStreams[0].Store(2)
	s.h2LaneStreams[0].Store(1)
	s.lastDataTransport.Store("h3")
	s.lastDataAtUnixMs.Store(time.Now().UnixMilli())
	s.h3FallbackReason.Store("h3_dial_failed")
	st = s.Stats(0)
	if st.DataTransport != "h3+h2" || st.ActiveH3Streams != 2 || st.ActiveH2Streams != 1 {
		t.Fatalf("mixed active stats mismatch: %+v", st)
	}
	if st.H3FallbackReason != "h3_dial_failed" {
		t.Fatalf("H3FallbackReason = %q, want h3_dial_failed", st.H3FallbackReason)
	}

	// Roam generation reset must clear stale transport/fallback evidence.
	s.laneStreams[0].Store(0)
	s.h2LaneStreams[0].Store(0)
	s.resetRoamGeneration()
	st = s.Stats(0)
	if st.NetworkGeneration != 1 {
		t.Fatalf("NetworkGeneration = %d, want 1", st.NetworkGeneration)
	}
	if st.LastDataTransport != "" || st.H3FallbackReason != "" || st.DataTransport != "idle" {
		t.Fatalf("roam reset left stale telemetry: last=%q fallback=%q data=%q", st.LastDataTransport, st.H3FallbackReason, st.DataTransport)
	}
}
