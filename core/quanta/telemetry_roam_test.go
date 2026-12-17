package quanta

import (
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
)

func TestQuantaStatsLiveTransportAndRoamClear(t *testing.T) {
	s := &ClientSession{
		ep:          carrier.Endpoint{Name: "edge-q", URL: "https://edge.example.com/ws/sync", OuterPolicy: "prefer_h3"},
		host:        "edge.example.com",
		hybridBrain: carrier.NewHybridTransportBrain(),
	}
	s.activeTransport.Store("quanta-h2")
	s.useH3.Store(false)
	s.h2LaneStreams[0].Store(3)
	s.lastDataTransport.Store("h2")
	s.lastDataAtUnixMs.Store(time.Now().UnixMilli())
	s.h3FallbackReason.Store("h3_dial_failed")
	s.dataOpensH2.Add(4)
	s.dataFallbacksToH2.Add(1)

	st := s.Stats(0)
	if st.DataTransport != "h2" || st.ActiveH2Streams != 3 || st.DataOpensH2 != 4 || st.DataFallbacksToH2 != 1 {
		t.Fatalf("unexpected active Quanta stats: %+v", st)
	}
	if st.Transport != "quanta-h2" || st.H3FallbackReason != "h3_dial_failed" || st.ResolvedOuterPolicy != "prefer_h3" {
		t.Fatalf("unexpected control/policy Quanta stats: %+v", st)
	}

	// Simulate idle session
	s.h2LaneStreams[0].Store(0)
	st = s.Stats(0)
	if st.DataTransport != "idle" || st.LastDataTransport != "h2" {
		t.Fatalf("unexpected idle Quanta stats: data=%q last=%q", st.DataTransport, st.LastDataTransport)
	}
}
