package aethermobile

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/session"
)

func TestEffectiveAppQUICPolicy(t *testing.T) {
	cases := []struct {
		sel, tr  string
		nativeDG bool
		wantMode string
		wantReas string
	}{
		{"auto", "spectra-h2", false, "tcp_fallback", "h2_or_tcp_tunnel_no_datagrams"},
		{"auto", "spectra-h3", false, "tcp_fallback", "h3_tunnel_without_app_datagrams"},
		{"auto", "spectra-quic", true, "native_datagrams", "native_quic_datagrams_active"},
		{"force_tcp", "spectra-quic", true, "force_tcp", "udp_443_blocked_by_user"},
		{"dns_only", "spectra-h2", false, "dns_only", "udp_non_dns_disabled"},
		{"full", "spectra-h2", false, "full", "udp_443_tunneled_explicit"},
	}
	for _, tc := range cases {
		m, r := effectiveAppQUICPolicy(tc.sel, tc.tr, tc.nativeDG)
		if m != tc.wantMode || r != tc.wantReas {
			t.Fatalf("effectiveAppQUICPolicy(%q,%q,%v) = (%q,%q) want (%q,%q)",
				tc.sel, tc.tr, tc.nativeDG, m, r, tc.wantMode, tc.wantReas)
		}
	}
}

func TestMobileUDPSendErrorClassificationAndSplitTUNTelemetry(t *testing.T) {
	inst := &vpnInstance{tunTelemetry: carrier.NewQueueTelemetry()}
	inst.tunTelemetry.MarkStageAvailable(carrier.StageTUNInboundInject)
	inst.tunTelemetry.MarkStageAvailable(carrier.StageTUNOutboundWrite)
	inst.tunTelemetry.MarkStageAvailable(carrier.StageClientAdmission)

	inst.recordUDPSendError(net.ErrClosed)
	inst.recordUDPSendError(session.ErrSessionClosed)
	inst.recordUDPSendError(session.ErrNoCarriers)
	inst.recordUDPSendError(context.DeadlineExceeded)
	inst.recordUDPSendError(errors.New("misc write failure"))
	inst.udpSendErrSuppressed.Add(3)

	if inst.udpSendErrClosed.Load() != 2 || inst.udpSendErrNoCarrier.Load() != 1 ||
		inst.udpSendErrTimeout.Load() != 1 || inst.udpSendErrOther.Load() != 1 ||
		inst.udpSendErrSuppressed.Load() != 3 {
		t.Fatalf("unexpected UDP error counts: closed=%d noCarrier=%d timeout=%d other=%d suppressed=%d",
			inst.udpSendErrClosed.Load(), inst.udpSendErrNoCarrier.Load(),
			inst.udpSendErrTimeout.Load(), inst.udpSendErrOther.Load(), inst.udpSendErrSuppressed.Load())
	}

	gen := inst.tunTelemetry.Generation()
	inst.tunTelemetry.RecordTUNInboundInject(gen, 2*time.Millisecond)
	inst.tunTelemetry.RecordTUNOutboundWrite(gen, 4*time.Millisecond)
	inst.tunTelemetry.RecordClientAdmission(gen, 7*time.Millisecond)
	snap := inst.tunTelemetry.Snapshot()
	if snap.TUNBacklog.Available || snap.TUNBacklog.Count != 0 {
		t.Fatalf("TUNBacklog must remain unavailable without real queue-residence timestamps, got %+v", snap.TUNBacklog)
	}
	if !snap.TUNInboundInject.Available || snap.TUNInboundInject.Count != 1 {
		t.Fatalf("expected TUNInboundInject available with 1 sample, got %+v", snap.TUNInboundInject)
	}
	if !snap.TUNOutboundWrite.Available || snap.TUNOutboundWrite.Count != 1 {
		t.Fatalf("expected TUNOutboundWrite available with 1 sample, got %+v", snap.TUNOutboundWrite)
	}
	if !snap.ClientAdmission.Available || snap.ClientAdmission.Count != 1 {
		t.Fatalf("expected ClientAdmission available with 1 sample, got %+v", snap.ClientAdmission)
	}
}

func TestMobileGenerationCapturedAtStartRejectsCrossGenerationWrite(t *testing.T) {
	inst := &vpnInstance{tunTelemetry: carrier.NewQueueTelemetry()}
	inst.tunTelemetry.MarkStageAvailable(carrier.StageTUNOutboundWrite)

	// Capture generation at operation start BEFORE a network transition advances generation.
	startGen := inst.tunTelemetry.Generation()
	newGen := inst.tunTelemetry.AdvanceGeneration()
	if newGen <= startGen {
		t.Fatalf("expected newGen > startGen, got %d <= %d", newGen, startGen)
	}

	// Complete the old write after generation changed -> must NOT enter new generation histogram!
	inst.tunTelemetry.RecordTUNOutboundWrite(startGen, 15*time.Millisecond)
	snap := inst.tunTelemetry.Snapshot()
	if snap.WindowGeneration != newGen {
		t.Fatalf("expected WindowGeneration=%d, got %d", newGen, snap.WindowGeneration)
	}
	if snap.TUNOutboundWrite.Count != 0 {
		t.Fatalf("stale write from gen %d leaked into gen %d histogram: %+v", startGen, newGen, snap.TUNOutboundWrite)
	}
	if snap.StaleGenDrops != 1 {
		t.Fatalf("expected StaleGenDrops=1, got %d", snap.StaleGenDrops)
	}
}

func TestMobileDebouncedRoamDoesNotResetSamplesOrAdvanceGeneration(t *testing.T) {
	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK: "test-psk-mobile-debounce",
		Endpoints: []carrier.Endpoint{
			{URL: "https://edge-a.example.com/ws/sync", Priority: 0},
		},
		Carriers: 1,
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()
	gate := make(chan struct{})
	defer close(gate)
	mgr.SetRoamRecoverHookForTesting(func(ctx context.Context, gen uint64) error {
		<-gate
		return nil
	})

	inst := &vpnInstance{
		mgr:          mgr,
		tunTelemetry: carrier.NewQueueTelemetry(),
	}
	inst.tunTelemetry.MarkStageAvailable(carrier.StageTUNOutboundWrite)

	// First roam is accepted -> advances telemetry generation from 0 to 1 and clears rates.
	res1 := inst.triggerNetworkTransition(10)
	if !res1.Accepted || res1.Debounced {
		t.Fatalf("expected first roam accepted, got %+v", res1)
	}
	gen1 := inst.tunTelemetry.Generation()
	if gen1 != 1 {
		t.Fatalf("expected telemetry gen 1 after accepted roam, got %d", gen1)
	}

	// Record fresh sample and non-zero rate in generation 1.
	inst.tunTelemetry.RecordTUNOutboundWrite(gen1, 3*time.Millisecond)
	inst.rateMu.Lock()
	inst.liveRxBps = 12_500_000
	inst.histSamples = 1
	inst.rateMu.Unlock()

	// Immediate duplicate roam within 500ms must be debounced and MUST NOT advance generation or reset samples!
	res2 := inst.triggerNetworkTransition(11)
	if res2.Accepted || !res2.Debounced {
		t.Fatalf("expected duplicate roam within 500ms to be debounced, got %+v", res2)
	}
	if gotGen := inst.tunTelemetry.Generation(); gotGen != gen1 {
		t.Fatalf("debounced duplicate advanced generation from %d to %d", gen1, gotGen)
	}
	snap := inst.tunTelemetry.Snapshot()
	if snap.TUNOutboundWrite.Count != 1 {
		t.Fatalf("debounced duplicate wiped current generation histogram samples: %+v", snap.TUNOutboundWrite)
	}
	inst.rateMu.RLock()
	rx := inst.liveRxBps
	hs := inst.histSamples
	inst.rateMu.RUnlock()
	if rx != 12_500_000 || hs != 1 {
		t.Fatalf("debounced duplicate reset live rates: rx=%v histSamples=%d", rx, hs)
	}
}
