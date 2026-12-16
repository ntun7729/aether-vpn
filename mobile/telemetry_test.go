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
		sel, tr   string
		nativeDG  bool
		wantMode  string
		wantReas  string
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

func TestMobileUDPSendErrorClassificationAndTUNTelemetry(t *testing.T) {
	inst := &vpnInstance{tunTelemetry: carrier.NewQueueTelemetry()}
	inst.tunTelemetry.MarkStageAvailable(carrier.StageTUNBacklog)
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
	inst.tunTelemetry.RecordTUNBacklog(gen, 2*time.Millisecond)
	inst.tunTelemetry.RecordClientAdmission(gen, 7*time.Millisecond)
	snap := inst.tunTelemetry.Snapshot()
	if !snap.TUNBacklog.Available || snap.TUNBacklog.Count != 1 {
		t.Fatalf("expected TUNBacklog available with 1 sample, got %+v", snap.TUNBacklog)
	}
	if !snap.ClientAdmission.Available || snap.ClientAdmission.Count != 1 {
		t.Fatalf("expected ClientAdmission available with 1 sample, got %+v", snap.ClientAdmission)
	}
}
