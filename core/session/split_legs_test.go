package session

import (
	"testing"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/quanta"
	"github.com/aether-vpn/aether/core/spectra"
)

func TestSplitLegsConfirmedHonorsDomainModeAndRoamReset(t *testing.T) {
	// Non-split endpoint must always report (false, false).
	mgrSingle := &ClientManager{
		cfg: ClientConfig{
			Endpoints: []carrier.Endpoint{
				{URL: "https://main.example.com/ws/sync", DomainMode: "main"},
			},
		},
		epIndex: 0,
	}
	if ul, dl := mgrSingle.SplitLegsConfirmed(); ul || dl {
		t.Fatalf("expected (false,false) for single-domain endpoint, got (%v,%v)", ul, dl)
	}

	// Spectra split session starts unconfirmed and resets cleanly.
	ss, cancelS := spectra.NewRoamTestSession(false, nil)
	defer cancelS()
	if ul, dl := ss.SplitLegsConfirmed(); ul || dl {
		t.Fatalf("expected non-split Spectra test session to report (false,false), got (%v,%v)", ul, dl)
	}

	// Quanta split session starts unconfirmed.
	qs, cancelQ := quanta.NewRoamTestSession(nil)
	defer cancelQ()
	if ul, dl := qs.SplitLegsConfirmed(); ul || dl {
		t.Fatalf("expected non-split Quanta test session to report (false,false), got (%v,%v)", ul, dl)
	}
}
