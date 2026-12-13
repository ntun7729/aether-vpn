package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/quanta"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

// Round 8 Finding 2: Invalid Quanta policy settings must NEVER masquerade as ErrUnsupportedEdge
// or silently mutate the user's configured endpoint transport to "strata".
func TestClientManagerInvalidQuantaPolicyNeverMutatesEngineToStrata(t *testing.T) {
	mgr, err := NewClientManager(ClientConfig{
		PSK:         "test-psk-quanta-policy-0123456789",
		DialTimeout: 200 * time.Millisecond,
		Endpoints: []carrier.Endpoint{
			{
				Name:        "railway-quanta",
				URL:         "https://demo.up.railway.app/ws/sync",
				Transport:   "quanta",
				OuterPolicy: transportpolicy.OuterRequireH3,
				Priority:    0,
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	startErr := mgr.Start(ctx)
	if startErr == nil {
		t.Fatal("expected Start to fail for invalid require_h3 on Railway")
	}
	if !errors.Is(startErr, quanta.ErrInvalidPolicy) {
		t.Fatalf("expected quanta.ErrInvalidPolicy, got %v", startErr)
	}

	mgr.mu.RLock()
	gotTransport := mgr.cfg.Endpoints[0].Transport
	mgr.mu.RUnlock()
	if gotTransport != "quanta" {
		t.Fatalf("invalid Quanta policy silently mutated endpoint transport to %q (want \"quanta\")", gotTransport)
	}
}
