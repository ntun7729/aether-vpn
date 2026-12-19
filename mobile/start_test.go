package aethermobile

import (
	"context"
	"errors"
	"testing"
)

func TestSessionCancellation(t *testing.T) {
	instMu.Lock()
	oldSession, oldThrough, oldGen := dialSession, canceledThrough, startGen
	oldStarting, oldCancel := starting, startCancel
	instMu.Unlock()
	t.Cleanup(func() {
		instMu.Lock()
		dialSession, canceledThrough, startGen = oldSession, oldThrough, oldGen
		starting, startCancel = oldStarting, oldCancel
		instMu.Unlock()
	})

	// A stop while Android is preparing the TUN must survive until Go registers the dial.
	CancelConnectThrough(4)
	CancelConnectThrough(2)
	if err := StartVPNForSession(1, 1360, "{}", 4); !errors.Is(err, context.Canceled) {
		t.Fatalf("late start returned %v, want cancellation", err)
	}

	// Pause the replacement dial after registration, before it publishes a tunnel.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	instMu.Lock()
	dialSession, starting, startCancel = 5, true, cancel
	gen := startGen
	instMu.Unlock()
	CancelConnectThrough(4)
	if ctx.Err() != nil || !starting || startGen != gen {
		t.Fatal("delayed stop canceled the replacement dial")
	}
	CancelConnectThrough(5)
	if ctx.Err() == nil || starting || startCancel != nil || startGen == gen {
		t.Fatal("stop did not cancel and invalidate the current dial")
	}
}
