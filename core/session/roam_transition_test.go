package session

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
)

func newTestRoamManager(t *testing.T, debounce time.Duration, fn func(ctx context.Context, gen uint64) error) *ClientManager {
	t.Helper()
	mgr, err := NewClientManager(ClientConfig{
		PSK: "test-psk-roaming-unit",
		Endpoints: []carrier.Endpoint{
			{URL: "https://edge-a.example.com/ws/sync", Priority: 0},
		},
		Carriers: 2,
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	mgr.roamDebounceWindow = debounce
	mgr.roamRecoverFn = fn
	return mgr
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestRoamBlockedReplacementDebouncedFailureStopAndSupersededSuccess(t *testing.T) {
	// 1. Blocked replacement keeps PathReady=false and state="reconnecting";
	//    duplicate callback within 500ms is debounced without advancing generation.
	gate1 := make(chan struct{})
	var mu sync.Mutex
	var calls []uint64
	mgr := newTestRoamManager(t, 500*time.Millisecond, func(ctx context.Context, gen uint64) error {
		mu.Lock()
		calls = append(calls, gen)
		mu.Unlock()
		<-gate1
		return nil
	})
	defer mgr.Close()

	res1 := mgr.TriggerRoamingWithResult(101)
	if !res1.Accepted || res1.Debounced || res1.State != "reconnecting" || res1.PathReady || res1.Generation != 1 {
		t.Fatalf("unexpected accepted roam result: %+v", res1)
	}
	stMid := mgr.RoamingStatus()
	if stMid.PathReady || stMid.State != "reconnecting" || stMid.ConfirmedGeneration != 0 {
		t.Fatalf("blocked replacement must remain reconnecting/unready, got %+v", stMid)
	}

	// Duplicate callback within 500ms must be debounced and NOT advance generation
	dup := mgr.TriggerRoamingWithResult(102)
	if dup.Accepted || !dup.Debounced || dup.Generation != 1 || dup.PathReady {
		t.Fatalf("expected debounced duplicate within 500ms, got %+v", dup)
	}

	// Unblock replacement -> matching generation confirms PathReady=true
	close(gate1)
	waitUntil(t, time.Second, func() bool { return mgr.RoamingStatus().PathReady }, "gen 1 confirmation")
	stDone := mgr.RoamingStatus()
	if stDone.State != "connected" || stDone.ConfirmedGeneration != 1 || stDone.CommandID != 101 {
		t.Fatalf("unexpected confirmed status: %+v", stDone)
	}

	// 2. Failure transitions to state="failed" and PathReady=false
	mgrFail := newTestRoamManager(t, 5*time.Millisecond, func(ctx context.Context, gen uint64) error {
		return errors.New("handshake failed")
	})
	defer mgrFail.Close()
	rFail := mgrFail.TriggerRoamingWithResult(201)
	if !rFail.Accepted {
		t.Fatalf("expected accepted roam, got %+v", rFail)
	}
	waitUntil(t, time.Second, func() bool { return mgrFail.RoamingStatus().State == "failed" }, "failed state")
	if mgrFail.RoamingStatus().PathReady {
		t.Fatalf("failed roam must not report PathReady=true")
	}

	// 3. Stop (Close) during blocked replacement rejects delayed late completion
	gateStop := make(chan struct{})
	doneStop := make(chan struct{})
	mgrStop := newTestRoamManager(t, 5*time.Millisecond, func(ctx context.Context, gen uint64) error {
		<-gateStop
		defer close(doneStop)
		return nil
	})
	rStop := mgrStop.TriggerRoamingWithResult(301)
	if !rStop.Accepted || rStop.PathReady {
		t.Fatalf("expected accepted reconnecting roam, got %+v", rStop)
	}
	_ = mgrStop.Close()
	close(gateStop)
	<-doneStop
	time.Sleep(15 * time.Millisecond)
	stStopped := mgrStop.RoamingStatus()
	if stStopped.State != "stopped" || stStopped.PathReady {
		t.Fatalf("late success after Close() must be rejected, got %+v", stStopped)
	}

	// 4. Newer roam supersedes older delayed roam: older late success cannot confirm newer generation
	gateOld := make(chan struct{})
	gateNew := make(chan struct{})
	oldDone := make(chan struct{})
	mgrSuper := newTestRoamManager(t, 10*time.Millisecond, func(ctx context.Context, gen uint64) error {
		if gen == 1 {
			<-gateOld
			defer close(oldDone)
			return nil
		}
		<-gateNew
		return nil
	})
	defer mgrSuper.Close()

	rOld := mgrSuper.TriggerRoamingWithResult(401)
	if !rOld.Accepted || rOld.Generation != 1 {
		t.Fatalf("expected gen 1, got %+v", rOld)
	}
	time.Sleep(25 * time.Millisecond) // past 10ms test debounce window
	rNew := mgrSuper.TriggerRoamingWithResult(402)
	if !rNew.Accepted || rNew.Generation != 2 || rNew.PathReady {
		t.Fatalf("expected gen 2 accepted, got %+v", rNew)
	}
	// Let older gen 1 finish first — must NOT mark gen 2 ready!
	close(gateOld)
	<-oldDone
	time.Sleep(15 * time.Millisecond)
	stStillPending := mgrSuper.RoamingStatus()
	if stStillPending.PathReady || stStillPending.State != "reconnecting" || stStillPending.ConfirmedGeneration != 0 {
		t.Fatalf("superseded gen 1 late success must not confirm gen 2, got %+v", stStillPending)
	}
	// Now let gen 2 finish — confirms cleanly!
	close(gateNew)
	waitUntil(t, time.Second, func() bool { return mgrSuper.RoamingStatus().PathReady }, "gen 2 confirmation")
	stFinal := mgrSuper.RoamingStatus()
	if stFinal.ConfirmedGeneration != 2 || stFinal.CommandID != 402 || stFinal.State != "connected" {
		t.Fatalf("expected gen 2 confirmed, got %+v", stFinal)
	}
}
