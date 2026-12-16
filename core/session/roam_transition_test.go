package session

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/quanta"
	"github.com/aether-vpn/aether/core/spectra"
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

// TestQuantaRealDispatchBlockedFailedSupersededAndSuccess exercises the real ClientManager.quantaSess
// dispatch (with no manager-level roamRecoverFn override) so premature confirmation can never recur.
func TestQuantaRealDispatchBlockedFailedSupersededAndSuccess(t *testing.T) {
	// 1. Blocked dial stays unready across bounded wait, then confirms ONLY after dial succeeds.
	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	var startOnce sync.Once
	qs, qCancel := quanta.NewRoamTestSession(func(ctx context.Context) error {
		startOnce.Do(func() { close(dialStarted) })
		select {
		case <-releaseDial:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer qCancel()

	mgr := newTestRoamManager(t, time.Millisecond, nil)
	defer mgr.Close()
	mgr.quantaSess = qs

	res := mgr.TriggerRoamingWithResult(71)
	if !res.Accepted || res.Generation != 1 || res.ConfirmedGeneration != 0 || res.PathReady {
		t.Fatalf("unexpected accepted result: %+v", res)
	}
	select {
	case <-dialStarted:
	case <-time.After(time.Second):
		t.Fatal("quanta dial did not start")
	}
	// Bounded wait while dial is blocked: PathReady MUST stay false and ConfirmedGeneration < Generation!
	for i := 0; i < 6; i++ {
		time.Sleep(15 * time.Millisecond)
		st := mgr.RoamingStatus()
		if st.PathReady || st.ConfirmedGeneration >= st.Generation || st.State != "reconnecting" {
			t.Fatalf("premature Quanta confirmation while dial blocked (iter %d): %+v", i, st)
		}
	}
	// Release dial -> confirms matching gen 1 and command 71!
	close(releaseDial)
	waitUntil(t, time.Second, func() bool { return mgr.RoamingStatus().PathReady }, "quanta gen 1 confirmation")
	st := mgr.RoamingStatus()
	if st.Generation != 1 || st.ConfirmedGeneration != 1 || st.CommandID != 71 || st.State != "connected" {
		t.Fatalf("unexpected confirmed Quanta status: %+v", st)
	}

	// 2. Failed Quanta dial + failed replacement stays unconfirmed (State="failed", PathReady=false).
	qsFail, qFailCancel := quanta.NewRoamTestSession(func(ctx context.Context) error {
		return errors.New("resume rejected")
	})
	defer qFailCancel()
	mgrFail := newTestRoamManager(t, time.Millisecond, nil)
	defer mgrFail.Close()
	mgrFail.quantaSess = qsFail
	mgrFail.roamFailoverFn = func(ctx context.Context, gen uint64) error {
		return errors.New("replacement dial failed")
	}
	_ = mgrFail.TriggerRoamingWithResult(72)
	waitUntil(t, time.Second, func() bool { return mgrFail.RoamingStatus().State == "failed" }, "quanta failed state")
	if mgrFail.RoamingStatus().PathReady || mgrFail.RoamingStatus().ConfirmedGeneration != 0 {
		t.Fatalf("failed Quanta roam must remain unconfirmed: %+v", mgrFail.RoamingStatus())
	}

	// 3. Superseded Quanta dial cancels attempt 1 and confirms only when attempt 2 completes.
	var callNum atomic.Int32
	attempt1Started := make(chan struct{})
	attempt1Canceled := make(chan struct{})
	attempt2Gate := make(chan struct{})
	qsSup, qSupCancel := quanta.NewRoamTestSession(func(ctx context.Context) error {
		n := callNum.Add(1)
		if n == 1 {
			close(attempt1Started)
			<-ctx.Done()
			close(attempt1Canceled)
			return ctx.Err()
		}
		select {
		case <-attempt2Gate:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer qSupCancel()
	mgrSup := newTestRoamManager(t, 5*time.Millisecond, nil)
	defer mgrSup.Close()
	mgrSup.quantaSess = qsSup

	r1 := mgrSup.TriggerRoamingWithResult(73)
	if !r1.Accepted || r1.Generation != 1 {
		t.Fatalf("expected gen 1, got %+v", r1)
	}
	<-attempt1Started
	time.Sleep(15 * time.Millisecond)
	r2 := mgrSup.TriggerRoamingWithResult(74)
	if !r2.Accepted || r2.Generation != 2 || r2.PathReady {
		t.Fatalf("expected gen 2 accepted, got %+v", r2)
	}
	select {
	case <-attempt1Canceled:
	case <-time.After(time.Second):
		t.Fatal("superseded Quanta attempt 1 was not canceled")
	}
	if stMid := mgrSup.RoamingStatus(); stMid.PathReady || stMid.ConfirmedGeneration != 0 {
		t.Fatalf("gen 2 must remain unready while attempt 2 blocked: %+v", stMid)
	}
	close(attempt2Gate)
	waitUntil(t, time.Second, func() bool { return mgrSup.RoamingStatus().PathReady }, "quanta gen 2 confirmation")
	if stEnd := mgrSup.RoamingStatus(); stEnd.ConfirmedGeneration != 2 || stEnd.CommandID != 74 {
		t.Fatalf("expected gen 2 / cmd 74 confirmed, got %+v", stEnd)
	}
}

// TestSpectraEdgeAndDirectRealDispatchBlockedFailedAndSuccess exercises the real ClientManager.spectraSess
// Edge AND Direct branches so neither confirms before authenticated resume / replacement succeeds.
func TestSpectraEdgeAndDirectRealDispatchBlockedFailedAndSuccess(t *testing.T) {
	// 1. Edge Spectra: blocked resume keeps PathReady=false, release confirms gen 1.
	edgeStarted := make(chan struct{})
	edgeRelease := make(chan struct{})
	ssEdge, sEdgeCancel := spectra.NewRoamTestSession(false, func(ctx context.Context, _ bool) error {
		close(edgeStarted)
		select {
		case <-edgeRelease:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer sEdgeCancel()

	mgrEdge := newTestRoamManager(t, time.Millisecond, nil)
	defer mgrEdge.Close()
	mgrEdge.spectraSess = ssEdge

	rEdge := mgrEdge.TriggerRoamingWithResult(81)
	if !rEdge.Accepted || rEdge.PathReady || rEdge.Generation != 1 {
		t.Fatalf("unexpected Edge Spectra accepted result: %+v", rEdge)
	}
	select {
	case <-edgeStarted:
	case <-time.After(time.Second):
		t.Fatal("spectra edge resume did not start")
	}
	for i := 0; i < 6; i++ {
		time.Sleep(15 * time.Millisecond)
		st := mgrEdge.RoamingStatus()
		if st.PathReady || st.ConfirmedGeneration >= st.Generation || st.State != "reconnecting" {
			t.Fatalf("premature Spectra Edge confirmation while blocked: %+v", st)
		}
	}
	close(edgeRelease)
	waitUntil(t, time.Second, func() bool { return mgrEdge.RoamingStatus().PathReady }, "spectra edge gen 1 confirmation")
	if st := mgrEdge.RoamingStatus(); st.ConfirmedGeneration != 1 || st.CommandID != 81 {
		t.Fatalf("unexpected Spectra Edge confirmed status: %+v", st)
	}

	// 2. Direct Spectra: waits for replacement redial even when old session reports death!
	directStarted := make(chan struct{})
	directRelease := make(chan struct{})
	ssDirect, sDirectCancel := spectra.NewRoamTestSession(true, nil)
	defer sDirectCancel()

	mgrDirect := newTestRoamManager(t, time.Millisecond, nil)
	defer mgrDirect.Close()
	mgrDirect.spectraSess = ssDirect
	mgrDirect.roamFailoverFn = func(ctx context.Context, gen uint64) error {
		close(directStarted)
		select {
		case <-directRelease:
			// Simulate installing a replacement Direct Spectra session
			repl, _ := spectra.NewRoamTestSession(true, nil)
			mgrDirect.mu.Lock()
			mgrDirect.spectraSess = repl
			mgrDirect.mu.Unlock()
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	rDirect := mgrDirect.TriggerRoamingWithResult(82)
	if !rDirect.Accepted || rDirect.PathReady {
		t.Fatalf("unexpected Direct Spectra accepted result: %+v", rDirect)
	}
	select {
	case <-directStarted:
	case <-time.After(time.Second):
		t.Fatal("direct spectra replacement redial did not start")
	}
	// Simulate old direct session dying while replacement redial is still blocked
	sDirectCancel()
	for i := 0; i < 6; i++ {
		time.Sleep(15 * time.Millisecond)
		st := mgrDirect.RoamingStatus()
		if st.PathReady || st.ConfirmedGeneration >= st.Generation || st.State != "reconnecting" {
			t.Fatalf("Direct Spectra confirmed prematurely before replacement ready: %+v", st)
		}
	}
	close(directRelease)
	waitUntil(t, time.Second, func() bool { return mgrDirect.RoamingStatus().PathReady }, "direct spectra replacement confirmation")
	if st := mgrDirect.RoamingStatus(); st.ConfirmedGeneration != 1 || st.CommandID != 82 {
		t.Fatalf("unexpected Direct Spectra confirmed status: %+v", st)
	}

	// 3. Direct Spectra replacement failure stays failed & unconfirmed.
	ssDirectFail, sDirectFailCancel := spectra.NewRoamTestSession(true, nil)
	defer sDirectFailCancel()
	mgrDirectFail := newTestRoamManager(t, time.Millisecond, nil)
	defer mgrDirectFail.Close()
	mgrDirectFail.spectraSess = ssDirectFail
	mgrDirectFail.roamFailoverFn = func(ctx context.Context, gen uint64) error {
		return errors.New("direct replacement dial timeout")
	}
	_ = mgrDirectFail.TriggerRoamingWithResult(83)
	waitUntil(t, time.Second, func() bool { return mgrDirectFail.RoamingStatus().State == "failed" }, "direct spectra failed")
	if mgrDirectFail.RoamingStatus().PathReady || mgrDirectFail.RoamingStatus().ConfirmedGeneration != 0 {
		t.Fatalf("failed Direct Spectra must stay unconfirmed: %+v", mgrDirectFail.RoamingStatus())
	}
}

func TestUnrelatedSameProtocolReplacementDoesNotConfirmInPlaceResumeAndRouteIDPropagates(t *testing.T) {
	// 1. Unrelated same-protocol Quanta session installed while an in-place resume is blocked
	//    must prevent the old session's late resume from confirming PathReady!
	started := make(chan struct{})
	release := make(chan struct{})
	qsOld, cancelOld := quanta.NewRoamTestSession(func(ctx context.Context) error {
		close(started)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	defer cancelOld()

	qsUnrelated, cancelNew := quanta.NewRoamTestSession(func(ctx context.Context) error { return nil })
	defer cancelNew()

	mgr, err := NewClientManager(ClientConfig{
		PSK: "test-psk-route-id-and-identity",
		Endpoints: []carrier.Endpoint{
			{RouteID: "route_sg_01", Name: "Singapore 01", URL: "https://sg.example.net/tunnel", Priority: 0},
			{RouteID: "route_jp_02", Name: "Tokyo 01", URL: "https://jp.example.net/tunnel", Priority: 1},
		},
		Carriers: 1,
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()
	mgr.roamDebounceWindow = time.Millisecond
	mgr.quantaSess = qsOld
	mgr.epIndex = 0

	// Verify Stats() propagates the exact opaque RouteID alongside display Name
	if st := mgr.Stats(); st.RouteID != "route_sg_01" {
		t.Fatalf("expected Stats().RouteID=route_sg_01, got %q", st.RouteID)
	}
	mgr.mu.Lock()
	mgr.epIndex = 1
	mgr.mu.Unlock()
	if st := mgr.Stats(); st.RouteID != "route_jp_02" {
		t.Fatalf("expected Stats().RouteID=route_jp_02 after fallback epIndex=1, got %q", st.RouteID)
	}

	// Start in-place resume on qsOld, then swap mgr.quantaSess to an unrelated qsUnrelated mid-resume.
	res := mgr.TriggerRoamingWithResult(91)
	if !res.Accepted || res.PathReady {
		t.Fatalf("unexpected accepted roam: %+v", res)
	}
	<-started
	mgr.mu.Lock()
	mgr.quantaSess = qsUnrelated
	mgr.mu.Unlock()
	close(release)

	waitUntil(t, time.Second, func() bool { return mgr.RoamingStatus().State == "failed" }, "rejected stale session identity")
	if st := mgr.RoamingStatus(); st.PathReady || st.ConfirmedGeneration != 0 {
		t.Fatalf("unrelated same-protocol replacement must not confirm stale in-place resume: %+v", st)
	}
}

// F-06 regression: when Spectra in-place roam fails and failover switches cross-protocol
// (clearing spectraSess and installing a live Quanta/PHANTOM/V5 session), RoamingStatus
// must transition to ready/confirmed rather than staying permanently trapped in "failed".
func TestSpectraCrossProtocolRoamFailoverConfirmsReady(t *testing.T) {
	ss, cancelSS := spectra.NewRoamTestSession(false, func(ctx context.Context, preferH3 bool) error {
		return errors.New("spectra edge unreachable after roam")
	})
	defer cancelSS()
	defer ss.Close()

	qsReplacement, cancelQS := quanta.NewRoamTestSession(func(ctx context.Context) error { return nil })
	defer cancelQS()
	defer qsReplacement.Close()

	mgr, err := NewClientManager(ClientConfig{
		PSK: "test-psk-cross-protocol-roam-failover",
		Endpoints: []carrier.Endpoint{
			{RouteID: "r1", Name: "Primary", URL: "https://example.net/ws/sync", Transport: "auto", Priority: 0},
		},
		Carriers: 1,
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()
	mgr.roamDebounceWindow = time.Millisecond
	mgr.spectraSess = ss
	mgr.roamFailoverFn = func(ctx context.Context, gen uint64) error {
		mgr.mu.Lock()
		mgr.spectraSess = nil
		mgr.quantaSess = qsReplacement
		mgr.mu.Unlock()
		return nil
	}

	res := mgr.TriggerRoamingWithResult(101)
	if !res.Accepted {
		t.Fatalf("expected roam to be accepted: %+v", res)
	}
	waitUntil(t, time.Second, func() bool {
		st := mgr.RoamingStatus()
		return st.State == "connected" && st.PathReady && st.ConfirmedGeneration == res.Generation
	}, "cross-protocol roam failover confirms ready")
}
