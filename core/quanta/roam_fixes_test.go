package quanta

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// F-07 regression: superseding Quanta TriggerRoamingSync must dial fresh even if Roam 1 finishes with nil or net.ErrClosed.
func TestQuantaSupersedingRoamAlwaysDialsFresh(t *testing.T) {
	for _, tc := range []struct {
		name     string
		roam1Err error
	}{
		{"stale_nil_success", nil},
		{"pool_eviction_err", net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			r1Entered := make(chan struct{})
			r1Release := make(chan struct{})
			s, cancel := NewRoamTestSession(func(ctx context.Context) error {
				n := calls.Add(1)
				if n == 1 {
					close(r1Entered)
					<-r1Release
					return tc.roam1Err
				}
				return nil
			})
			defer cancel()
			defer s.Close()

			r1Done := make(chan error, 1)
			go func() { r1Done <- s.TriggerRoamingSync(context.Background()) }()
			<-r1Entered

			r2Done := make(chan error, 1)
			go func() { r2Done <- s.TriggerRoamingSync(context.Background()) }()
			time.Sleep(25 * time.Millisecond)
			close(r1Release)

			if err := <-r2Done; err != nil {
				t.Fatalf("superseding roam 2 failed: %v", err)
			}
			<-r1Done
			if calls.Load() < 2 {
				t.Fatalf("expected superseding roam to dial fresh (calls>=2), got calls=%d", calls.Load())
			}
		})
	}
}

// F-18 regression: reconnectControlSync must close any returned ctrlPipe when opCtx is canceled concurrently.
func TestQuantaReconnectClosesCtrlPipeOnCancelRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var createdPipe *ctrlPipe
	s, sCancel := NewRoamTestSession(func(c context.Context) error { return nil })
	defer sCancel()
	defer s.Close()

	s.dialControlFn = func(dctx context.Context, _ bool, _ byte) (*ctrlPipe, [32]byte, bool, bool, error) {
		pr, pw := io.Pipe()
		cp := &ctrlPipe{
			pw:     pw,
			dlBody: pr,
			cancel: func() { _ = pw.Close(); _ = pr.Close() },
		}
		createdPipe = cp
		cancel()
		<-dctx.Done()
		return cp, [32]byte{}, false, false, nil
	}

	if err := s.TriggerRoamingSync(ctx); err == nil {
		t.Fatalf("expected canceled error")
	}
	if createdPipe == nil || !createdPipe.closed.Load() {
		t.Fatalf("ctrlPipe was leaked (closed=%v)", createdPipe != nil && createdPipe.closed.Load())
	}
}
