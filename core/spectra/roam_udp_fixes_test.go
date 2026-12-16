package spectra

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// F-05 regression: handleCtrlDrop must NOT fire onDead() while TriggerRoamingSync or rollover holds reconnecting=true.
func TestSpectraEdgeHandleCtrlDropDoesNotFireOnDeadDuringRoam(t *testing.T) {
	var onDeadCalls atomic.Int32
	cp := &ctrlPipe{}
	s := &ClientSession{
		directMode: false,
		ctrl:       cp,
		onDead:     func() { onDeadCalls.Add(1) },
	}
	s.reconnecting.Store(true)
	s.handleCtrlDrop(cp)
	if onDeadCalls.Load() != 0 {
		t.Fatalf("handleCtrlDrop falsely fired onDead() (%d) while reconnecting==true", onDeadCalls.Load())
	}
}

// F-07 regression: superseding TriggerRoamingSync must dial fresh on Network 2 even if Roam 1 finishes with nil or net.ErrClosed.
func TestSpectraSupersedingRoamAlwaysDialsFresh(t *testing.T) {
	for _, tc := range []struct {
		name      string
		roam1Err  error
	}{
		{"stale_nil_success", nil},
		{"pool_eviction_err", net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			r1Entered := make(chan struct{})
			r1Release := make(chan struct{})
			s, cancel := NewRoamTestSession(false, func(ctx context.Context, preferH3 bool) error {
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
			if calls.Load() != 2 {
				t.Fatalf("expected superseding roam to dial fresh (calls=2), got calls=%d", calls.Load())
			}
		})
	}
}

// F-10 regression: Make-Before-Break Priority UDP lane rollover must NOT clobber the replacement lane's live flags.
func TestSpectraPriorityUDPLaneRolloverPreservesNewLaneState(t *testing.T) {
	psk := []byte("spectra-udp-rollover-test-psk-012")
	sv := NewServer(psk, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}, nil, nil, nil, nil)
	ts := httptest.NewUnstartedServer(h2c.NewHandler(sv, &http2.Server{}))
	ts.Start()
	defer ts.Close()

	cs, err := DialSession(context.Background(), carrier.Endpoint{
		URL:       ts.URL + "/ws/sync/sp",
		Transport: "spectra",
	}, HandshakeConfig{
		PSK:         psk,
		CipherID:    acrypto.CipherXChaCha20,
		DatagramCap: true,
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer cs.Close()

	cs.openPriorityUDPLane(0)
	cs.openPriorityUDPLane(1)

	var srvSess *ServerSession
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sv.mu.RLock()
		srvSess = sv.sessions[cs.ID()]
		sv.mu.RUnlock()
		if srvSess != nil && srvSess.udpLaneUp[0].Load() && srvSess.udpLaneUp[1].Load() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if srvSess == nil || !srvSess.udpLaneUp[0].Load() || !srvSess.udpLaneUp[1].Load() {
		t.Fatalf("initial UDP lanes did not come up")
	}

	// Roll over both slots Make-Before-Break and wait for retiring handlers to unwind.
	cs.openPriorityUDPLane(0)
	cs.openPriorityUDPLane(1)
	time.Sleep(350 * time.Millisecond)

	if !srvSess.udpLaneUp[0].Load() || !srvSess.udpLaneUp[1].Load() || !srvSess.hasUDPLane.Load() {
		t.Fatalf("MBB rollover clobbered live UDP lanes: up0=%v up1=%v has=%v",
			srvSess.udpLaneUp[0].Load(), srvSess.udpLaneUp[1].Load(), srvSess.hasUDPLane.Load())
	}
}

// F-18 regression: dialEdgeControl must honor caller ctx cancellation even if a middlebox stalls after 200 OK.
func TestSpectraDialEdgeControlHonorsCtxCancelAfter200(t *testing.T) {
	stallRelease := make(chan struct{})
	ts := httptest.NewUnstartedServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-stallRelease
	}), &http2.Server{}))
	ts.Start()
	defer ts.Close()
	defer close(stallRelease)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err := DialSession(ctx, carrier.Endpoint{
		URL:       ts.URL + "/ws/sync/sp",
		Transport: "spectra",
	}, HandshakeConfig{
		PSK:      []byte("spectra-cancel-after-200-test-psk"),
		CipherID: acrypto.CipherXChaCha20,
	}, 120*time.Millisecond, nil)
	if err == nil {
		t.Fatalf("expected DialSession to fail on ctx cancel")
	}
	if elapsed := time.Since(t0); elapsed > 600*time.Millisecond {
		t.Fatalf("DialSession ignored ctx timeout after 200 OK (took %v, err=%v)", elapsed, err)
	}
	if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		t.Logf("DialSession promptly aborted with %v in %v", err, time.Since(t0))
	}
}
