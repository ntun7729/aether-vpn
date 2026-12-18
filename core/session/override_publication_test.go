package session

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/quanta"
	"github.com/aether-vpn/aether/core/spectra"
)

func startH2CTestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	ts := httptest.NewUnstartedServer(h)
	ts.Config.Protocols = protos
	ts.Start()
	t.Cleanup(ts.Close)
	return ts
}

func TestSpectraReplacementPublicationAppliesConcurrentOverrides(t *testing.T) {
	const psk = "spectra-override-race-test-psk-0123456789"
	srv := spectra.NewServer([]byte(psk), nil, nil, nil, nil, nil)
	defer srv.Close()
	ts := startH2CTestServer(t, srv)

	on := true
	ep1 := carrier.Endpoint{Name: "sp-1", URL: ts.URL + "/ws/sync", Transport: "spectra", SpectraMode: "edge", OuterPolicy: "require_h2"}
	ep2 := carrier.Endpoint{Name: "sp-2", URL: ts.URL + "/ws/sync", Transport: "spectra", SpectraMode: "edge", OuterPolicy: "require_h2"}
	mgr, err := NewClientManager(ClientConfig{
		PSK:         psk,
		Carriers:    1,
		Cipher:      "xchacha20-poly1305",
		PQLevel:     "768",
		DialTimeout: 5 * time.Second,
		ShadowProbe: &on,
		H2CWNDReuse: &on,
		Endpoints:   []carrier.Endpoint{ep1, ep2},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := mgr.connectAnyEndpoint(ctx); err != nil {
		t.Fatalf("connectAnyEndpoint: %v", err)
	}

	// Deterministic barrier between dialNewSpectraSession's initial snapshot and m.mu publication.
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	mgr.beforeInstallSpectraHook = func(_ *spectra.ClientSession) {
		once.Do(func() {
			close(entered)
			<-release
		})
	}

	failoverDone := make(chan error, 1)
	go func() {
		ferr := mgr.failoverFor(ctx, true, nil, nil, nil, nil)
		failoverDone <- ferr
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for replacement Spectra session barrier")
	}

	// While replacement session is paused after taking its stale snapshot, flip both live flags OFF.
	mgr.SetShadowProbe(false)
	mgr.SetH2CWNDReuse(false)
	close(release)

	if ferr := <-failoverDone; ferr != nil {
		t.Fatalf("failoverFor: %v", ferr)
	}

	mgr.mu.RLock()
	activeSS := mgr.spectraSess
	mgr.mu.RUnlock()
	if activeSS == nil {
		t.Fatal("expected active replacement Spectra session")
	}
	if activeSS.ShadowProbeActive() {
		t.Fatal("replacement Spectra session installed stale ShadowProbe=true after concurrent SetShadowProbe(false)")
	}
	if activeSS.H2CWNDReuseActive() {
		t.Fatal("replacement Spectra session installed stale H2CWNDReuse=true after concurrent SetH2CWNDReuse(false)")
	}
}

func TestQuantaReplacementPublicationAppliesConcurrentOverrides(t *testing.T) {
	const psk = "quanta-override-race-test-psk-0123456789"
	srv := quanta.NewServer([]byte(psk), nil, nil, nil, nil, nil)
	defer srv.CloseAll()
	ts := startH2CTestServer(t, srv)

	on := true
	ep1 := carrier.Endpoint{Name: "q-1", URL: ts.URL + "/ws/sync", Transport: "quanta", OuterPolicy: "require_h2"}
	ep2 := carrier.Endpoint{Name: "q-2", URL: ts.URL + "/ws/sync", Transport: "quanta", OuterPolicy: "require_h2"}
	mgr, err := NewClientManager(ClientConfig{
		PSK:         psk,
		Carriers:    1,
		Cipher:      "xchacha20-poly1305",
		PQLevel:     "768",
		DialTimeout: 5 * time.Second,
		ShadowProbe: &on,
		H2CWNDReuse: &on,
		Endpoints:   []carrier.Endpoint{ep1, ep2},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := mgr.connectAnyEndpoint(ctx); err != nil {
		t.Fatalf("connectAnyEndpoint: %v", err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	mgr.beforeInstallQuantaHook = func(_ *quanta.ClientSession) {
		once.Do(func() {
			close(entered)
			<-release
		})
	}

	failoverDone := make(chan error, 1)
	go func() {
		ferr := mgr.failoverFor(ctx, true, nil, nil, nil, nil)
		failoverDone <- ferr
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for replacement Quanta session barrier")
	}

	mgr.SetShadowProbe(false)
	mgr.SetH2CWNDReuse(false)
	close(release)

	if ferr := <-failoverDone; ferr != nil {
		t.Fatalf("failoverFor: %v", ferr)
	}

	mgr.mu.RLock()
	activeQS := mgr.quantaSess
	mgr.mu.RUnlock()
	if activeQS == nil {
		t.Fatal("expected active replacement Quanta session")
	}
	if activeQS.ShadowProbeActive() {
		t.Fatal("replacement Quanta session installed stale ShadowProbe=true after concurrent SetShadowProbe(false)")
	}
	if activeQS.H2CWNDReuseActive() {
		t.Fatal("replacement Quanta session installed stale H2CWNDReuse=true after concurrent SetH2CWNDReuse(false)")
	}
}

func TestConcurrentReverseOrderOverrideSettersMatchManagerState(t *testing.T) {
	const psk = "reverse-order-override-test-psk-01234567"
	spSrv := spectra.NewServer([]byte(psk), nil, nil, nil, nil, nil)
	defer spSrv.Close()
	spTS := startH2CTestServer(t, spSrv)

	qSrv := quanta.NewServer([]byte(psk), nil, nil, nil, nil, nil)
	defer qSrv.CloseAll()
	qTS := startH2CTestServer(t, qSrv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, tc := range []struct {
		name string
		ep   carrier.Endpoint
	}{
		{"spectra", carrier.Endpoint{Name: "sp", URL: spTS.URL + "/ws/sync", Transport: "spectra", SpectraMode: "edge", OuterPolicy: "require_h2"}},
		{"quanta", carrier.Endpoint{Name: "q", URL: qTS.URL + "/ws/sync", Transport: "quanta", OuterPolicy: "require_h2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr, err := NewClientManager(ClientConfig{
				PSK:         psk,
				Carriers:    1,
				Cipher:      "xchacha20-poly1305",
				PQLevel:     "768",
				DialTimeout: 5 * time.Second,
				Endpoints:   []carrier.Endpoint{tc.ep},
			}, nil)
			if err != nil {
				t.Fatalf("NewClientManager: %v", err)
			}
			defer mgr.Close()
			if err := mgr.connectAnyEndpoint(ctx); err != nil {
				t.Fatalf("connectAnyEndpoint: %v", err)
			}

			// Hammer concurrent opposing setters across 64 rounds to expose any reverse-order inversion.
			for round := 0; round < 64; round++ {
				var wg sync.WaitGroup
				start := make(chan struct{})
				for g := 0; g < 8; g++ {
					val := (g+round)%2 == 0
					wg.Add(1)
					go func(v bool) {
						defer wg.Done()
						<-start
						mgr.SetShadowProbe(v)
						mgr.SetH2CWNDReuse(!v)
					}(val)
				}
				close(start)
				wg.Wait()

				wantSP := mgr.shadowProbeMode.Load() == 2
				wantCW := mgr.h2CWNDReuseMode.Load() == 2
				mgr.mu.RLock()
				ss := mgr.spectraSess
				qs := mgr.quantaSess
				mgr.mu.RUnlock()
				if ss != nil {
					if ss.ShadowProbeActive() != wantSP || ss.H2CWNDReuseActive() != wantCW {
						t.Fatalf("round %d Spectra diverged from manager: got (sp=%v,cw=%v) want (%v,%v)",
							round, ss.ShadowProbeActive(), ss.H2CWNDReuseActive(), wantSP, wantCW)
					}
				}
				if qs != nil {
					if qs.ShadowProbeActive() != wantSP || qs.H2CWNDReuseActive() != wantCW {
						t.Fatalf("round %d Quanta diverged from manager: got (sp=%v,cw=%v) want (%v,%v)",
							round, qs.ShadowProbeActive(), qs.H2CWNDReuseActive(), wantSP, wantCW)
					}
				}
			}
		})
	}
}
