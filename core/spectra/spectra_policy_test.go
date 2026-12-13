package spectra

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

func TestSpectraDialSessionRejectsInvalidPolicyCombinationsBeforeDial(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	hsCfg := HandshakeConfig{PSK: psk, CipherID: acrypto.CipherXChaCha20, PQLevel: "768"}

	cases := []struct {
		name    string
		ep      carrier.Endpoint
		wantSub string
	}{
		{
			name: "direct_plus_split",
			ep: carrier.Endpoint{
				URL:         "https://main.example.com/ws/sync",
				SpectraMode: "direct",
				DomainMode:  "split",
				UploadURL:   "https://up.example.com/ws/sync",
				DownloadURL: "https://dl.example.com/ws/sync",
			},
			wantSub: transportpolicy.ErrCodeInvalidDirectSplit,
		},
		{
			name: "split_equal_hosts",
			ep: carrier.Endpoint{
				URL:         "https://same.example.com/ws/sync",
				SpectraMode: "edge",
				DomainMode:  "split",
				UploadURL:   "https://same.example.com/u",
				DownloadURL: "https://same.example.com/d",
			},
			wantSub: transportpolicy.ErrCodeInvalidSplitHosts,
		},
		{
			name: "incompatible_http1",
			ep: carrier.Endpoint{
				URL:         "https://edge.example.com/ws/sync",
				SpectraMode: "edge",
				ALPNMode:    "http/1.1",
			},
			wantSub: transportpolicy.ErrCodeIncompatibleHTTP1,
		},
		{
			name: "require_h3_on_cleartext",
			ep: carrier.Endpoint{
				URL:         "http://127.0.0.1:18080/ws/sync",
				SpectraMode: "edge",
				OuterPolicy: transportpolicy.OuterRequireH3,
			},
			wantSub: transportpolicy.ErrCodeH3Unavailable,
		},
		{
			name: "require_h3_on_tcp_only_paas",
			ep: carrier.Endpoint{
				URL:         "https://demo.up.railway.app/ws/sync",
				SpectraMode: "edge",
				OuterPolicy: transportpolicy.OuterRequireH3,
			},
			wantSub: transportpolicy.ErrCodeH3Unavailable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			sess, err := DialSession(ctx, tc.ep, hsCfg, time.Second, nil)
			if sess != nil {
				_ = sess.Close()
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("%s: expected error containing %q, got %v", tc.name, tc.wantSub, err)
			}
		})
	}
}

func TestSpectraOuterPolicyConsistentAcrossCandidateSelection(t *testing.T) {
	makeSess := func(ep carrier.Endpoint, isClear bool) *ClientSession {
		return &ClientSession{
			ep:          ep,
			host:        "edge.example.com",
			port:        "443",
			isCleartext: isClear,
		}
	}

	sReqH3 := makeSess(carrier.Endpoint{URL: "https://edge.example.com/ws/sync", SpectraMode: "edge", OuterPolicy: transportpolicy.OuterRequireH3}, false)
	if got := sReqH3.candidateEdgeTransports(); !slices.Equal(got, []bool{true}) {
		t.Fatalf("require_h3 candidates: got %v, want [true]", got)
	}
	if sReqH3.effectivePolicy().AllowsH2Fallback() {
		t.Fatal("require_h3 must not allow H2 fallback")
	}

	sPrefH3 := makeSess(carrier.Endpoint{URL: "https://edge.example.com/ws/sync", SpectraMode: "edge", OuterPolicy: transportpolicy.OuterPreferH3}, false)
	if got := sPrefH3.candidateEdgeTransports(); !slices.Equal(got, []bool{true, false}) {
		t.Fatalf("prefer_h3 candidates: got %v, want [true false]", got)
	}
	if !sPrefH3.effectivePolicy().AllowsH2Fallback() {
		t.Fatal("prefer_h3 must allow H2 fallback")
	}

	sReqH2 := makeSess(carrier.Endpoint{URL: "https://edge.example.com/ws/sync", SpectraMode: "edge", OuterPolicy: transportpolicy.OuterRequireH2}, false)
	if got := sReqH2.candidateEdgeTransports(); !slices.Equal(got, []bool{false}) {
		t.Fatalf("require_h2 candidates: got %v, want [false]", got)
	}
	if sReqH2.effectivePolicy().AllowsH3Probe() {
		t.Fatal("require_h2 must not allow H3 probes")
	}
}

func TestSpectraSplitUploadFailureCancelsPairedDownloadLeg(t *testing.T) {
	runSplitCancelCase := func(t *testing.T, waitForDownloadStart bool) {
		t.Helper()
		psk := make([]byte, 32)
		for i := range psk {
			psk[i] = byte(0x41 + i)
		}

		dlStartedCh := make(chan struct{}, 1)
		var dlStarted, dlCanceled atomic.Bool
		dlSrv := newH2CTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			dlStarted.Store(true)
			select {
			case dlStartedCh <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			dlCanceled.Store(true)
		})
		defer dlSrv.Close()

		ulSrv := newH2CTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if waitForDownloadStart {
				select {
				case <-dlStartedCh:
				case <-time.After(1 * time.Second):
				}
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		defer ulSrv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		s := &ClientSession{
			ep:          carrier.Endpoint{URL: dlSrv.URL + "/ws/sync", SpectraMode: "edge", OuterPolicy: transportpolicy.OuterRequireH2},
			baseURL:     dlSrv.URL + "/ws/sync",
			host:        "127.0.0.1",
			port:        "80",
			isCleartext: true,
			splitDomain: true,
			ulEp:        carrier.Endpoint{URL: ulSrv.URL + "/ws/sync", OuterPolicy: transportpolicy.OuterRequireH2},
			ulBaseURL:   ulSrv.URL + "/ws/sync",
			ulCleartext: true,
			dlEp:        carrier.Endpoint{URL: dlSrv.URL + "/ws/sync", OuterPolicy: transportpolicy.OuterRequireH2},
			dlBaseURL:   dlSrv.URL + "/ws/sync",
			dlCleartext: true,
			psk:         psk,
			dialTimeout: 2 * time.Second,
			hybridBrain: carrier.NewHybridTransportBrain(),
			ctx:         ctx,
			cancel:      cancel,
		}
		_, s.ulHost, s.ulPort, s.ulCleartext, _ = parseSpectraEndpoint(s.ulEp)
		_, s.dlHost, s.dlPort, s.dlCleartext, _ = parseSpectraEndpoint(s.dlEp)

		var master [32]byte
		for i := range master {
			master[i] = byte(0x90 + i)
		}
		st, err := newClientStream(ctx, s, Address{Host: "example.com", Port: 443}, 1, master, acrypto.CipherXChaCha20, false, false, nil, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		readDone := make(chan error, 1)
		go func() {
			var buf [64]byte
			_, rerr := st.Read(buf[:])
			readDone <- rerr
		}()

		select {
		case err := <-readDone:
			if err == nil {
				t.Fatal("expected split Read to fail when upload leg rejected")
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("split download leg hung after upload leg failed")
		}

		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) && dlStarted.Load() && !dlCanceled.Load() {
			time.Sleep(5 * time.Millisecond)
		}
		if waitForDownloadStart {
			if !dlStarted.Load() {
				t.Fatal("barrier expected download handler to start before upload 503")
			}
			if !dlCanceled.Load() {
				t.Fatal("paired in-flight download HTTP request context was not canceled when upload leg failed")
			}
		} else if dlStarted.Load() && !dlCanceled.Load() {
			t.Fatal("download handler started and leaked uncanceled after upload leg failed")
		}
	}

	t.Run("upload_503_cancels_inflight_download", func(t *testing.T) {
		runSplitCancelCase(t, true)
	})
	t.Run("upload_503_uncoordinated_never_leaks_download", func(t *testing.T) {
		runSplitCancelCase(t, false)
	})
}

func TestSpectraNetworkGenerationFencingResetsBrainAndDropsStaleGen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := &ClientSession{
		ep:          carrier.Endpoint{URL: "https://edge.example.com/ws/sync", SpectraMode: "edge", OuterPolicy: transportpolicy.OuterRequireH2},
		host:        "edge.example.com",
		port:        "443",
		hybridBrain: carrier.NewHybridTransportBrain(),
		ctx:         ctx,
		cancel:      cancel,
	}
	s.reconnecting.Store(true) // suppress background reconnect dial in unit test

	gen0 := s.NetworkGeneration()
	s.hybridBrain.RecordErrorForGen(gen0, true)
	s.hybridBrain.RecordErrorForGen(gen0, true)

	s.TriggerRoaming()
	gen1 := s.NetworkGeneration()
	if gen1 != gen0+1 {
		t.Fatalf("expected NetworkGeneration to increment from %d to %d, got %d", gen0, gen0+1, gen1)
	}
	if s.hybridBrain.Generation() != gen1 {
		t.Fatalf("expected hybridBrain generation %d, got %d", gen1, s.hybridBrain.Generation())
	}
	if !s.hybridBrain.PickTransport("auto", true, true, 1, 0, 0) {
		t.Fatal("old network H3 error cooldown leaked across TriggerRoaming generation bump")
	}
}

func TestSpectraMultiLaneIsolationForEdgeSplitAndReality(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := &ClientSession{
		ep:          carrier.Endpoint{URL: "http://127.0.0.1:1/ws/sync", SpectraMode: "edge"},
		host:        "127.0.0.1",
		port:        "1",
		isCleartext: true,
		hybridBrain: carrier.NewHybridTransportBrain(),
		ctx:         ctx,
		cancel:      cancel,
	}
	// Prevent background prewarm dials in unit test.
	s.lastH2WarmNs.Store(time.Now().UnixNano())

	// Even when lane 1 is not prewarmed yet, a second concurrent stream must NOT pile onto lane 0
	// while lane 0 already has an active stream.
	s.h2LaneStreams[0].Store(1)
	s.activeStreams.Store(1)
	if got := s.pickAdaptiveH2Lane(); got != 1 {
		t.Fatalf("expected second stream to isolate onto lane 1 when lane 0 is active, got lane %d", got)
	}

	// When lane 0 and lane 1 both carry bulk downloads, a new interactive stream must escape to lane 2 or 3.
	s.h2LaneBulk[0].Store(1)
	s.h2LaneStreams[1].Store(1)
	s.h2LaneBulk[1].Store(1)
	s.activeStreams.Store(2)
	if got := s.pickAdaptiveH2Lane(); got != 2 && got != 3 {
		t.Fatalf("expected interactive stream to escape bulk lanes 0..1 to lane 2 or 3, got lane %d", got)
	}

	// Direct REALITY 4-lane pool must avoid bulk lanes and never reuse a saturated lane while clean lanes exist.
	s.h2LaneStreams[2].Store(0)
	s.h2LaneBulk[2].Store(0)
	s.h2LaneStreams[3].Store(0)
	s.h2LaneBulk[3].Store(0)
	for i := 0; i < 8; i++ {
		if got := s.pickRealityH2Lane(); got != 2 && got != 3 {
			t.Fatalf("pickRealityH2Lane iter %d: expected clean lane 2 or 3, got %d", i, got)
		}
	}
}
