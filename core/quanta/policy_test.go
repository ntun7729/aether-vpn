package quanta

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

func TestQuantaDialSessionRejectsInvalidPolicyImmediatelyWithoutErrUnsupportedEdge(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	hsCfg := HandshakeConfig{PSK: psk, CipherID: acrypto.CipherXChaCha20, PQLevel: "768"}

	cases := []struct {
		name string
		ep   carrier.Endpoint
	}{
		{
			name: "require_h3_on_tcp_only_railway",
			ep: carrier.Endpoint{
				Name:        "railway",
				URL:         "https://demo.up.railway.app/ws/sync",
				OuterPolicy: transportpolicy.OuterRequireH3,
			},
		},
		{
			name: "incompatible_http1",
			ep: carrier.Endpoint{
				Name:     "cf",
				URL:      "https://edge.example.com/ws/sync",
				ALPNMode: "http/1.1",
			},
		},
		{
			name: "require_h3_with_cleartext_split_leg",
			ep: carrier.Endpoint{
				Name:        "split",
				URL:         "https://edge.example.com/ws/sync",
				OuterPolicy: transportpolicy.OuterRequireH3,
				DomainMode:  "split",
				UploadURL:   "http://ul.example.com/ws/sync",
				DownloadURL: "https://dl.example.com/ws/sync",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			sess, err := DialSession(context.Background(), tc.ep, hsCfg, 100*time.Millisecond, nil)
			elapsed := time.Since(start)
			if sess != nil {
				_ = sess.Close()
			}
			if !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("%s: expected ErrInvalidPolicy, got %v", tc.name, err)
			}
			if errors.Is(err, ErrUnsupportedEdge) {
				t.Fatalf("%s: invalid policy must never masquerade as ErrUnsupportedEdge", tc.name)
			}
			if elapsed > 250*time.Millisecond {
				t.Fatalf("%s: took %v (ran DNS pre-resolve before policy validation!)", tc.name, elapsed)
			}
		})
	}
}

func TestQuantaStrictH3AndCanceledContextNeverAcquireH2(t *testing.T) {
	t.Run("require_h3_data_and_prewarm_forbid_h2", func(t *testing.T) {
		var h3Calls, h2Calls atomic.Int32
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		s := &ClientSession{
			ep: carrier.Endpoint{
				Name:        "edge",
				URL:         "https://edge.example.com/ws/sync",
				OuterPolicy: transportpolicy.OuterRequireH3,
				// Deliberately blank legacy ALPNMode to verify OuterPolicy wins!
			},
			baseURL:     "https://edge.example.com/q",
			host:        "edge.example.com",
			port:        "443",
			dialTimeout: 200 * time.Millisecond,
			hybridBrain: carrier.NewHybridTransportBrain(),
			ctx:         ctx,
			cancel:      cancel,
			acquireH3LaneFn: func(c context.Context, _ carrier.Endpoint, _, _ string, _ time.Duration, _, _ int) (*carrier.SharedH3Lease, error) {
				h3Calls.Add(1)
				return nil, errors.New("simulated udp blocked")
			},
			acquireH2LaneFn: func(_ carrier.Endpoint, _, _ string, _ bool, _ time.Duration, _, _ int) *carrier.SharedH2Lease {
				h2Calls.Add(1)
				return nil
			},
		}
		s.useH3.Store(true)

		if s.effectivePolicy().AllowH2 {
			t.Fatal("require_h3 plan must have AllowH2=false (blocks prewarm too)")
		}

		// Live context with failing H3 must NOT fall back to H2.
		_, _, _, h2l, _, _, err := s.acquireDataLease(context.Background())
		if err == nil || h2l != nil {
			t.Fatalf("expected error and nil H2 lease under require_h3, got h2l=%v err=%v", h2l, err)
		}
		if h3Calls.Load() != 1 || h2Calls.Load() != 0 {
			t.Fatalf("expected h3Calls=1 h2Calls=0 under require_h3, got h3=%d h2=%d", h3Calls.Load(), h2Calls.Load())
		}

		// Canceled context must propagate cancellation without touching H2.
		cctx, ccancel := context.WithCancel(context.Background())
		ccancel()
		_, _, _, h2l2, _, _, err2 := s.acquireDataLease(cctx)
		if !errors.Is(err2, context.Canceled) || h2l2 != nil {
			t.Fatalf("expected context.Canceled and nil H2 lease, got h2l=%v err=%v", h2l2, err2)
		}
		if h2Calls.Load() != 0 {
			t.Fatalf("forbidden H2 acquisition on canceled context: h2Calls=%d", h2Calls.Load())
		}
	})

	t.Run("prefer_h3_canceled_ctx_never_falls_back_to_h2", func(t *testing.T) {
		var h2Calls atomic.Int32
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		s := &ClientSession{
			ep: carrier.Endpoint{
				Name:        "edge",
				URL:         "https://edge.example.com/ws/sync",
				OuterPolicy: transportpolicy.OuterPreferH3,
			},
			baseURL:     "https://edge.example.com/q",
			host:        "edge.example.com",
			port:        "443",
			dialTimeout: 200 * time.Millisecond,
			hybridBrain: carrier.NewHybridTransportBrain(),
			ctx:         ctx,
			cancel:      cancel,
			acquireH3LaneFn: func(c context.Context, _ carrier.Endpoint, _, _ string, _ time.Duration, _, _ int) (*carrier.SharedH3Lease, error) {
				return nil, c.Err()
			},
			acquireH2LaneFn: func(_ carrier.Endpoint, _, _ string, _ bool, _ time.Duration, _, _ int) *carrier.SharedH2Lease {
				h2Calls.Add(1)
				return nil
			},
		}
		s.useH3.Store(true)

		cctx, ccancel := context.WithCancel(context.Background())
		ccancel()
		_, _, _, h2l, _, _, err := s.acquireDataLease(cctx)
		if !errors.Is(err, context.Canceled) || h2l != nil {
			t.Fatalf("expected context.Canceled, got h2l=%v err=%v", h2l, err)
		}
		if h2Calls.Load() != 0 {
			t.Fatalf("prefer_h3 fell back to H2 on canceled context: h2Calls=%d", h2Calls.Load())
		}
	})

	t.Run("require_h3_split_cleartext_leg_rejected_without_h2", func(t *testing.T) {
		var h2Calls atomic.Int32
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		s := &ClientSession{
			ep: carrier.Endpoint{
				Name:        "edge",
				URL:         "https://edge.example.com/ws/sync",
				OuterPolicy: transportpolicy.OuterRequireH3,
				DomainMode:  "split",
				UploadURL:   "http://ul.example.com/ws/sync",
				DownloadURL: "https://dl.example.com/ws/sync",
			},
			splitDomain: true,
			ulEp:        carrier.Endpoint{URL: "http://ul.example.com/ws/sync", OuterPolicy: transportpolicy.OuterRequireH3},
			ulBaseURL:   "http://ul.example.com/q",
			ulHost:      "ul.example.com",
			ulPort:      "80",
			ulCleartext: true,
			dlEp:        carrier.Endpoint{URL: "https://dl.example.com/ws/sync", OuterPolicy: transportpolicy.OuterRequireH3},
			dlBaseURL:   "https://dl.example.com/q",
			dlHost:      "dl.example.com",
			dlPort:      "443",
			dlCleartext: false,
			dialTimeout: 200 * time.Millisecond,
			hybridBrain: carrier.NewHybridTransportBrain(),
			ctx:         ctx,
			cancel:      cancel,
			acquireH2SplitFn: func(_ carrier.Endpoint, _, _ string, _ bool, _ time.Duration, _ int) *carrier.SharedH2Lease {
				h2Calls.Add(1)
				return nil
			},
		}
		s.useH3.Store(true)

		_, _, _, h2l, err := s.acquireSplitLease(context.Background(), true)
		if !errors.Is(err, ErrInvalidPolicy) || h2l != nil {
			t.Fatalf("expected ErrInvalidPolicy for cleartext upload leg under require_h3, got h2l=%v err=%v", h2l, err)
		}
		if h2Calls.Load() != 0 {
			t.Fatalf("split leg acquired H2 under require_h3: h2Calls=%d", h2Calls.Load())
		}
	})

	t.Run("require_h3_reconnect_never_retries_h2_or_publishes_quanta_h2", func(t *testing.T) {
		var h3Attempts, h2Attempts atomic.Int32
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		s := &ClientSession{
			ep: carrier.Endpoint{
				Name:        "edge",
				URL:         "https://edge.example.com/ws/sync",
				OuterPolicy: transportpolicy.OuterRequireH3,
			},
			baseURL:     "https://edge.example.com/q",
			host:        "edge.example.com",
			port:        "443",
			dialTimeout: 50 * time.Millisecond,
			hybridBrain: carrier.NewHybridTransportBrain(),
			ctx:         ctx,
			cancel:      cancel,
			dialControlFn: func(_ context.Context, tryH3 bool, _ byte) (*ctrlPipe, [32]byte, bool, bool, error) {
				if tryH3 {
					h3Attempts.Add(1)
				} else {
					h2Attempts.Add(1)
				}
				return nil, [32]byte{}, false, false, errors.New("h3 blocked")
			},
		}
		s.useH3.Store(true)
		s.activeTransport.Store("quanta-h3")

		s.reconnectControl(false)

		if h3Attempts.Load() == 0 {
			t.Fatal("expected at least one H3 reconnect attempt")
		}
		if h2Attempts.Load() != 0 {
			t.Fatalf("require_h3 reconnect attempted forbidden H2 %d times", h2Attempts.Load())
		}
		if got, _ := s.activeTransport.Load().(string); got == "quanta-h2" {
			t.Fatalf("require_h3 reconnect published forbidden quanta-h2")
		}
	})
}

func TestQuantaH2LaneIsolationAvoidsActiveAndBulkLanes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := &ClientSession{
		ep:          carrier.Endpoint{URL: "http://127.0.0.1:1/ws/sync", Transport: "quanta"},
		host:        "127.0.0.1",
		port:        "1",
		isCleartext: true,
		hybridBrain: carrier.NewHybridTransportBrain(),
		ctx:         ctx,
		cancel:      cancel,
	}
	s.lastH2WarmNs.Store(time.Now().UnixNano())

	// Second concurrent stream must isolate onto lane 1 even before lane 1 prewarm finishes.
	s.h2LaneStreams[0].Store(1)
	s.activeStreams.Store(1)
	if got := s.pickAdaptiveH2Lane(); got != 1 {
		t.Fatalf("expected second stream to isolate onto lane 1 when lane 0 is active, got lane %d", got)
	}

	// Under bulk load on lanes 0 and 1, interactive streams must escape onto clean lanes 2 or 3.
	s.h2LaneBulk[0].Store(1)
	s.h2LaneStreams[1].Store(1)
	s.h2LaneBulk[1].Store(1)
	s.activeStreams.Store(2)
	if got := s.pickAdaptiveH2Lane(); got != 2 && got != 3 {
		t.Fatalf("expected interactive stream to escape bulk lanes 0..1 to lane 2 or 3, got lane %d", got)
	}
}
