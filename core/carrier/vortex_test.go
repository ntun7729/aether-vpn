package carrier

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func startVortexTestServer(t *testing.T, psk []byte, bufferPostUntilEOF bool) (*httptest.Server, chan *VortexServerCarrier) {
	t.Helper()
	var mu sync.Mutex
	carriers := make(map[string]*VortexServerCarrier)
	accepted := make(chan *VortexServerCarrier, 8)

	mux := http.NewServeMux()
	mux.HandleFunc("/ws/sync/vortex", func(w http.ResponseWriter, r *http.Request) {
		vid := r.URL.Query().Get("id")
		mode := r.URL.Query().Get("m")
		switch {
		case mode == "one" && r.Method == http.MethodPost:
			flusher := w.(http.Flusher)
			vc := NewVortexServerCarrier(r.Context(), w, flusher, Endpoint{Transport: "vortex"}, vid, psk, r.URL.Query().Get("xm") == "1", true)
			mu.Lock()
			carriers[vid] = vc
			mu.Unlock()
			defer func() {
				_ = vc.Close()
				vc.WaitWriter()
			}()
			w.Header().Set("Content-Type", "application/octet-stream")
			if vc.WireMasked() {
				w.Header().Set("X-Wire-Mask", "1")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(vortexPreambleOne))
			flusher.Flush()
			vc.StartDownlink()
			go func() {
				_ = vc.FeedStream(r.Context(), r.Body, "one", true)
				_ = vc.Close()
			}()
			accepted <- vc
			vc.WaitWriter()

		case mode == "dl" && r.Method == http.MethodGet:
			flusher := w.(http.Flusher)
			vc := NewVortexServerCarrier(r.Context(), w, flusher, Endpoint{Transport: "vortex"}, vid, psk, r.URL.Query().Get("xm") == "1", false)
			mu.Lock()
			carriers[vid] = vc
			mu.Unlock()
			defer func() {
				_ = vc.Close()
				vc.WaitWriter()
			}()
			w.Header().Set("Content-Type", "application/octet-stream")
			if vc.WireMasked() {
				w.Header().Set("X-Wire-Mask", "1")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(vortexPreambleSplit))
			flusher.Flush()
			vc.StartDownlink()
			accepted <- vc
			vc.WaitWriter()

		case mode == "ul" && r.Method == http.MethodPost:
			mu.Lock()
			vc := carriers[vid]
			mu.Unlock()
			if vc == nil {
				w.WriteHeader(http.StatusGone)
				return
			}
			if bufferPostUntilEOF {
				// Simulate a strict CDN POP/WAF that buffers POST bodies until EOF!
				var buf bytes.Buffer
				_, _ = buf.ReadFrom(r.Body)
				_ = vc.FeedStream(r.Context(), &buf, r.URL.Query().Get("s"), false)
			} else {
				_ = vc.FeedStream(r.Context(), r.Body, r.URL.Query().Get("s"), false)
			}
			w.WriteHeader(http.StatusNoContent)

		case mode == "pkt" && r.Method == http.MethodPost:
			mu.Lock()
			vc := carriers[vid]
			mu.Unlock()
			if vc == nil {
				w.WriteHeader(http.StatusGone)
				return
			}
			_ = vc.FeedZeroHoLBurst(r.Context(), r.Body, r.URL.Query().Get("n"))
			w.WriteHeader(http.StatusNoContent)
		}
	})

	h2s := &http2.Server{}
	srv := httptest.NewServer(h2c.NewHandler(mux, h2s))
	t.Cleanup(srv.Close)
	return srv, accepted
}

func TestVortexStreamOneAndWireMask(t *testing.T) {
	psk := []byte("v15-test-psk-secret-value")
	srv, accepted := startVortexTestServer(t, psk, false)

	ep := Endpoint{
		Name:      "local-h2c",
		URL:       srv.URL + "/ws/sync",
		Transport: "vortex",
		ALPNMode:  "h2",
		WireMask:  true,
		PSK:       string(psk),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c, err := DialVortex(ctx, ep, 4*time.Second)
	if err != nil {
		t.Fatalf("DialVortex stream-one failed: %v", err)
	}
	defer c.Close()

	vc := c.(*VortexCarrier)
	if vc.ActiveMode() != "stream-one" {
		t.Fatalf("expected stream-one mode on direct h2c, got %q", vc.ActiveMode())
	}

	sc := <-accepted
	defer sc.Close()

	// Round-trip both small express and 48 KB bulk frames with WireMask active!
	for _, sz := range []int{96, 4096, 49152} {
		msg := make([]byte, sz)
		_, _ = rand.Read(msg)
		if err := c.WritePacketPriority(append([]byte(nil), msg...), sz < 1024); err != nil {
			t.Fatalf("client write (%dB) failed: %v", sz, err)
		}
		got, err := sc.ReadPacket()
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("server read mismatch (%dB): err=%v eq=%v", sz, err, bytes.Equal(got, msg))
		}
		if err := sc.WritePacketPriority(append([]byte(nil), msg...), sz < 1024); err != nil {
			t.Fatalf("server write (%dB) failed: %v", sz, err)
		}
		back, err := c.ReadPacket()
		if err != nil || !bytes.Equal(back, msg) {
			t.Fatalf("client read mismatch (%dB): err=%v eq=%v", sz, err, bytes.Equal(back, msg))
		}
	}
}

func TestVortexAutoProbesStreamUpAndFallback0HoLBurst(t *testing.T) {
	psk := []byte("v15-test-psk-secret-value")

	for _, tc := range []struct {
		name     string
		buffered bool
		wantMode string
	}{
		{"ZeroBufferingEdge_StreamUp", false, "stream-up"},
		{"BufferingEdge_AutoFallback0HoL", true, "burst-0hol"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, accepted := startVortexTestServer(t, psk, tc.buffered)
			u, host, port, err := buildVortexURL(Endpoint{URL: srv.URL + "/ws/sync"})
			if err != nil {
				t.Fatal(err)
			}
			ep := Endpoint{
				Name:      "cf-sim",
				URL:       srv.URL + "/ws/sync",
				Transport: "vortex",
				WireMask:  true,
				PSK:       string(psk),
			}
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()

			c, err := dialVortexSplitH2(ctx, ep, u, host, port, 4*time.Second)
			if err != nil {
				t.Fatalf("dialVortexSplitH2 failed: %v", err)
			}
			defer c.Close()

			sc := <-accepted
			defer sc.Close()

			// Echo loop on server
			go func() {
				for {
					pkt, err := sc.ReadPacket()
					if err != nil {
						return
					}
					if err := sc.WritePacket(pkt); err != nil {
						return
					}
				}
			}()

			// First packet triggers auto-probe; subsequent packets verify full bidirectional flow!
			for i := 0; i < 6; i++ {
				msg := []byte(strings.Repeat("VORTEX-DATA-", 128+i*32))
				if err := c.WritePacketPriority(append([]byte(nil), msg...), i == 0); err != nil {
					t.Fatalf("write #%d failed: %v", i, err)
				}
				got, err := c.ReadPacket()
				if err != nil || !bytes.Equal(got, msg) {
					t.Fatalf("echo #%d mismatch: err=%v len=%d/%d", i, err, len(got), len(msg))
				}
			}

			vc := c.(*VortexCarrier)
			if vc.ActiveMode() != tc.wantMode {
				t.Fatalf("got mode %q, want %q", vc.ActiveMode(), tc.wantMode)
			}
		})
	}
}

func TestClientHelloRuntimeTuningRoundTripAndLegacyCompat(t *testing.T) {
	psk := []byte("v15-runtime-tuning-test-psk")
	var sid [16]byte
	var pub [32]byte
	_, _ = rand.Read(sid[:])
	_, _ = rand.Read(pub[:])

	want := RuntimeTuning{
		Present:         true,
		WindowProfile:   "gaming",
		StripedMode:     "pinned",
		PaddingMode:     "stealth",
		MorphMode:       "phantom",
		FECMode:         "always",
		RedundantCtrl:   true,
		AsymmetricSwarm: true,
	}
	wire := EncodeClientHello(ClientHello{
		Version:    5,
		Mode:       ModeNewSession,
		CipherID:   1,
		SessionID:  sid,
		PubKey:     pub,
		Timestamp:  time.Now().Unix(),
		BlindedSID: true,
		Tuning:     want,
	}, psk)

	got, err := DecodeClientHello(wire, psk)
	if err != nil {
		t.Fatalf("DecodeClientHello failed: %v", err)
	}
	if got.Tuning != want {
		t.Fatalf("Tuning mismatch: got %+v, want %+v", got.Tuning, want)
	}

	// Legacy ClientHello without Tuning must decode cleanly with Tuning.Present == false
	legacyWire := EncodeClientHello(ClientHello{
		Version:    5,
		Mode:       ModeNewSession,
		CipherID:   0,
		SessionID:  sid,
		PubKey:     pub,
		Timestamp:  time.Now().Unix(),
		BlindedSID: true,
	}, psk)
	gotLegacy, err := DecodeClientHello(legacyWire, psk)
	if err != nil {
		t.Fatalf("legacy DecodeClientHello failed: %v", err)
	}
	if gotLegacy.Tuning.Present {
		t.Fatalf("legacy ClientHello unexpectedly decoded Tuning: %+v", gotLegacy.Tuning)
	}
}
