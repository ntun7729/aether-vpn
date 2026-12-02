package carrier

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func newH2CTestServer(h http.Handler) *httptest.Server {
	return httptest.NewServer(h2c.NewHandler(h, &http2.Server{
		MaxReadFrameSize:             256 * 1024,
		MaxUploadBufferPerConnection: 4 << 20,
		MaxUploadBufferPerStream:     2 << 20,
	}))
}

func TestSmoothStreamTurboProfiles(t *testing.T) {
	profiles := []TurboProfile{ProfileH2, ProfileXHTTP, ProfileGRPC, ProfileRPC, ProfileWSH2, ProfileAsset}
	for _, prof := range profiles {
		prof := prof
		t.Run(prof.Name, func(t *testing.T) {
			var mu sync.Mutex
			carriers := make(map[string]*TurboServerCarrier)

			srv := newH2CTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := r.URL.Query().Get("id")
				if r.Method == http.MethodPost {
					mu.Lock()
					sc := carriers[id]
					mu.Unlock()
					if sc == nil {
						http.Error(w, "gone", http.StatusGone)
						return
					}
					seq, _ := strconv.ParseUint(r.URL.Query().Get("seq"), 10, 64)
					if err := sc.FeedPostBody(r.Body, seq); err != nil {
						http.Error(w, err.Error(), http.StatusGone)
						return
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}
				flusher := w.(http.Flusher)
				turboSeq := r.URL.Query().Get("v") == "2"
				sc := NewTurboServerCarrier(r.Context(), w, flusher, Endpoint{Transport: prof.Name}, prof, turboSeq)
				mu.Lock()
				carriers[id] = sc
				mu.Unlock()
				defer sc.WaitWriter()

				w.Header().Set("Content-Type", prof.ContentType)
				if turboSeq {
					w.Header().Set("X-Turbo-Streams", "1")
				}
				w.WriteHeader(http.StatusOK)
				if len(prof.Preamble) > 0 {
					_, _ = w.Write(prof.Preamble)
				}
				flusher.Flush()
				sc.StartDownlink()

				for {
					pkt, err := sc.ReadPacket()
					if err != nil {
						return
					}
					if err := sc.WritePacketPriority(pkt, len(pkt) < 512); err != nil {
						return
					}
				}
			}))
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cc, err := DialTurbo(ctx, Endpoint{URL: srv.URL + "/ws/sync"}, 3*time.Second, prof)
			if err != nil {
				t.Fatalf("DialTurbo(%s): %v", prof.Name, err)
			}
			defer cc.Close()

			const N = 40
			for i := 0; i < N; i++ {
				payload := bytes.Repeat([]byte{byte(i + 1)}, 64+(i%5)*1024)
				if err := cc.WritePacketPriority(payload, i%3 == 0); err != nil {
					t.Fatalf("WritePacket %d: %v", i, err)
				}
			}
			for i := 0; i < N; i++ {
				got, err := cc.ReadPacket()
				if err != nil {
					t.Fatalf("ReadPacket %d: %v", i, err)
				}
				if len(got) < 64 {
					t.Fatalf("short packet %d: %d", i, len(got))
				}
			}
		})
	}
}

func TestSmoothStreamMediaAndBurst(t *testing.T) {
	t.Run("media", func(t *testing.T) {
		var mu sync.Mutex
		carriers := make(map[string]*MediaServerCarrier)
		srv := newH2CTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := r.URL.Query().Get("id")
			if r.Method == http.MethodPost {
				mu.Lock()
				mc := carriers[id]
				mu.Unlock()
				if mc == nil {
					http.Error(w, "gone", http.StatusGone)
					return
				}
				seq, _ := strconv.ParseUint(r.URL.Query().Get("seq"), 10, 64)
				if err := mc.FeedPostBody(r.Body, seq); err != nil {
					http.Error(w, err.Error(), http.StatusGone)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			flusher := w.(http.Flusher)
			prof := r.URL.Query().Get("p")
			spec := GetMediaProfileSpec(prof)
			mc := NewMediaServerCarrier(r.Context(), w, flusher, Endpoint{Transport: "media"}, prof)
			mu.Lock()
			carriers[id] = mc
			mu.Unlock()
			defer mc.WaitWriter()

			w.Header().Set("Content-Type", spec.ContentType)
			w.Header().Set("X-Media-Streams", "1")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(spec.Preamble[:])
			flusher.Flush()
			mc.StartDownlink()
			for {
				pkt, err := mc.ReadPacket()
				if err != nil {
					return
				}
				if err := mc.WritePacket(pkt); err != nil {
					return
				}
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cc, err := DialMedia(ctx, Endpoint{URL: srv.URL + "/ws/sync", MediaProfile: "google_video"}, 3*time.Second)
		if err != nil {
			t.Fatalf("DialMedia: %v", err)
		}
		defer cc.Close()

		for i := 0; i < 30; i++ {
			msg := bytes.Repeat([]byte{byte(i + 7)}, 2048)
			if err := cc.WritePacket(msg); err != nil {
				t.Fatalf("WritePacket: %v", err)
			}
		}
		for i := 0; i < 30; i++ {
			got, err := cc.ReadPacket()
			if err != nil {
				t.Fatalf("ReadPacket %d: %v", i, err)
			}
			if len(got) != 2048 {
				t.Fatalf("unexpected len %d", len(got))
			}
		}
	})

	for _, bp := range []BurstProfile{ProfileRange, ProfileDoH, ProfilePulseBurst} {
		bp := bp
		t.Run("burst_"+bp.Name, func(t *testing.T) {
			var mu sync.Mutex
			carriers := make(map[string]*BurstServerCarrier)
			srv := newH2CTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := r.URL.Query().Get("id")
				m := r.URL.Query().Get("m")
				if m == "init" {
					bc := NewBurstServerCarrier(Endpoint{Transport: bp.Name}, bp)
					mu.Lock()
					carriers[id] = bc
					mu.Unlock()
					go func() {
						defer bc.Close()
						for {
							pkt, err := bc.ReadPacket()
							if err != nil {
								return
							}
							if err := bc.WritePacket(pkt); err != nil {
								return
							}
						}
					}()
					w.Header().Set("Content-Type", bp.ContentType)
					w.WriteHeader(http.StatusOK)
					return
				}
				mu.Lock()
				bc := carriers[id]
				mu.Unlock()
				if bc == nil {
					http.Error(w, "gone", http.StatusGone)
					return
				}
				if m == "u" {
					seq, _ := strconv.ParseUint(r.URL.Query().Get("s"), 10, 64)
					_ = bc.FeedPostBody(r.Body, seq)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				bc.WriteDownlinkBurst(r.Context(), w, r)
			}))
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cc, err := DialBurst(ctx, Endpoint{URL: srv.URL + "/ws/sync"}, 3*time.Second, bp)
			if err != nil {
				t.Fatalf("DialBurst(%s): %v", bp.Name, err)
			}
			defer cc.Close()

			for i := 0; i < 20; i++ {
				msg := bytes.Repeat([]byte{byte(i + 3)}, 1024)
				if err := cc.WritePacket(msg); err != nil {
					t.Fatalf("WritePacket: %v", err)
				}
			}
			for i := 0; i < 20; i++ {
				got, err := cc.ReadPacket()
				if err != nil {
					t.Fatalf("ReadPacket %d: %v", i, err)
				}
				if len(got) != 1024 {
					t.Fatalf("unexpected len %d", len(got))
				}
			}
		})
	}
}
