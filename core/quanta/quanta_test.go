package quanta

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

func startH2CTestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.Protocols = p
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestQuantaAllCiphersAndPQLevels(t *testing.T) {
	const psk = "quanta-test-psk-0123456789abcdef"

	qSrv := NewServer(
		[]byte(psk),
		nil,
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
		nil,
		nil,
		nil,
	)
	defer qSrv.CloseAll()

	mux := http.NewServeMux()
	mux.Handle("/ws/sync/q", qSrv)
	ts := startH2CTestServer(t, mux)

	ciphers := []struct {
		name string
		id   byte
	}{
		{"xchacha20", acrypto.CipherXChaCha20},
		{"aes256gcm", acrypto.CipherAES256GCM},
		{"aes128gcm", acrypto.CipherAES128GCM},
		{"chacha20", acrypto.CipherChaCha20},
		{"none", acrypto.CipherNone},
	}
	pqLevels := []string{"1024", "768", "off"}

	for i, tc := range ciphers {
		pq := pqLevels[i%len(pqLevels)]
		t.Run(tc.name+"_pq_"+pq, func(t *testing.T) {
			ep := carrier.Endpoint{
				Name:      "test-quanta",
				URL:       ts.URL + "/ws/sync",
				Transport: "quanta",
			}
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()

			sess, err := DialSession(ctx, ep, HandshakeConfig{
				PSK:      []byte(psk),
				CipherID: tc.id,
				PQLevel:  pq,
				Tuning: carrier.RuntimeTuning{
					Present:       true,
					PaddingMode:   "balanced",
					MorphMode:     "https",
					WindowProfile: "auto",
				},
			}, 5*time.Second, nil)
			if err != nil {
				t.Fatalf("DialSession failed: %v", err)
			}
			defer sess.Close()

			st, err := sess.OpenStream(ctx, "echo.example.com", 443)
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			payload := make([]byte, 48*1024)
			_, _ = rand.Read(payload)

			wErr := make(chan error, 1)
			go func() {
				if _, err := st.Write(payload); err != nil {
					wErr <- err
					return
				}
				wErr <- st.CloseWrite()
			}()

			got, rerr := io.ReadAll(st)
			_ = st.Close()
			if rerr != nil {
				t.Fatalf("ReadAll: %v", rerr)
			}
			if err := <-wErr; err != nil {
				t.Fatalf("Write/CloseWrite: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch: got %d want %d", len(got), len(payload))
			}

			stats := sess.Stats(0)
			if stats.PQActive != (pq != "off") {
				t.Fatalf("PQActive=%v want %v", stats.PQActive, pq != "off")
			}
			if stats.TxBytes < uint64(len(payload)) || stats.RxBytes < uint64(len(payload)) {
				t.Fatalf("unexpected byte stats: tx=%d rx=%d", stats.TxBytes, stats.RxBytes)
			}
		})
	}
}

func TestQuanta24ConcurrentZeroHoLStreamsAndServerSpeaksFirst(t *testing.T) {
	const psk = "quanta-burst-24-streams-psk"

	qSrv := NewServer(
		[]byte(psk),
		nil,
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			if addr.Host == "banner.ssh.test" {
				_, _ = st.Write([]byte("SSH-2.0-AetherQuanta\r\n"))
				_ = st.CloseWrite()
				return
			}
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
		nil,
		nil,
		nil,
	)
	defer qSrv.CloseAll()

	mux := http.NewServeMux()
	mux.Handle("/ws/sync/q", qSrv)
	ts := startH2CTestServer(t, mux)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := DialSession(ctx, carrier.Endpoint{
		Name: "burst", URL: ts.URL + "/ws/sync", Transport: "quanta",
	}, HandshakeConfig{PSK: []byte(psk), CipherID: acrypto.CipherXChaCha20, PQLevel: "768"}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer sess.Close()

	// 1. Server-speaks-first (Read called BEFORE any Write -> must NOT deadlock!)
	bannerSt, err := sess.OpenStream(ctx, "banner.ssh.test", 22)
	if err != nil {
		t.Fatalf("OpenStream banner: %v", err)
	}
	banner, err := io.ReadAll(bannerSt)
	_ = bannerSt.Close()
	if err != nil || string(banner) != "SSH-2.0-AetherQuanta\r\n" {
		t.Fatalf("server-speaks-first failed: got %q err=%v", string(banner), err)
	}

	// 2. 24 simultaneous independent 1:1 streams in parallel!
	const N = 24
	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := sess.OpenStream(ctx, "cdn.manhua.test", uint16(443+idx))
			if err != nil {
				t.Errorf("stream %d open: %v", idx, err)
				failed.Add(1)
				return
			}
			msg := make([]byte, 16*1024+idx*333)
			_, _ = rand.Read(msg)
			go func() {
				_, _ = st.Write(msg)
				_ = st.CloseWrite()
			}()
			got, rerr := io.ReadAll(st)
			_ = st.Close()
			if rerr != nil || !bytes.Equal(got, msg) {
				t.Errorf("stream %d mismatch: rerr=%v got=%d want=%d", idx, rerr, len(got), len(msg))
				failed.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Fatalf("%d/%d parallel streams failed", failed.Load(), N)
	}
}

func TestQuantaUDPSyncRekeyAndSecurityDecoy(t *testing.T) {
	const psk = "quanta-ctrl-rekey-security-psk"

	qSrv := NewServer(
		[]byte(psk),
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<!doctype html><html><body>HoneyTrap</body></html>"))
		},
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			_, _ = io.Copy(st, st)
			_ = st.CloseWrite()
		},
		func(sess *ServerSession, flowID uint32, addr Address, payload []byte) {
			// Echo UDP back
			_ = sess.SendUDP(flowID, addr.Host, addr.Port, append([]byte("pong:"), payload...))
		},
		func(sess *ServerSession, payload []byte) {
			// Echo ConfigSync Ack
			_ = sess.SendConfigSync(append([]byte("ack:"), payload...))
		},
		nil,
	)
	defer qSrv.CloseAll()

	mux := http.NewServeMux()
	mux.Handle("/ws/sync/q", qSrv)
	ts := startH2CTestServer(t, mux)

	// 1. Active prober (GET & bogus POST) MUST get HTML HoneyTrap decoy!
	getResp, err := http.Get(ts.URL + "/ws/sync/q?m=ctrl")
	if err != nil {
		t.Fatalf("GET probe: %v", err)
	}
	_ = getResp.Body.Close()
	if !carrier.IsHTMLDecoyResponse(getResp) {
		t.Fatalf("expected HTML decoy for GET probe, got CT=%q", getResp.Header.Get("Content-Type"))
	}
	badPost, err := http.Post(ts.URL+"/ws/sync/q?m=s", "application/grpc", bytes.NewReader([]byte("not-a-valid-open-header-at-all-01234567890123456789")))
	if err != nil {
		t.Fatalf("bad POST probe: %v", err)
	}
	_ = badPost.Body.Close()
	if !carrier.IsHTMLDecoyResponse(badPost) {
		t.Fatalf("expected HTML decoy for bogus POST probe, got CT=%q", badPost.Header.Get("Content-Type"))
	}

	// 2. Connect real session, verify UDP + Sync + Live Epoch Rekey + Post-Rekey Stream!
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sess, err := DialSession(ctx, carrier.Endpoint{
		Name: "ctrl", URL: ts.URL + "/ws/sync", Transport: "quanta",
	}, HandshakeConfig{PSK: []byte(psk), CipherID: acrypto.CipherAES256GCM, PQLevel: "1024"}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer sess.Close()

	udpCh := make(chan []byte, 1)
	syncCh := make(chan []byte, 1)
	sess.SetHandlers(
		func(flowID uint32, addr Address, payload []byte) {
			if flowID == 42 {
				udpCh <- payload
			}
		},
		func(payload []byte) {
			syncCh <- payload
		},
	)

	if err := sess.SendUDP(42, "1.1.1.1", 53, []byte("dns-q")); err != nil {
		t.Fatalf("SendUDP: %v", err)
	}
	select {
	case got := <-udpCh:
		if string(got) != "pong:dns-q" {
			t.Fatalf("UDP mismatch: %q", string(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("UDP timed out")
	}

	if err := sess.SendConfigSync([]byte(`{"sync_seq":99}`)); err != nil {
		t.Fatalf("SendConfigSync: %v", err)
	}
	select {
	case got := <-syncCh:
		if string(got) != `ack:{"sync_seq":99}` {
			t.Fatalf("Sync mismatch: %q", string(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Sync timed out")
	}

	// 3. Trigger live forward-secret epoch rekey (Epoch 1 -> Epoch 2)
	if err := sess.TriggerRekey(); err != nil {
		t.Fatalf("TriggerRekey: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for sess.CurrentEpoch() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if sess.CurrentEpoch() != 2 {
		t.Fatalf("expected epoch 2 after rekey, got %d", sess.CurrentEpoch())
	}

	// Open a fresh 0-RTT stream under Epoch 2!
	st, err := sess.OpenStream(ctx, "post-rekey.test", 443)
	if err != nil {
		t.Fatalf("OpenStream post-rekey: %v", err)
	}
	want := []byte("hello-epoch-2-forward-secret")
	go func() {
		_, _ = st.Write(want)
		_ = st.CloseWrite()
	}()
	got, err := io.ReadAll(st)
	_ = st.Close()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("post-rekey echo failed: got=%q err=%v", string(got), err)
	}

	// 4. ProbeEndpoint helper
	rtt, mode, err := ProbeEndpoint(ctx, carrier.Endpoint{
		Name: "probe", URL: ts.URL + "/ws/sync", Transport: "quanta",
	}, HandshakeConfig{PSK: []byte(psk), CipherID: acrypto.CipherXChaCha20, PQLevel: "768"}, 4*time.Second)
	if err != nil || rtt < 1 || mode != "quanta-h2" {
		t.Fatalf("ProbeEndpoint failed: rtt=%d mode=%q err=%v", rtt, mode, err)
	}

	// 5. Unsupported edge (e.g. HTML decoy / CF Worker rejection) returns ErrUnsupportedEdge
	decoySrv := startH2CTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>worker decoy</html>"))
	}))
	_, uerr := DialSession(ctx, carrier.Endpoint{
		Name: "worker", URL: decoySrv.URL + "/ws/sync", Transport: "quanta",
	}, HandshakeConfig{PSK: []byte(psk), CipherID: acrypto.CipherXChaCha20, PQLevel: "768"}, 3*time.Second, nil)
	if !errors.Is(uerr, ErrUnsupportedEdge) {
		t.Fatalf("expected ErrUnsupportedEdge on decoy edge, got: %v", uerr)
	}
}

func TestQuantaZombieStreamAbortAndReadDeadline(t *testing.T) {
	const psk = "quanta-zombie-deadline-psk"
	serverStopped := make(chan error, 1)

	qSrv := NewServer(
		[]byte(psk),
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			if addr.Host == "silent.hold.test" {
				<-ctx.Done()
				return
			}
			chunk := make([]byte, 16*1024)
			for {
				if _, err := st.Write(chunk); err != nil {
					select {
					case serverStopped <- err:
					default:
					}
					return
				}
				time.Sleep(2 * time.Millisecond)
			}
		},
		nil, nil, nil,
	)
	defer qSrv.CloseAll()

	mux := http.NewServeMux()
	mux.Handle("/ws/sync/q", qSrv)
	ts := startH2CTestServer(t, mux)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sess, err := DialSession(ctx, carrier.Endpoint{
		Name: "z", URL: ts.URL + "/ws/sync", Transport: "quanta",
	}, HandshakeConfig{PSK: []byte(psk), CipherID: acrypto.CipherXChaCha20, PQLevel: "768"}, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer sess.Close()

	// 1. Verify SetReadDeadline unblocks Read on a silent Quanta stream promptly
	silent, err := sess.OpenStream(ctx, "silent.hold.test", 443)
	if err != nil {
		t.Fatalf("OpenStream silent: %v", err)
	}
	_ = silent.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	t0 := time.Now()
	_, rerr := silent.Read(make([]byte, 64))
	_ = silent.Close()
	if rerr == nil || time.Since(t0) > 1500*time.Millisecond {
		t.Fatalf("SetReadDeadline did not unblock promptly: err=%v elapsed=%v", rerr, time.Since(t0))
	}

	// 2. Verify client CloseWrite() + Close() aborts server endless download immediately!
	st, err := sess.OpenStream(ctx, "speed.cloudflare.com", 443)
	if err != nil {
		t.Fatalf("OpenStream download: %v", err)
	}
	_, _ = st.Write([]byte("GET /__down HTTP/1.1\r\n\r\n"))
	_ = st.CloseWrite()
	if _, err := io.ReadFull(st, make([]byte, 4096)); err != nil {
		t.Fatalf("initial read: %v", err)
	}
	_ = st.Close()

	select {
	case err := <-serverStopped:
		if err == nil {
			t.Fatal("expected non-nil error on Quanta server writer after client abort")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Quanta server kept streaming after client CloseWrite()+Close()!")
	}
}
