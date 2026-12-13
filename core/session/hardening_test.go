package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/proto"
)

// startReplayGuardedMockServer mirrors production aether-server with carrier.ReplayGuard enabled.
func startReplayGuardedMockServer(t *testing.T, psk string) (*httptest.Server, *carrier.ReplayGuard, func()) {
	srv, rg, _, kill := startReplayGuardedMockServerWithErrors(t, psk)
	return srv, rg, kill
}

func startReplayGuardedMockServerWithErrors(t *testing.T, psk string) (*httptest.Server, *carrier.ReplayGuard, *atomic.Value, func()) {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	rg := carrier.NewReplayGuard(240 * time.Second)
	var echoErr atomic.Value

	var mu sync.Mutex
	sessions := make(map[[16]byte]*Session)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c := carrier.WrapConn(conn, carrier.Endpoint{Name: "guarded-mock"})
		helloBytes, err := c.ReadPacket()
		if err != nil {
			_ = c.Close()
			return
		}
		ch, err := carrier.DecodeClientHello(helloBytes, []byte(psk))
		if err != nil {
			_ = c.Close()
			return
		}
		if !rg.CheckAndRecord(ch.AuthTag) {
			// Replay collision! Reject silently just like production server.
			_ = c.Close()
			return
		}

		if ch.Mode == carrier.ModeAttachCarrier {
			mu.Lock()
			sess, ok := sessions[ch.SessionID]
			mu.Unlock()
			if !ok {
				_ = c.WritePacket(carrier.EncodeServerHello(carrier.ServerHello{
					Version: proto.Version, Status: carrier.StatusUnknownSession,
				}, ch.SessionID, []byte(psk)))
				_ = c.Close()
				return
			}
			_ = c.WritePacket(carrier.EncodeServerHello(carrier.ServerHello{
				Version: proto.Version, Status: carrier.StatusOK,
			}, ch.SessionID, []byte(psk)))
			sess.AttachCarrier(c, nil)
			return
		}

		kp, _ := acrypto.GenerateKeyPair()
		cipher, _ := acrypto.DeriveSessionCipher([]byte(psk), kp.Private, ch.PubKey, ch.SessionID, true)
		_ = c.WritePacket(carrier.EncodeServerHello(carrier.ServerHello{
			Version: proto.Version, Status: carrier.StatusOK, PubKey: kp.Public,
		}, ch.SessionID, []byte(psk)))

		var sess *Session
		sess = New(ch.SessionID, cipher, true,
			func(ctx context.Context, st *Stream, addr proto.Address) error {
				sess.ConfirmStreamOpen(st)
				_, cerr := io.Copy(st, st)
				cwerr := st.CloseWrite()
				if cerr != nil {
					echoErr.CompareAndSwap(nil, cerr.Error())
				} else if cwerr != nil {
					echoErr.CompareAndSwap(nil, cwerr.Error())
				}
				return nil
			},
			func(flowID uint32, addr proto.Address, payload []byte) {
				_ = sess.SendUDP(flowID, addr.Host, addr.Port, payload)
			},
		)
		mu.Lock()
		sessions[ch.SessionID] = sess
		mu.Unlock()
		sess.AttachCarrier(c, nil)
	}))

	killAll := func() {
		mu.Lock()
		for id, s := range sessions {
			_ = s.Close()
			delete(sessions, id)
		}
		mu.Unlock()
		srv.CloseClientConnections()
		srv.Close()
	}
	return srv, rg, &echoErr, killAll
}

// TestP0_1_StreamCloseUnblocksBlockedWrite verifies that closing a stream while Write() is blocked
// on a zero send window immediately unblocks Write() without deadlocking on writeMu/winMu.
func TestP0_1_StreamCloseUnblocksBlockedWrite(t *testing.T) {
	s := New(NewSessionID(), nil, false, nil, nil)
	defer s.Close()
	st := newStream(s, 1, nil, true)
	st.sendWindow = 0 // Force Write() to block waiting for window credit

	writeDone := make(chan error, 1)
	go func() {
		_, err := st.Write([]byte("blocked-payload"))
		writeDone <- err
	}()

	time.Sleep(40 * time.Millisecond)
	closeDone := make(chan struct{})
	go func() {
		_ = st.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(1 * time.Second):
		t.Fatal("DEADLOCK: Stream.Close() blocked while Stream.Write() waited on zero send window!")
	}
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("expected Write() to return an error after Close()")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("DEADLOCK: Stream.Write() did not unblock after Stream.Close()!")
	}
}

// TestP0_2_ParallelCarriersPassReplayGuard verifies that parallel ModeAttachCarrier dials within
// the same second generate distinct random nonces and are NOT rejected by the server's ReplayGuard.
func TestP0_2_ParallelCarriersPassReplayGuard(t *testing.T) {
	psk := "replay-guard-parallel-psk"
	srv, _, kill := startReplayGuardedMockServer(t, psk)
	defer kill()

	mgr, err := NewClientManager(ClientConfig{
		PSK:      psk,
		Carriers: 4,
		Endpoints: []carrier.Endpoint{
			{Name: "primary", URL: "ws" + strings.TrimPrefix(srv.URL, "http"), Priority: 0},
		},
	}, nil)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && mgr.Stats().ActiveCarriers < 4 {
		time.Sleep(25 * time.Millisecond)
	}
	if got := mgr.Stats().ActiveCarriers; got != 4 {
		t.Fatalf("ReplayGuard collision! Expected all 4 parallel carriers to attach, got %d", got)
	}
}

// TestP0_3_AttachCarrierOnClosedSessionCallsOnDetach ensures AttachCarrier on a closed Session
// never leaks the carrier and always fires onDetach.
func TestP0_3_AttachCarrierOnClosedSessionCallsOnDetach(t *testing.T) {
	psk := "closed-attach-psk"
	srv, kill := startMockServer(t, psk)
	defer kill()

	c, err := carrier.DialWS(context.Background(), carrier.Endpoint{
		Name: "test", URL: "ws" + strings.TrimPrefix(srv.URL, "http"),
	}, 3*time.Second)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}

	s := New(NewSessionID(), nil, false, nil, nil)
	_ = s.Close()

	var detached atomic.Bool
	s.AttachCarrier(c, func(_ carrier.Conn, _ error) {
		detached.Store(true)
	})
	if !detached.Load() {
		t.Fatal("expected onDetach to be called when attaching to a closed session")
	}
	if !c.IsClosed() {
		t.Fatal("expected carrier to be closed when attached to a closed session")
	}
}

// TestP0_4_And_P0_8_ScaleDownAndMultiCarrierRekey tests live ScaleDownCarriers (without stream drop
// or carrier explosion) AND live multi-carrier RotateKeys() while streaming 2 MB concurrently.
func TestP0_4_And_P0_8_ScaleDownAndMultiCarrierRekey(t *testing.T) {
	runScaleDownAndRekeyCase(t, true, true)
}

// TestP0_4_ScaleDownAndRekeyFactorMatrix isolates neither, rotations-only, scale-down-only, and both
// with full server-copy, writer, rotation, and reader deadline verification.
func TestP0_4_ScaleDownAndRekeyFactorMatrix(t *testing.T) {
	cases := []struct {
		name      string
		doRotate  bool
		doScale   bool
	}{
		{"neither", false, false},
		{"rotations_only", true, false},
		{"scaledown_only", false, true},
		{"both", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runScaleDownAndRekeyCase(t, tc.doRotate, tc.doScale)
		})
	}
}

func runScaleDownAndRekeyCase(t *testing.T, doRotate, doScale bool) {
	t.Helper()
	psk := "scaledown-rekey-psk"
	srv, _, serverEchoErr, kill := startReplayGuardedMockServerWithErrors(t, psk)
	defer kill()

	mgr, err := NewClientManager(ClientConfig{
		PSK:      psk,
		Carriers: 4,
		Endpoints: []carrier.Endpoint{
			{Name: "primary", URL: "ws" + strings.TrimPrefix(srv.URL, "http"), Priority: 0},
		},
	}, nil)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && mgr.Stats().ActiveCarriers < 4 {
		time.Sleep(25 * time.Millisecond)
	}

	st, err := mgr.OpenStream(ctx, "rekey.test", 443)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer st.Close()
	payload := make([]byte, 2*1024*1024)
	_, _ = rand.Read(payload)

	sess, err := mgr.Session()
	if err != nil {
		t.Fatalf("session: %v", err)
	}

	rekeyErrCh := make(chan error, 2)
	go func() {
		time.Sleep(25 * time.Millisecond)
		if doRotate {
			rekeyErrCh <- sess.RotateKeys()
		} else {
			rekeyErrCh <- nil
		}
		time.Sleep(25 * time.Millisecond)
		if doScale {
			sess.ScaleDownCarriers(2)
		}
		time.Sleep(25 * time.Millisecond)
		if doRotate {
			rekeyErrCh <- sess.RotateKeys()
		} else {
			rekeyErrCh <- nil
		}
	}()

	writeErrCh := make(chan error, 1)
	go func() {
		_ = st.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if _, werr := st.Write(payload); werr != nil {
			writeErrCh <- werr
			return
		}
		writeErrCh <- st.CloseWrite()
	}()

	_ = st.SetReadDeadline(time.Now().Add(15 * time.Second))
	echoed, err := io.ReadAll(st)

	var werr, rerr1, rerr2 error
	waitErr := func(ch <-chan error, label string) error {
		select {
		case e := <-ch:
			return e
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not complete within 5s", label)
			return nil
		}
	}
	werr = waitErr(writeErrCh, "writer")
	rerr1 = waitErr(rekeyErrCh, "rekey1")
	rerr2 = waitErr(rekeyErrCh, "rekey2")
	srvErr, _ := serverEchoErr.Load().(string)

	if err != nil {
		st.readMu.Lock()
		nextSeq, finSeq, reordLen, rEOF := st.nextRecvSeq, st.finSeq, len(st.reorderBuf), st.readEOF
		st.readMu.Unlock()
		t.Fatalf("stream read failed (rotate=%v scale=%v): readErr=%v writeErr=%v rekey1=%v rekey2=%v srvErr=%q activeCarriers=%d gotBytes=%d nextSeq=%d finSeq=%d reorderQueued=%d readEOF=%v",
			doRotate, doScale, err, werr, rerr1, rerr2, srvErr, sess.ActiveCarriers(), len(echoed), nextSeq, finSeq, reordLen, rEOF)
	}
	if werr != nil {
		t.Fatalf("stream write/CloseWrite failed: %v (srvErr=%q)", werr, srvErr)
	}
	if rerr1 != nil || rerr2 != nil {
		t.Fatalf("RotateKeys failed: r1=%v r2=%v", rerr1, rerr2)
	}
	if srvErr != "" {
		t.Fatalf("mock server echo/CloseWrite failed: %s", srvErr)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("data mismatch: got %d bytes, want %d bytes", len(echoed), len(payload))
	}
}

// TestStreamReadDeadlineAndBufferOverflow verifies real SetReadDeadline timeout AND fail-closed
// reset when an unread stream exceeds MaxStreamBuffer.
func TestStreamReadDeadlineAndBufferOverflow(t *testing.T) {
	s := New(NewSessionID(), nil, false, nil, nil)
	defer s.Close()
	st := newStream(s, 7, nil, true)

	// 1. SetReadDeadline must return os.ErrDeadlineExceeded
	_ = st.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, 16)
	_, err := st.Read(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
	_ = st.SetReadDeadline(time.Time{})

	// 2. Exceeding MaxStreamBuffer must fail-closed (reset stream) instead of silently dropping data
	st2 := newStream(s, 8, nil, true)
	chunk := make([]byte, 64*1024)
	// Deliver > MaxStreamBuffer (16 MB) without reading
	for seq := uint64(1); seq <= uint64((MaxStreamBuffer/len(chunk))+5); seq++ {
		st2.deliverData(seq, chunk)
	}
	// Drain buffered data; eventually must hit reset error rather than hanging or returning clean EOF
	_, err = io.ReadAll(st2)
	if err == nil {
		t.Fatal("expected stream reset error on MaxStreamBuffer overflow, got nil (silent drop!)")
	}
}

// TestSoakAndGoroutineLeakCheck runs 32 concurrent TCP streams + UDP packets across 4 carriers,
// tears everything down, and verifies goroutine count returns to baseline.
func TestSoakAndGoroutineLeakCheck(t *testing.T) {
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	psk := "soak-goroutine-psk"
	srv, _, kill := startReplayGuardedMockServer(t, psk)

	var udpGot atomic.Int32
	mgr, err := NewClientManager(ClientConfig{
		PSK:      psk,
		Carriers: 4,
		Endpoints: []carrier.Endpoint{
			{Name: "primary", URL: "ws" + strings.TrimPrefix(srv.URL, "http"), Priority: 0},
		},
	}, func(_ uint32, _ proto.Address, _ []byte) {
		udpGot.Add(1)
	})
	if err != nil {
		kill()
		t.Fatalf("new manager: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := mgr.Start(ctx); err != nil {
		_ = mgr.Close()
		kill()
		t.Fatalf("start: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := mgr.OpenStream(ctx, "soak.example", 443)
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()
			msg := bytes.Repeat([]byte{byte(idx + 1)}, 32*1024)
			go func() {
				_, _ = st.Write(msg)
				_ = st.CloseWrite()
			}()
			got, err := io.ReadAll(st)
			if err != nil || !bytes.Equal(got, msg) {
				errCh <- errors.New("soak stream mismatch")
			}
		}(i)
	}
	for i := uint32(1); i <= 20; i++ {
		_ = mgr.SendUDP(i, "1.1.1.1", 53, []byte("udp-soak"))
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("soak error: %v", err)
	}

	_ = mgr.Close()
	kill()

	// Allow async teardown goroutines to finish and verify no goroutine leak
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+6 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: baseline=%d after_teardown=%d", baseGoroutines, runtime.NumGoroutine())
}
