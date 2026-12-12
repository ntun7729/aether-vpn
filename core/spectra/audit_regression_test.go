package spectra

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

type failingRW struct {
	hdr http.Header
	err error
}

func (f *failingRW) Header() http.Header {
	if f.hdr == nil {
		f.hdr = make(http.Header)
	}
	return f.hdr
}
func (f *failingRW) WriteHeader(int) {}
func (f *failingRW) Flush()          {}
func (f *failingRW) Write(p []byte) (int, error) {
	return 0, f.err
}

func newTestServerCipherPair(t *testing.T) (*StreamCipher, *StreamCipher) {
	t.Helper()
	var key [32]byte
	var salt [12]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	for i := range salt {
		salt[i] = byte(i + 11)
	}
	cli, err := NewStreamCipher(key, salt[:], acrypto.CipherXChaCha20, false, "data")
	if err != nil {
		t.Fatalf("client cipher: %v", err)
	}
	srv, err := NewStreamCipher(key, salt[:], acrypto.CipherXChaCha20, true, "data")
	if err != nil {
		t.Fatalf("server cipher: %v", err)
	}
	return cli, srv
}

// F02: Server Close() must immediately unblock a blocked io.Pipe upload reader.
func TestAuditF02CloseUnblocksServerRead(t *testing.T) {
	_, srvSC := newTestServerCipherPair(t)
	pr, pw := io.Pipe()
	defer pw.Close()

	st := newServerHTTPStream(context.Background(), pr, &failingRW{}, &failingRW{}, Address{Host: "example.com", Port: 443}, srvSC, false, false, nil, nil, nil, nil, nil)
	done := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, err := st.Read(buf[:])
		done <- err
	}()

	time.Sleep(15 * time.Millisecond)
	_ = st.Close()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after Close(), got nil")
		}
	case <-time.After(150 * time.Millisecond):
		t.Fatal("server Read remained blocked after Close()")
	}
}

// F04: Server SetReadDeadline must unblock an unsupported reader (io.Pipe) within deadline.
func TestAuditF04ServerReadDeadlineUnblocksPipe(t *testing.T) {
	_, srvSC := newTestServerCipherPair(t)
	pr, pw := io.Pipe()
	defer pw.Close()

	st := newServerHTTPStream(context.Background(), pr, &failingRW{}, &failingRW{}, Address{Host: "example.com", Port: 443}, srvSC, false, false, nil, nil, nil, nil, nil)
	defer st.Close()

	_ = st.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	t0 := time.Now()
	var buf [64]byte
	_, err := st.Read(buf[:])
	elapsed := time.Since(t0)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %T: %v", err, err)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("server Read outlasted 40ms deadline: elapsed=%v", elapsed)
	}
}

// F06: Truncated header/payload must return io.ErrUnexpectedEOF, never clean io.EOF.
func TestAuditF06PartialFrameReturnsUnexpectedEOF(t *testing.T) {
	cliSC, srvSC := newTestServerCipherPair(t)
	wire, err := cliSC.EncodeChunk(nil, []byte("hello-spectra"), 0, 0)
	if err != nil {
		t.Fatalf("EncodeChunk: %v", err)
	}

	// 1. 1-byte truncated header
	st1 := newServerHTTPStream(context.Background(), bytes.NewReader(wire[:1]), &failingRW{}, &failingRW{}, Address{}, srvSC, false, false, nil, nil, nil, nil, nil)
	var buf [64]byte
	if _, rerr := st1.Read(buf[:]); !errors.Is(rerr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on 1-byte header, got %v", rerr)
	}

	// 2. Full 5-byte header, 0-byte body (truncated payload/tag)
	_, srvSC2 := newTestServerCipherPair(t)
	st2 := newServerHTTPStream(context.Background(), bytes.NewReader(wire[:5]), &failingRW{}, &failingRW{}, Address{}, srvSC2, false, false, nil, nil, nil, nil, nil)
	if _, rerr := st2.Read(buf[:]); !errors.Is(rerr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on truncated body, got %v", rerr)
	}

	// 3. Clean 0-byte EOF between frames still returns io.EOF
	_, srvSC3 := newTestServerCipherPair(t)
	st3 := newServerHTTPStream(context.Background(), bytes.NewReader(nil), &failingRW{}, &failingRW{}, Address{}, srvSC3, false, false, nil, nil, nil, nil, nil)
	if _, rerr := st3.Read(buf[:]); !errors.Is(rerr, io.EOF) {
		t.Fatalf("expected io.EOF on clean empty reader, got %v", rerr)
	}
}

// F09: CloseWrite must propagate FIN write failures instead of returning nil.
func TestAuditF09CloseWritePropagatesError(t *testing.T) {
	_, srvSC := newTestServerCipherPair(t)
	want := errors.New("broken pipe")
	rw := &failingRW{err: want}
	st := newServerHTTPStream(context.Background(), bytes.NewReader(nil), rw, rw, Address{}, srvSC, false, false, nil, nil, nil, nil, nil)
	if err := st.CloseWrite(); !errors.Is(err, want) {
		t.Fatalf("expected CloseWrite error %v, got %v", want, err)
	}
}

// R02: Concurrent UpdateResolveIP and lane selection / URL generation must be race-free.
func TestAuditR02ConcurrentUpdateResolveIPAndLanePick(t *testing.T) {
	s := &ClientSession{
		ep:          carrier.Endpoint{Name: "cf", URL: "https://edge.example/ws/sync", ResolveIP: "1.1.1.1"},
		baseURL:     "https://edge.example/ws/sync",
		host:        "edge.example",
		port:        "443",
		dialTimeout: time.Second,
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			if i%2 == 0 {
				s.UpdateResolveIP("104.16.1.1")
			} else {
				s.UpdateResolveIP("104.16.1.2")
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = s.pickAdaptiveH2Lane()
			_ = s.pickAdaptiveH3Lane()
			_ = s.nextEdgeURL()
		}
	}()
	wg.Wait()
}

// R07: Assigning SetReadDeadline AFTER Read() has already blocked on an unsupported reader must unblock!
func TestAuditR07DynamicServerReadDeadlineAfterBlock(t *testing.T) {
	_, srvSC := newTestServerCipherPair(t)
	pr, pw := io.Pipe()
	defer pw.Close()

	st := newServerHTTPStream(context.Background(), pr, &failingRW{}, &failingRW{}, Address{Host: "example.com", Port: 443}, srvSC, false, false, nil, nil, nil, nil, nil)
	defer st.Close()

	done := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, err := st.Read(buf[:])
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	_ = st.SetReadDeadline(time.Now().Add(40 * time.Millisecond))

	select {
	case err := <-done:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout error, got %v", err)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("Spectra server Read missed dynamic SetReadDeadline assigned after blocking")
	}
}

// R08: setUploadCancel(nil) on upload handler exit MUST block until any in-flight teardown
// cancelUL callback finishes, guaranteeing ResponseWriter is never touched after handler return.
func TestAuditR08SplitUploadCancelJoinedBeforeHandlerReturn(t *testing.T) {
	pair := &splitPendingPair{
		ulPipe:    newAsyncPipe(4096),
		createdAt: time.Now(),
	}
	started := make(chan struct{})
	var finished atomic.Bool
	pair.setUploadCancel(func() {
		close(started)
		time.Sleep(60 * time.Millisecond)
		finished.Store(true)
	})

	go pair.teardown()
	<-started

	// Handler unregisters while cancelUL is mid-execution: MUST wait until finished == true!
	pair.setUploadCancel(nil)
	if !finished.Load() {
		t.Fatal("Spectra setUploadCancel(nil) returned before in-flight cancelUL finished (R08)")
	}
}
