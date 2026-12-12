package quanta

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

func newQuantaTestCiphers(t *testing.T) (*StreamCipher, *StreamCipher) {
	t.Helper()
	var key [32]byte
	var salt [12]byte
	for i := range key {
		key[i] = byte(i + 3)
	}
	for i := range salt {
		salt[i] = byte(i + 21)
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

// F02: Server Close() must unblock a blocked io.Pipe upload reader immediately.
func TestAuditF02QuantaCloseUnblocksServerRead(t *testing.T) {
	_, srvSC := newQuantaTestCiphers(t)
	pr, pw := io.Pipe()
	defer pw.Close()

	st := newServerStream(context.Background(), Address{Host: "example.com", Port: 443}, srvSC, pr, &failingRW{}, &failingRW{}, nil, nil, nil, nil)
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
		t.Fatal("quanta server Read remained blocked after Close()")
	}
}

// F06: Partial header/body frames must propagate io.ErrUnexpectedEOF, not clean io.EOF.
func TestAuditF06QuantaPartialFrameReturnsUnexpectedEOF(t *testing.T) {
	cliSC, srvSC := newQuantaTestCiphers(t)
	wire, err := cliSC.EncodeChunk(nil, []byte("hello-quanta"), 0, 0)
	if err != nil {
		t.Fatalf("EncodeChunk: %v", err)
	}

	st1 := newServerStream(context.Background(), Address{}, srvSC, bytes.NewReader(wire[:1]), &failingRW{}, &failingRW{}, nil, nil, nil, nil)
	var buf [64]byte
	if _, rerr := st1.Read(buf[:]); !errors.Is(rerr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on 1-byte header, got %v", rerr)
	}

	_, srvSC2 := newQuantaTestCiphers(t)
	st2 := newServerStream(context.Background(), Address{}, srvSC2, bytes.NewReader(wire[:3]), &failingRW{}, &failingRW{}, nil, nil, nil, nil)
	if _, rerr := st2.Read(buf[:]); !errors.Is(rerr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF on truncated body, got %v", rerr)
	}
}

// F09: CloseWrite must propagate FIN write failures.
func TestAuditF09QuantaCloseWritePropagatesError(t *testing.T) {
	_, srvSC := newQuantaTestCiphers(t)
	want := errors.New("write closed")
	rw := &failingRW{err: want}
	st := newServerStream(context.Background(), Address{}, srvSC, bytes.NewReader(nil), rw, rw, nil, nil, nil, nil)
	if err := st.CloseWrite(); !errors.Is(err, want) {
		t.Fatalf("expected CloseWrite error %v, got %v", want, err)
	}
}

// R02: Concurrent UpdateResolveIP and lane selection must be race-free.
func TestAuditR02QuantaConcurrentUpdateResolveIPAndLanePick(t *testing.T) {
	s := &ClientSession{
		ep:          carrier.Endpoint{Name: "cf", URL: "https://edge.example/q", ResolveIP: "1.1.1.1"},
		baseURL:     "https://edge.example/q",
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
				s.UpdateResolveIP("104.16.2.1")
			} else {
				s.UpdateResolveIP("104.16.2.2")
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = s.pickAdaptiveH2Lane()
			_ = s.pickAdaptiveH3Lane()
			_ = s.dataURL()
		}
	}()
	wg.Wait()
}

// R07: Assigning SetReadDeadline AFTER Read() has already blocked on an unsupported reader must unblock!
func TestAuditR07QuantaDynamicServerReadDeadlineAfterBlock(t *testing.T) {
	_, srvSC := newQuantaTestCiphers(t)
	pr, pw := io.Pipe()
	defer pw.Close()

	st := newServerStream(context.Background(), Address{Host: "example.com", Port: 443}, srvSC, pr, &failingRW{}, &failingRW{}, nil, nil, nil, nil)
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
		t.Fatal("Quanta server Read missed dynamic SetReadDeadline assigned after blocking")
	}
}

// R08: setUploadCancel(nil) on upload handler exit MUST block until any in-flight teardown
// cancelUL callback finishes, guaranteeing ResponseWriter is never touched after handler return.
func TestAuditR08QuantaSplitUploadCancelJoinedBeforeHandlerReturn(t *testing.T) {
	pair := &qSplitPair{
		ulPipe:    carrier.NewAsyncPipe(4096),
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

	pair.setUploadCancel(nil)
	if !finished.Load() {
		t.Fatal("Quanta setUploadCancel(nil) returned before in-flight cancelUL finished (R08)")
	}
}
