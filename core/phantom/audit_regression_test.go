package phantom

import (
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

// F05: Setting a deadline AFTER Read() or Write() has already blocked must fire the timer and unblock!
func TestAuditF05DynamicReadAndWriteDeadlines(t *testing.T) {
	var sid [16]byte
	keys := SessionKeys{CipherID: acrypto.CipherXChaCha20}
	sess := NewSession(sid, true, keys, "127.0.0.1:1234", 0)
	defer sess.Close()

	st := newStream(1, sess, nil, 64*1024, 0, "example.com", 443)
	st.openSent.Store(true)

	// 1. Read started with NO deadline -> SetReadDeadline(now+40ms) mid-wait must wake and timeout!
	readErrCh := make(chan error, 1)
	go func() {
		var buf [32]byte
		_, err := st.Read(buf[:])
		readErrCh <- err
	}()
	time.Sleep(15 * time.Millisecond)
	_ = st.SetReadDeadline(time.Now().Add(40 * time.Millisecond))

	select {
	case err := <-readErrCh:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected Read timeout error, got %v", err)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("PHANTOM Read missed newly assigned deadline")
	}

	// 2. Write blocked on 0 sendWindow with NO deadline -> SetWriteDeadline(now+40ms) must wake and timeout!
	writeErrCh := make(chan error, 1)
	go func() {
		_, err := st.Write([]byte("blocked-write"))
		writeErrCh <- err
	}()
	time.Sleep(15 * time.Millisecond)
	_ = st.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))

	select {
	case err := <-writeErrCh:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected Write timeout error, got %v", err)
		}
	case <-time.After(250 * time.Millisecond):
		t.Fatal("PHANTOM Write missed newly assigned deadline")
	}
}

// F09: Failed FIN delivery must return error and NOT mark localFinSent=true.
func TestAuditF09PhantomCloseWriteFailureNotHidden(t *testing.T) {
	var sid [16]byte
	keys := SessionKeys{CipherID: acrypto.CipherXChaCha20}
	sess := NewSession(sid, true, keys, "127.0.0.1:1234", 0)
	defer sess.Close()

	// No lanes attached -> sendOnStreamLane returns net.ErrClosed
	st := newStream(3, sess, nil, 64*1024, 64*1024, "example.com", 443)
	st.openSent.Store(true)

	err := st.CloseWrite()
	if err == nil {
		t.Fatal("expected CloseWrite error when no lane is attached, got nil")
	}
	st.writeMu.Lock()
	sent := st.localFinSent
	st.writeMu.Unlock()
	if sent {
		t.Fatal("localFinSent must remain false when FIN delivery fails")
	}
}

// R16: Closing PHANTOM servers must stop and join their GC loops with zero surviving goroutines.
func TestAuditR16PhantomServerCloseStopsGCLoop(t *testing.T) {
	base := runtime.NumGoroutine()
	for i := 0; i < 3; i++ {
		sv := NewServer([]byte("test-psk-1234567890"), nil, nil, nil, nil, nil)
		sv.CloseAll()
	}
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > base+1 {
		t.Fatalf("expected PHANTOM server GC loops to exit on CloseAll: before=%d after=%d", base, after)
	}
}
