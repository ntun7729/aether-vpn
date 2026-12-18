package carrier

import (
	"context"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"
)

// F03: EvictSharedH3All must invalidate pending singleflight waiters so post-eviction callers
// do not inherit an old network's waiter error.
func TestAuditF03EvictInvalidatesPendingH3Waiter(t *testing.T) {
	EvictSharedH3All()
	defer EvictSharedH3All()

	ep := Endpoint{URL: "https://f03.invalid/ws/sync"}
	key := sharedH3KeyLane(ep, "f03.invalid", "443", 0)
	oldErr := errors.New("stale-network-dial-error")

	sharedH3Mu.Lock()
	oldWaiter := &sharedH3Waiter{done: make(chan struct{}), evictCh: make(chan struct{}), epoch: sharedH3Epoch.Load()}
	sharedH3Dialing[key] = oldWaiter
	sharedH3Mu.Unlock()

	// R06: Existing caller ALREADY blocked waiting on oldWaiter must wake up immediately on eviction!
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	woke := make(chan error, 1)
	go func() {
		_, err := AcquireSharedH3Lane(ctx, ep, "f03.invalid", "443", 50*time.Millisecond, 6, 0)
		woke <- err
	}()
	time.Sleep(15 * time.Millisecond)

	// Evict while caller is blocked and oldWaiter NEVER finishes!
	EvictSharedH3All()

	sharedH3Mu.Lock()
	_, stillPresent := sharedH3Dialing[key]
	sharedH3Mu.Unlock()
	if stillPresent {
		t.Fatal("EvictSharedH3All left stale waiter in sharedH3Dialing")
	}

	// Simulate old dial finishing later with oldErr; caller must NOT receive oldErr.
	oldWaiter.err = oldErr
	close(oldWaiter.done)

	select {
	case err := <-woke:
		if errors.Is(err, oldErr) {
			t.Fatalf("post-eviction AcquireSharedH3Lane inherited stale waiter error: %v", err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("existing H3 waiter remained blocked after EvictSharedH3All()")
	}
}

// F08: Expired (>sharedH2PreDialTTL) preDialed socket must be detached and replaced by PrewarmSharedH2Lane.
func TestAuditF08ExpiredPreDialedH2SocketReplaced(t *testing.T) {
	EvictSharedH2All()
	defer EvictSharedH2All()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var b [1]byte
				_, _ = conn.Read(b[:])
			}(c)
		}
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	ep := Endpoint{URL: "http://" + ln.Addr().String() + "/ws/sync"}
	lease := AcquireSharedH2Lane(ep, host, port, true, 2*time.Second, 6, 2)
	c := lease.conn

	// Plant an expired preDialed socket (> 20s old)
	staleClient, stalePeer := net.Pipe()
	defer stalePeer.Close()
	c.mu.Lock()
	c.preDialed = staleClient
	c.preDialedAt = time.Now().Add(-sharedH2PreDialTTL - 2*time.Second)
	c.mu.Unlock()
	lease.Release()

	if IsSharedH2LaneWarm(ep, host, port, true, 6, 2) {
		t.Fatal("expired preDialed socket must NOT report warm")
	}

	done := make(chan struct{})
	PrewarmSharedH2Lane(ep, host, port, true, 2*time.Second, 6, 2, func() { close(done) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("PrewarmSharedH2Lane timed out")
	}

	if !IsSharedH2LaneWarm(ep, host, port, true, 6, 2) {
		t.Fatal("expected PrewarmSharedH2Lane to replace expired socket and become warm")
	}
	// Verify stale socket was closed
	if _, werr := stalePeer.Write([]byte("x")); werr == nil {
		t.Fatal("expected expired preDialed socket to be closed on replacement")
	}
}

// Pre-dial TTL must stay strictly below golang.org/x/net/http2's hardcoded prefaceTimeout (10s)
// so idle pre-dialed sockets (before PRI * HTTP/2.0 is sent) are never popped after server close.
func TestSharedH2PreDialTTLBelowHTTP2PrefaceTimeout(t *testing.T) {
	const http2ServerPrefaceTimeout = 10 * time.Second
	if sharedH2PreDialTTL >= http2ServerPrefaceTimeout {
		t.Fatalf("sharedH2PreDialTTL=%v must be strictly less than http2 prefaceTimeout=%v", sharedH2PreDialTTL, http2ServerPrefaceTimeout)
	}
	c := &sharedH2Conn{}
	staleClient, stalePeer := net.Pipe()
	defer stalePeer.Close()
	c.preDialed = staleClient
	c.preDialedAt = time.Now().Add(-sharedH2PreDialTTL - time.Millisecond)
	if got := c.popPreDialed(); got != nil {
		_ = got.Close()
		t.Fatal("expected expired preDialed socket to be discarded by popPreDialed")
	}
	if _, err := stalePeer.Write([]byte("x")); err == nil {
		t.Fatal("expected discarded expired preDialed socket to be closed")
	}
}

// F12: Linux UDP socket setup reads back effective kernel SO_RCVBUF / SO_SNDBUF sizes.
func TestAuditF12UDPSocketBufferReadback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only getsockopt test")
	}
	uc, err := listenUDPInterface("")
	if err != nil {
		t.Fatalf("listenUDPInterface: %v", err)
	}
	defer uc.Close()
	rcv, snd := EffectiveUDPSocketBuffers()
	if rcv <= 0 || snd <= 0 {
		t.Fatalf("expected positive effective UDP buffers, got rcv=%d snd=%d", rcv, snd)
	}
}
