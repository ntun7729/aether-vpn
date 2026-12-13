package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/proto"
)

// fakeCarrier is a controllable in-memory carrier for deterministic striping, RTT, and queue tests.
type fakeCarrier struct {
	id         uint64
	ep         carrier.Endpoint
	rxCh       chan []byte
	peer       *fakeCarrier
	delay      atomic.Int64 // nanoseconds simulated one-way latency
	queueLen   atomic.Int32
	degraded   atomic.Bool
	closed     atomic.Bool
	closeOnce  sync.Once
	closeCh    chan struct{}
	onWritten  atomic.Value
	bulkWrites atomic.Uint64
	allWrites  atomic.Uint64
}

func newFakeCarrierPair(idA, idB uint64, delayA, delayB time.Duration) (*fakeCarrier, *fakeCarrier) {
	a := &fakeCarrier{
		id:      idA,
		ep:      carrier.Endpoint{Name: "fake-a", Transport: "ws"},
		rxCh:    make(chan []byte, 4096),
		closeCh: make(chan struct{}),
	}
	b := &fakeCarrier{
		id:      idB,
		ep:      carrier.Endpoint{Name: "fake-b", Transport: "ws"},
		rxCh:    make(chan []byte, 4096),
		closeCh: make(chan struct{}),
	}
	a.peer = b
	b.peer = a
	a.delay.Store(int64(delayA))
	b.delay.Store(int64(delayB))
	return a, b
}

func (c *fakeCarrier) CarrierID() uint64             { return c.id }
func (c *fakeCarrier) GetEndpoint() carrier.Endpoint { return c.ep }
func (c *fakeCarrier) IsClosed() bool                { return c.closed.Load() }
func (c *fakeCarrier) Degraded() bool                { return c.degraded.Load() }
func (c *fakeCarrier) QueueLen() int                 { return int(c.queueLen.Load()) }
func (c *fakeCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}
func (c *fakeCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}
func (c *fakeCarrier) WritePacketPriority(data []byte, high bool) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.allWrites.Add(1)
	if !high {
		c.bulkWrites.Add(1)
	}
	cp := append([]byte(nil), data...)
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(len(cp))
	}
	d := time.Duration(c.delay.Load())
	if d > 0 {
		go func() {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
			case <-c.peer.closeCh:
				return
			}
			select {
			case c.peer.rxCh <- cp:
			case <-c.peer.closeCh:
			}
		}()
		return nil
	}
	select {
	case c.peer.rxCh <- cp:
		return nil
	case <-c.peer.closeCh:
		return net.ErrClosed
	}
}
func (c *fakeCarrier) ReadPacket() ([]byte, error) {
	select {
	case pkt := <-c.rxCh:
		return pkt, nil
	case <-c.closeCh:
		return nil, io.EOF
	}
}
func (c *fakeCarrier) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
	})
	return nil
}

func newTestSessionPair(t *testing.T, onOpen StreamOpenHandler) (*Session, *Session) {
	t.Helper()
	psk := []byte("test-striping-psk-v720")
	sid := NewSessionID()
	ckp, err := acrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	skp, err := acrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cCipher, err := acrypto.DeriveSessionCipher(psk, ckp.Private, skp.Public, sid, false)
	if err != nil {
		t.Fatal(err)
	}
	sCipher, err := acrypto.DeriveSessionCipher(psk, skp.Private, ckp.Public, sid, true)
	if err != nil {
		t.Fatal(err)
	}
	client := New(sid, cCipher, false, nil, nil)
	server := New(sid, sCipher, true, onOpen, nil)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

// TestSmartStripingByteThresholdKeepsSmallStreamsPinned verifies that small streams (<= 512 KB,
// even when split across > 4 frames like TLS handshakes + HTTP headers + images) stay 100% pinned
// to a single carrier instead of prematurely triggering multi-carrier striping at frame #5.
func TestSmartStripingByteThresholdKeepsSmallStreamsPinned(t *testing.T) {
	recvDone := make(chan []byte, 1)
	client, server := newTestSessionPair(t, func(ctx context.Context, st *Stream, addr proto.Address) error {
		data, _ := io.ReadAll(st)
		recvDone <- data
		return nil
	})

	c1, s1 := newFakeCarrierPair(101, 201, 0, 0)
	c2, s2 := newFakeCarrierPair(102, 202, 0, 0)
	c3, s3 := newFakeCarrierPair(103, 203, 0, 0)
	client.AttachCarrier(c1, nil)
	server.AttachCarrier(s1, nil)
	client.AttachCarrier(c2, nil)
	server.AttachCarrier(s2, nil)
	client.AttachCarrier(c3, nil)
	server.AttachCarrier(s3, nil)
	client.SetStripedMode("smart")
	server.SetStripedMode("smart")

	st, err := client.OpenStream(context.Background(), "example.com", 443)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Write 12 small 4 KB chunks (48 KB total < 512 KB threshold, > 4 frames!)
	var sent bytes.Buffer
	chunk := make([]byte, 4096)
	for i := 0; i < 12; i++ {
		_, _ = rand.Read(chunk)
		sent.Write(chunk)
		if _, err := st.Write(chunk); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	_ = st.CloseWrite()

	select {
	case got := <-recvDone:
		if !bytes.Equal(got, sent.Bytes()) {
			t.Fatalf("data mismatch: got %d bytes, want %d", len(got), sent.Len())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for small stream")
	}

	usedCarriers := 0
	for _, c := range []*fakeCarrier{c1, c2, c3} {
		if c.allWrites.Load() > 0 {
			usedCarriers++
		}
	}
	if usedCarriers != 1 {
		t.Fatalf("small 48 KB stream in smart mode spread across %d carriers (c1=%d c2=%d c3=%d); want strictly 1 pinned carrier",
			usedCarriers, c1.allWrites.Load(), c2.allWrites.Load(), c3.allWrites.Load())
	}
}

// TestStripedAndSmartExcludeSlowAndDegradedCarriers verifies that RTT-gated burst striping
// excludes high-RTT laggards and degraded carriers so they can never HoL-block bulk transfers
// down to 3-5 Mbps, while still bonding fast RTT-matched siblings cleanly.
func TestStripedAndSmartExcludeSlowAndDegradedCarriers(t *testing.T) {
	payload := make([]byte, 3*1024*1024) // 3 MB bulk download (> 512 KB threshold)
	_, _ = rand.Read(payload)

	for _, mode := range []string{"smart", "striped"} {
		t.Run(mode, func(t *testing.T) {
			client, server := newTestSessionPair(t, func(ctx context.Context, st *Stream, addr proto.Address) error {
				_, err := st.Write(payload)
				_ = st.CloseWrite()
				return err
			})

			cFast1, sFast1 := newFakeCarrierPair(1001, 2001, 0, 0)
			cFast2, sFast2 := newFakeCarrierPair(1002, 2002, 0, 0)
			cSlow, sSlow := newFakeCarrierPair(1003, 2003, 0, 0)
			cDeg, sDeg := newFakeCarrierPair(1004, 2004, 0, 0)
			sDeg.degraded.Store(true)

			client.AttachCarrier(cFast1, nil)
			server.AttachCarrier(sFast1, nil)
			client.AttachCarrier(cFast2, nil)
			server.AttachCarrier(sFast2, nil)
			client.AttachCarrier(cSlow, nil)
			server.AttachCarrier(sSlow, nil)
			client.AttachCarrier(cDeg, nil)
			server.AttachCarrier(sDeg, nil)

			// Inject measured per-carrier RTTs on server: Fast1/Fast2 = 20ms, Slow = 220ms
			server.recordCarrierRTT(sFast1.CarrierID(), int64(20*time.Millisecond))
			server.recordCarrierRTT(sFast2.CarrierID(), int64(22*time.Millisecond))
			server.recordCarrierRTT(sSlow.CarrierID(), int64(220*time.Millisecond))
			server.recordCarrierRTT(sDeg.CarrierID(), int64(20*time.Millisecond))

			// In smart mode, simulate primary carrier deep saturation (QueueLen >= 14 on 16-slot bulkCh)
			if mode == "smart" {
				sFast1.queueLen.Store(14)
				sFast2.queueLen.Store(0)
			}

			client.SetStripedMode(mode)
			server.SetStripedMode(mode)

			st, err := client.OpenStream(context.Background(), "cdn.example.com", 443)
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}

			got, err := io.ReadAll(st)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
			}

			if sSlow.bulkWrites.Load() != 0 {
				t.Fatalf("mode=%s sent %d bulk frames onto 220ms slow laggard carrier; want 0", mode, sSlow.bulkWrites.Load())
			}
			if sDeg.bulkWrites.Load() != 0 {
				t.Fatalf("mode=%s sent %d bulk frames onto degraded carrier; want 0", mode, sDeg.bulkWrites.Load())
			}
			if sFast1.bulkWrites.Load()+sFast2.bulkWrites.Load() == 0 {
				t.Fatalf("mode=%s expected bulk writes on fast carriers", mode)
			}
			if mode == "striped" && (sFast1.bulkWrites.Load() == 0 || sFast2.bulkWrites.Load() == 0) {
				t.Fatalf("striped mode should bond both fast carriers (fast1=%d fast2=%d)", sFast1.bulkWrites.Load(), sFast2.bulkWrites.Load())
			}
			if mode == "smart" && sFast2.bulkWrites.Load() == 0 {
				t.Fatalf("smart mode should spill bulk bursts onto unloaded fast2 when fast1 queues (fast1=%d fast2=%d)", sFast1.bulkWrites.Load(), sFast2.bulkWrites.Load())
			}
		})
	}
}

// TestSmartStripingUnloadedSticksToHotCarrier verifies that when the active carrier is fast and
// unloaded (QueueLen <= 1), smart mode stays glued to it (zero cross-carrier HoL reordering).
func TestSmartStripingUnloadedSticksToHotCarrier(t *testing.T) {
	payload := make([]byte, 2*1024*1024)
	_, _ = rand.Read(payload)

	client, server := newTestSessionPair(t, func(ctx context.Context, st *Stream, addr proto.Address) error {
		_, err := st.Write(payload)
		_ = st.CloseWrite()
		return err
	})

	c1, s1 := newFakeCarrierPair(3001, 4001, 0, 0)
	c2, s2 := newFakeCarrierPair(3002, 4002, 0, 0)
	// Suppress background 0ms loopback pings so synthetic 25ms RTT isn't overwritten with a
	// 25ms -> 0.5ms jump that creates artificial >=4ms jitter mid-test under -race.
	server.serverProbeOnce.Do(func() {})
	client.AttachCarrier(c1, nil)
	server.AttachCarrier(s1, nil)
	client.AttachCarrier(c2, nil)
	server.AttachCarrier(s2, nil)
	server.recordCarrierRTT(s1.CarrierID(), int64(25*time.Millisecond))
	server.recordCarrierRTT(s2.CarrierID(), int64(25*time.Millisecond))

	client.SetStripedMode("smart")
	server.SetStripedMode("smart")

	st, err := client.OpenStream(context.Background(), "fast.example.com", 443)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}

	if s1.bulkWrites.Load() > 0 && s2.bulkWrites.Load() > 0 {
		t.Fatalf("unloaded smart mode unexpectedly split across both carriers (s1=%d s2=%d)", s1.bulkWrites.Load(), s2.bulkWrites.Load())
	}
}
