package session

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
)

type r19StubCarrier struct {
	id        uint64
	ep        carrier.Endpoint
	qLen      atomic.Int32
	degraded  atomic.Bool
	closed    atomic.Bool
	onWritten atomic.Value
	readBlock chan struct{}
}

func newR19StubCarrier(id uint64, tr string) *r19StubCarrier {
	return &r19StubCarrier{
		id:        id,
		ep:        carrier.Endpoint{Name: "stub", Transport: tr},
		readBlock: make(chan struct{}),
	}
}

func (c *r19StubCarrier) ReadPacket() ([]byte, error) {
	<-c.readBlock
	return nil, ErrSessionClosed
}
func (c *r19StubCarrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}
func (c *r19StubCarrier) WritePacketPriority(data []byte, high bool) error {
	if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
		fn(len(data))
	}
	return nil
}
func (c *r19StubCarrier) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		close(c.readBlock)
	}
	return nil
}
func (c *r19StubCarrier) CarrierID() uint64             { return c.id }
func (c *r19StubCarrier) GetEndpoint() carrier.Endpoint { return c.ep }
func (c *r19StubCarrier) IsClosed() bool                { return c.closed.Load() }
func (c *r19StubCarrier) QueueLen() int                 { return int(c.qLen.Load()) }
func (c *r19StubCarrier) Degraded() bool                { return c.degraded.Load() }
func (c *r19StubCarrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

func TestSessionRound19DeterministicExpressAndHardIsolation2C(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, true, nil, nil)
	defer s.Close()
	s.SetWindowProfile("auto")
	s.SetStripedMode("smart")

	c0 := newR19StubCarrier(100, "vortex")
	c1 := newR19StubCarrier(101, "vortex")
	s.AttachCarrier(c0, nil)
	s.AttachCarrier(c1, nil)

	// Deterministic Express selection: small RTT jitter (<15ms) must NOT flip Express off c0!
	s.carrierMu.Lock()
	s.carrierRTTNs[c0.id] = int64(44 * time.Millisecond)
	s.carrierBaseRTTNs[c0.id] = int64(42 * time.Millisecond)
	s.carrierRTTNs[c1.id] = int64(40 * time.Millisecond)
	s.carrierBaseRTTNs[c1.id] = int64(40 * time.Millisecond)
	expID := s.selectExpressCarrierIDLocked()
	s.carrierMu.Unlock()
	if expID != c0.id {
		t.Fatalf("expected deterministic Express carrier c0 (%d), got %d", c0.id, expID)
	}

	// New interactive stream should land on clean Express c0!
	picked := s.pickDataCarrier()
	if picked == nil || picked.CarrierID() != c0.id {
		t.Fatalf("expected new interactive stream on Express c0 (%d), got %v", c0.id, picked)
	}

	// Register an active interactive stream on Express c0 and a bulk stream starting on c0
	// (mirrors real concurrent interactive + bulk traffic).
	interactiveSt := newStream(s, 1, c0, true)
	st := newStream(s, 3, c0, true)
	s.streamMu.Lock()
	s.streams[interactiveSt.ID] = interactiveSt
	s.streams[st.ID] = st
	s.activeStreams.Store(2)
	s.streamMu.Unlock()

	// Bulk stream pinned to c0 crossing 32 KB -> MUST evacuate onto c1!
	st.mode.Store(stripeModeSmart)
	st.txBytes.Store(40 * 1024)
	evac := st.selectCarrierForWrite(5)
	if evac == nil || evac.CarrierID() != c1.id {
		t.Fatalf("expected bulk stream to evacuate Express c0 -> c1 (%d), got %v", c1.id, evac)
	}

	// CRITICAL REGRESSION: Even if c1's initial RTT probe saw loaded queue bloat (150ms > baseRTTLimit 65ms)
	// AND c1's queue is full (QueueLen=8), pickStripedCarrier MUST NEVER bounce bulk back onto Express c0!
	s.carrierMu.Lock()
	s.carrierBaseRTTNs[c1.id] = int64(150 * time.Millisecond)
	s.carrierRTTNs[c1.id] = int64(160 * time.Millisecond)
	s.carrierMu.Unlock()
	c1.qLen.Store(8)

	next := s.pickStripedCarrier(c1, true)
	if next == nil || next.CarrierID() != c1.id {
		t.Fatalf("bulk spilled back onto Express c0 when sole bulk carrier c1 was loaded: got carrier %v", next)
	}

	// Even if a stray interactive stream also sits on c1 while c0 hosts interactive traffic,
	// Express c0 MUST still be protected rather than letting bulk spill onto Express!
	strayInteractive := newStream(s, 5, c1, true)
	s.streamMu.Lock()
	s.streams[strayInteractive.ID] = strayInteractive
	s.activeStreams.Store(3)
	s.streamMu.Unlock()
	next3 := s.pickStripedCarrier(c1, true)
	if next3 == nil || next3.CarrierID() != c1.id {
		t.Fatalf("Express protection collapsed when c1 also held an interactive stream: got %v", next3)
	}
}

func TestSessionRound19PinnedModeAvoidsExpressAndStrataExpress(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, false, nil, nil)
	defer s.Close()
	s.SetWindowProfile("auto")
	s.SetStripedMode("pinned")
	s.SetStrataMode(true)

	cExp := newR19StubCarrier(300, "h3")
	cBulk := newR19StubCarrier(301, "ws")
	s.AttachCarrier(cExp, nil)
	s.AttachCarrier(cBulk, nil)
	s.carrierMu.Lock()
	s.carrierPlane[cExp.id] = "express"
	s.carrierPlane[cBulk.id] = "bulk"
	s.carrierMu.Unlock()

	for i := 0; i < 4; i++ {
		picked := s.pickDataCarrier()
		if picked == nil || picked.CarrierID() != cBulk.id {
			t.Fatalf("pinned Strata mode placed stream %d onto Express carrier %v; expected bulk %d", i, picked, cBulk.id)
		}
	}
}

func TestSessionRound19SetOnWrittenIgnoresSmallControlTrickle(t *testing.T) {
	var sid [16]byte
	s := New(sid, nil, false, nil, nil)
	defer s.Close()

	c0 := newR19StubCarrier(200, "ws")
	s.AttachCarrier(c0, nil)

	// Send 100 KB of tiny 100-byte SACK/WindowUpdate control frames over >300ms:
	// carrierRateBps must remain 0 (not poisoned down to ~300 KB/s!).
	small := make([]byte, 100)
	for i := 0; i < 400; i++ {
		_ = c0.WritePacketPriority(small, true)
	}
	time.Sleep(320 * time.Millisecond)
	_ = c0.WritePacketPriority(small, true)

	s.carrierMu.RLock()
	rate := s.carrierRateBps[c0.id].Load()
	s.carrierMu.RUnlock()
	if rate != 0 {
		t.Fatalf("small control trickle poisoned carrierRateBps to %d B/s (want 0)", rate)
	}

	// Now send 128 KB of real 32 KB bulk frames across a >300ms window -> carrierRateBps MUST update!
	bulk := make([]byte, 32*1024)
	for i := 0; i < 4; i++ {
		_ = c0.WritePacketPriority(bulk, false)
	}
	time.Sleep(320 * time.Millisecond)
	_ = c0.WritePacketPriority(bulk, false)

	s.carrierMu.RLock()
	rateAfter := s.carrierRateBps[c0.id].Load()
	s.carrierMu.RUnlock()
	if rateAfter <= 0 {
		t.Fatalf("expected positive carrierRateBps after real bulk writes, got %d", rateAfter)
	}
}
