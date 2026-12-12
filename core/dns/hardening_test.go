package dns

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func buildAAAAQueryWithEDNS0(txID uint16, name string) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1, QR=0
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(pkt[10:12], 1)    // ARCOUNT=1 (EDNS0 OPT)
	// QNAME
	pkt = append(pkt, 7)
	pkt = append(pkt, []byte("example")...)
	pkt = append(pkt, 3)
	pkt = append(pkt, []byte("com")...)
	pkt = append(pkt, 0)
	// QTYPE=AAAA(28), QCLASS=IN(1)
	pkt = append(pkt, 0, 28, 0, 1)
	// Additional EDNS0 OPT record (11 bytes)
	pkt = append(pkt, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
	_ = name
	return pkt
}

func TestEDNS0EmptyNoErrorAndUDPCacheQRCheck(t *testing.T) {
	q := buildAAAAQueryWithEDNS0(0xBEEF, "example.com")
	if !IsAAAAQuery(q) {
		t.Fatal("expected IsAAAAQuery=true")
	}
	resp := BuildEmptyNoError(q)
	if resp == nil {
		t.Fatal("BuildEmptyNoError returned nil")
	}
	// Must have ARCOUNT=0 and truncated at questionEnd (no trailing garbage OPT bytes)
	arCount := binary.BigEndian.Uint16(resp[10:12])
	if arCount != 0 {
		t.Fatalf("expected ARCOUNT=0, got %d", arCount)
	}
	// Header(12) + "\x07example\x03com\x00"(13) + QTYPE(2) + QCLASS(2) = 29 bytes
	if len(resp) != 29 {
		t.Fatalf("expected clean 29-byte NOERROR reply without trailing EDNS0 bytes, got %d", len(resp))
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0xBEEF {
		t.Fatalf("TxID mismatch")
	}

	// UDPCache.Put must reject responses where QR==0 (query packet masquerading as response)
	c := NewUDPCache(30 * time.Second)
	c.Put(q, q) // QR bit is 0!
	if _, ok := c.Get(q); ok {
		t.Fatal("UDPCache.Put cached a non-response (QR=0) packet!")
	}
	// Valid response with QR=1 caches cleanly
	c.Put(q, resp)
	if got, ok := c.Get(q); !ok || len(got) != len(resp) {
		t.Fatalf("expected cached DNS reply, ok=%v len=%d", ok, len(got))
	}
}

func TestIsFakeIPBoundaries(t *testing.T) {
	// 198.18.0.1 (virtual DNS) and 198.18.0.2 (TUN local IP) are intentionally excluded from FakeIP range.
	if IsFakeIP("198.18.0.1") || IsFakeIP("198.18.0.2") {
		t.Fatal("virtual DNS / TUN local IP must NOT be treated as FakeIP")
	}
	if !IsFakeIP("198.18.1.1") || !IsFakeIP("198.19.255.254") {
		t.Fatal("expected 198.18.1.1..198.19.255.254 addresses to be recognized as FakeIP")
	}
	if IsFakeIP("198.20.0.1") || IsFakeIP("198.17.255.255") || IsFakeIP("1.1.1.1") || IsFakeIP("example.com") {
		t.Fatal("non-FakeIP falsely matched IsFakeIP")
	}
}

func startMockUDPResolver(t *testing.T, answerIP net.IP) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 17 {
				continue
			}
			q := buf[:n]
			qEnd, ok := questionEnd(q)
			if !ok {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[qEnd-4 : qEnd-2])
			resp := make([]byte, qEnd)
			copy(resp, q[:qEnd])
			resp[2] = (q[2] & 0x01) | 0x80 // QR=1, RD copied
			resp[3] = 0x80                 // RA=1, NOERROR
			binary.BigEndian.PutUint16(resp[4:6], 1)
			binary.BigEndian.PutUint16(resp[8:10], 0)
			binary.BigEndian.PutUint16(resp[10:12], 0)
			if qtype == 1 {
				binary.BigEndian.PutUint16(resp[6:8], 1)
				// Pointer to QNAME at offset 12 (0xC00C), TYPE A(1), CLASS IN(1), TTL 30, RDLEN 4
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 30, 0, 4)
				resp = append(resp, answerIP.To4()...)
			} else {
				binary.BigEndian.PutUint16(resp[6:8], 0)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func TestCacheSetUpstreamsHonorsCustomResolverAndFlushes(t *testing.T) {
	srv1, stop1 := startMockUDPResolver(t, net.IPv4(203, 0, 113, 42))
	defer stop1()
	srv2, stop2 := startMockUDPResolver(t, net.IPv4(203, 0, 113, 99))
	defer stop2()

	c := NewCache(60 * time.Second)
	c.SetUpstreams([]string{srv1})
	if ups := c.Upstreams(); len(ups) != 1 || ups[0] != srv1 {
		t.Fatalf("unexpected Upstreams(): %v", ups)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := c.LookupIP(ctx, "aether.unit.test")
	if err != nil || len(ips) == 0 || !ips[0].Equal(net.IPv4(203, 0, 113, 42)) {
		t.Fatalf("expected 203.0.113.42 from srv1, got ips=%v err=%v", ips, err)
	}

	// Switching upstreams must flush stale cache and resolve against srv2 immediately
	c.SetUpstreams([]string{srv2})
	ips2, err := c.LookupIP(ctx, "aether.unit.test")
	if err != nil || len(ips2) == 0 || !ips2[0].Equal(net.IPv4(203, 0, 113, 99)) {
		t.Fatalf("expected 203.0.113.99 after SetUpstreams(srv2), got ips=%v err=%v", ips2, err)
	}
}

func TestCacheFilterAAAASkipsAAAAOnUDPUpstreamsAndUsesRealTTL(t *testing.T) {
	var aCount, aaaaCount atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			q := buf[:n]
			qEnd, ok := questionEnd(q)
			if !ok {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[qEnd-4 : qEnd-2])
			resp := make([]byte, qEnd)
			copy(resp, q[:qEnd])
			resp[2] = (q[2] & 0x01) | 0x80
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[4:6], 1)
			binary.BigEndian.PutUint16(resp[8:10], 0)
			binary.BigEndian.PutUint16(resp[10:12], 0)
			if qtype == 1 {
				aCount.Add(1)
				binary.BigEndian.PutUint16(resp[6:8], 1)
				// TTL = 600s
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0x02, 0x58, 0, 4)
				resp = append(resp, net.IPv4(198, 51, 100, 7).To4()...)
			} else {
				if qtype == 28 {
					aaaaCount.Add(1)
				}
				binary.BigEndian.PutUint16(resp[6:8], 0)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	c := NewCache(60 * time.Second)
	c.SetFilterAAAA(true)
	c.SetUpstreams([]string{pc.LocalAddr().String()})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := c.LookupIP(ctx, "filter-aaaa.unit.test")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(198, 51, 100, 7)) {
		t.Fatalf("unexpected LookupIP result: ips=%v err=%v", ips, err)
	}
	if aCount.Load() != 1 || aaaaCount.Load() != 0 {
		t.Fatalf("expected 1 A query and 0 AAAA queries with filterAAAA=true, got A=%d AAAA=%d", aCount.Load(), aaaaCount.Load())
	}
	// Verify real RR TTL (600s) was honored instead of hardcoded 60s fallback
	c.mu.RLock()
	ent := c.entries["filter-aaaa.unit.test"]
	c.mu.RUnlock()
	if rem := time.Until(ent.expiresAt); rem < 500*time.Second {
		t.Fatalf("expected real 600s RR TTL on UDP upstream, got remaining=%v", rem)
	}
}

// F10: With filterAAAA=false, a fast A answer must not wait for a slow AAAA family;
// the slow family must still merge asynchronously into the cache.
func TestAuditF10DualStackFastFirstDelivery(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func(pkt []byte, dst net.Addr) {
				qEnd, ok := questionEnd(pkt)
				if !ok {
					return
				}
				qtype := binary.BigEndian.Uint16(pkt[qEnd-4 : qEnd-2])
				resp := make([]byte, qEnd)
				copy(resp, pkt[:qEnd])
				resp[2] = (pkt[2] & 0x01) | 0x80
				resp[3] = 0x80
				binary.BigEndian.PutUint16(resp[4:6], 1)
				binary.BigEndian.PutUint16(resp[8:10], 0)
				binary.BigEndian.PutUint16(resp[10:12], 0)
				if qtype == 1 {
					binary.BigEndian.PutUint16(resp[6:8], 1)
					resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0x01, 0x2c, 0, 4)
					resp = append(resp, net.IPv4(203, 0, 113, 10).To4()...)
				} else if qtype == 28 {
					time.Sleep(220 * time.Millisecond)
					binary.BigEndian.PutUint16(resp[6:8], 1)
					resp = append(resp, 0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0, 0, 0x01, 0x2c, 0, 16)
					resp = append(resp, net.ParseIP("2001:db8::10").To16()...)
				}
				_, _ = pc.WriteTo(resp, dst)
			}(q, addr)
		}
	}()

	c := NewCache(60 * time.Second)
	c.SetFilterAAAA(false)
	c.SetUpstreams([]string{pc.LocalAddr().String()})

	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := c.LookupIP(ctx, "dualstack.unit.test")
	elapsed := time.Since(t0)
	if err != nil || len(ips) == 0 || !ips[0].Equal(net.IPv4(203, 0, 113, 10)) {
		t.Fatalf("unexpected fast-first result: ips=%v err=%v", ips, err)
	}
	if elapsed >= 150*time.Millisecond {
		t.Fatalf("dual-stack LookupIP waited for slow AAAA family: elapsed=%v", elapsed)
	}

	// After slow AAAA arrives, cache must asynchronously hold both v4 and v6!
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		ips2, _ := c.LookupIP(ctx, "dualstack.unit.test")
		if len(ips2) >= 2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("expected slow AAAA record to merge into cache asynchronously")
}

// R10: A failed SWR refresh from an old upstream generation completing AFTER SetUpstreams
// must NOT poison swrFailUntil for the new generation.
func TestAuditR10RetiredRefreshCannotSetNewGenBackoff(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func(q []byte, addr net.Addr) {
				select {
				case <-started:
				default:
					close(started)
				}
				<-release
				// Reply SERVFAIL (RCODE=2) so SWR refresh fails!
				resp := append([]byte(nil), q...)
				if len(resp) >= 4 {
					resp[2] = 0x81
					resp[3] = 0x82
				}
				_, _ = pc.WriteTo(resp, addr)
			}(q, addr)
		}
	}()

	srv2, stop2 := startMockUDPResolver(t, net.IPv4(203, 0, 113, 88))
	defer stop2()

	c := NewCache(60 * time.Second)
	c.SetFilterAAAA(true)
	c.SetUpstreams([]string{pc.LocalAddr().String()})

	c.mu.RLock()
	oldGen := c.gen
	oldRes := c.resolver
	oldUps := append([]string(nil), c.upstreams...)
	c.mu.RUnlock()

	// Trigger background SWR refresh on oldGen
	c.maybeTriggerSWR("backoff.unit.test", oldRes, oldUps, oldGen, time.Now())
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("old SWR refresh never reached upstream")
	}

	// Switch upstreams -> increments generation and clears flights/backoff
	c.SetUpstreams([]string{srv2})
	close(release)
	time.Sleep(80 * time.Millisecond)

	c.flightMu.Lock()
	_, poisoned := c.swrFailUntil["backoff.unit.test"]
	c.flightMu.Unlock()
	if poisoned {
		t.Fatal("retired SWR refresh from old generation poisoned new generation's swrFailUntil (R10)")
	}
}
