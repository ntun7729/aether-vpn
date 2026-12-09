package dns

import (
	"encoding/binary"
	"testing"
	"time"
)

func makeTestDNSQuery(txid uint16, name string) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], txid)
	pkt[2] = 0x01 // RD=1, QR=0
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	pkt = append(pkt, byte(len(name)))
	pkt = append(pkt, []byte(name)...)
	pkt = append(pkt, 0x00)       // root label
	pkt = append(pkt, 0x00, 0x01) // QTYPE A
	pkt = append(pkt, 0x00, 0x01) // QCLASS IN
	return pkt
}

func makeTestDNSRespFor(query []byte, txid uint16, rcode byte, tc bool) []byte {
	pkt := make([]byte, len(query))
	copy(pkt, query)
	binary.BigEndian.PutUint16(pkt[0:2], txid)
	pkt[2] = 0x81 // QR=1, RD=1
	if tc {
		pkt[2] |= 0x02
	}
	pkt[3] = 0x80 | (rcode & 0x0F)
	return pkt
}

func TestUDPCacheRejectsPoisoningAndRewritesTXID(t *testing.T) {
	c := NewUDPCache(30 * time.Second)
	q1 := makeTestDNSQuery(0x1122, "example")

	// Mismatched TXID must be rejected
	c.Put(q1, makeTestDNSRespFor(q1, 0x9999, 0, false))
	if _, ok := c.Get(q1); ok {
		t.Fatal("cache accepted response with mismatched Transaction ID")
	}

	// Mismatched Question section must be rejected (cache poisoning guard)
	otherQ := makeTestDNSQuery(0x1122, "evil")
	c.Put(q1, makeTestDNSRespFor(otherQ, 0x1122, 0, false))
	if _, ok := c.Get(q1); ok {
		t.Fatal("cache accepted response with mismatched Question section")
	}

	// SERVFAIL (RCODE=2) must be rejected
	c.Put(q1, makeTestDNSRespFor(q1, 0x1122, 2, false))
	if _, ok := c.Get(q1); ok {
		t.Fatal("cache accepted SERVFAIL response")
	}

	// Truncated (TC=1) must be rejected
	c.Put(q1, makeTestDNSRespFor(q1, 0x1122, 0, true))
	if _, ok := c.Get(q1); ok {
		t.Fatal("cache accepted truncated response")
	}

	// Valid NOERROR must be cached and rewrite TXID on subsequent query
	c.Put(q1, makeTestDNSRespFor(q1, 0x1122, 0, false))
	q2 := makeTestDNSQuery(0xABCD, "example")
	got, ok := c.Get(q2)
	if !ok {
		t.Fatal("expected valid DNS answer to be cached")
	}
	if binary.BigEndian.Uint16(got[0:2]) != 0xABCD {
		t.Fatalf("expected rewritten TXID 0xABCD, got 0x%04X", binary.BigEndian.Uint16(got[0:2]))
	}
}

func TestUDPCacheGenGuardPreventsStaleRepollution(t *testing.T) {
	c := NewUDPCache(30 * time.Second)
	q := makeTestDNSQuery(0x4242, "stale")
	genBefore := c.Gen()
	c.Flush()
	if c.Gen() == genBefore {
		t.Fatal("Flush did not increment UDPCache generation")
	}
	c.PutIfGen(genBefore, q, makeTestDNSRespFor(q, 0x4242, 0, false))
	if _, ok := c.Get(q); ok {
		t.Fatal("stale in-flight DNS response re-polluted flushed cache")
	}
	c.PutIfGen(c.Gen(), q, makeTestDNSRespFor(q, 0x4242, 0, false))
	if _, ok := c.Get(q); !ok {
		t.Fatal("current-generation DNS response was not cached")
	}
}
