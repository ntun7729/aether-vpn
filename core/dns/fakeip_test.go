package dns

import (
	"encoding/binary"
	"testing"
)

func makeFakeIPTestQuery(domain string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], 0x4242)
	pkt[2] = 0x01
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, lbl := range []string{"img", "manhua", "example", "com"} {
		_ = lbl
	}
	start := 0
	for i := 0; i <= len(domain); i++ {
		if i == len(domain) || domain[i] == '.' {
			lbl := domain[start:i]
			pkt = append(pkt, byte(len(lbl)))
			pkt = append(pkt, lbl...)
			start = i + 1
		}
	}
	pkt = append(pkt, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	return append(pkt, tail[:]...)
}

func TestFakeIPPoolRoundTrip(t *testing.T) {
	pool := NewFakeIPPool()
	q := makeFakeIPTestQuery("cdn1.manhua.example.com", 1)
	dom, ok := ParseAQuery(q)
	if !ok || dom != "cdn1.manhua.example.com" {
		t.Fatalf("ParseAQuery failed: ok=%v dom=%q", ok, dom)
	}
	ip1 := pool.Allocate(dom)
	ip2 := pool.Allocate("CDN1.MANHUA.EXAMPLE.COM.")
	if !ip1.Equal(ip2) {
		t.Fatalf("expected deterministic FakeIP, got %v vs %v", ip1, ip2)
	}
	got, found := pool.LookupDomain(ip1.String())
	if !found || got != "cdn1.manhua.example.com" {
		t.Fatalf("LookupDomain(%s) = (%q, %v)", ip1, got, found)
	}
	resp := BuildAResponse(q, ip1, 15)
	if len(resp) < 32 || resp[0] != 0x42 || resp[1] != 0x42 || resp[7] != 1 {
		t.Fatalf("invalid DNS A response len=%d", len(resp))
	}
	// AAAA query should NOT match ParseAQuery
	qAAAA := makeFakeIPTestQuery("cdn1.manhua.example.com", 28)
	if _, ok := ParseAQuery(qAAAA); ok {
		t.Fatalf("AAAA query must not match ParseAQuery")
	}
}
