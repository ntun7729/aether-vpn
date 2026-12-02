package dns

import (
	"encoding/binary"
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
