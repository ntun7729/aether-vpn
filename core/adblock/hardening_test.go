package adblock

import (
	"encoding/binary"
	"testing"
)

func TestBuildNXDomainEDNS0AndMalformedQName(t *testing.T) {
	// Valid query with EDNS0 OPT additional record
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], 0x1234)
	binary.BigEndian.PutUint16(q[2:4], 0x0100)
	binary.BigEndian.PutUint16(q[4:6], 1)
	binary.BigEndian.PutUint16(q[10:12], 1) // ARCOUNT=1
	q = append(q, 3, 'a', 'd', 's', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	// OPT RR
	q = append(q, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)

	dom, ok := ExtractDNSQueryName(q)
	if !ok || dom != "ads.example.com" {
		t.Fatalf("expected ads.example.com (ok=true), got %q ok=%v", dom, ok)
	}
	nx := BuildNXDomain(q)
	if nx == nil {
		t.Fatal("BuildNXDomain returned nil")
	}
	if binary.BigEndian.Uint16(nx[10:12]) != 0 {
		t.Fatalf("expected ARCOUNT=0 in NXDOMAIN")
	}
	// Header(12) + "\x03ads\x07example\x03com\x00"(17) + QTYPE(2) + QCLASS(2) = 33
	if len(nx) != 33 {
		t.Fatalf("expected 33-byte EDNS0-trimmed NXDOMAIN, got %d", len(nx))
	}
	if (nx[3] & 0x0F) != 3 {
		t.Fatalf("expected RCODE=3 (NXDOMAIN), got %d", nx[3]&0x0F)
	}

	// Truncated label must return false and nil NXDOMAIN (never panic)
	bad := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 50, 'a', 'b'}
	if got, ok := ExtractDNSQueryName(bad); ok || got != "" {
		t.Fatalf("expected ok=false for truncated QNAME, got %q ok=%v", got, ok)
	}
	if nxBad := BuildNXDomain(bad); nxBad != nil {
		t.Fatalf("expected nil NXDOMAIN for malformed query")
	}
}
