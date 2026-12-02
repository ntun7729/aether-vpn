package dns

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
)

const (
	// FakeIP pool sits inside RFC 2544 198.18.0.0/15, starting at 198.18.1.1 (leaving 198.18.0.1 for virtual DNS).
	fakeIPBase uint32 = (198 << 24) | (18 << 16) | (1 << 8) | 1 // 198.18.1.1
	fakeIPSize uint32 = 32768                                    // 198.18.1.1 .. 198.18.129.0
)

// FakeIPPool maps domain names <-> 198.18.x.y virtual IPv4 addresses in O(1) (<0.5ms local DNS resolution).
type FakeIPPool struct {
	mu       sync.RWMutex
	domToIP  map[string]uint32
	ipToDom  map[uint32]string
	allocSeq uint32
}

// NewFakeIPPool creates a bounded 32,768-slot FakeIP ring pool.
func NewFakeIPPool() *FakeIPPool {
	return &FakeIPPool{
		domToIP: make(map[string]uint32, 1024),
		ipToDom: make(map[uint32]string, 1024),
	}
}

// IsFakeIP returns true if ipStr sits inside the RFC 2544 198.18.0.0/15 FakeIP block (excluding 198.18.0.1 virtual DNS).
func IsFakeIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil || ip4[0] != 198 || (ip4[1] != 18 && ip4[1] != 19) {
		return false
	}
	return !(ip4[1] == 18 && ip4[2] == 0 && ip4[3] <= 2)
}

// Allocate returns a stable 198.18.x.y IPv4 for domain (allocating a fresh slot if unseen).
func (p *FakeIPPool) Allocate(domain string) net.IP {
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if dom == "" {
		return nil
	}

	p.mu.RLock()
	if ipNum, ok := p.domToIP[dom]; ok {
		p.mu.RUnlock()
		return uint32ToIPv4(ipNum)
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	if ipNum, ok := p.domToIP[dom]; ok {
		return uint32ToIPv4(ipNum)
	}

	// Pick next slot in ring, skipping .0 and .255 host octets
	for {
		slot := p.allocSeq % fakeIPSize
		p.allocSeq++
		ipNum := fakeIPBase + slot
		lastOctet := ipNum & 0xFF
		if lastOctet == 0 || lastOctet == 255 {
			continue
		}
		if oldDom := p.ipToDom[ipNum]; oldDom != "" && oldDom != dom {
			delete(p.domToIP, oldDom)
		}
		p.domToIP[dom] = ipNum
		p.ipToDom[ipNum] = dom
		return uint32ToIPv4(ipNum)
	}
}

// LookupDomain resolves a 198.18.x.y FakeIP string back to its original domain name.
func (p *FakeIPPool) LookupDomain(ipStr string) (string, bool) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "", false
	}
	ip4 := ip.To4()
	if ip4 == nil || ip4[0] != 198 || (ip4[1] != 18 && ip4[1] != 19) {
		return "", false
	}
	ipNum := binary.BigEndian.Uint32(ip4)
	p.mu.RLock()
	dom, ok := p.ipToDom[ipNum]
	p.mu.RUnlock()
	return dom, ok
}

// Size returns the number of active FakeIP entries.
func (p *FakeIPPool) Size() int {
	p.mu.RLock()
	n := len(p.domToIP)
	p.mu.RUnlock()
	return n
}

func uint32ToIPv4(n uint32) net.IP {
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).To4()
}

// ParseAQuery inspects a raw DNS UDP query packet and returns (domain, true) iff it is a standard
// single-question IPv4 A query (QTYPE=1, QCLASS=1) for a valid multi-label public domain.
func ParseAQuery(pkt []byte) (string, bool) {
	if len(pkt) < 17 {
		return "", false
	}
	// QR bit must be 0 (query), QDCOUNT must be 1
	if pkt[2]&0x80 != 0 || binary.BigEndian.Uint16(pkt[4:6]) != 1 {
		return "", false
	}
	pos := 12
	var parts []string
	for pos < len(pkt) {
		l := int(pkt[pos])
		pos++
		if l == 0 {
			break
		}
		if l > 63 || pos+l > len(pkt) {
			return "", false
		}
		parts = append(parts, string(pkt[pos:pos+l]))
		pos += l
	}
	if len(parts) < 2 || pos+4 > len(pkt) {
		return "", false
	}
	qtype := binary.BigEndian.Uint16(pkt[pos : pos+2])
	qclass := binary.BigEndian.Uint16(pkt[pos+2 : pos+4])
	if qtype != 1 || qclass != 1 {
		return "", false
	}
	dom := strings.ToLower(strings.Join(parts, "."))
	// Never FakeIP local/mDNS/arpa names
	if strings.HasSuffix(dom, ".local") || strings.HasSuffix(dom, ".arpa") || strings.HasSuffix(dom, ".lan") || strings.HasSuffix(dom, ".internal") {
		return "", false
	}
	return dom, true
}

// BuildAResponse synthesizes a minimal RFC 1035 DNS A response for a ParseAQuery-verified packet.
func BuildAResponse(query []byte, ip net.IP, ttl uint32) []byte {
	ip4 := ip.To4()
	if len(query) < 17 || ip4 == nil {
		return nil
	}
	// Find end of Question section
	pos := 12
	for pos < len(query) {
		l := int(query[pos])
		pos++
		if l == 0 {
			break
		}
		if l > 63 || pos+l > len(query) {
			return nil
		}
		pos += l
	}
	qEnd := pos + 4
	if qEnd > len(query) {
		return nil
	}

	out := make([]byte, qEnd+16)
	// Header (12 bytes)
	out[0], out[1] = query[0], query[1]       // TxID
	out[2] = 0x80 | (query[2] & 0x01)         // QR=1, preserve RD bit accurately
	out[3] = 0x80                             // RA=1, RCODE=0 (NOERROR)
	binary.BigEndian.PutUint16(out[4:6], 1)   // QDCOUNT=1
	binary.BigEndian.PutUint16(out[6:8], 1)   // ANCOUNT=1
	binary.BigEndian.PutUint16(out[8:10], 0)  // NSCOUNT=0
	binary.BigEndian.PutUint16(out[10:12], 0) // ARCOUNT=0
	// Question echo
	copy(out[12:qEnd], query[12:qEnd])
	// Answer RR (16 bytes): name pointer 0xC00C, TYPE=A(1), CLASS=IN(1), TTL, RDLEN=4, IPv4
	a := out[qEnd:]
	a[0], a[1] = 0xC0, 0x0C
	binary.BigEndian.PutUint16(a[2:4], 1)
	binary.BigEndian.PutUint16(a[4:6], 1)
	binary.BigEndian.PutUint32(a[6:10], ttl)
	binary.BigEndian.PutUint16(a[10:12], 4)
	copy(a[12:16], ip4)
	return out
}
