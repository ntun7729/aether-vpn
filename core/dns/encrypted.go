package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aether-vpn/aether/core/netguard"
)

// restrictPrivateUpstreams blocks dialing private/loopback/metadata IPs on custom DNS upstreams (SSRF protection).
var restrictPrivateUpstreams atomic.Bool

// SetRestrictPrivateUpstreams enables or disables SSRF IP blocking for DoH/DoT/DoQ/UDP upstream dials.
func SetRestrictPrivateUpstreams(restrict bool) {
	restrictPrivateUpstreams.Store(restrict)
}

func resolveGuardedTarget(ctx context.Context, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	cleanHost := strings.Trim(host, "[]")
	if !restrictPrivateUpstreams.Load() {
		return addr, nil
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		if netguard.IsBlockedIP(ip) {
			return "", fmt.Errorf("blocked private upstream IP %s", ip)
		}
		return net.JoinHostPort(ip.String(), port), nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("dns upstream resolved to no IPs")
		}
		return "", err
	}
	for _, ia := range ips {
		if !netguard.IsBlockedIP(ia.IP) {
			return net.JoinHostPort(ia.IP.String(), port), nil
		}
	}
	return "", fmt.Errorf("all upstream IPs blocked for %s", cleanHost)
}

func dialUpstreamGuarded(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !restrictPrivateUpstreams.Load() {
		d := &net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, network, addr)
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, strings.Trim(host, "[]"))
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("dns upstream resolved to no IPs")
		}
		return nil, err
	}
	d := &net.Dialer{Timeout: timeout}
	var lastErr error
	for _, ia := range ips {
		if netguard.IsBlockedIP(ia.IP) {
			lastErr = fmt.Errorf("blocked private upstream IP %s", ia.IP)
			continue
		}
		conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ia.IP.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = errors.New("all upstream IPs blocked")
	}
	return nil, lastErr
}

// Shared TLS session cache enables fast 1-RTT/0-RTT TLS resumption across DoH, DoT, and DoQ pools.
var dnsTLSSessionCache = tls.NewLRUClientSessionCache(64)

// Shared persistent HTTP/2 client for RFC 8484 DNS-over-HTTPS (DoH) upstreams.
// Redirects are strictly disabled to prevent SSRF via 307 redirects to private/metadata IPs.
var dohHTTPClient = &http.Client{
	Timeout: 3 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 2500 * time.Millisecond,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: dnsTLSSessionCache,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialUpstreamGuarded(ctx, network, addr, 2*time.Second)
		},
	},
}

// Persistent RFC 7858 DNS-over-TLS (DoT) connection pool (up to 8 idle conns per host, 60s idle TTL).
type dotPooledConn struct {
	conn     *tls.Conn
	lastUsed time.Time
}

var (
	dotPoolMu sync.Mutex
	dotPool   = make(map[string][]*dotPooledConn, 8)
)

const (
	dotMaxIdlePerHost = 8
	dotIdleTTL        = 60 * time.Second
)

func popDoTConn(target string) *tls.Conn {
	now := time.Now()
	dotPoolMu.Lock()
	defer dotPoolMu.Unlock()
	list := dotPool[target]
	for len(list) > 0 {
		item := list[len(list)-1]
		list = list[:len(list)-1]
		if now.Sub(item.lastUsed) <= dotIdleTTL {
			dotPool[target] = list
			return item.conn
		}
		_ = item.conn.Close()
	}
	delete(dotPool, target)
	return nil
}

func putDoTConn(target string, conn *tls.Conn) {
	if conn == nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	dotPoolMu.Lock()
	list := dotPool[target]
	if len(list) >= dotMaxIdlePerHost {
		dotPoolMu.Unlock()
		_ = conn.Close()
		return
	}
	dotPool[target] = append(list, &dotPooledConn{conn: conn, lastUsed: time.Now()})
	dotPoolMu.Unlock()
}

func dialDoTConn(ctx context.Context, target, host string) (*tls.Conn, error) {
	rawConn, err := dialUpstreamGuarded(ctx, "tcp", target, 2*time.Second)
	if err != nil {
		return nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	conn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: dnsTLSSessionCache,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return conn, nil
}

// Persistent RFC 9250 DNS-over-QUIC (DoQ) connection pool (1 multiplexed QUIC conn per upstream).
var (
	doqPoolMu sync.Mutex
	doqPool   = make(map[string]*quic.Conn, 4)
)

func getOrDialDoQConn(ctx context.Context, target, host string) (*quic.Conn, bool, error) {
	doqPoolMu.Lock()
	qc := doqPool[target]
	doqPoolMu.Unlock()
	if qc != nil && qc.Context().Err() == nil {
		return qc, true, nil
	}
	dialAddr, err := resolveGuardedTarget(ctx, target)
	if err != nil {
		return nil, false, err
	}
	dctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	fresh, err := quic.DialAddr(dctx, dialAddr, &tls.Config{
		ServerName:         host,
		NextProtos:         []string{"doq"},
		MinVersion:         tls.VersionTLS13,
		ClientSessionCache: dnsTLSSessionCache,
	}, &quic.Config{
		HandshakeIdleTimeout: 2500 * time.Millisecond,
		MaxIdleTimeout:       60 * time.Second,
		KeepAlivePeriod:      20 * time.Second,
	})
	if err != nil {
		return nil, false, err
	}
	doqPoolMu.Lock()
	if prev := doqPool[target]; prev != nil && prev != fresh && prev.Context().Err() == nil {
		doqPoolMu.Unlock()
		_ = fresh.CloseWithError(0, "dup")
		return prev, true, nil
	}
	doqPool[target] = fresh
	doqPoolMu.Unlock()
	return fresh, false, nil
}

func evictDoQConn(target string, bad *quic.Conn) {
	doqPoolMu.Lock()
	if doqPool[target] == bad {
		delete(doqPool, target)
	}
	doqPoolMu.Unlock()
	if bad != nil {
		_ = bad.CloseWithError(0, "reset")
	}
}

// IsEncryptedUpstream reports whether addr uses DoH (https://), DoT (tls://), or DoQ (quic://).
func IsEncryptedUpstream(addr string) bool {
	low := strings.ToLower(strings.TrimSpace(addr))
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "tls://") || strings.HasPrefix(low, "quic://")
}

// QueryUpstream sends a raw RFC 1035 DNS wire query over DoH (https://), DoT (tls://), DoQ (quic://),
// or classic UDP/53 (host:port) and returns the raw DNS wire response.
func QueryUpstream(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	u := strings.TrimSpace(upstream)
	low := strings.ToLower(u)
	switch {
	case strings.HasPrefix(low, "https://"):
		return queryDoH(ctx, u, query)
	case strings.HasPrefix(low, "tls://"):
		return queryDoT(ctx, u[len("tls://"):], query)
	case strings.HasPrefix(low, "quic://"):
		return queryDoQ(ctx, u[len("quic://"):], query)
	default:
		return queryUDP(ctx, u, query)
	}
}

func queryDoH(ctx context.Context, endpoint string, query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.ContentLength = int64(len(query))

	resp, err := dohHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("doh HTTP %d", resp.StatusCode)
	}
	wire, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return nil, err
	}
	if len(wire) < 12 || (wire[2]&0x80) == 0 {
		return nil, errors.New("invalid doh dns response")
	}
	return wire, nil
}

func queryDoT(ctx context.Context, hostPort string, query []byte) ([]byte, error) {
	target := strings.TrimSpace(hostPort)
	if target == "" {
		return nil, errors.New("empty dot upstream")
	}
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = strings.Trim(h, "[]")
	} else {
		host = strings.Trim(target, "[]")
		target = net.JoinHostPort(host, "853")
	}

	pkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(pkt[0:2], uint16(len(query)))
	copy(pkt[2:], query)

	doExchange := func(conn *tls.Conn) ([]byte, error) {
		stopClose := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
		defer stopClose()
		_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 8192 {
			return nil, errors.New("invalid dot response length")
		}
		wire := make([]byte, respLen)
		if _, err := io.ReadFull(conn, wire); err != nil {
			return nil, err
		}
		if (wire[2] & 0x80) == 0 {
			return nil, errors.New("invalid dot dns flags")
		}
		return wire, nil
	}

	// Fast path: reuse persistent pooled DoT connection (0-RTT TCP/TLS overhead!)
	if pooled := popDoTConn(target); pooled != nil {
		wire, err := doExchange(pooled)
		if err == nil {
			putDoTConn(target, pooled)
			return wire, nil
		}
		_ = pooled.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	fresh, err := dialDoTConn(ctx, target, host)
	if err != nil {
		return nil, err
	}
	wire, err := doExchange(fresh)
	if err != nil {
		_ = fresh.Close()
		return nil, err
	}
	putDoTConn(target, fresh)
	return wire, nil
}

// queryDoQ executes an RFC 9250 DNS-over-QUIC query over a persistent multiplexed QUIC connection.
func queryDoQ(ctx context.Context, hostPort string, query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("invalid dns query")
	}
	target := strings.TrimSpace(hostPort)
	if target == "" {
		return nil, errors.New("empty doq upstream")
	}
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = strings.Trim(h, "[]")
	} else {
		host = strings.Trim(target, "[]")
		target = net.JoinHostPort(host, "853")
	}

	// RFC 9250 §4.2.1: client MUST set DNS Message ID to 0x0000 on DoQ wire and restore it on response.
	pkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(pkt[0:2], uint16(len(query)))
	copy(pkt[2:], query)
	pkt[2] = 0
	pkt[3] = 0

	runStream := func(qc *quic.Conn) ([]byte, error) {
		sctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		st, err := qc.OpenStreamSync(sctx)
		if err != nil {
			return nil, err
		}
		_ = st.SetDeadline(time.Now().Add(2500 * time.Millisecond))
		if _, err := st.Write(pkt); err != nil {
			st.CancelWrite(0)
			st.CancelRead(0)
			return nil, err
		}
		_ = st.Close() // Signal FIN on request side per RFC 9250 §4.2
		var lenBuf [2]byte
		if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
			st.CancelRead(0)
			return nil, err
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 8192 {
			st.CancelRead(0)
			return nil, errors.New("invalid doq response length")
		}
		wire := make([]byte, respLen)
		if _, err := io.ReadFull(st, wire); err != nil {
			st.CancelRead(0)
			return nil, err
		}
		if (wire[2] & 0x80) == 0 {
			return nil, errors.New("invalid doq dns flags")
		}
		// Restore caller's original 2-byte Transaction ID
		wire[0] = query[0]
		wire[1] = query[1]
		return wire, nil
	}

	qc, reused, err := getOrDialDoQConn(ctx, target, host)
	if err != nil {
		return nil, err
	}
	wire, err := runStream(qc)
	if err == nil {
		return wire, nil
	}
	evictDoQConn(target, qc)
	if !reused || ctx.Err() != nil {
		return nil, err
	}
	// Retry once on a fresh QUIC connection if pooled conn went stale
	qc2, _, err := getOrDialDoQConn(ctx, target, host)
	if err != nil {
		return nil, err
	}
	wire, err = runStream(qc2)
	if err != nil {
		evictDoQConn(target, qc2)
		return nil, err
	}
	return wire, nil
}

func queryUDP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}
	conn, err := dialUpstreamGuarded(ctx, "udp", addr, 1500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stopClose()
		_ = conn.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil || n < 12 || (resp[2]&0x80) == 0 {
		if err == nil {
			err = errors.New("invalid udp dns response")
		}
		return nil, err
	}
	return resp[:n], nil
}

// BuildSimpleQuery builds a minimal RFC 1035 DNS wire query for domain and qtype (1=A, 28=AAAA).
func BuildSimpleQuery(txID uint16, domain string, qtype uint16) ([]byte, error) {
	dom := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if dom == "" || len(dom) > 253 {
		return nil, errors.New("invalid domain")
	}
	labels := strings.Split(dom, ".")
	buf := make([]byte, 12, 12+len(dom)+6)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	buf[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, errors.New("invalid label")
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, []byte(lbl)...)
	}
	buf = append(buf, 0x00)
	buf = append(buf, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return buf, nil
}

// ParseResponseMeta parses A/AAAA answer IPs, the minimum RFC 1035/2308 RR TTL (or SOA negative TTL),
// and the DNS RCODE from a raw DNS wire response.
func ParseResponseMeta(wire []byte) (ips []net.IP, minTTL time.Duration, rcode byte, hasTTL bool) {
	if len(wire) < 12 || (wire[2]&0x80) == 0 {
		return nil, 0, 0xFF, false
	}
	rcode = wire[3] & 0x0F
	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	nsCount := int(binary.BigEndian.Uint16(wire[8:10]))

	pos := 12
	skipName := func(p int) (int, bool) {
		for jumps := 0; jumps < 128 && p < len(wire); jumps++ {
			l := int(wire[p])
			if l == 0 {
				return p + 1, true
			}
			if l&0xC0 == 0xC0 {
				if p+2 > len(wire) {
					return 0, false
				}
				return p + 2, true
			}
			p += 1 + l
		}
		return 0, false
	}
	for i := 0; i < qdCount; i++ {
		next, ok := skipName(pos)
		if !ok || next+4 > len(wire) {
			return nil, 0, rcode, false
		}
		pos = next + 4
	}

	var bestTTL uint32
	for i := 0; i < anCount && pos < len(wire); i++ {
		next, ok := skipName(pos)
		if !ok || next+10 > len(wire) {
			break
		}
		rtype := binary.BigEndian.Uint16(wire[next : next+2])
		rclass := binary.BigEndian.Uint16(wire[next+2 : next+4])
		ttlSec := binary.BigEndian.Uint32(wire[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(wire) {
			break
		}
		if rclass == 1 {
			if !hasTTL || ttlSec < bestTTL {
				bestTTL = ttlSec
				hasTTL = true
			}
			if rcode == 0 {
				if rtype == 1 && rdlen == 4 {
					ip := make(net.IP, 4)
					copy(ip, wire[rdataStart:rdataStart+4])
					ips = append(ips, ip)
				} else if rtype == 28 && rdlen == 16 {
					ip := make(net.IP, 16)
					copy(ip, wire[rdataStart:rdataStart+16])
					ips = append(ips, ip)
				}
			}
		}
		pos = rdataStart + rdlen
	}

	// RFC 2308: for NXDOMAIN (RCODE=3) or NODATA (ANCOUNT=0), inspect Authority SOA record for negative TTL
	if (rcode == 3 || anCount == 0) && nsCount > 0 {
		for i := 0; i < nsCount && pos < len(wire); i++ {
			next, ok := skipName(pos)
			if !ok || next+10 > len(wire) {
				break
			}
			rtype := binary.BigEndian.Uint16(wire[next : next+2])
			ttlSec := binary.BigEndian.Uint32(wire[next+4 : next+8])
			rdlen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
			rdataStart := next + 10
			if rdataStart+rdlen > len(wire) {
				break
			}
			if rtype == 6 && rdlen >= 22 { // SOA: MNAME + RNAME + 5*uint32 (last uint32 is MINIMUM)
				soaMin := binary.BigEndian.Uint32(wire[rdataStart+rdlen-4 : rdataStart+rdlen])
				neg := ttlSec
				if soaMin < neg {
					neg = soaMin
				}
				if !hasTTL || neg < bestTTL {
					bestTTL = neg
					hasTTL = true
				}
			}
			pos = rdataStart + rdlen
		}
	}

	if hasTTL {
		minTTL = time.Duration(bestTTL) * time.Second
	}
	return ips, minTTL, rcode, hasTTL
}

// ParseAnswerIPs extracts IPv4 (A) and IPv6 (AAAA) answer IPs from a raw DNS wire response.
func ParseAnswerIPs(wire []byte) []net.IP {
	ips, _, rcode, _ := ParseResponseMeta(wire)
	if rcode != 0 {
		return nil
	}
	return ips
}

// ValidateUpstreamHost extracts the host from an https://, tls://, quic://, or host:port upstream string.
func ValidateUpstreamHost(raw string) (normalized string, host string, ok bool) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(low, "https://"):
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return "", "", false
		}
		return u.String(), u.Hostname(), true
	case strings.HasPrefix(low, "tls://"):
		hp := strings.TrimSpace(s[len("tls://"):])
		if hp == "" {
			return "", "", false
		}
		if h, p, err := net.SplitHostPort(hp); err == nil {
			if h == "" || p == "" {
				return "", "", false
			}
			return "tls://" + net.JoinHostPort(h, p), h, true
		}
		h := strings.Trim(hp, "[]")
		return "tls://" + net.JoinHostPort(h, "853"), h, true
	case strings.HasPrefix(low, "quic://"):
		hp := strings.TrimSpace(s[len("quic://"):])
		if hp == "" {
			return "", "", false
		}
		if h, p, err := net.SplitHostPort(hp); err == nil {
			if h == "" || p == "" {
				return "", "", false
			}
			return "quic://" + net.JoinHostPort(h, p), h, true
		}
		h := strings.Trim(hp, "[]")
		return "quic://" + net.JoinHostPort(h, "853"), h, true
	default:
		if h, p, err := net.SplitHostPort(s); err == nil {
			if h == "" || p == "" {
				return "", "", false
			}
			return net.JoinHostPort(h, p), h, true
		}
		h := strings.Trim(s, "[]")
		if net.ParseIP(h) == nil {
			return "", "", false
		}
		return net.JoinHostPort(h, "53"), h, true
	}
}
