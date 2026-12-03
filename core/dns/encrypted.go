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
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/netguard"
)

// restrictPrivateUpstreams blocks dialing private/loopback/metadata IPs on custom DNS upstreams (SSRF protection).
var restrictPrivateUpstreams atomic.Bool

// SetRestrictPrivateUpstreams enables or disables SSRF IP blocking for DoH/DoT/UDP upstream dials.
func SetRestrictPrivateUpstreams(restrict bool) {
	restrictPrivateUpstreams.Store(restrict)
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
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialUpstreamGuarded(ctx, network, addr, 2*time.Second)
		},
	},
}

// IsEncryptedUpstream reports whether addr uses DoH (https://) or DoT (tls://).
func IsEncryptedUpstream(addr string) bool {
	low := strings.ToLower(strings.TrimSpace(addr))
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "tls://")
}

// QueryUpstream sends a raw RFC 1035 DNS wire query over DoH (https://), DoT (tls://),
// or classic UDP/53 (host:port) and returns the raw DNS wire response.
func QueryUpstream(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	u := strings.TrimSpace(upstream)
	low := strings.ToLower(u)
	switch {
	case strings.HasPrefix(low, "https://"):
		return queryDoH(ctx, u, query)
	case strings.HasPrefix(low, "tls://"):
		return queryDoT(ctx, u[len("tls://"):], query)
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
		host = h
	} else {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "853")
		host = strings.Trim(host, "[]")
	}
	rawConn, err := dialUpstreamGuarded(ctx, "tcp", target, 2*time.Second)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(rawConn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stopClose()
		_ = conn.Close()
	}()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	// RFC 7858 DNS-over-TLS uses 2-byte big-endian length prefix
	pkt := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(pkt[0:2], uint16(len(query)))
	copy(pkt[2:], query)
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

// ParseAnswerIPs extracts IPv4 (A) and IPv6 (AAAA) answer IPs from a raw DNS wire response.
func ParseAnswerIPs(wire []byte) []net.IP {
	if len(wire) < 12 || (wire[2]&0x80) == 0 || (wire[3]&0x0F) != 0 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	if anCount == 0 {
		return nil
	}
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
			return nil
		}
		pos = next + 4
	}
	var ips []net.IP
	for i := 0; i < anCount && pos < len(wire); i++ {
		next, ok := skipName(pos)
		if !ok || next+10 > len(wire) {
			break
		}
		rtype := binary.BigEndian.Uint16(wire[next : next+2])
		rclass := binary.BigEndian.Uint16(wire[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(wire) {
			break
		}
		if rclass == 1 {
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
		pos = rdataStart + rdlen
	}
	return ips
}

// ValidateUpstreamHost extracts the host from an https://, tls://, or host:port upstream string.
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
