package carrier

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const cleanDomainCacheTTL = 5 * time.Minute

type cleanDomainEntry struct {
	ips       []string
	expiresAt time.Time
	rr        atomic.Uint64
}

var (
	cleanDomainMu    sync.RWMutex
	cleanDomainCache = make(map[string]*cleanDomainEntry, 32)
)

// NormalizeCleanTarget parses a user-supplied Cloudflare Clean IP or Clean Domain entry.
// Accepts raw IPv4/IPv6 ("104.16.1.1", "2606:4700::1"), host:port ("saas.sin.fan:443"),
// or full URLs ("https://saas.sin.fan/path"), returning clean (host, optionalPort).
func NormalizeCleanTarget(raw string) (host, explicitPort string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	// Strip scheme if user pasted https://saas.sin.fan or similar
	if idx := strings.Index(s, "://"); idx >= 0 {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."), u.Port()
		}
		s = s[idx+3:]
	}
	// Strip any path/query/fragment
	if slash := strings.IndexAny(s, "/?#"); slash >= 0 {
		s = s[:slash]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	// Bare IP literal (handles unbracketed IPv6 like 2606:4700::1)
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip.String(), ""
	}
	// host:port or [ipv6]:port
	if h, p, err := net.SplitHostPort(s); err == nil && h != "" {
		return strings.TrimSuffix(strings.TrimSpace(h), "."), strings.TrimSpace(p)
	}
	return strings.TrimSuffix(strings.Trim(s, "[]"), "."), ""
}

// ResolveCleanHost resolves a Cloudflare Clean IP or Clean Domain to a concrete IP string.
//   - Raw IPv4/IPv6 literals return immediately with zero DNS overhead.
//   - Clean domains (e.g. "saas.sin.fan", "www.visa.com", "icook.hk") are resolved with a
//     5-minute cache and round-robin across all returned Cloudflare Anycast IPs so parallel
//     carriers naturally distribute across multiple edge IPs.
//
// ClearCleanDomainCache flushes cached Clean Domain IP resolutions (called on disconnect & network change).
func ClearCleanDomainCache() {
	cleanDomainMu.Lock()
	clear(cleanDomainCache)
	cleanDomainMu.Unlock()
}

type cleanInflightCall struct {
	done chan struct{}
	ips  []string
}

var (
	cleanInflightMu sync.Mutex
	cleanInflight   = make(map[string]*cleanInflightCall)
)

// ResolveCleanHost resolves a Clean IP or Clean Domain with singleflight deduplication and 5-minute caching.
func ResolveCleanHost(ctx context.Context, rawClean, bindIface string) (resolvedHost, explicitPort string) {
	host, port := NormalizeCleanTarget(rawClean)
	if host == "" {
		return "", ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), port
	}

	cacheKey := strings.ToLower(host) + "|" + bindIface
	now := time.Now()
	cleanDomainMu.RLock()
	entry := cleanDomainCache[cacheKey]
	cleanDomainMu.RUnlock()
	if entry != nil && len(entry.ips) > 0 && now.Before(entry.expiresAt) {
		idx := entry.rr.Add(1) - 1
		return entry.ips[idx%uint64(len(entry.ips))], port
	}

	cleanInflightMu.Lock()
	if call, ok := cleanInflight[cacheKey]; ok {
		cleanInflightMu.Unlock()
		select {
		case <-call.done:
			if len(call.ips) > 0 {
				return call.ips[0], port
			}
			return host, port
		case <-ctx.Done():
			return host, port
		}
	}
	call := &cleanInflightCall{done: make(chan struct{})}
	cleanInflight[cacheKey] = call
	cleanInflightMu.Unlock()

	ips := lookupCleanDomainIPs(ctx, host, bindIface)
	call.ips = ips
	close(call.done)
	cleanInflightMu.Lock()
	delete(cleanInflight, cacheKey)
	cleanInflightMu.Unlock()

	if len(ips) == 0 {
		// Graceful fallback: return the domain itself so standard OS dialer can still attempt resolution.
		return host, port
	}

	newEntry := &cleanDomainEntry{
		ips:       ips,
		expiresAt: time.Now().Add(cleanDomainCacheTTL),
	}
	cleanDomainMu.Lock()
	cleanDomainCache[cacheKey] = newEntry
	cleanDomainMu.Unlock()

	idx := newEntry.rr.Add(1) - 1
	return ips[idx%uint64(len(ips))], port
}

// BindDialerInterface pins a net.Dialer to the specified physical interface name (Linux) or
// numeric interface index (Windows IP_UNICAST_IF) so direct bypasses never loop back into TUN.
func BindDialerInterface(d *net.Dialer, iface string) {
	setDialerInterface(d, iface)
}

// ResolveCleanDialAddr returns the "ip:port" (or "host:port") dial target for a Cloudflare Clean IP or Domain.
func ResolveCleanDialAddr(ctx context.Context, rawClean, defaultPort, bindIface string) string {
	host, explicitPort := ResolveCleanHost(ctx, rawClean, bindIface)
	if host == "" {
		return ""
	}
	port := defaultPort
	if explicitPort != "" {
		port = explicitPort
	}
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(host, port)
}

func lookupCleanDomainIPs(ctx context.Context, domain, bindIface string) []string {
	// 1. Prefer encrypted DoH over direct bootstrap IPs (1.1.1.1 / 8.8.8.8) with bounded 1.6s budget
	dohCtx, dohCancel := context.WithTimeout(ctx, 1600*time.Millisecond)
	ips := lookupCleanDomainDoH(dohCtx, domain, bindIface)
	dohCancel()
	if len(ips) > 0 {
		return ips
	}
	if ctx.Err() != nil {
		return nil
	}

	// 2. Fresh 1.2s budget for system/direct DNS fallback (never reuse expired DoH context!)
	qctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()

	var addrs []net.IPAddr
	var err error
	if bindIface != "" {
		// Bypass local TUN when BindInterface is set by querying public DNS directly on that interface.
		for _, dnsSrv := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
					d := &net.Dialer{Timeout: 1200 * time.Millisecond}
					setDialerInterface(d, bindIface)
					return d.DialContext(dctx, "udp", dnsSrv)
				},
			}
			addrs, err = r.LookupIPAddr(qctx, domain)
			if err == nil && len(addrs) > 0 {
				break
			}
		}
	}
	if len(addrs) == 0 {
		addrs, err = net.DefaultResolver.LookupIPAddr(qctx, domain)
	}
	if err != nil || len(addrs) == 0 {
		return nil
	}

	var v4, v6 []string
	seen := make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		if a.IP == nil || a.IP.IsLoopback() || a.IP.IsUnspecified() || a.IP.IsLinkLocalUnicast() {
			continue
		}
		s := a.IP.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		if a.IP.To4() != nil {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	if len(v4) > 0 {
		return v4
	}
	return v6
}

// lookupCleanDomainDoH resolves A (and fallback AAAA) records for a Clean Domain over encrypted DoH
// using direct bootstrap IP endpoints (zero plaintext DNS leak and zero import cycle with core/dns).
func lookupCleanDomainDoH(ctx context.Context, domain, bindIface string) []string {
	qA := buildMinimalDNSQuery(domain, 1)
	if len(qA) == 0 {
		return nil
	}
	type dohBoot struct {
		url        string
		serverName string
	}
	boots := []dohBoot{
		{url: "https://1.1.1.1/dns-query", serverName: "cloudflare-dns.com"},
		{url: "https://8.8.8.8/dns-query", serverName: "dns.google"},
	}
	for _, b := range boots {
		dctx, cancel := context.WithTimeout(ctx, 1600*time.Millisecond)
		tr := &http.Transport{
			DisableKeepAlives: true,
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				ServerName: b.serverName,
				MinVersion: tls.VersionTLS12,
			},
			DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 1200 * time.Millisecond}
				setDialerInterface(d, bindIface)
				return d.DialContext(c, network, addr)
			},
		}
		req, err := http.NewRequestWithContext(dctx, http.MethodPost, b.url, bytes.NewReader(qA))
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			tr.CloseIdleConnections()
			cancel()
			continue
		}
		wire, rerr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		tr.CloseIdleConnections()
		cancel()
		if rerr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		if ips := parseMinimalDNSAnswerIPs(wire); len(ips) > 0 {
			return ips
		}
	}
	return nil
}

func buildMinimalDNSQuery(domain string, qtype uint16) []byte {
	dom := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if dom == "" || len(dom) > 253 {
		return nil
	}
	labels := strings.Split(dom, ".")
	buf := make([]byte, 12, 12+len(dom)+6)
	buf[0] = 0x1a
	buf[1] = 0x4e
	buf[2] = 0x01 // RD=1
	buf[5] = 0x01 // QDCOUNT=1
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, []byte(lbl)...)
	}
	buf = append(buf, 0x00, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return buf
}

func parseMinimalDNSAnswerIPs(wire []byte) []string {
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
		for jumps := 0; jumps < 64 && p < len(wire); jumps++ {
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
	var v4, v6 []string
	seen := make(map[string]struct{}, anCount)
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
			var ip net.IP
			if rtype == 1 && rdlen == 4 {
				ip = net.IP(wire[rdataStart : rdataStart+4])
			} else if rtype == 28 && rdlen == 16 {
				ip = net.IP(wire[rdataStart : rdataStart+16])
			}
			if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() {
				s := ip.String()
				if _, dup := seen[s]; !dup {
					seen[s] = struct{}{}
					if ip.To4() != nil {
						v4 = append(v4, s)
					} else {
						v6 = append(v6, s)
					}
				}
			}
		}
		pos = rdataStart + rdlen
	}
	if len(v4) > 0 {
		return v4
	}
	return v6
}
