package carrier

import (
	"context"
	"net"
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

	ips := lookupCleanDomainIPs(ctx, host, bindIface)
	if len(ips) == 0 {
		// Graceful fallback: return the domain itself so standard OS dialer can still attempt resolution.
		return host, port
	}

	newEntry := &cleanDomainEntry{
		ips:       ips,
		expiresAt: now.Add(cleanDomainCacheTTL),
	}
	cleanDomainMu.Lock()
	cleanDomainCache[cacheKey] = newEntry
	cleanDomainMu.Unlock()

	idx := newEntry.rr.Add(1) - 1
	return ips[idx%uint64(len(ips))], port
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
	qctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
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
