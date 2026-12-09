package carrier

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	cleanDomainCacheTTL = 5 * time.Minute
	deadIPPenaltyTTL    = 90 * time.Second
)

type cleanDomainEntry struct {
	ips       []string
	expiresAt time.Time
	rr        atomic.Uint64
}

var (
	cleanDomainMu    sync.RWMutex
	cleanDomainCache = make(map[string]*cleanDomainEntry, 32)

	deadIPMu    sync.RWMutex
	deadIPUntil = make(map[string]time.Time, 32)
)

// ReportCleanIPFailure marks a resolved IP as temporarily unreachable (90s cooldown)
// so subsequent TCP and QUIC/H3 dials skip ISP-blackholed edge IPs immediately.
func ReportCleanIPFailure(addrOrIP string) {
	ip := extractIPString(addrOrIP)
	if ip == "" {
		return
	}
	deadIPMu.Lock()
	deadIPUntil[ip] = time.Now().Add(deadIPPenaltyTTL)
	deadIPMu.Unlock()
}

// ReportCleanIPSuccess clears any temporary failure penalty for a resolved IP.
func ReportCleanIPSuccess(addrOrIP string) {
	ip := extractIPString(addrOrIP)
	if ip == "" {
		return
	}
	deadIPMu.Lock()
	delete(deadIPUntil, ip)
	deadIPMu.Unlock()
}

func extractIPString(addrOrIP string) string {
	s := strings.TrimSpace(addrOrIP)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return ""
}

func isIPPenalized(ip string, now time.Time) bool {
	deadIPMu.RLock()
	until, ok := deadIPUntil[ip]
	deadIPMu.RUnlock()
	return ok && now.Before(until)
}

func pickHealthyIP(entry *cleanDomainEntry) string {
	if entry == nil || len(entry.ips) == 0 {
		return ""
	}
	if len(entry.ips) == 1 {
		return entry.ips[0]
	}
	now := time.Now()
	n := uint64(len(entry.ips))
	start := entry.rr.Add(1) - 1
	for i := uint64(0); i < n; i++ {
		cand := entry.ips[(start+i)%n]
		if !isIPPenalized(cand, now) {
			return cand
		}
	}
	return entry.ips[start%n]
}

var cfAnycastPrefixes = func() []netip.Prefix {
	cidrs := []string{
		// Official Cloudflare IPv4 Anycast ranges (https://www.cloudflare.com/ips-v4)
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		// Official Cloudflare IPv6 Anycast ranges (https://www.cloudflare.com/ips-v6)
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
		}
	}
	return out
}()

// IsCloudflareAnycastIP reports whether addrOrIP ("172.67.191.26" or "172.67.191.26:443")
// belongs to Cloudflare's published Anycast edge IP ranges. Used by Aether-Spectra Auto mode
// to skip Direct VPS QUIC/REALITY probes on custom Cloudflare domains (cutting connect from 6.8s -> <200ms).
func IsCloudflareAnycastIP(addrOrIP string) bool {
	ipStr := extractIPString(addrOrIP)
	if ipStr == "" {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range cfAnycastPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func isLocalOrNonPublicHost(host string) bool {
	low := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return low == "" || low == "localhost" ||
		strings.HasSuffix(low, ".local") ||
		strings.HasSuffix(low, ".internal") ||
		strings.HasSuffix(low, ".localhost")
}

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
// ClearCleanDomainCache flushes cached Clean Domain IP resolutions and dead-IP penalties
// (called on disconnect & network change).
func ClearCleanDomainCache() {
	cleanDomainMu.Lock()
	clear(cleanDomainCache)
	cleanDomainMu.Unlock()
	deadIPMu.Lock()
	clear(deadIPUntil)
	deadIPMu.Unlock()
}

type cleanInflightCall struct {
	done chan struct{}
	ips  []string
}

var (
	cleanInflightMu sync.Mutex
	cleanInflight   = make(map[string]*cleanInflightCall)
)

// probeHealthyIPs runs a fast parallel TCP reachability race across multiple resolved IPs
// (e.g. Cloudflare returning 2 IPv4s where one is ISP-blackholed and the other is clean).
// Once the fastest IP responds, waits up to 120ms for other healthy IPs, then returns only
// reachable IPs sorted fastest-first (and marks timed-out IPs in deadIPUntil).
// If every probe fails (e.g. transient offline), returns the original list unfiltered.
func probeHealthyIPs(ctx context.Context, ips []string, port, bindIface string) []string {
	if len(ips) <= 1 {
		return ips
	}
	if port == "" {
		port = "443"
	}
	maxProbes := len(ips)
	if maxProbes > 6 {
		maxProbes = 6
	}
	probeCtx, cancel := context.WithTimeout(ctx, 1100*time.Millisecond)
	defer cancel()

	type probeRes struct {
		ip  string
		rtt time.Duration
		ok  bool
	}
	ch := make(chan probeRes, maxProbes)
	for i := 0; i < maxProbes; i++ {
		ip := ips[i]
		go func(cand string) {
			d := &net.Dialer{Timeout: 1000 * time.Millisecond}
			setDialerInterface(d, bindIface)
			t0 := time.Now()
			c, err := d.DialContext(probeCtx, "tcp", net.JoinHostPort(cand, port))
			if err != nil {
				ch <- probeRes{ip: cand, ok: false}
				return
			}
			_ = c.Close()
			ch <- probeRes{ip: cand, rtt: time.Since(t0), ok: true}
		}(ip)
	}

	var healthy []probeRes
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	received := 0

	for received < maxProbes {
		select {
		case r := <-ch:
			received++
			if r.ok {
				healthy = append(healthy, r)
				if len(healthy) == 1 {
					graceTimer = time.NewTimer(150 * time.Millisecond)
					graceCh = graceTimer.C
				}
			}
		case <-graceCh:
			cancel()
			received = maxProbes
		case <-probeCtx.Done():
			received = maxProbes
		}
	}
	if graceTimer != nil {
		graceTimer.Stop()
	}
	if len(healthy) == 0 {
		return ips
	}
	sort.Slice(healthy, func(i, j int) bool { return healthy[i].rtt < healthy[j].rtt })
	healthySet := make(map[string]struct{}, len(healthy))
	out := make([]string, 0, len(healthy))
	for _, h := range healthy {
		healthySet[h.ip] = struct{}{}
		ReportCleanIPSuccess(h.ip)
		out = append(out, h.ip)
	}
	// Penalize IPs that failed to answer while sibling IPs succeeded so they aren't picked immediately.
	for i := 0; i < maxProbes; i++ {
		if _, ok := healthySet[ips[i]]; !ok {
			ReportCleanIPFailure(ips[i])
		}
	}
	return out
}

// ResolveCleanHost resolves a Clean IP or Clean Domain with singleflight deduplication,
// parallel reachability filtering, and 5-minute caching.
func ResolveCleanHost(ctx context.Context, rawClean, bindIface string) (resolvedHost, explicitPort string) {
	return resolveCleanHostForPort(ctx, rawClean, "443", bindIface)
}

func resolveCleanHostForPort(ctx context.Context, rawClean, defaultPort, bindIface string) (resolvedHost, explicitPort string) {
	host, port := NormalizeCleanTarget(rawClean)
	if host == "" {
		return "", ""
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), port
	}
	if isLocalOrNonPublicHost(host) {
		return host, port
	}
	probePort := port
	if probePort == "" {
		probePort = defaultPort
	}
	if probePort == "" {
		probePort = "443"
	}

	cacheKey := strings.ToLower(host) + "|" + probePort + "|" + bindIface
	now := time.Now()
	cleanDomainMu.RLock()
	entry := cleanDomainCache[cacheKey]
	cleanDomainMu.RUnlock()
	if entry != nil && len(entry.ips) > 0 && now.Before(entry.expiresAt) {
		return pickHealthyIP(entry), port
	}

	cleanInflightMu.Lock()
	call, ok := cleanInflight[cacheKey]
	if !ok {
		call = &cleanInflightCall{done: make(chan struct{})}
		cleanInflight[cacheKey] = call
		go func(dom, pPort, iface, ck string, c *cleanInflightCall) {
			sfCtx, sfCancel := context.WithTimeout(context.Background(), 4000*time.Millisecond)
			ips := lookupCleanDomainIPs(sfCtx, dom, iface)
			if len(ips) > 1 {
				ips = probeHealthyIPs(sfCtx, ips, pPort, iface)
			}
			sfCancel()
			if len(ips) > 0 {
				newEntry := &cleanDomainEntry{
					ips:       ips,
					expiresAt: time.Now().Add(cleanDomainCacheTTL),
				}
				cleanDomainMu.Lock()
				cleanDomainCache[ck] = newEntry
				cleanDomainMu.Unlock()
			}
			c.ips = ips
			cleanInflightMu.Lock()
			delete(cleanInflight, ck)
			cleanInflightMu.Unlock()
			close(c.done)
		}(host, probePort, bindIface, cacheKey, call)
	}
	cleanInflightMu.Unlock()

	select {
	case <-call.done:
		cleanDomainMu.RLock()
		ent := cleanDomainCache[cacheKey]
		cleanDomainMu.RUnlock()
		if ent != nil && len(ent.ips) > 0 {
			return pickHealthyIP(ent), port
		}
		if len(call.ips) > 0 {
			return call.ips[0], port
		}
		return host, port
	case <-ctx.Done():
		return host, port
	}
}

// BindDialerInterface pins a net.Dialer to the specified physical interface name (Linux) or
// numeric interface index (Windows IP_UNICAST_IF) so direct bypasses never loop back into TUN.
func BindDialerInterface(d *net.Dialer, iface string) {
	setDialerInterface(d, iface)
}

// ResolveCleanDialAddr returns the "ip:port" (or "host:port") dial target for a Cloudflare Clean IP or Domain.
func ResolveCleanDialAddr(ctx context.Context, rawClean, defaultPort, bindIface string) string {
	host, explicitPort := resolveCleanHostForPort(ctx, rawClean, defaultPort, bindIface)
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

// ResolveEndpointDialAddr resolves the fastest reachable "ip:port" for an Endpoint dial,
// honoring ep.ResolveIP when set, and automatically filtering ISP-blackholed multi-A IPs
// for public hostnames across both TCP and QUIC/H3 transports.
func ResolveEndpointDialAddr(ctx context.Context, ep Endpoint, host, port string) string {
	if strings.TrimSpace(ep.ResolveIP) != "" {
		return ResolveCleanDialAddr(ctx, ep.ResolveIP, port, ep.BindInterface)
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil || isLocalOrNonPublicHost(host) {
		return ""
	}
	return ResolveCleanDialAddr(ctx, host, port, ep.BindInterface)
}

// ResolveEndpointDialCandidates returns up to maxCount non-penalized "ip:port" candidates
// for Happy-Eyeballs racing (e.g. when one Cloudflare IP passes TCP but drops UDP/443 QUIC).
func ResolveEndpointDialCandidates(ctx context.Context, ep Endpoint, host, port string, maxCount int) []string {
	if maxCount <= 0 {
		maxCount = 2
	}
	rawTarget := strings.TrimSpace(ep.ResolveIP)
	if rawTarget == "" {
		if net.ParseIP(strings.Trim(host, "[]")) != nil || isLocalOrNonPublicHost(host) {
			return nil
		}
		rawTarget = host
	}
	// Ensure cache is populated via singleflight resolution.
	firstIP, explicitPort := resolveCleanHostForPort(ctx, rawTarget, port, ep.BindInterface)
	if firstIP == "" {
		return nil
	}
	usePort := port
	if explicitPort != "" {
		usePort = explicitPort
	}
	if usePort == "" {
		usePort = "443"
	}

	dom, _ := NormalizeCleanTarget(rawTarget)
	cacheKey := strings.ToLower(dom) + "|" + usePort + "|" + ep.BindInterface
	cleanDomainMu.RLock()
	ent := cleanDomainCache[cacheKey]
	var ips []string
	if ent != nil && len(ent.ips) > 0 {
		ips = append([]string(nil), ent.ips...)
	}
	cleanDomainMu.RUnlock()

	if len(ips) <= 1 {
		return []string{net.JoinHostPort(firstIP, usePort)}
	}
	// Rank candidates using the active network's learned IP/RTT brain (Wi-Fi vs 4G/5G)!
	ips = RankIPsForNetwork(dom, ips)
	now := time.Now()
	out := make([]string, 0, maxCount)
	seen := make(map[string]struct{}, maxCount)
	addCand := func(ip string) {
		if len(out) >= maxCount {
			return
		}
		if _, dup := seen[ip]; dup {
			return
		}
		seen[ip] = struct{}{}
		out = append(out, net.JoinHostPort(ip, usePort))
	}
	for _, ip := range ips {
		if !isIPPenalized(ip, now) {
			addCand(ip)
		}
	}
	if !isIPPenalized(firstIP, now) {
		addCand(firstIP)
	}
	if len(out) == 0 {
		for _, ip := range ips {
			addCand(ip)
		}
		addCand(firstIP)
	}
	return out
}

// dialHappyEyeballsTCP dials TCP with a 250ms staggered race across up to 2 healthy resolved
// candidates when dialing a multi-IP domain (e.g. Cloudflare returning 2 IPv4s where one stalls).
// Single-IP, IP-literal, and localhost targets dial directly with zero extra overhead.
func dialHappyEyeballsTCP(ctx context.Context, nd *net.Dialer, network string, ep Endpoint, target, fallbackHost string) (net.Conn, error) {
	tHost, tPort, err := net.SplitHostPort(target)
	if err != nil {
		return nd.DialContext(ctx, network, target)
	}
	if tPort == "" {
		tPort = "443"
	}

	candidates := []string{target}
	// Discover sibling candidate IP if dialing a public hostname or a resolved IP of ep.URL/fallbackHost.
	lookupHost := fallbackHost
	if net.ParseIP(strings.Trim(tHost, "[]")) == nil && !isLocalOrNonPublicHost(tHost) {
		lookupHost = tHost
	}
	if lookupHost != "" && net.ParseIP(strings.Trim(lookupHost, "[]")) == nil && !isLocalOrNonPublicHost(lookupHost) {
		for _, c := range ResolveEndpointDialCandidates(ctx, ep, lookupHost, tPort, 2) {
			if c != target && len(candidates) < 2 {
				candidates = append(candidates, c)
			}
		}
	}

	if len(candidates) == 1 {
		t0 := time.Now()
		conn, derr := nd.DialContext(ctx, network, candidates[0])
		if derr != nil {
			ReportCleanIPFailure(candidates[0])
			RecordNetworkIPOutcome(lookupHost, candidates[0], 0, false)
		} else {
			ReportCleanIPSuccess(candidates[0])
			RecordNetworkIPOutcome(lookupHost, candidates[0], time.Since(t0).Milliseconds(), true)
		}
		return conn, derr
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()
	type res struct {
		addr  string
		conn  net.Conn
		rttMs int64
		err   error
	}
	ch := make(chan res, len(candidates))
	launch := func(addr string) {
		go func() {
			t0 := time.Now()
			c, e := nd.DialContext(raceCtx, network, addr)
			ch <- res{addr: addr, conn: c, rttMs: time.Since(t0).Milliseconds(), err: e}
		}()
	}

	launch(candidates[0])
	launched := 1
	finished := 0
	stagger := time.NewTimer(250 * time.Millisecond)
	defer stagger.Stop()

	var winner net.Conn
	var lastErr error
	for finished < len(candidates) {
		if launched < len(candidates) {
			select {
			case r := <-ch:
				finished++
				if r.err == nil && r.conn != nil {
					winner = r.conn
					ReportCleanIPSuccess(r.addr)
					RecordNetworkIPOutcome(lookupHost, r.addr, r.rttMs, true)
					raceCancel()
					goto done
				}
				ReportCleanIPFailure(r.addr)
				RecordNetworkIPOutcome(lookupHost, r.addr, 0, false)
				lastErr = r.err
				stagger.Stop()
				launch(candidates[launched])
				launched++
			case <-stagger.C:
				launch(candidates[launched])
				launched++
			case <-ctx.Done():
				lastErr = ctx.Err()
				goto done
			}
		} else {
			select {
			case r := <-ch:
				finished++
				if r.err == nil && r.conn != nil {
					winner = r.conn
					ReportCleanIPSuccess(r.addr)
					RecordNetworkIPOutcome(lookupHost, r.addr, r.rttMs, true)
					for _, cand := range candidates {
						if cand != r.addr {
							ReportCleanIPFailure(cand)
							RecordNetworkIPOutcome(lookupHost, cand, 0, false)
						}
					}
					raceCancel()
					goto done
				}
				ReportCleanIPFailure(r.addr)
				RecordNetworkIPOutcome(lookupHost, r.addr, 0, false)
				lastErr = r.err
			case <-ctx.Done():
				lastErr = ctx.Err()
				goto done
			}
		}
	}
done:
	if pending := launched - finished; pending > 0 {
		go func(n int) {
			for i := 0; i < n; i++ {
				if r := <-ch; r.conn != nil {
					_ = r.conn.Close()
				}
			}
		}(pending)
	}
	if winner != nil {
		return winner, nil
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, lastErr
}

func lookupCleanDomainIPs(ctx context.Context, domain, bindIface string) []string {
	// Race encrypted DoH (preferred, 250ms head-start) against UDP/system DNS fallback
	// so cold connects never stall 1.6s when DoH bootstrap IPs are throttled by an ISP.
	rctx, rcancel := context.WithCancel(ctx)
	defer rcancel()

	dohCh := make(chan []string, 1)
	go func() {
		dCtx, dCancel := context.WithTimeout(rctx, 1400*time.Millisecond)
		ips := lookupCleanDomainDoH(dCtx, domain, bindIface)
		dCancel()
		dohCh <- ips
	}()

	// Give encrypted DoH a 250ms head-start before launching fallback DNS.
	select {
	case ips := <-dohCh:
		if len(ips) > 0 {
			return ips
		}
	case <-time.After(250 * time.Millisecond):
	case <-rctx.Done():
		return nil
	}

	udpCh := make(chan []string, 1)
	go func() {
		qctx, qcancel := context.WithTimeout(rctx, 1200*time.Millisecond)
		defer qcancel()
		udpCh <- lookupCleanDomainSystemOrUDP(qctx, domain, bindIface)
	}()

	// Wait for the first non-empty result from either DoH or UDP/system DNS.
	var dohDone, udpDone bool
	for !dohDone || !udpDone {
		select {
		case ips := <-dohCh:
			dohDone = true
			if len(ips) > 0 {
				return ips
			}
		case ips := <-udpCh:
			udpDone = true
			if len(ips) > 0 {
				return ips
			}
		case <-rctx.Done():
			return nil
		}
	}
	return nil
}

func lookupCleanDomainSystemOrUDP(qctx context.Context, domain, bindIface string) []string {
	var addrs []net.IPAddr
	var err error
	if bindIface != "" {
		// Bypass local TUN when BindInterface is set by racing 1.1.1.1 & 8.8.8.8 directly on that interface.
		// NEVER fall back to net.DefaultResolver here (would loop back into TUN!).
		servers := []string{"1.1.1.1:53", "8.8.8.8:53"}
		rctx, rcancel := context.WithCancel(qctx)
		defer rcancel()
		type res struct {
			addrs []net.IPAddr
			err   error
		}
		ch := make(chan res, len(servers))
		for _, srv := range servers {
			go func(dnsSrv string) {
				r := &net.Resolver{
					PreferGo: true,
					Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
						d := &net.Dialer{Timeout: 1200 * time.Millisecond}
						setDialerInterface(d, bindIface)
						return d.DialContext(dctx, "udp", dnsSrv)
					},
				}
				a, e := r.LookupIPAddr(rctx, domain)
				ch <- res{a, e}
			}(srv)
		}
		for i := 0; i < len(servers); i++ {
			r := <-ch
			if r.err == nil && len(r.addrs) > 0 {
				addrs = r.addrs
				err = nil
				rcancel()
				break
			}
			err = r.err
		}
	} else {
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
// racing direct bootstrap IP endpoints in parallel (zero plaintext DNS leak and zero import cycle with core/dns).
func lookupCleanDomainDoH(ctx context.Context, domain, bindIface string) []string {
	if ips := raceCleanDoHQuery(ctx, domain, 1, bindIface); len(ips) > 0 {
		return ips
	}
	if ctx.Err() != nil {
		return nil
	}
	return raceCleanDoHQuery(ctx, domain, 28, bindIface)
}

func raceCleanDoHQuery(ctx context.Context, domain string, qtype uint16, bindIface string) []string {
	qWire := buildMinimalDNSQuery(domain, qtype)
	if len(qWire) == 0 {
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
	rctx, rcancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer rcancel()
	ch := make(chan []string, len(boots))
	for _, b := range boots {
		go func(boot dohBoot) {
			tr := &http.Transport{
				DisableKeepAlives: true,
				ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{
					ServerName: boot.serverName,
					MinVersion: tls.VersionTLS12,
				},
				DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
					d := &net.Dialer{Timeout: 1200 * time.Millisecond}
					setDialerInterface(d, bindIface)
					return d.DialContext(c, network, addr)
				},
			}
			defer tr.CloseIdleConnections()
			req, err := http.NewRequestWithContext(rctx, http.MethodPost, boot.url, bytes.NewReader(qWire))
			if err != nil {
				ch <- nil
				return
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			resp, err := tr.RoundTrip(req)
			if err != nil {
				ch <- nil
				return
			}
			wire, rerr := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if rerr != nil || resp.StatusCode != http.StatusOK {
				ch <- nil
				return
			}
			ch <- parseMinimalDNSAnswerIPs(wire)
		}(b)
	}
	for i := 0; i < len(boots); i++ {
		if ips := <-ch; len(ips) > 0 {
			rcancel()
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
