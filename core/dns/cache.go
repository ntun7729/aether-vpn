package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxCacheEntries = 8192
	minPosCacheTTL  = 5 * time.Second
	maxPosCacheTTL  = 3600 * time.Second
	minNegCacheTTL  = 5 * time.Second
	maxNegCacheTTL  = 60 * time.Second
	swrGraceWindow  = 30 * time.Second
)

// ErrNXDomain is returned when a domain is negatively cached as non-existent (RCODE=3).
var ErrNXDomain = errors.New("dns: non-existent domain (NXDOMAIN)")

type cacheEntry struct {
	ips        []net.IP
	nxdomain   bool
	refreshAt  time.Time
	expiresAt  time.Time
	staleUntil time.Time
}

type lookupFlight struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

// Cache is a bounded concurrency-safe DNS cache with singleflight deduplication,
// real RR TTL clamping, NXDOMAIN negative caching, and Stale-While-Revalidate (SWR) prefetch.
type Cache struct {
	mu         sync.RWMutex
	entries    map[string]cacheEntry
	ttl        time.Duration
	lastGC     time.Time
	gen        uint64
	upstreams  []string
	resolver   *net.Resolver
	rrIdx      atomic.Uint32
	filterAAAA atomic.Bool
	flightMu   sync.Mutex
	flights    map[string]*lookupFlight
}

// SetFilterAAAA toggles whether encrypted DNS LookupIP skips AAAA fallback when A records are absent.
func (c *Cache) SetFilterAAAA(filter bool) {
	c.filterAAAA.Store(filter)
}

// NewCache creates a DNS cache with a fallback default TTL.
func NewCache(ttl time.Duration) *Cache {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	return &Cache{
		entries: make(map[string]cacheEntry, 256),
		ttl:     ttl,
		lastGC:  time.Now(),
		flights: make(map[string]*lookupFlight),
	}
}

// SetUpstreams configures custom DNS resolvers (UDP host:port, DoH https://..., DoT tls://..., or DoQ quic://...)
// for Cache.LookupIP and flushes stale entries. Passing an empty slice reverts to net.DefaultResolver.
func (c *Cache) SetUpstreams(addrs []string) {
	cleaned := make([]string, 0, len(addrs))
	var udpTargets []string
	var encTargets []string
	for _, a := range addrs {
		s := strings.TrimSpace(a)
		if s == "" {
			continue
		}
		if IsEncryptedUpstream(s) {
			cleaned = append(cleaned, s)
			encTargets = append(encTargets, s)
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		cleaned = append(cleaned, s)
		udpTargets = append(udpTargets, s)
	}

	var res *net.Resolver
	if len(udpTargets) > 0 && len(encTargets) == 0 {
		targets := append([]string(nil), udpTargets...)
		res = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 2500 * time.Millisecond}
				start := int(c.rrIdx.Add(1)-1) % len(targets)
				var lastErr error
				for i := 0; i < len(targets); i++ {
					target := targets[(start+i)%len(targets)]
					conn, err := d.DialContext(ctx, network, target)
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
				return nil, lastErr
			},
		}
	}

	c.mu.Lock()
	c.upstreams = cleaned
	c.resolver = res
	c.gen++
	c.entries = make(map[string]cacheEntry, 256)
	c.mu.Unlock()
}

// Upstreams returns a copy of the configured upstream DNS servers.
func (c *Cache) Upstreams() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.upstreams...)
}

func clampTTL(got, fallback, lo, hi time.Duration, hasTTL bool) time.Duration {
	if !hasTTL {
		return fallback
	}
	if got < lo {
		return lo
	}
	if got > hi {
		return hi
	}
	return got
}

// LookupIP resolves host using real-TTL caching, NXDOMAIN negative caching, SWR background refresh,
// and singleflight deduplication.
func (c *Cache) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
		clean = clean[1 : len(clean)-1]
	}
	if ip := net.ParseIP(clean); ip != nil {
		return []net.IP{ip}, nil
	}

	now := time.Now()
	c.mu.RLock()
	ent, found := c.entries[clean]
	res := c.resolver
	upstreams := append([]string(nil), c.upstreams...)
	lookupGen := c.gen
	c.mu.RUnlock()

	if found {
		if now.Before(ent.expiresAt) {
			// Proactive SWR prefetch when >=75% of TTL has elapsed
			if !ent.nxdomain && !ent.refreshAt.IsZero() && now.After(ent.refreshAt) {
				go func() { _, _ = c.resolveAndStore(context.Background(), clean, res, upstreams, lookupGen) }()
			}
			if ent.nxdomain {
				return nil, ErrNXDomain
			}
			return ent.ips, nil
		}
		// Stale-While-Revalidate: serve stale IPs instantly within grace window while refreshing in background!
		if !ent.nxdomain && len(ent.ips) > 0 && now.Before(ent.staleUntil) {
			go func() { _, _ = c.resolveAndStore(context.Background(), clean, res, upstreams, lookupGen) }()
			return ent.ips, nil
		}
	}

	return c.resolveAndStore(ctx, clean, res, upstreams, lookupGen)
}

func (c *Cache) resolveAndStore(ctx context.Context, clean string, res *net.Resolver, upstreams []string, lookupGen uint64) ([]net.IP, error) {
	if res == nil {
		res = net.DefaultResolver
	}

	// Singleflight: coalesce concurrent lookups for the same domain
	c.flightMu.Lock()
	if fl, ok := c.flights[clean]; ok {
		c.flightMu.Unlock()
		select {
		case <-fl.done:
			return fl.ips, fl.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	fl := &lookupFlight{done: make(chan struct{})}
	c.flights[clean] = fl
	c.flightMu.Unlock()

	lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var ips []net.IP
	var err error
	var entryTTL time.Duration
	hasTTL := false
	isNX := false

	hasEncrypted := false
	for _, u := range upstreams {
		if IsEncryptedUpstream(u) {
			hasEncrypted = true
			break
		}
	}
	if hasEncrypted {
		start := int(c.rrIdx.Add(1)-1) % len(upstreams)
		queryQType := func(qtype uint16) ([]net.IP, time.Duration, bool, bool, error) {
			q, qerr := BuildSimpleQuery(uint16(c.rrIdx.Add(1)), clean, qtype)
			if qerr != nil {
				return nil, 0, false, false, qerr
			}
			var lastErr error
			for i := 0; i < len(upstreams); i++ {
				target := upstreams[(start+i)%len(upstreams)]
				wire, uerr := QueryUpstream(lookupCtx, target, q)
				if uerr == nil {
					parsed, ttl, rcode, gotTTL := ParseResponseMeta(wire)
					if rcode == 3 {
						return nil, ttl, gotTTL, true, ErrNXDomain
					}
					if len(parsed) > 0 {
						return parsed, ttl, gotTTL, false, nil
					}
					lastErr = fmt.Errorf("no records (qtype=%d) for %s", qtype, clean)
				} else {
					lastErr = uerr
				}
			}
			return nil, 0, false, false, lastErr
		}
		ips, entryTTL, hasTTL, isNX, err = queryQType(1) // A record first (IPv4-first container hosts)
		if !isNX && (err != nil || len(ips) == 0) && !c.filterAAAA.Load() {
			if v6ips, v6ttl, v6HasTTL, v6NX, v6err := queryQType(28); v6err == nil && len(v6ips) > 0 {
				ips = v6ips
				entryTTL = v6ttl
				hasTTL = v6HasTTL
				err = nil
			} else if v6NX {
				isNX = true
				entryTTL = v6ttl
				hasTTL = v6HasTTL
				err = ErrNXDomain
			}
		}
	} else {
		var addrs []net.IPAddr
		addrs, err = res.LookupIPAddr(lookupCtx, clean)
		if err == nil {
			ips = make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
		} else {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				isNX = true
			}
		}
	}
	cancel()

	if (err == nil && len(ips) > 0) || isNX {
		now := time.Now()
		var effTTL time.Duration
		if isNX {
			effTTL = clampTTL(entryTTL, 30*time.Second, minNegCacheTTL, maxNegCacheTTL, hasTTL)
		} else {
			effTTL = clampTTL(entryTTL, c.ttl, minPosCacheTTL, maxPosCacheTTL, hasTTL)
		}
		c.mu.Lock()
		if c.gen == lookupGen {
			if len(c.entries) >= 4096 && now.Sub(c.lastGC) >= 5*time.Second {
				for k, v := range c.entries {
					if now.After(v.staleUntil) {
						delete(c.entries, k)
					}
				}
				c.lastGC = now
			}
			if len(c.entries) >= maxCacheEntries {
				evict := maxCacheEntries / 8
				for k := range c.entries {
					delete(c.entries, k)
					evict--
					if evict <= 0 {
						break
					}
				}
			}
			exp := now.Add(effTTL)
			c.entries[clean] = cacheEntry{
				ips:        ips,
				nxdomain:   isNX,
				refreshAt:  now.Add((effTTL * 3) / 4),
				expiresAt:  exp,
				staleUntil: exp.Add(swrGraceWindow),
			}
		}
		c.mu.Unlock()
	}

	fl.ips = ips
	fl.err = err
	close(fl.done)

	c.flightMu.Lock()
	delete(c.flights, clean)
	c.flightMu.Unlock()

	if err != nil {
		return nil, err
	}
	return ips, nil
}

type udpDNSEntry struct {
	raw        []byte
	refreshAt  time.Time
	expiresAt  time.Time
	staleUntil time.Time
}

// UDPCache caches raw UDP DNS wire responses (including AdGuard's blocked responses and short-TTL NXDOMAINs)
// using real RR TTLs + Stale-While-Revalidate prefetch so repeat queries return in <0.1ms!
type UDPCache struct {
	mu      sync.RWMutex
	entries map[string]udpDNSEntry
	ttl     time.Duration
	lastGC  time.Time
	gen     uint64
}

func NewUDPCache(ttl time.Duration) *UDPCache {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	return &UDPCache{
		entries: make(map[string]udpDNSEntry, 256),
		ttl:     ttl,
		lastGC:  time.Now(),
	}
}

// questionEnd locates the byte offset right after the single Question section (QNAME + QTYPE + QCLASS).
func questionEnd(pkt []byte) (int, bool) {
	if len(pkt) < 17 {
		return 0, false
	}
	pos := 12
	foundRoot := false
	for pos < len(pkt) {
		l := int(pkt[pos])
		pos++
		if l == 0 {
			foundRoot = true
			break
		}
		if l&0xc0 != 0 || l > 63 || pos+l > len(pkt) {
			return 0, false
		}
		pos += l
	}
	if !foundRoot || pos+4 > len(pkt) {
		return 0, false
	}
	return pos + 4, true
}

// QueryKey extracts "qname|qtype" from a standard UDP DNS query packet.
func QueryKey(pkt []byte) (string, bool) {
	if len(pkt) < 17 {
		return "", false
	}
	// QR must be 0 (query) and QDCOUNT == 1
	if pkt[2]&0x80 != 0 || binary.BigEndian.Uint16(pkt[4:6]) != 1 {
		return "", false
	}
	pos := 12
	var parts []string
	foundRoot := false
	for pos < len(pkt) {
		l := int(pkt[pos])
		if l == 0 {
			pos++
			foundRoot = true
			break
		}
		if l&0xc0 != 0 || l > 63 || pos+1+l > len(pkt) {
			return "", false
		}
		parts = append(parts, strings.ToLower(string(pkt[pos+1:pos+1+l])))
		pos += 1 + l
	}
	if !foundRoot || len(parts) == 0 || pos+4 > len(pkt) {
		return "", false
	}
	qtype := binary.BigEndian.Uint16(pkt[pos : pos+2])
	return fmt.Sprintf("%s|%d", strings.Join(parts, "."), qtype), true
}

// IsAAAAQuery returns true if pkt is a standard DNS query for QTYPE=28 (AAAA / IPv6).
func IsAAAAQuery(pkt []byte) bool {
	key, ok := QueryKey(pkt)
	return ok && strings.HasSuffix(key, "|28")
}

// IsHTTPSOrSVCBQuery returns true if pkt is a DNS query for QTYPE=65 (HTTPS) or QTYPE=64 (SVCB).
// Intercepting these locally when FakeIP or FilterAAAA is active prevents RTT stalls and ipv4hint/ipv6hint leaks!
func IsHTTPSOrSVCBQuery(pkt []byte) bool {
	key, ok := QueryKey(pkt)
	return ok && (strings.HasSuffix(key, "|65") || strings.HasSuffix(key, "|64"))
}

// BuildEmptyNoError builds a minimal valid DNS NOERROR response with 0 answers (cleanly stripping EDNS0 OPT).
// Used on IPv4-only container hosts (Railway/Render) and for FakeIP HTTPS/SVCB suppression.
func BuildEmptyNoError(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	end := len(query)
	if qEnd, ok := questionEnd(query); ok {
		end = qEnd
	}
	resp := make([]byte, end)
	copy(resp, query[:end])
	resp[2] = (query[2] & 0x01) | 0x80 // QR=1, preserve RD bit accurately
	resp[3] = 0x80                     // RA=1, RCODE=0 (NOERROR)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// Get returns a fresh cached DNS response with its Transaction ID rewritten to match query.
func (u *UDPCache) Get(query []byte) ([]byte, bool) {
	key, ok := QueryKey(query)
	if !ok {
		return nil, false
	}
	now := time.Now()
	u.mu.RLock()
	ent, found := u.entries[key]
	u.mu.RUnlock()
	if !found || now.After(ent.expiresAt) {
		return nil, false
	}
	out := make([]byte, len(ent.raw))
	copy(out, ent.raw)
	out[0] = query[0]
	out[1] = query[1]
	return out, true
}

// GetSWR returns a cached DNS response (serving fresh or within stale-while-revalidate grace window)
// and sets needsRefresh=true when the caller should asynchronously refresh the upstream entry!
func (u *UDPCache) GetSWR(query []byte) (resp []byte, ok bool, needsRefresh bool) {
	key, valid := QueryKey(query)
	if !valid {
		return nil, false, false
	}
	now := time.Now()
	u.mu.RLock()
	ent, found := u.entries[key]
	u.mu.RUnlock()
	if !found || now.After(ent.staleUntil) {
		return nil, false, false
	}
	out := make([]byte, len(ent.raw))
	copy(out, ent.raw)
	out[0] = query[0]
	out[1] = query[1]
	refresh := now.After(ent.refreshAt)
	return out, true, refresh
}

// Gen returns the current cache generation (incremented on every Flush).
func (u *UDPCache) Gen() uint64 {
	u.mu.RLock()
	g := u.gen
	u.mu.RUnlock()
	return g
}

// Put stores a raw DNS wire response under the query's key.
// Verifies Transaction ID match, QR=1 (response), NOERROR (0) or NXDOMAIN (3), and non-truncated (TC=0).
func (u *UDPCache) Put(query, resp []byte) {
	u.putLocked(0, false, query, resp)
}

// PutIfGen stores a raw DNS wire response only if the cache generation still matches expectedGen,
// preventing in-flight queries from an old upstream from re-polluting the cache after Flush().
func (u *UDPCache) PutIfGen(expectedGen uint64, query, resp []byte) {
	u.putLocked(expectedGen, true, query, resp)
}

func (u *UDPCache) putLocked(expectedGen uint64, checkGen bool, query, resp []byte) {
	if len(query) < 12 || len(resp) < 12 {
		return
	}
	if query[0] != resp[0] || query[1] != resp[1] {
		return
	}
	rcode := resp[3] & 0x0F
	// Must be a real DNS response (QR=1), NOERROR (0) or NXDOMAIN (3), and non-truncated (TC=0).
	// Strictly rejects SERVFAIL (2), FORMERR (1), REFUSED (5), etc.!
	if resp[2]&0x80 == 0 || (rcode != 0 && rcode != 3) || resp[2]&0x02 != 0 {
		return
	}
	key, ok := QueryKey(query)
	if !ok {
		return
	}
	_, parsedTTL, _, hasTTL := ParseResponseMeta(resp)
	var effTTL time.Duration
	if rcode == 3 {
		effTTL = clampTTL(parsedTTL, 30*time.Second, minNegCacheTTL, maxNegCacheTTL, hasTTL)
	} else {
		effTTL = clampTTL(parsedTTL, u.ttl, minPosCacheTTL, maxPosCacheTTL, hasTTL)
	}
	buf := make([]byte, len(resp))
	copy(buf, resp)
	now := time.Now()
	u.mu.Lock()
	if checkGen && u.gen != expectedGen {
		u.mu.Unlock()
		return
	}
	if len(u.entries) >= 4096 && now.Sub(u.lastGC) >= 5*time.Second {
		for k, v := range u.entries {
			if now.After(v.staleUntil) {
				delete(u.entries, k)
			}
		}
		u.lastGC = now
	}
	if len(u.entries) >= maxCacheEntries {
		evict := maxCacheEntries / 8
		for k := range u.entries {
			delete(u.entries, k)
			evict--
			if evict <= 0 {
				break
			}
		}
	}
	exp := now.Add(effTTL)
	u.entries[key] = udpDNSEntry{
		raw:        buf,
		refreshAt:  now.Add((effTTL * 3) / 4),
		expiresAt:  exp,
		staleUntil: exp.Add(swrGraceWindow),
	}
	u.mu.Unlock()
}

// Flush clears all cached IP entries.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.gen++
	c.entries = make(map[string]cacheEntry, 256)
	c.mu.Unlock()
}

// Flush clears all cached UDP DNS responses.
func (u *UDPCache) Flush() {
	u.mu.Lock()
	u.gen++
	u.entries = make(map[string]udpDNSEntry, 256)
	u.mu.Unlock()
}

// Size returns the number of currently cached UDP DNS entries.
func (u *UDPCache) Size() int {
	u.mu.RLock()
	n := len(u.entries)
	u.mu.RUnlock()
	return n
}
