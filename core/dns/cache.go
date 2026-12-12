package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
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
	ver        uint64
	ips        []net.IP
	nxdomain   bool
	refreshAt  time.Time
	expiresAt  time.Time
	staleUntil time.Time
}

type lookupFlight struct {
	gen  uint64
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
	genAtomic  atomic.Uint64
	entryVer   atomic.Uint64
	upstreams    []string
	resolver   *net.Resolver
	rrIdx      atomic.Uint32
	filterAAAA atomic.Bool
	flightMu     sync.Mutex
	flights      map[string]*lookupFlight
	swrFailUntil map[string]time.Time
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
		entries:      make(map[string]cacheEntry, 256),
		ttl:          ttl,
		lastGC:       time.Now(),
		flights:      make(map[string]*lookupFlight),
		swrFailUntil: make(map[string]time.Time),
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
				start := int((c.rrIdx.Add(1) - 1) % uint32(len(targets)))
				var lastErr error
				for i := 0; i < len(targets); i++ {
					target := targets[(start+i)%len(targets)]
					// Guard UDP upstream dials against DNS-rebinding SSRF!
					conn, err := dialUpstreamGuarded(ctx, network, target, 2500*time.Millisecond)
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
	c.genAtomic.Store(c.gen)
	c.entries = make(map[string]cacheEntry, 256)
	c.mu.Unlock()
	c.flightMu.Lock()
	clear(c.flights)
	clear(c.swrFailUntil)
	c.flightMu.Unlock()
	// Evict retired pooled DoT/DoQ connections so switching upstreams never leaks FDs/goroutines.
	pruneRetiredEncryptedPools(cleaned)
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

func cloneIPSlice(in []net.IP) []net.IP {
	if len(in) == 0 {
		return nil
	}
	out := make([]net.IP, len(in))
	copy(out, in)
	return out
}

func (c *Cache) maybeTriggerSWR(clean string, res *net.Resolver, upstreams []string, lookupGen uint64, now time.Time) {
	c.flightMu.Lock()
	if cur, active := c.flights[clean]; active && cur.gen == lookupGen {
		c.flightMu.Unlock()
		return
	}
	if until, ok := c.swrFailUntil[clean]; ok && now.Before(until) {
		c.flightMu.Unlock()
		return
	}
	if len(c.swrFailUntil) > 2048 {
		for k, u := range c.swrFailUntil {
			if !now.Before(u) {
				delete(c.swrFailUntil, k)
			}
		}
	}
	// Reserve singleflight slot before spawning goroutine so hot domains spawn at most 1 refresh!
	fl := &lookupFlight{gen: lookupGen, done: make(chan struct{})}
	c.flights[clean] = fl
	c.flightMu.Unlock()
	go c.runFlight(fl, clean, res, upstreams, lookupGen, true)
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
	upstreams := c.upstreams // immutable slice replaced atomically by SetUpstreams (0 allocs on cache hit!)
	lookupGen := c.gen
	c.mu.RUnlock()

	if found {
		if now.Before(ent.expiresAt) {
			// Proactive SWR prefetch when >=75% of TTL has elapsed (deduplicated under flightMu!)
			if !ent.nxdomain && !ent.refreshAt.IsZero() && now.After(ent.refreshAt) {
				c.maybeTriggerSWR(clean, res, upstreams, lookupGen, now)
			}
			if ent.nxdomain {
				return nil, ErrNXDomain
			}
			return cloneIPSlice(ent.ips), nil
		}
		// Stale-While-Revalidate: serve stale IPs instantly within grace window while refreshing in background!
		if !ent.nxdomain && len(ent.ips) > 0 && now.Before(ent.staleUntil) {
			c.maybeTriggerSWR(clean, res, upstreams, lookupGen, now)
			return cloneIPSlice(ent.ips), nil
		}
	}

	return c.resolveAndStore(ctx, clean, res, upstreams, lookupGen)
}

func (c *Cache) resolveAndStore(ctx context.Context, clean string, res *net.Resolver, upstreams []string, lookupGen uint64) ([]net.IP, error) {
	// Singleflight: coalesce concurrent lookups for the same domain (both leader & followers honor ctx.Done!)
	c.flightMu.Lock()
	fl, ok := c.flights[clean]
	if !ok || fl.gen != lookupGen {
		fl = &lookupFlight{gen: lookupGen, done: make(chan struct{})}
		c.flights[clean] = fl
		c.flightMu.Unlock()
		go c.runFlight(fl, clean, res, upstreams, lookupGen, false)
	} else {
		c.flightMu.Unlock()
	}

	select {
	case <-fl.done:
		return cloneIPSlice(fl.ips), fl.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Cache) runFlight(fl *lookupFlight, clean string, res *net.Resolver, upstreams []string, lookupGen uint64, isSWR bool) {
	if res == nil {
		res = net.DefaultResolver
	}

	lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var ips []net.IP
	var err error
	var entryTTL time.Duration
	hasTTL := false
	isNX := false
	alreadyCached := false

	if len(upstreams) > 0 && clean != "localhost" {
		start := int((c.rrIdx.Add(1) - 1) % uint32(len(upstreams)))
		queryQType := func(qtype uint16) ([]net.IP, time.Duration, bool, bool, error) {
			txID := uint16(rand.Uint32())
			q, qerr := BuildSimpleQuery(txID, clean, qtype)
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
					if rcode == 0 {
						// Authoritative NOERROR NODATA: stop cascading across every remaining upstream!
						return nil, ttl, gotTTL, false, fmt.Errorf("no records (qtype=%d) for %s", qtype, clean)
					}
					lastErr = fmt.Errorf("dns rcode=%d (qtype=%d) for %s", rcode, qtype, clean)
				} else {
					lastErr = uerr
				}
			}
			return nil, 0, false, false, lastErr
		}
		if c.filterAAAA.Load() {
			ips, entryTTL, hasTTL, isNX, err = queryQType(1)
		} else {
			// Dual-stack fast-first delivery: query A and AAAA concurrently; deliver the first usable
			// address family within a 25ms Happy-Eyeballs merge window while letting a slow sibling
			// family finish asynchronously and merge into the cache (preserving generation checks!).
			type qRes struct {
				isV6   bool
				ips    []net.IP
				ttl    time.Duration
				hasTTL bool
				isNX   bool
				err    error
			}
			ch := make(chan qRes, 2)
			go func() {
				v4ips, v4ttl, v4HasTTL, v4NX, v4err := queryQType(1)
				ch <- qRes{false, v4ips, v4ttl, v4HasTTL, v4NX, v4err}
			}()
			go func() {
				v6ips, v6ttl, v6HasTTL, v6NX, v6err := queryQType(28)
				ch <- qRes{true, v6ips, v6ttl, v6HasTTL, v6NX, v6err}
			}()

			first := <-ch
			var second qRes
			gotSecond := false
			if len(first.ips) > 0 {
				mergeTimer := time.NewTimer(25 * time.Millisecond)
				select {
				case second = <-ch:
					mergeTimer.Stop()
					gotSecond = true
				case <-mergeTimer.C:
				}
			} else {
				second = <-ch
				gotSecond = true
			}

			if gotSecond {
				v4, v6 := first, second
				if first.isV6 {
					v4, v6 = second, first
				}
				if len(v4.ips) > 0 || len(v6.ips) > 0 {
					ips = make([]net.IP, 0, len(v4.ips)+len(v6.ips))
					ips = append(ips, v4.ips...)
					ips = append(ips, v6.ips...)
					if v4.hasTTL && v6.hasTTL {
						entryTTL = min(v4.ttl, v6.ttl)
						hasTTL = true
					} else if v4.hasTTL {
						entryTTL = v4.ttl
						hasTTL = true
					} else if v6.hasTTL {
						entryTTL = v6.ttl
						hasTTL = true
					}
					err = nil
				} else if v4.isNX || v6.isNX {
					isNX = true
					if v4.isNX {
						entryTTL, hasTTL = v4.ttl, v4.hasTTL
					} else {
						entryTTL, hasTTL = v6.ttl, v6.hasTTL
					}
					err = ErrNXDomain
				} else if v4.err != nil {
					err = v4.err
				} else {
					err = v6.err
				}
			} else {
				// Publish the fast-first cache entry SYNCHRONOUSLY with a unique entry version
				// BEFORE launching the background merger so the original lookup can never overwrite
				// a merged dual-stack entry!
				ips = cloneIPSlice(first.ips)
				entryTTL, hasTTL = first.ttl, first.hasTTL
				err = nil
				fastVer := c.entryVer.Add(1)
				c.storeCacheEntry(clean, lookupGen, fastVer, ips, false, entryTTL, hasTTL)
				alreadyCached = true

				bgCancel := cancel
				cancel = func() {} // ownership transferred to async merger goroutine
				go func(fastRes qRes, expectedVer uint64) {
					defer bgCancel()
					slowRes := <-ch
					if len(slowRes.ips) == 0 {
						return
					}
					v4, v6 := fastRes, slowRes
					if fastRes.isV6 {
						v4, v6 = slowRes, fastRes
					}
					merged := make([]net.IP, 0, len(v4.ips)+len(v6.ips))
					merged = append(merged, v4.ips...)
					merged = append(merged, v6.ips...)
					mTTL, mHasTTL := fastRes.ttl, fastRes.hasTTL
					if v4.hasTTL && v6.hasTTL {
						mTTL = min(v4.ttl, v6.ttl)
						mHasTTL = true
					} else if slowRes.hasTTL && !mHasTTL {
						mTTL = slowRes.ttl
						mHasTTL = true
					}
					effTTL := clampTTL(mTTL, c.ttl, minPosCacheTTL, maxPosCacheTTL, mHasTTL)
					now := time.Now()
					exp := now.Add(effTTL)
					c.mu.Lock()
					if cur, ok := c.entries[clean]; ok && c.gen == lookupGen && cur.ver == expectedVer {
						c.entries[clean] = cacheEntry{
							ver:        c.entryVer.Add(1),
							ips:        merged,
							nxdomain:   false,
							refreshAt:  now.Add((effTTL * 3) / 4),
							expiresAt:  exp,
							staleUntil: exp.Add(swrGraceWindow),
						}
					}
					c.mu.Unlock()
				}(first, fastVer)
			}
		}
	} else {
		if c.filterAAAA.Load() {
			ips, err = res.LookupIP(lookupCtx, "ip4", clean)
		} else {
			var addrs []net.IPAddr
			addrs, err = res.LookupIPAddr(lookupCtx, clean)
			if err == nil {
				ips = make([]net.IP, 0, len(addrs))
				for _, a := range addrs {
					ips = append(ips, a.IP)
				}
			}
		}
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				isNX = true
			}
		}
	}
	cancel()

	if !alreadyCached && ((err == nil && len(ips) > 0) || isNX) {
		c.storeCacheEntry(clean, lookupGen, c.entryVer.Add(1), ips, isNX, entryTTL, hasTTL)
	}

	fl.ips = ips
	fl.err = err

	c.flightMu.Lock()
	wasCurrent := c.flights[clean] == fl
	if wasCurrent {
		delete(c.flights, clean)
	}
	if wasCurrent && c.genAtomic.Load() == lookupGen {
		if isSWR && err != nil && !isNX {
			c.swrFailUntil[clean] = time.Now().Add(5 * time.Second)
		} else {
			delete(c.swrFailUntil, clean)
		}
	}
	c.flightMu.Unlock()

	close(fl.done)
}

func (c *Cache) storeCacheEntry(clean string, lookupGen, ver uint64, ips []net.IP, isNX bool, entryTTL time.Duration, hasTTL bool) {
	now := time.Now()
	var effTTL time.Duration
	if isNX {
		effTTL = clampTTL(entryTTL, 30*time.Second, minNegCacheTTL, maxNegCacheTTL, hasTTL)
	} else {
		effTTL = clampTTL(entryTTL, c.ttl, minPosCacheTTL, maxPosCacheTTL, hasTTL)
	}
	c.mu.Lock()
	if c.gen == lookupGen {
		if len(c.entries) >= maxCacheEntries || (len(c.entries) >= 4096 && now.Sub(c.lastGC) >= 5*time.Second) {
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
			ver:        ver,
			ips:        ips,
			nxdomain:   isNX,
			refreshAt:  now.Add((effTTL * 3) / 4),
			expiresAt:  exp,
			staleUntil: exp.Add(swrGraceWindow),
		}
	}
	c.mu.Unlock()
}

type udpDNSEntry struct {
	raw        []byte
	cachedAt   time.Time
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

func parseQuestionKey(pkt []byte, requireQuery bool) (key string, qtype uint16, qclass uint16, qEnd int, ok bool) {
	if len(pkt) < 17 {
		return "", 0, 0, 0, false
	}
	if requireQuery && pkt[2]&0x80 != 0 {
		return "", 0, 0, 0, false
	}
	if binary.BigEndian.Uint16(pkt[4:6]) != 1 {
		return "", 0, 0, 0, false
	}
	var buf [300]byte
	n := 0
	pos := 12
	foundRoot := false
	labels := 0
	for pos < len(pkt) {
		l := int(pkt[pos])
		if l == 0 {
			pos++
			foundRoot = true
			break
		}
		if l&0xc0 != 0 || l > 63 || pos+1+l > len(pkt) || n+1+l > 260 {
			return "", 0, 0, 0, false
		}
		if labels > 0 {
			buf[n] = '.'
			n++
		}
		for i := 0; i < l; i++ {
			ch := pkt[pos+1+i]
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			buf[n] = ch
			n++
		}
		labels++
		pos += 1 + l
	}
	if !foundRoot || labels == 0 || pos+4 > len(pkt) {
		return "", 0, 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(pkt[pos : pos+2])
	qclass = binary.BigEndian.Uint16(pkt[pos+2 : pos+4])
	b := buf[:n]
	b = append(b, '|')
	b = strconv.AppendUint(b, uint64(qtype), 10)
	b = append(b, '|')
	b = strconv.AppendUint(b, uint64(qclass), 10)
	return string(b), qtype, qclass, pos + 4, true
}

// QueryKey extracts "qname|qtype|qclass" from a standard UDP DNS query packet (stack-buffered, 1 alloc).
func QueryKey(pkt []byte) (string, bool) {
	key, _, _, _, ok := parseQuestionKey(pkt, true)
	return key, ok
}

// IsAAAAQuery returns true if pkt is a standard DNS query for QTYPE=28 (AAAA / IPv6).
func IsAAAAQuery(pkt []byte) bool {
	_, qtype, _, _, ok := parseQuestionKey(pkt, true)
	return ok && qtype == 28
}

// IsHTTPSOrSVCBQuery returns true if pkt is a DNS query for QTYPE=65 (HTTPS) or QTYPE=64 (SVCB).
// Intercepting these locally when FakeIP or FilterAAAA is active prevents RTT stalls and ipv4hint/ipv6hint leaks!
func IsHTTPSOrSVCBQuery(pkt []byte) bool {
	_, qtype, _, _, ok := parseQuestionKey(pkt, true)
	return ok && (qtype == 65 || qtype == 64)
}

// BuildEmptyNoError builds a minimal valid DNS NOERROR response with 0 answers (cleanly stripping EDNS0 OPT).
// Returns nil on malformed/truncated queries instead of emitting an invalid packet.
func BuildEmptyNoError(query []byte) []byte {
	if len(query) < 17 {
		return nil
	}
	qEnd, ok := questionEnd(query)
	if !ok {
		return nil
	}
	resp := make([]byte, qEnd)
	copy(resp, query[:qEnd])
	resp[2] = (query[2] & 0x01) | 0x80 // QR=1, preserve RD bit accurately
	resp[3] = 0x80                     // RA=1, RCODE=0 (NOERROR)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// rewriteCachedDNSResponse prepares a response copy with matching TxID, 0x20 QNAME case, and decremented RR TTLs.
func rewriteCachedDNSResponse(ent udpDNSEntry, query []byte, now time.Time, stale bool) []byte {
	out := make([]byte, len(ent.raw))
	copy(out, ent.raw)
	out[0] = query[0]
	out[1] = query[1]
	// Preserve caller's 0x20 QNAME casing in the echoed Question section if lengths match.
	if qEnd, ok := questionEnd(query); ok {
		if rEnd, rok := questionEnd(out); rok && qEnd == rEnd {
			copy(out[12:qEnd], query[12:qEnd])
		}
	}
	elapsedSec := uint32(0)
	if !ent.cachedAt.IsZero() && now.After(ent.cachedAt) {
		elapsedSec = uint32(now.Sub(ent.cachedAt) / time.Second)
	}
	if elapsedSec > 0 || stale {
		decrementWireTTLs(out, elapsedSec, stale)
	}
	return out
}

func decrementWireTTLs(wire []byte, elapsedSec uint32, stale bool) {
	if len(wire) < 12 {
		return
	}
	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	nsCount := int(binary.BigEndian.Uint16(wire[8:10]))
	pos := 12
	skip := func(p int) (int, bool) {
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
			if l > 63 {
				return 0, false
			}
			p += 1 + l
		}
		return 0, false
	}
	for i := 0; i < qdCount; i++ {
		next, ok := skip(pos)
		if !ok || next+4 > len(wire) {
			return
		}
		pos = next + 4
	}
	for i := 0; i < anCount+nsCount && pos < len(wire); i++ {
		next, ok := skip(pos)
		if !ok || next+10 > len(wire) {
			return
		}
		ttl := binary.BigEndian.Uint32(wire[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		if next+10+rdlen > len(wire) {
			return
		}
		var newTTL uint32
		if stale {
			newTTL = 5
		} else if ttl > elapsedSec {
			newTTL = ttl - elapsedSec
			if newTTL < 1 {
				newTTL = 1
			}
		} else {
			newTTL = 1
		}
		binary.BigEndian.PutUint32(wire[next+4:next+8], newTTL)
		pos = next + 10 + rdlen
	}
}

// Get returns a fresh cached DNS response with its Transaction ID, 0x20 case, and decremented TTLs updated.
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
	return rewriteCachedDNSResponse(ent, query, now, false), true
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
	stale := now.After(ent.expiresAt)
	refresh := now.After(ent.refreshAt)
	return rewriteCachedDNSResponse(ent, query, now, stale), true, refresh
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
	// Verify response Question matches query's QNAME/QTYPE/QCLASS (prevents mismatched cache poisoning).
	if respKey, _, _, _, rok := parseQuestionKey(resp, false); !rok || respKey != key {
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
	if len(u.entries) >= maxCacheEntries || (len(u.entries) >= 4096 && now.Sub(u.lastGC) >= 5*time.Second) {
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
		cachedAt:   now,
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
