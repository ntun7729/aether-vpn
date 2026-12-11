package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ErrBlockedAddress = errors.New("aether/netguard: destination address is blocked (private/loopback/metadata)")

// Additional non-public / SSRF-dangerous prefixes not covered by netip.Addr helper methods.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network"
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 Relay Anycast (RFC 7526)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking / FakeIP virtual space
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved + 255.255.255.255 broadcast
	netip.MustParsePrefix("::/96"),           // Deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-Translated SIIT (RFC 2765)
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 Well-Known Prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 Local-Use Prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),        // Discard-Only (RFC 6666)
	netip.MustParsePrefix("2001::/23"),       // IETF Protocol Assignments / Teredo / Benchmarking / ORCHID
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4 (RFC 3056, embeds arbitrary IPv4)
	netip.MustParsePrefix("3fff::/20"),       // Documentation (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),       // SRv6 SIDs (RFC 9602)
	netip.MustParsePrefix("fec0::/10"),       // Deprecated Site-Local IPv6 (RFC 3879)
}

const defaultMaxConcurrentDials = 256

// Guard protects the exit server from SSRF and DNS rebinding attacks,
// and implements RFC 8305 interleaved Happy-Eyeballs multi-IP dialing with fast-failure kick,
// bounded concurrent dial semaphore, TCP_NODELAY, and active TCP keepalives.
type Guard struct {
	AllowPrivate       bool
	Resolver           *net.Resolver
	LookupFn           func(ctx context.Context, host string) ([]net.IP, error)
	FilterIPv6Fn       func() bool // When true and IPv4 candidates exist, skip IPv6 to avoid dead-v6 container stalls
	MaxConcurrentDials int

	semOnce sync.Once
	dialSem chan struct{}
}

func (g *Guard) semaphore() chan struct{} {
	g.semOnce.Do(func() {
		capN := g.MaxConcurrentDials
		if capN <= 0 {
			capN = defaultMaxConcurrentDials
		}
		g.dialSem = make(chan struct{}, capN)
	})
	return g.dialSem
}

// IsBlockedIP returns true if the IP is loopback, private, link-local, multicast, unspecified,
// CGNAT, FakeIP, broadcast, NAT64, or reserved.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, pfx := range blockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ResolveAllAndValidate resolves host, validates all IPs against SSRF, and returns RFC 8305
// interleaved dual-stack order (IPv4-first for container compatibility: v4[0], v6[0], v4[1], v6[1], ...).
func (g *Guard) ResolveAllAndValidate(ctx context.Context, host string) ([]net.IP, error) {
	cleanHost := strings.TrimSpace(host)
	if strings.HasPrefix(cleanHost, "[") && strings.HasSuffix(cleanHost, "]") {
		cleanHost = cleanHost[1 : len(cleanHost)-1]
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		if !g.AllowPrivate && IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, cleanHost)
		}
		return []net.IP{ip}, nil
	}

	var rawIPs []net.IP
	if g.LookupFn != nil {
		var err error
		rawIPs, err = g.LookupFn(ctx, cleanHost)
		if err != nil {
			return nil, err
		}
	} else {
		resolver := g.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		ips, err := resolver.LookupIPAddr(ctx, cleanHost)
		if err != nil {
			return nil, err
		}
		rawIPs = make([]net.IP, 0, len(ips))
		for _, ipa := range ips {
			rawIPs = append(rawIPs, ipa.IP)
		}
	}
	if len(rawIPs) == 0 {
		return nil, fmt.Errorf("no IP addresses found for %s", cleanHost)
	}

	var v4, v6 []net.IP
	for _, ip := range rawIPs {
		if !g.AllowPrivate && IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: %s -> %s", ErrBlockedAddress, cleanHost, ip.String())
		}
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	if g.FilterIPv6Fn != nil && g.FilterIPv6Fn() && len(v4) > 0 {
		v6 = nil
	}
	// RFC 8305 interleaved address family order (IPv4 first for IPv4-first cloud containers)
	ordered := make([]net.IP, 0, len(v4)+len(v6))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			ordered = append(ordered, v4[i])
		}
		if i < len(v6) {
			ordered = append(ordered, v6[i])
		}
	}
	return ordered, nil
}

// ResolveAndValidate resolves host and returns the preferred validated IP.
func (g *Guard) ResolveAndValidate(ctx context.Context, host string) (net.IP, error) {
	ips, err := g.ResolveAllAndValidate(ctx, host)
	if err != nil {
		return nil, err
	}
	return ips[0], nil
}

// DialTCP resolves, validates against SSRF, and runs true RFC 8305 Happy-Eyeballs across up to 4
// interleaved IPs with 250ms stagger, instant fast-failure kick, bounded dial concurrency semaphore,
// TCP_NODELAY, and aggressive dead-peer TCP keepalives (30s idle + 3x10s probes = 60s max zombie).
func (g *Guard) DialTCP(ctx context.Context, host string, port uint16, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ips, err := g.ResolveAllAndValidate(dialCtx, host)
	if err != nil {
		return nil, err
	}
	maxTries := len(ips)
	if maxTries > 4 {
		maxTries = 4
	}
	portStr := strconv.Itoa(int(port))
	// Acquire a single concurrency slot per DialTCP call (prevents 64 slow dual-stack calls from consuming 256 slots!)
	sem := g.semaphore()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-dialCtx.Done():
		return nil, dialCtx.Err()
	}

	dialOne := func(c context.Context, ip net.IP) (net.Conn, error) {
		d := &net.Dialer{
			Timeout: timeout,
			KeepAliveConfig: net.KeepAliveConfig{
				Enable:   true,
				Idle:     30 * time.Second,
				Interval: 10 * time.Second,
				Count:    3,
			},
		}
		conn, derr := d.DialContext(c, "tcp", net.JoinHostPort(ip.String(), portStr))
		if derr == nil {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
		}
		return conn, derr
	}

	if maxTries == 1 {
		return dialOne(dialCtx, ips[0])
	}

	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res, maxTries)
	raceCtx, raceCancel := context.WithCancel(dialCtx)
	defer raceCancel()

	started := 0
	finished := 0
	launch := func(ip net.IP) {
		started++
		go func(targetIP net.IP) {
			conn, derr := dialOne(raceCtx, targetIP)
			if derr == nil && raceCtx.Err() != nil {
				_ = conn.Close()
				ch <- res{nil, raceCtx.Err()}
				return
			}
			ch <- res{conn, derr}
		}(ip)
	}

	// Launch IP #0 immediately; trigger next IP after 100ms OR instantly if an attempt fails fast!
	launch(ips[0])
	stagger := time.NewTimer(100 * time.Millisecond)
	defer stagger.Stop()

	var lastErr error
	for finished < maxTries {
		var timerC <-chan time.Time
		if started < maxTries {
			timerC = stagger.C
		}
		select {
		case r := <-ch:
			finished++
			if r.err == nil && r.conn != nil {
				raceCancel()
				rem := started - finished
				if rem > 0 {
					go func(n int) {
						for k := 0; k < n; k++ {
							lr := <-ch
							if lr.err == nil && lr.conn != nil {
								_ = lr.conn.Close()
							}
						}
					}(rem)
				}
				return r.conn, nil
			}
			if r.err != nil {
				lastErr = r.err
			}
			// Fast-failure kick: immediately start next candidate without waiting out 250ms stagger!
			if started < maxTries {
				if !stagger.Stop() {
					select {
					case <-stagger.C:
					default:
					}
				}
				launch(ips[started])
				if started < maxTries {
					stagger.Reset(100 * time.Millisecond)
				}
			}
		case <-timerC:
			if started < maxTries {
				launch(ips[started])
				if started < maxTries {
					stagger.Reset(100 * time.Millisecond)
				}
			}
		case <-dialCtx.Done():
			raceCancel()
			rem := started - finished
			if rem > 0 {
				go func(n int) {
					for k := 0; k < n; k++ {
						lr := <-ch
						if lr.err == nil && lr.conn != nil {
							_ = lr.conn.Close()
						}
					}
				}(rem)
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, dialCtx.Err()
		}
	}
	return nil, lastErr
}
