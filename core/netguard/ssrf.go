package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var ErrBlockedAddress = errors.New("aether/netguard: destination address is blocked (private/loopback/metadata)")

// Additional non-public / SSRF-dangerous prefixes not covered by netip.Addr helper methods.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // "This network"
	netip.MustParsePrefix("100.64.0.0/10"),      // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking / FakeIP virtual space
	netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),        // Reserved + 255.255.255.255 broadcast
	netip.MustParsePrefix("::/96"),              // Deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("64:ff9b::/96"),       // NAT64 Well-Known Prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),     // NAT64 Local-Use Prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),           // Discard-Only (RFC 6666)
	netip.MustParsePrefix("2001:db8::/32"),      // Documentation
}

// Guard protects the exit server from SSRF and DNS rebinding attacks,
// and supports staggered Happy-Eyeballs multi-IP dialing with TCP_NODELAY and active TCP keepalives.
type Guard struct {
	AllowPrivate bool
	Resolver     *net.Resolver
	LookupFn     func(ctx context.Context, host string) ([]net.IP, error)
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

// ResolveAllAndValidate resolves host, validates all IPs against SSRF, and returns IPv4-first order.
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
	return append(v4, v6...), nil
}

// ResolveAndValidate resolves host and returns the preferred validated IP.
func (g *Guard) ResolveAndValidate(ctx context.Context, host string) (net.IP, error) {
	ips, err := g.ResolveAllAndValidate(ctx, host)
	if err != nil {
		return nil, err
	}
	return ips[0], nil
}

// DialTCP resolves, validates against SSRF, and uses staggered Happy-Eyeballs (250ms) across up to 3 IPs
// with TCP_NODELAY and aggressive dead-peer TCP keepalives (30s idle + 3x10s probes = 60s max zombie).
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
	if maxTries > 3 {
		maxTries = 3
	}
	portStr := strconv.Itoa(int(port))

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

	for i := 0; i < maxTries; i++ {
		go func(idx int, targetIP net.IP) {
			if idx > 0 {
				t := time.NewTimer(time.Duration(idx) * 250 * time.Millisecond)
				select {
				case <-t.C:
				case <-raceCtx.Done():
					t.Stop()
					ch <- res{nil, raceCtx.Err()}
					return
				}
			}
			conn, derr := dialOne(raceCtx, targetIP)
			if derr == nil && raceCtx.Err() != nil {
				_ = conn.Close()
				ch <- res{nil, raceCtx.Err()}
				return
			}
			ch <- res{conn, derr}
		}(i, ips[i])
	}

	var lastErr error
	for i := 0; i < maxTries; i++ {
		r := <-ch
		if r.err == nil && r.conn != nil {
			raceCancel()
			rem := maxTries - i - 1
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
	}
	return nil, lastErr
}
