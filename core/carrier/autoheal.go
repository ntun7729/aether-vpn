package carrier

import (
	"context"
	"crypto/tls"
	mathrand "math/rand/v2"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Curated Cloudflare Anycast /24 edge prefixes known to serve TLS 443 reliably worldwide.
var autoHealCFSubnets = []string{
	"104.16.132",
	"104.16.133",
	"104.17.147",
	"104.18.2",
	"104.19.193",
	"104.21.48",
	"104.22.4",
	"104.26.10",
	"162.159.135",
	"162.159.136",
	"172.64.155",
	"172.67.70",
	"188.114.96",
	"188.114.97",
}

// AutoHealProbeFunc probes a candidate IP and returns (rttMs, ok). Overridable in tests.
type AutoHealProbeFunc func(ctx context.Context, ip, port, sni, bindIface string) (int64, bool)

// IsAutoHealEligible reports whether an endpoint is a Cloudflare Anycast / clean-IP target
// eligible for silent background Clean-IP auto-healing.
func IsAutoHealEligible(ep Endpoint) bool {
	u, err := url.Parse(strings.TrimSpace(ep.URL))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" || isLocalOrNonPublicHost(host) {
		return false
	}
	if strings.HasSuffix(host, ".railway.app") || strings.HasSuffix(host, ".onrender.com") {
		return false
	}
	if rip := strings.TrimSpace(ep.ResolveIP); rip != "" {
		cleanH, _ := NormalizeCleanTarget(rip)
		if net.ParseIP(cleanH) != nil {
			return IsCloudflareAnycastIP(cleanH)
		}
		return true
	}
	// Check NetBrain or live cache for whether this host resolves to Cloudflare Anycast.
	for _, ip := range KnownBrainIPsForHost(host) {
		if IsCloudflareAnycastIP(ip) {
			return true
		}
	}
	for _, ip := range cachedCleanIPsForHost(host) {
		if IsCloudflareAnycastIP(ip) {
			return true
		}
	}
	return false
}

func cachedCleanIPsForHost(host string) []string {
	lh := strings.ToLower(strings.TrimSpace(host))
	if lh == "" {
		return nil
	}
	prefix := lh + "|"
	now := time.Now()
	var out []string
	cleanDomainMu.RLock()
	for k, ent := range cleanDomainCache {
		if ent == nil || now.After(ent.expiresAt) {
			continue
		}
		if k == lh || strings.HasPrefix(k, prefix) {
			out = append(out, ent.ips...)
		}
	}
	cleanDomainMu.RUnlock()
	return out
}

// ProbeBetterCleanIP silently races up to 8 Cloudflare Anycast edge IPs (learned NetBrain IPs +
// fresh Anycast subnet samples) via TCP+TLS handshake and returns a replacement IP only when:
//   - forcedDead is true (current edge IP stalled/unreachable) and a healthy candidate responds, OR
//   - the winner is at least 30% faster AND >= 35ms lower RTT than currentRTTMs (anti-flap hysteresis).
func ProbeBetterCleanIP(
	ctx context.Context,
	ep Endpoint,
	currentIP string,
	currentRTTMs int64,
	forcedDead bool,
	probeFn AutoHealProbeFunc,
) (bestIP string, bestRTTMs int64, ok bool) {
	u, err := url.Parse(strings.TrimSpace(ep.URL))
	if err != nil {
		return "", 0, false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", 0, false
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "ws") {
			port = "80"
		} else {
			port = "443"
		}
	}
	sni := effectiveSNI(ep, host)
	curClean := extractIPString(currentIP)

	candidates := collectAutoHealCandidates(host, curClean, 8)
	if len(candidates) == 0 {
		return "", 0, false
	}

	if probeFn == nil {
		probeFn = defaultTLSProbeCleanIP
	}

	pctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer cancel()

	type res struct {
		ip  string
		rtt int64
		ok  bool
	}
	ch := make(chan res, len(candidates))
	for _, cand := range candidates {
		go func(ip string) {
			rtt, good := probeFn(pctx, ip, port, sni, ep.BindInterface)
			ch <- res{ip: ip, rtt: rtt, ok: good}
		}(cand)
	}

	var winners []res
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	done := 0
	for done < len(candidates) {
		select {
		case r := <-ch:
			done++
			RecordNetworkIPOutcome(host, r.ip, r.rtt, r.ok)
			if r.ok && r.rtt > 0 {
				ReportCleanIPSuccess(r.ip)
				winners = append(winners, r)
				if len(winners) == 1 {
					graceTimer = time.NewTimer(200 * time.Millisecond)
					graceCh = graceTimer.C
				}
			} else if !r.ok {
				ReportCleanIPFailure(r.ip)
			}
		case <-graceCh:
			cancel()
			done = len(candidates)
		case <-pctx.Done():
			done = len(candidates)
		}
	}
	if graceTimer != nil {
		graceTimer.Stop()
	}
	if len(winners) == 0 {
		return "", 0, false
	}
	sort.Slice(winners, func(i, j int) bool { return winners[i].rtt < winners[j].rtt })
	top := winners[0]

	if forcedDead {
		return top.ip, top.rtt, true
	}
	if currentRTTMs > 0 {
		// Require >= 30% improvement AND at least 35ms lower RTT to avoid unnecessary handoffs.
		if top.rtt <= (currentRTTMs*70)/100 && (currentRTTMs-top.rtt) >= 35 {
			return top.ip, top.rtt, true
		}
		return "", 0, false
	}
	return top.ip, top.rtt, true
}

func collectAutoHealCandidates(host, excludeIP string, maxN int) []string {
	seen := make(map[string]struct{}, maxN+2)
	if excludeIP != "" {
		seen[excludeIP] = struct{}{}
	}
	out := make([]string, 0, maxN)
	now := time.Now()
	add := func(ip string) {
		if len(out) >= maxN || ip == "" {
			return
		}
		if _, dup := seen[ip]; dup {
			return
		}
		if isIPPenalized(ip, now) {
			return
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}

	// 1. Learned fastest Cloudflare IPs from NetBrain for the active network
	for _, ip := range KnownBrainIPsForHost(host) {
		if IsCloudflareAnycastIP(ip) {
			add(ip)
		}
	}
	// 2. Cached DNS A records for host (matching cleanDomainCache "host|port|iface" keys)
	for _, ip := range cachedCleanIPsForHost(host) {
		if IsCloudflareAnycastIP(ip) {
			add(ip)
		}
	}
	// 3. Diverse random Cloudflare Anycast /24 samples
	perm := mathrand.Perm(len(autoHealCFSubnets))
	for _, idx := range perm {
		if len(out) >= maxN {
			break
		}
		hostOctet := 2 + mathrand.IntN(250)
		cand := autoHealCFSubnets[idx] + "." + itoaSmall(hostOctet)
		add(cand)
	}
	return out
}

func itoaSmall(v int) string {
	if v < 0 {
		v = 0
	}
	if v > 255 {
		v = 255
	}
	var b [3]byte
	i := len(b)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func defaultTLSProbeCleanIP(ctx context.Context, ip, port, sni, bindIface string) (int64, bool) {
	d := &net.Dialer{Timeout: 1600 * time.Millisecond}
	setDialerInterface(d, bindIface)
	t0 := time.Now()
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return 0, false
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	} else {
		_ = raw.SetDeadline(time.Now().Add(1800 * time.Millisecond))
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, false
	}
	rtt := time.Since(t0).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}
	return rtt, true
}
