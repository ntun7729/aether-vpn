package routing

import (
	"net/netip"
	"strings"
)

// Action defines how a domain or IP destination should be routed by the local engine.
type Action uint8

const (
	ActionDefault Action = iota
	ActionDirect
	ActionProxy
	ActionBlock
)

func (a Action) String() string {
	switch a {
	case ActionDirect:
		return "direct"
	case ActionProxy:
		return "proxy"
	case ActionBlock:
		return "block"
	default:
		return "default"
	}
}

// Config holds user-configured Domain and CIDR split-routing rules.
// Matching precedence is strictly: BLOCK > PROXY > DIRECT > DEFAULT.
type Config struct {
	DirectDomains []string
	ProxyDomains  []string
	BlockDomains  []string
	DirectCIDRs   []string
	ProxyCIDRs    []string
	BlockCIDRs    []string
}

type domainRules struct {
	exact    map[string]struct{}
	suffixes map[string]struct{} // stored without leading dot, matches host == s or ends with "."+s
}

func compileDomains(list []string) domainRules {
	dr := domainRules{}
	for _, raw := range list {
		for _, tok := range splitTokens(raw) {
			d := strings.ToLower(strings.TrimSpace(tok))
			d = strings.TrimSuffix(d, ".")
			if d == "" {
				continue
			}
			// Explicit exact match prefix ("full:" or "=") vs domain+subdomain suffix match
			if strings.HasPrefix(d, "full:") {
				exact := strings.TrimPrefix(d, "full:")
				if exact == "" {
					continue
				}
				if dr.exact == nil {
					dr.exact = make(map[string]struct{})
				}
				dr.exact[exact] = struct{}{}
				continue
			}
			if strings.HasPrefix(d, "=") {
				exact := strings.TrimPrefix(d, "=")
				if exact == "" {
					continue
				}
				if dr.exact == nil {
					dr.exact = make(map[string]struct{})
				}
				dr.exact[exact] = struct{}{}
				continue
			}
			d = strings.TrimPrefix(d, "*.")
			d = strings.TrimLeft(d, ".")
			if d == "" {
				continue
			}
			if dr.suffixes == nil {
				dr.suffixes = make(map[string]struct{})
			}
			dr.suffixes[d] = struct{}{}
		}
	}
	return dr
}

func (dr domainRules) matchNormalized(h string) bool {
	if len(dr.exact) == 0 && len(dr.suffixes) == 0 || h == "" {
		return false
	}
	if _, ok := dr.exact[h]; ok {
		return true
	}
	if len(dr.suffixes) == 0 {
		return false
	}
	if _, ok := dr.suffixes[h]; ok {
		return true
	}
	for {
		idx := strings.IndexByte(h, '.')
		if idx < 0 || idx+1 >= len(h) {
			return false
		}
		h = h[idx+1:]
		if _, ok := dr.suffixes[h]; ok {
			return true
		}
	}
}

func compileCIDRs(list []string) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]struct{})
	for _, raw := range list {
		for _, tok := range splitTokens(raw) {
			s := strings.TrimSpace(tok)
			if s == "" {
				continue
			}
			var pfx netip.Prefix
			if strings.Contains(s, "/") {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					continue
				}
				if p.Addr().Is4In6() && p.Bits() >= 96 {
					p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
				}
				pfx = p.Masked()
			} else if addr, err := netip.ParseAddr(s); err == nil {
				addr = addr.Unmap().WithZone("")
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				continue
			}
			if _, dup := seen[pfx]; !dup {
				seen[pfx] = struct{}{}
				out = append(out, pfx)
			}
		}
	}
	return out
}

func splitTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
}

// ParseRuleList normalizes a CSV/newline/whitespace-separated rule list into clean entries.
func ParseRuleList(raw []string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, entry := range raw {
		for _, tok := range splitTokens(entry) {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" {
				continue
			}
			if _, dup := seen[t]; !dup {
				seen[t] = struct{}{}
				out = append(out, t)
			}
		}
	}
	return out
}

// Router is an immutable, lock-free-read domain & CIDR split-routing matcher.
// Safe to share via atomic.Pointer[Router] across hot DNS, TCP, and UDP paths.
type Router struct {
	blockDom  domainRules
	proxyDom  domainRules
	directDom domainRules

	blockCIDR  []netip.Prefix
	proxyCIDR  []netip.Prefix
	directCIDR []netip.Prefix

	hasRules bool
}

// New compiles an immutable Router from cfg. Returns nil if no valid rules exist (zero hot-path overhead).
func New(cfg Config) *Router {
	r := &Router{
		blockDom:   compileDomains(cfg.BlockDomains),
		proxyDom:   compileDomains(cfg.ProxyDomains),
		directDom:  compileDomains(cfg.DirectDomains),
		blockCIDR:  compileCIDRs(cfg.BlockCIDRs),
		proxyCIDR:  compileCIDRs(cfg.ProxyCIDRs),
		directCIDR: compileCIDRs(cfg.DirectCIDRs),
	}
	r.hasRules = len(r.blockDom.exact) > 0 || len(r.blockDom.suffixes) > 0 ||
		len(r.proxyDom.exact) > 0 || len(r.proxyDom.suffixes) > 0 ||
		len(r.directDom.exact) > 0 || len(r.directDom.suffixes) > 0 ||
		len(r.blockCIDR) > 0 || len(r.proxyCIDR) > 0 || len(r.directCIDR) > 0
	if !r.hasRules {
		return nil
	}
	return r
}

// HasRules reports whether this router has any active rules.
func (r *Router) HasRules() bool {
	return r != nil && r.hasRules
}

// MatchDomain evaluates domain-only rules (used in the DNS hot path).
// Precedence: BLOCK > PROXY > DIRECT > DEFAULT.
func (r *Router) MatchDomain(host string) Action {
	if r == nil || !r.hasRules || host == "" {
		return ActionDefault
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return ActionDefault
	}
	if r.blockDom.matchNormalized(h) {
		return ActionBlock
	}
	if r.proxyDom.matchNormalized(h) {
		return ActionProxy
	}
	if r.directDom.matchNormalized(h) {
		return ActionDirect
	}
	return ActionDefault
}

// MatchIP evaluates CIDR rules for an IP address.
// Precedence: BLOCK > PROXY > DIRECT > DEFAULT.
func (r *Router) MatchIP(addr netip.Addr) Action {
	if r == nil || !r.hasRules || !addr.IsValid() {
		return ActionDefault
	}
	// Strip IPv6 zone IDs (e.g. %eth0) so netip.Prefix.Contains never silently returns false!
	addr = addr.Unmap().WithZone("")
	for _, p := range r.blockCIDR {
		if p.Contains(addr) {
			return ActionBlock
		}
	}
	for _, p := range r.proxyCIDR {
		if p.Contains(addr) {
			return ActionProxy
		}
	}
	for _, p := range r.directCIDR {
		if p.Contains(addr) {
			return ActionDirect
		}
	}
	return ActionDefault
}

// Match evaluates a destination that may have both a domain name (e.g. FakeIP hostname / SNI)
// and/or a literal IP address. Precedence is strictly BLOCK > PROXY > DIRECT > DEFAULT.
func (r *Router) Match(host string, ipStr string) Action {
	if r == nil || !r.hasRules {
		return ActionDefault
	}
	var addr netip.Addr
	if ipClean := strings.Trim(strings.TrimSpace(ipStr), "[]"); ipClean != "" {
		if parsed, err := netip.ParseAddr(ipClean); err == nil {
			addr = parsed.Unmap().WithZone("")
		}
	}
	if !addr.IsValid() && host != "" {
		if hostClean := strings.Trim(strings.TrimSpace(host), "[]"); hostClean != "" {
			if parsed, err := netip.ParseAddr(hostClean); err == nil {
				addr = parsed.Unmap().WithZone("")
				host = "" // literal IP, evaluate against CIDR rules only
			}
		}
	}

	domAct := ActionDefault
	if host != "" {
		domAct = r.MatchDomain(host)
	}
	ipAct := ActionDefault
	if addr.IsValid() {
		ipAct = r.MatchIP(addr)
	}

	// Highest precedence wins across domain and IP matches: BLOCK > PROXY > DIRECT > DEFAULT.
	if domAct == ActionBlock || ipAct == ActionBlock {
		return ActionBlock
	}
	if domAct == ActionProxy || ipAct == ActionProxy {
		return ActionProxy
	}
	if domAct == ActionDirect || ipAct == ActionDirect {
		return ActionDirect
	}
	return ActionDefault
}
