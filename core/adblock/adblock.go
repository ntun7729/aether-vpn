package adblock

import (
	"encoding/binary"
	"strings"
)

// DefaultBlockedSuffixes covers major ad, tracker, and telemetry networks
// (including standard adblock tester domains) with zero false positives for normal apps.
var DefaultBlockedSuffixes = []string{
	// Google Ads / Analytics / Telemetry
	"doubleclick.net",
	"googlesyndication.com",
	"googleadservices.com",
	"adservice.google.com",
	"pagead2.googlesyndication.com",
	"google-analytics.com",
	"analytics.google.com",
	"googletagmanager.com",
	"googletagservices.com",
	"app-measurement.com",
	"firebase-settings.crashlytics.com",
	"crashlytics.com",
	"admob.com",
	// Amazon / Microsoft / Yahoo / Yandex / Meta / TikTok / X / Pinterest / Reddit Ads
	"amazon-adsystem.com",
	"aax.amazon-adsystem.com",
	"ads.microsoft.com",
	"bat.bing.com",
	"clarity.ms",
	"ads.yahoo.com",
	"adtech.yahooinc.com",
	"analytics.yahoo.com",
	"mc.yandex.ru",
	"an.yandex.ru",
	"an.facebook.com",
	"pixel.facebook.com",
	"ads.facebook.com",
	"ads-twitter.com",
	"static.ads-twitter.com",
	"analytics.twitter.com",
	"ads.tiktok.com",
	"analytics.tiktok.com",
	"log-va.tiktokv.com",
	"mon.tiktokv.com",
	"ads.pinterest.com",
	"log.pinterest.com",
	"events.redditmedia.com",
	"ads.linkedin.com",
	"px.ads.linkedin.com",
	"tr.snapchat.com",
	"sc-static.net",
	// Programmatic Ad Networks & Exchanges
	"adnxs.com",
	"adsrvr.org",
	"adform.net",
	"adroll.com",
	"advertising.com",
	"adcolony.com",
	"adsterra.com",
	"adpushup.com",
	"bidswitch.net",
	"casalemedia.com",
	"contextweb.com",
	"criteo.com",
	"criteo.net",
	"doubleverify.com",
	"exoclick.com",
	"gumgum.com",
	"id5-sync.com",
	"indexww.com",
	"lijit.com",
	"media.net",
	"mgid.com",
	"moatads.com",
	"openx.net",
	"outbrain.com",
	"popads.net",
	"popcash.net",
	"propellerads.com",
	"pubmatic.com",
	"revcontent.com",
	"richaudience.com",
	"rubiconproject.com",
	"sharethrough.com",
	"smartadserver.com",
	"sonobi.com",
	"spotxchange.com",
	"taboola.com",
	"tapad.com",
	"teads.tv",
	"triplelift.com",
	"yieldmo.com",
	"zedo.com",
	"2mdn.net",
	"3lift.com",
	"adsafeprotected.com",
	// Mobile Ad SDKs & Attribution Trackers
	"unityads.unity3d.com",
	"applovin.com",
	"applvn.com",
	"vungle.com",
	"ironsrc.com",
	"supersonicads.com",
	"chartboost.com",
	"inmobi.com",
	"mopub.com",
	"tapjoy.com",
	"startappservice.com",
	"fyber.com",
	"liftoff.io",
	"pangle-global.com",
	"adjust.com",
	"appsflyer.com",
	"branch.io",
	"kochava.com",
	"singular.net",
	"tenjin.io",
	"flurry.com",
	// Web Analytics / Session Replay / Error Trackers
	"hotjar.com",
	"hotjar.io",
	"mixpanel.com",
	"amplitude.com",
	"segment.io",
	"segment.com",
	"scorecardresearch.com",
	"quantserve.com",
	"newrelic.com",
	"nr-data.net",
	"browser-intake-datadoghq.com",
	"sentry.io",
	"bugsnag.com",
	"luckyorange.com",
	"mouseflow.com",
	"fullstory.com",
	"crazyegg.com",
	"chartbeat.com",
	"omtrdc.net",
	"demdex.net",
	"bluekai.com",
	"krxd.net",
	"rlcdn.com",
	"turn.com",
	"mathtag.com",
}

// Blocker checks domains against a fast hash-set suffix blocklist with allowlist override.
type Blocker struct {
	enabled       bool
	suffixes      map[string]struct{}
	allowSuffixes map[string]struct{}
}

// New creates a Blocker with default blocked suffixes plus optional extra blocked domains.
func New(enabled bool, extra ...string) *Blocker {
	return NewWithRules(enabled, extra, nil)
}

// NewWithRules creates a Blocker with default + custom blocked suffixes and allowlist overrides.
// Domains matching allowSuffixes are ALWAYS permitted even if listed in DefaultBlockedSuffixes.
func NewWithRules(enabled bool, extraBlock, allow []string) *Blocker {
	return NewWithLists(enabled, extraBlock, allow, nil)
}

// NewWithLists creates a memory-compact Blocker combining optional built-in defaults,
// custom block rules, allowlist overrides, and large remote filter-list domains (e.g. HaGeZi/OISD).
// Large list domains are packed into a single backing string arena to minimize Go GC heap overhead.
func NewWithLists(enabled bool, extraBlock, allow, listDomains []string) *Blocker {
	capHint := len(extraBlock) + len(listDomains)
	if enabled {
		capHint += len(DefaultBlockedSuffixes)
	}
	b := &Blocker{
		suffixes:      make(map[string]struct{}, capHint),
		allowSuffixes: make(map[string]struct{}, len(allow)),
	}
	if enabled {
		for _, s := range DefaultBlockedSuffixes {
			b.suffixes[strings.ToLower(strings.TrimSuffix(s, "."))] = struct{}{}
		}
	}
	if len(listDomains) > 0 {
		// Pack all remote domains into a single contiguous string arena so 100k+ domains
		// create 1 heap allocation instead of 100k separate string allocations!
		totalBytes := 0
		for _, d := range listDomains {
			totalBytes += len(d)
		}
		var sb strings.Builder
		sb.Grow(totalBytes)
		offsets := make([]int, 0, len(listDomains))
		lengths := make([]int, 0, len(listDomains))
		for _, d := range listDomains {
			if d == "" {
				continue
			}
			offsets = append(offsets, sb.Len())
			lengths = append(lengths, len(d))
			sb.WriteString(d)
		}
		arena := sb.String()
		for i, off := range offsets {
			b.suffixes[arena[off:off+lengths[i]]] = struct{}{}
		}
	}
	for _, s := range extraBlock {
		s = normalizeDomainRule(s)
		if s != "" {
			b.suffixes[s] = struct{}{}
		}
	}
	for _, s := range allow {
		s = normalizeDomainRule(s)
		if s != "" {
			b.allowSuffixes[s] = struct{}{}
		}
	}
	b.enabled = enabled || len(b.suffixes) > 0
	return b
}

// DomainCount returns the number of active blocked domain suffixes.
func (b *Blocker) DomainCount() int {
	if b == nil {
		return 0
	}
	return len(b.suffixes)
}

func normalizeDomainRule(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.HasPrefix(s, "#") || strings.ContainsAny(s, " /:\\\t\r\n") || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

// ParseDomainList cleans and deduplicates a user-provided list of domains (capped at 2048 entries).
func ParseDomainList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ';' || r == ' ' || r == '\t'
		}) {
			norm := normalizeDomainRule(tok)
			if norm == "" {
				continue
			}
			if _, dup := seen[norm]; dup {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
			if len(out) >= 2048 {
				return out
			}
		}
	}
	return out
}

// Enabled reports whether ad blocking is active.
func (b *Blocker) Enabled() bool {
	return b != nil && b.enabled
}

// IsBlocked returns true if host matches or is a subdomain of a blocked domain (and NOT allowlisted).
func (b *Blocker) IsBlocked(host string) bool {
	if b == nil || !b.enabled || host == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	// Allowlist takes strict precedence over blocklist (including subdomains of allowlisted domains).
	if len(b.allowSuffixes) > 0 {
		cur := h
		for {
			if _, ok := b.allowSuffixes[cur]; ok {
				return false
			}
			idx := strings.IndexByte(cur, '.')
			if idx < 0 {
				break
			}
			cur = cur[idx+1:]
		}
	}
	for {
		if _, ok := b.suffixes[h]; ok {
			return true
		}
		idx := strings.IndexByte(h, '.')
		if idx < 0 {
			return false
		}
		h = h[idx+1:]
	}
}

// ExtractDNSQueryName parses the QNAME from a raw UDP DNS query packet.
func ExtractDNSQueryName(pkt []byte) (string, bool) {
	if len(pkt) < 17 {
		return "", false
	}
	if pkt[2]&0x80 != 0 || binary.BigEndian.Uint16(pkt[4:6]) == 0 {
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
		parts = append(parts, string(pkt[pos+1:pos+1+l]))
		pos += 1 + l
	}
	if !foundRoot || len(parts) == 0 || pos+4 > len(pkt) {
		return "", false
	}
	return strings.Join(parts, "."), true
}

// BuildNXDomain crafts a minimal valid DNS NXDOMAIN response for a blocked query (cleanly stripping EDNS0 OPT).
func BuildNXDomain(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	end := 0
	pos := 12
	foundRoot := false
	for pos < len(query) {
		l := int(query[pos])
		pos++
		if l == 0 {
			if pos+4 <= len(query) {
				end = pos + 4
				foundRoot = true
			}
			break
		}
		if l&0xc0 != 0 || l > 63 || pos+l > len(query) {
			return nil
		}
		pos += l
	}
	if !foundRoot || end < 17 {
		return nil
	}
	resp := make([]byte, end)
	copy(resp, query[:end])
	resp[2] = (query[2] & 0x01) | 0x80 // QR=1, preserve RD bit accurately
	resp[3] = 0x83                     // RA=1, RCODE=3 (NXDOMAIN)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// ExtractTLSSNI extracts the Server Name Indication (SNI) hostname from a raw TLS ClientHello record.
// Enables instant 0-latency ad/tracker blocking on Android TUN even when the client connects by IP!
func ExtractTLSSNI(data []byte) (string, bool) {
	// TLS Record Header: ContentType(1)=0x16 (Handshake), Version(2), Length(2)
	if len(data) < 43 || data[0] != 0x16 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	recEnd := 5 + recLen
	if recEnd > len(data) {
		recEnd = len(data)
	}
	if recEnd < 43 {
		return "", false
	}
	// Handshake Header: HandshakeType(1)=0x01 (ClientHello), Length(3), ClientVersion(2), Random(32)
	if data[5] != 0x01 {
		return "", false
	}
	pos := 5 + 1 + 3 + 2 + 32 // 43
	if pos >= recEnd {
		return "", false
	}
	// Session ID
	sessLen := int(data[pos])
	pos += 1 + sessLen
	if pos+2 > recEnd {
		return "", false
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > recEnd {
		return "", false
	}
	// Compression Methods
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > recEnd {
		return "", false
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > recEnd {
		extEnd = recEnd
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name extension
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			listEnd := pos + 2 + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			cur := pos + 2
			for cur+3 <= listEnd {
				nameType := data[cur]
				nameLen := int(binary.BigEndian.Uint16(data[cur+1 : cur+3]))
				cur += 3
				if cur+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return string(data[cur : cur+nameLen]), true
				}
				cur += nameLen
			}
		}
		pos += extLen
	}
	return "", false
}
