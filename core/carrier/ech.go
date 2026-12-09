package carrier

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultECHDomains is a curated, live-verified list of public third-party ECH domains
// (NEVER our own tunnel domain) publishing valid Cloudflare edge HTTPS/ECH DNS records.
var DefaultECHDomains = []string{
	"cloudflare-ech.com",
	"crypto.cloudflare.com",
	"research.cloudflare.com",
	"steamdb.info",
	"pcpartpicker.com",
	"comick.io",
	"ifconfig.co",
	"sub.to",
}

type echDoHBootstrap struct {
	url        string
	serverName string
}

// Public IP-literal DoH endpoints raced in parallel for third-party ECH HTTPS (type 65) record lookup
// (no hostname DNS dependency and no AliDNS leak).
var echDoHEndpoints = []echDoHBootstrap{
	{url: "https://1.1.1.1/dns-query", serverName: "cloudflare-dns.com"},
	{url: "https://1.0.0.1/dns-query", serverName: "cloudflare-dns.com"},
	{url: "https://9.9.9.9:5053/dns-query", serverName: "dns.quad9.net"},
	{url: "https://8.8.8.8/resolve", serverName: "dns.google"},
}

// Shared TLS 1.3 LRU session cache enables fast 1-RTT/0-RTT resumption for ECH connections.
var stdTLSSessionCache = tls.NewLRUClientSessionCache(128)

type echCacheEntry struct {
	configList []byte
	publicName string
	sourceDom  string
	expiresAt  time.Time
}

type echInflightCall struct {
	done       chan struct{}
	configList []byte
	publicName string
	err        error
}

const maxECHCacheEntries = 512

var (
	echCacheMu    sync.RWMutex
	echCache      = make(map[string]echCacheEntry)
	echInflightMu sync.Mutex
	echInflight   = make(map[string]*echInflightCall)

	echNegMu    sync.RWMutex
	echNegCache = make(map[string]time.Time) // host -> expiry where ECH is known unsupported
)

// IsECHNegCached reports whether host is currently negative-cached as not supporting ECH.
func IsECHNegCached(host string) bool { return isECHNegCached(host) }

// MarkECHNegCached records that host failed ECH negotiation so subsequent dials skip ECH cleanly.
func MarkECHNegCached(host string) { markECHNegCached(host) }

// ClearECHNegCache clears negative ECH cache entries (called on VPN stop/settings change).
func ClearECHNegCache() {
	echNegMu.Lock()
	clear(echNegCache)
	echNegMu.Unlock()
}

func isECHNegCached(host string) bool {
	k := strings.ToLower(strings.TrimSpace(host))
	if k == "" {
		return false
	}
	echNegMu.RLock()
	exp, ok := echNegCache[k]
	echNegMu.RUnlock()
	return ok && time.Now().Before(exp)
}

func markECHNegCached(host string) {
	k := strings.ToLower(strings.TrimSpace(host))
	if k == "" {
		return
	}
	echNegMu.Lock()
	if len(echNegCache) >= maxECHCacheEntries {
		clear(echNegCache)
	}
	echNegCache[k] = time.Now().Add(10 * time.Minute)
	echNegMu.Unlock()
}

func clearECHNegCached(host string) {
	k := strings.ToLower(strings.TrimSpace(host))
	if k == "" {
		return
	}
	echNegMu.Lock()
	delete(echNegCache, k)
	echNegMu.Unlock()
}

// ECHProbeResult holds diagnostic output when probing a third-party ECH domain.
type ECHProbeResult struct {
	OK         bool   `json:"ok"`
	Domain     string `json:"domain"`
	PublicName string `json:"public_name,omitempty"`
	Bytes      int    `json:"bytes,omitempty"`
	RTTMs      int64  `json:"rtt_ms,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ParseECHPublicName extracts the outer public_name from the first ECHConfig inside an RFC 9849 ECHConfigList.
func ParseECHPublicName(list []byte) string {
	// ECHConfigList: 2-byte total length, followed by one or more ECHConfig:
	//   2B version (0xfe0d), 2B length, 1B config_id, 2B kem_id, 2B pk_len, pk, 2B suites_len, suites,
	//   1B max_name_len, 1B public_name_len, public_name bytes
	if len(list) < 16 {
		return ""
	}
	off := 2 // skip list length
	if off+4 > len(list) {
		return ""
	}
	if binary.BigEndian.Uint16(list[off:off+2]) != 0xfe0d {
		return ""
	}
	cfgLen := int(binary.BigEndian.Uint16(list[off+2 : off+4]))
	off += 4
	if cfgLen <= 0 || off+cfgLen > len(list) {
		return ""
	}
	end := off + cfgLen
	// skip config_id (1) + kem_id (2)
	off += 3
	if off+2 > end {
		return ""
	}
	pkLen := int(binary.BigEndian.Uint16(list[off : off+2]))
	off += 2 + pkLen
	if off+2 > end {
		return ""
	}
	suitesLen := int(binary.BigEndian.Uint16(list[off : off+2]))
	off += 2 + suitesLen
	// skip maximum_name_length (1)
	off += 1
	if off+1 > end {
		return ""
	}
	nameLen := int(list[off])
	off++
	if nameLen <= 0 || off+nameLen > end {
		return ""
	}
	return string(list[off : off+nameLen])
}

// parseHTTPSRecordECH extracts raw ECHConfigList bytes from a DoH JSON HTTPS (type 65) Answer data string.
func parseHTTPSRecordECH(data string) ([]byte, bool) {
	// Format 1 (Cloudflare / modern DoH): `1 . alpn=h3,h2 ech=AEX+DQ...`
	for _, tok := range strings.Fields(data) {
		low := strings.ToLower(tok)
		if strings.HasPrefix(low, "ech=") {
			b64 := strings.Trim(tok[4:], `"`)
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil && len(raw) >= 16 {
				return raw, true
			}
			if raw, err := base64.RawStdEncoding.DecodeString(b64); err == nil && len(raw) >= 16 {
				return raw, true
			}
		} else if strings.HasPrefix(low, "echconfig=") {
			b64 := strings.Trim(tok[10:], `"`)
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil && len(raw) >= 16 {
				return raw, true
			}
		}
	}

	// Format 2 (Google DNS wire format): `\# <len> <hex...>`
	trimmed := strings.TrimSpace(data)
	if strings.HasPrefix(trimmed, `\#`) {
		parts := strings.Fields(trimmed)
		if len(parts) >= 3 {
			hexStr := strings.Join(parts[2:], "")
			raw, err := hex.DecodeString(hexStr)
			if err == nil && len(raw) > 5 {
				// SvcPriority (2B), TargetName (DNS wire labels ending in 0x00), then SvcParams (2B key, 2B len, val)
				idx := 2
				for idx < len(raw) {
					l := int(raw[idx])
					idx++
					if l == 0 {
						break
					}
					idx += l
				}
				for idx+4 <= len(raw) {
					key := binary.BigEndian.Uint16(raw[idx : idx+2])
					vlen := int(binary.BigEndian.Uint16(raw[idx+2 : idx+4]))
					idx += 4
					if idx+vlen > len(raw) {
						break
					}
					if key == 5 && vlen >= 16 { // SvcParamKey 5 = ech
						out := make([]byte, vlen)
						copy(out, raw[idx:idx+vlen])
						return out, true
					}
					idx += vlen
				}
			}
		}
	}
	return nil, false
}

func fetchECHFromDomain(ctx context.Context, domain, bindIface string) ([]byte, error) {
	dom := strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if dom == "" {
		return nil, errors.New("empty ECH domain")
	}

	raceCtx, raceCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer raceCancel()

	type dohRes struct {
		raw []byte
		err error
	}
	resCh := make(chan dohRes, len(echDoHEndpoints))

	for _, doh := range echDoHEndpoints {
		go func(epDoH echDoHBootstrap) {
			nd := &net.Dialer{Timeout: 2500 * time.Millisecond}
			setDialerInterface(nd, bindIface)
			tr := &http.Transport{
				DialContext:       nd.DialContext,
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: epDoH.serverName},
			}
			defer tr.CloseIdleConnections()
			hc := &http.Client{Timeout: 2500 * time.Millisecond, Transport: tr}

			qURL := epDoH.url + "?name=" + url.QueryEscape(dom) + "&type=HTTPS"
			req, err := http.NewRequestWithContext(raceCtx, http.MethodGet, qURL, nil)
			if err != nil {
				resCh <- dohRes{err: err}
				return
			}
			req.Header.Set("Accept", "application/dns-json")
			resp, err := hc.Do(req)
			if err != nil {
				resCh <- dohRes{err: err}
				return
			}
			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				resCh <- dohRes{err: fmt.Errorf("ech doh HTTP %d", resp.StatusCode)}
				return
			}
			var parsed struct {
				Answer []struct {
					Type int    `json:"type"`
					Data string `json:"data"`
				} `json:"Answer"`
			}
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&parsed)
			_ = resp.Body.Close()
			if decErr != nil {
				resCh <- dohRes{err: decErr}
				return
			}
			for _, ans := range parsed.Answer {
				if raw, ok := parseHTTPSRecordECH(ans.Data); ok {
					resCh <- dohRes{raw: raw}
					return
				}
			}
			resCh <- dohRes{err: fmt.Errorf("no ECH HTTPS record found for %s", dom)}
		}(doh)
	}

	var lastErr error
	for i := 0; i < len(echDoHEndpoints); i++ {
		r := <-resCh
		if r.err == nil && len(r.raw) >= 16 {
			raceCancel()
			return r.raw, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no ECH record for %s", dom)
	}
	return nil, lastErr
}

// GetECHConfigList resolves and caches a live ECHConfigList from a third-party public ECH domain.
// Deduplicates concurrent lookups (singleflight) and tries curated public third-party domains when domain is "" or "auto".
func GetECHConfigList(ctx context.Context, domain, bindIface string) ([]byte, string, error) {
	key := strings.ToLower(strings.TrimSpace(domain))
	if key == "" {
		key = "auto"
	}

	now := time.Now()
	echCacheMu.RLock()
	if ent, ok := echCache[key]; ok && now.Before(ent.expiresAt) && len(ent.configList) > 0 {
		out := append([]byte(nil), ent.configList...)
		pub := ent.publicName
		echCacheMu.RUnlock()
		return out, pub, nil
	}
	echCacheMu.RUnlock()

	// Detached singleflight deduplication: prevents 4 parallel carriers from hammering DoH simultaneously
	// AND ensures a single caller cancelling its ctx never aborts the lookup for other concurrent callers.
	echInflightMu.Lock()
	call, ok := echInflight[key]
	if !ok {
		call = &echInflightCall{done: make(chan struct{})}
		echInflight[key] = call
		go func(k, iface string, c *echInflightCall) {
			defer func() {
				echInflightMu.Lock()
				delete(echInflight, k)
				echInflightMu.Unlock()
				close(c.done)
			}()

			var candidates []string
			if k == "auto" {
				candidates = DefaultECHDomains
				if len(candidates) > 3 {
					candidates = candidates[:3]
				}
			} else {
				candidates = []string{k}
				if k != "cloudflare-ech.com" {
					candidates = append(candidates, "cloudflare-ech.com")
				}
			}

			raceCtx, raceCancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
			defer raceCancel()
			type echRes struct {
				cand string
				raw  []byte
				err  error
			}
			resCh := make(chan echRes, len(candidates))
			for _, cand := range candidates {
				go func(candDom string) {
					raw, err := fetchECHFromDomain(raceCtx, candDom, iface)
					resCh <- echRes{cand: candDom, raw: raw, err: err}
				}(cand)
			}
			var lastErr error
			for i := 0; i < len(candidates); i++ {
				r := <-resCh
				if r.err == nil && len(r.raw) >= 16 {
					raceCancel()
					pub := ParseECHPublicName(r.raw)
					echCacheMu.Lock()
					if len(echCache) >= maxECHCacheEntries {
						clear(echCache)
					}
					echCache[k] = echCacheEntry{
						configList: append([]byte(nil), r.raw...),
						publicName: pub,
						sourceDom:  r.cand,
						expiresAt:  time.Now().Add(15 * time.Minute),
					}
					echCacheMu.Unlock()
					c.configList = append([]byte(nil), r.raw...)
					c.publicName = pub
					return
				}
				if r.err != nil {
					lastErr = r.err
				}
			}
			if lastErr == nil {
				lastErr = errors.New("ech config lookup failed")
			}
			c.err = lastErr
		}(key, bindIface, call)
	}
	echInflightMu.Unlock()

	select {
	case <-call.done:
		if call.err != nil {
			return nil, "", call.err
		}
		return append([]byte(nil), call.configList...), call.publicName, nil
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

// UpdateECHCache refreshes the cached ECHConfigList after an RFC 9849 ECH retry_configs rotation.
func UpdateECHCache(domain string, retryConfigs []byte) {
	if len(retryConfigs) < 16 {
		return
	}
	key := strings.ToLower(strings.TrimSpace(domain))
	if key == "" {
		key = "auto"
	}
	echCacheMu.Lock()
	if len(echCache) >= maxECHCacheEntries {
		clear(echCache)
	}
	echCache[key] = echCacheEntry{
		configList: append([]byte(nil), retryConfigs...),
		publicName: ParseECHPublicName(retryConfigs),
		sourceDom:  key,
		expiresAt:  time.Now().Add(15 * time.Minute),
	}
	echCacheMu.Unlock()
}

// ProbeECHDomain performs a fresh, uncached live lookup of a third-party ECH domain and returns diagnostics.
func ProbeECHDomain(ctx context.Context, domain, bindIface string) ECHProbeResult {
	dom := strings.TrimSpace(domain)
	if dom == "" || strings.EqualFold(dom, "auto") {
		dom = DefaultECHDomains[0]
	}
	t0 := time.Now()
	raw, err := fetchECHFromDomain(ctx, dom, bindIface)
	if err != nil {
		return ECHProbeResult{
			OK:     false,
			Domain: dom,
			RTTMs:  time.Since(t0).Milliseconds(),
			Error:  err.Error(),
		}
	}
	pub := ParseECHPublicName(raw)
	UpdateECHCache(dom, raw)
	return ECHProbeResult{
		OK:         true,
		Domain:     dom,
		PublicName: pub,
		Bytes:      len(raw),
		RTTMs:      time.Since(t0).Milliseconds(),
	}
}

type echStatusEntry struct {
	accepted   bool
	publicName string
	sourceDom  string
	updatedAt  time.Time
}

var (
	echStatusMu  sync.RWMutex
	echStatusMap = make(map[string]echStatusEntry)
)

// RecordECHAccepted stores whether the latest TLS 1.3 handshake to realSNI genuinely had ECHAccepted==true.
func RecordECHAccepted(realSNI string, accepted bool) {
	RecordECHResult(realSNI, accepted, "", "")
}

// RecordECHResult stores live ECH acceptance plus outer public_name and source domain for diagnostics.
func RecordECHResult(realSNI string, accepted bool, publicName, sourceDom string) {
	k := strings.ToLower(strings.TrimSpace(realSNI))
	if k == "" {
		return
	}
	echStatusMu.Lock()
	if len(echStatusMap) >= maxECHCacheEntries {
		clear(echStatusMap)
	}
	echStatusMap[k] = echStatusEntry{
		accepted:   accepted,
		publicName: publicName,
		sourceDom:  sourceDom,
		updatedAt:  time.Now(),
	}
	echStatusMu.Unlock()
	if accepted {
		clearECHNegCached(k)
	}
}

// WasECHAccepted reports whether the most recent TLS handshake to host had genuine TLS 1.3 ECH accepted.
func WasECHAccepted(host string) bool {
	accepted, _, _ := ActiveECHInfo(host)
	return accepted
}

// ActiveECHInfo returns the latest ECH verification status, outer public_name, and source domain for host.
func ActiveECHInfo(host string) (accepted bool, publicName string, sourceDomain string) {
	k := strings.ToLower(strings.TrimSpace(host))
	if k == "" {
		return false, "", ""
	}
	echStatusMu.RLock()
	ent, ok := echStatusMap[k]
	echStatusMu.RUnlock()
	if !ok || time.Since(ent.updatedAt) >= 15*time.Minute {
		return false, "", ""
	}
	return ent.accepted, ent.publicName, ent.sourceDom
}

// dialTLSWithECHConfig performs a genuine TLS 1.3 Encrypted Client Hello handshake using a pre-fetched ECHConfigList.
// Automatically applies RFC 9849 retry_configs if the edge rotated its HPKE key.
func dialTLSWithECHConfig(ctx context.Context, rawConn net.Conn, realSNI string, ep Endpoint, alpn []string, echList []byte, pubName string) (net.Conn, error) {
	wrapped := wrapTLSFragmentWithOptions(rawConn, ep.FragmentMode, ep.FragDelayMs, ep.RecordSplit)
	tlsCfg := &tls.Config{
		ServerName:                     realSNI,
		MinVersion:                     tls.VersionTLS13,
		NextProtos:                     effectiveALPN(ep, alpn),
		ClientSessionCache:             stdTLSSessionCache,
		EncryptedClientHelloConfigList: echList,
	}
	tc := tls.Client(wrapped, tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) && len(rej.RetryConfigList) >= 16 {
			UpdateECHCache(ep.ECHDomain, rej.RetryConfigList)
			log.Printf("[aether/ech] edge rotated ECH key for %s — updated cache (%d bytes)", realSNI, len(rej.RetryConfigList))
		}
		return nil, err
	}
	srcDom := strings.TrimSpace(ep.ECHDomain)
	if srcDom == "" {
		srcDom = "auto"
	}
	if tc.ConnectionState().ECHAccepted {
		RecordECHResult(realSNI, true, pubName, srcDom)
	} else {
		RecordECHResult(realSNI, false, "", "")
	}
	return tc, nil
}

// dialTCPWithTLS dials TCP + TLS with optional genuine TLS 1.3 ECH (using a third-party public ECH domain).
// Fetches ECHConfigList BEFORE dialing TCP so a DoH lookup failure never wastes an open TCP socket!
func dialTCPWithTLS(ctx context.Context, nd *net.Dialer, network, target, realSNI string, ep Endpoint, alpn []string) (net.Conn, error) {
	dialRaw := func() (net.Conn, error) {
		rawConn, err := dialHappyEyeballsTCP(ctx, nd, network, ep, target, realSNI)
		if err != nil {
			return nil, err
		}
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		return rawConn, nil
	}

	if ep.ECHEnabled && !isECHNegCached(realSNI) {
		if echList, pubName, lerr := GetECHConfigList(ctx, ep.ECHDomain, ep.BindInterface); lerr == nil && len(echList) >= 16 {
			curList, curPub := echList, pubName
			for attempt := 0; attempt < 2; attempt++ {
				rawConn, err := dialRaw()
				if err != nil {
					return nil, err
				}
				tc, err := dialTLSWithECHConfig(ctx, rawConn, realSNI, ep, alpn, curList, curPub)
				if err == nil {
					return tc, nil
				}
				_ = rawConn.Close()
				var rej *tls.ECHRejectionError
				if attempt == 0 && errors.As(err, &rej) && len(rej.RetryConfigList) >= 16 {
					curList = rej.RetryConfigList
					curPub = ParseECHPublicName(curList)
					continue // Retry once with the fresh edge retry_configs
				}
				// Only negative-cache genuine ECH/TLS handshake rejection (never transient network timeouts or ctx cancel!)
				var ne net.Error
				isTimeout := (errors.As(err, &ne) && ne.Timeout()) ||
					errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
				if ctx.Err() == nil && !isTimeout {
					markECHNegCached(realSNI)
				}
				log.Printf("[aether/ech] %s ECH unavailable (%v) — falling back to uTLS", realSNI, err)
				break
			}
		}
	}

	RecordECHAccepted(realSNI, false)
	rawConn, err := dialRaw()
	if err != nil {
		return nil, err
	}
	return dialUTLSEndpoint(ctx, rawConn, realSNI, ep, alpn)
}
