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

// Public DoH endpoints used strictly for third-party ECH HTTPS (type 65) record lookup.
var echDoHEndpoints = []string{
	"https://1.1.1.1/dns-query",
	"https://dns.google/resolve",
	"https://223.5.5.5/resolve",
}

type echCacheEntry struct {
	configList []byte
	publicName string
	sourceDom  string
	expiresAt  time.Time
}

var (
	echCacheMu sync.RWMutex
	echCache   = make(map[string]echCacheEntry)
)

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

	nd := &net.Dialer{Timeout: 4 * time.Second}
	setDialerInterface(nd, bindIface)
	tr := &http.Transport{
		DialContext:       nd.DialContext,
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Timeout: 5 * time.Second, Transport: tr}

	var lastErr error
	for _, doh := range echDoHEndpoints {
		qURL := doh + "?name=" + url.QueryEscape(dom) + "&type=HTTPS"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, qURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var parsed struct {
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		decErr := json.NewDecoder(resp.Body).Decode(&parsed)
		_ = resp.Body.Close()
		if decErr != nil {
			lastErr = decErr
			continue
		}
		for _, ans := range parsed.Answer {
			if raw, ok := parseHTTPSRecordECH(ans.Data); ok {
				return raw, nil
			}
		}
		lastErr = fmt.Errorf("no ECH HTTPS record found for %s", dom)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no ECH record for %s", dom)
	}
	return nil, lastErr
}

// GetECHConfigList resolves and caches a live ECHConfigList from a third-party public ECH domain.
// When domain is "" or "auto", tries curated public third-party domains automatically (never our tunnel domain).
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

	var candidates []string
	if key == "auto" {
		candidates = DefaultECHDomains
	} else {
		candidates = []string{key}
		// Keep a resilient fallback behind a custom domain only if explicitly "auto";
		// for a chosen third-party domain, try it directly and fall back to cloudflare-ech.com on DNS blip.
		if key != "cloudflare-ech.com" {
			candidates = append(candidates, "cloudflare-ech.com")
		}
	}

	var lastErr error
	for _, cand := range candidates {
		raw, err := fetchECHFromDomain(ctx, cand, bindIface)
		if err != nil {
			lastErr = err
			continue
		}
		pub := ParseECHPublicName(raw)
		echCacheMu.Lock()
		echCache[key] = echCacheEntry{
			configList: append([]byte(nil), raw...),
			publicName: pub,
			sourceDom:  cand,
			expiresAt:  time.Now().Add(15 * time.Minute),
		}
		echCacheMu.Unlock()
		return raw, pub, nil
	}
	return nil, "", lastErr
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
	accepted  bool
	updatedAt time.Time
}

var (
	echStatusMu  sync.RWMutex
	echStatusMap = make(map[string]echStatusEntry)
)

// RecordECHAccepted stores whether the latest TLS 1.3 handshake to realSNI genuinely had ECHAccepted==true.
func RecordECHAccepted(realSNI string, accepted bool) {
	k := strings.ToLower(strings.TrimSpace(realSNI))
	if k == "" {
		return
	}
	echStatusMu.Lock()
	echStatusMap[k] = echStatusEntry{accepted: accepted, updatedAt: time.Now()}
	echStatusMu.Unlock()
}

// WasECHAccepted reports whether the most recent TLS handshake to host had genuine TLS 1.3 ECH accepted.
func WasECHAccepted(host string) bool {
	k := strings.ToLower(strings.TrimSpace(host))
	if k == "" {
		return false
	}
	echStatusMu.RLock()
	ent, ok := echStatusMap[k]
	echStatusMu.RUnlock()
	return ok && ent.accepted && time.Since(ent.updatedAt) < 15*time.Minute
}

// dialTLSWithECH performs a genuine TLS 1.3 Encrypted Client Hello handshake using a third-party ECHConfigList.
// Automatically applies RFC 9849 retry_configs if the edge rotated its HPKE key.
func dialTLSWithECH(ctx context.Context, rawConn net.Conn, realSNI string, ep Endpoint, alpn []string) (net.Conn, error) {
	echList, _, err := GetECHConfigList(ctx, ep.ECHDomain, ep.BindInterface)
	if err != nil {
		return nil, fmt.Errorf("ech config lookup failed: %w", err)
	}
	wrapped := wrapTLSFragmentWithDelay(rawConn, ep.FragmentMode, ep.FragDelayMs)
	tlsCfg := &tls.Config{
		ServerName:                     realSNI,
		MinVersion:                     tls.VersionTLS13,
		NextProtos:                     effectiveALPN(ep, alpn),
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
	RecordECHAccepted(realSNI, tc.ConnectionState().ECHAccepted)
	return tc, nil
}

// dialTCPWithTLS dials TCP + TLS with optional genuine TLS 1.3 ECH (using a third-party public ECH domain).
// On non-ECH origins (e.g. Railway Direct), it cleanly falls back to uTLS so multi-endpoint failover never stalls.
func dialTCPWithTLS(ctx context.Context, nd *net.Dialer, network, target, realSNI string, ep Endpoint, alpn []string) (net.Conn, error) {
	dialRaw := func() (net.Conn, error) {
		rawConn, err := nd.DialContext(ctx, network, target)
		if err != nil {
			return nil, err
		}
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		return rawConn, nil
	}

	if ep.ECHEnabled {
		for attempt := 0; attempt < 2; attempt++ {
			rawConn, err := dialRaw()
			if err != nil {
				return nil, err
			}
			tc, err := dialTLSWithECH(ctx, rawConn, realSNI, ep, alpn)
			if err == nil {
				return tc, nil
			}
			_ = rawConn.Close()
			var rej *tls.ECHRejectionError
			if attempt == 0 && errors.As(err, &rej) && len(rej.RetryConfigList) >= 16 {
				continue // Retry once with the fresh edge retry_configs
			}
			log.Printf("[aether/ech] %s ECH unavailable (%v) — falling back to uTLS", realSNI, err)
			break
		}
	}

	RecordECHAccepted(realSNI, false)
	rawConn, err := dialRaw()
	if err != nil {
		return nil, err
	}
	return dialUTLSEndpoint(ctx, rawConn, realSNI, ep, alpn)
}
