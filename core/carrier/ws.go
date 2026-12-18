package carrier

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"

	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/proto"
)

const (
	ModeNewSession    byte = 0x00
	ModeAttachCarrier byte = 0x01
	ModeZeroRTT       byte = 0x02 // PHANTOM v5 only (uses bits 0..1 in v5 mode byte, zero collision with v1!)
	FlagBlindedSID    byte = 0x02 // v1: bit 1; v5: bit 2 (V5FlagBlindedSID)
	FlagTranscriptV4  byte = 0x04 // v1: bit 2
	FlagPQHybrid      byte = 0x08 // v1 & v5: bit 3 (ML-KEM-768/1024 attached)
	V5FlagBlindedSID  byte = 0x04 // v5: bit 2 when Version == proto.VersionV5

	StatusOK               byte = 0x00
	StatusUnknownSession   byte = 0x01
	StatusAuthFailed       byte = 0x02
	ServerFlagEarlyAccept  byte = 0x20 // v5: ServerHello.Status bit 5 when 0-RTT early data was accepted
	ServerFlagTranscriptV4 byte = 0x40 // Echoed in ServerHello.Status bit 6 when server uses v4/v5 transcript-bound HKDF
	ServerFlagPQHybrid     byte = 0x80 // Set in ServerHello.Status high bit when ML-KEM-768/1024 ciphertext is attached

	ClientHelloSize = 1 + 1 + 16 + 32 + 8 + 32 // 90 bytes
	ServerHelloSize = 1 + 1 + 32 + 32          // 66 bytes

	MaxClockSkew = 120 * time.Second

	defaultUserAgent = "Mozilla/5.0 (Linux; Android 16; Pixel 10) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Mobile Safari/537.36"
)

var (
	ErrUnknownSession = errors.New("aether/carrier: server does not recognize session")
	ErrHandshakeFail  = errors.New("aether/carrier: handshake failed")
)

// Conn is the transport-agnostic interface implemented by WebSocket, Prism, Helix, XHTTP, H3, and HTTP/2 carriers.
type Conn interface {
	CarrierID() uint64
	GetEndpoint() Endpoint
	WritePacket(data []byte) error
	WritePacketPriority(data []byte, high bool) error
	ReadPacket() ([]byte, error)
	Close() error
	IsClosed() bool
	Degraded() bool
	QueueLen() int
	SetOnWritten(fn func(int))
}

// LaneAwareConn is optionally implemented by multi-strand / multi-ALPN carriers (Helix v2.1)
// to report the physical sub-lane tag used for a write so SACK avoids cross-lane false fast-retransmits.
type LaneAwareConn interface {
	WritePacketLane(data []byte, high bool) (laneTag uint8, err error)
}

// RotationNotifier is optionally implemented by carriers (e.g. Cloudflare stream-one)
// that should be seamlessly replaced Make-Before-Break before hitting edge POST upload caps.
type RotationNotifier interface {
	NeedsRotation() bool
}

// Endpoint describes a server URL (Railway, Render, or Cloudflare Worker relay).
type Endpoint struct {
	RouteID        string `json:"route_id,omitempty"` // Opaque route identity (never contains credentials)
	Name           string `json:"name"`
	URL            string `json:"url"`                        // e.g. wss://my-app.up.railway.app/ws/sync
	ResolveIP      string `json:"resolve_ip,omitempty"`       // Optional Cloudflare clean IP or Clean Domain override
	SNIHost        string `json:"sni_host,omitempty"`         // Optional custom TLS ClientHello SNI override
	HostHeader     string `json:"host_header,omitempty"`      // Optional custom HTTP Host header override
	Transport      string `json:"transport,omitempty"`        // "auto", "phantom", "prism", "helix", "ws", "h3", "xhttp"
	ECHEnabled     bool   `json:"ech_enabled,omitempty"`      // Genuine TLS 1.3 Encrypted Client Hello (RFC 9849)
	ECHDomain      string `json:"ech_domain,omitempty"`       // Third-party public ECH domain ("auto" or e.g. "cloudflare-ech.com", "steamdb.info")
	Fingerprint    string `json:"fingerprint,omitempty"`      // "chrome" (default), "firefox", "safari", "ios", "randomized"
	FragmentMode   string `json:"fragment_mode,omitempty"`    // "off" (default), "record", "balanced", "strict"
	FragDelayMs    int    `json:"frag_delay_ms,omitempty"`    // Optional micro-delay (0/5/20ms) between TLS fragment chunks
	UAProfile      string `json:"ua_profile,omitempty"`       // "auto" (match uTLS), "chrome", "firefox", "safari", "ios", "api_sdk", "random"
	CustomReferer  string `json:"custom_referer,omitempty"`   // Optional custom Referer / Origin disguise header
	ALPNMode       string `json:"alpn_mode,omitempty"`        // "auto" (default), "h3", "h2", "http/1.1"
	OuterPolicy    string `json:"outer_policy,omitempty"`     // Optional explicit policy: "adaptive" | "prefer_h3" | "require_h3" | "require_h2"
	CustomPath     string `json:"custom_path,omitempty"`      // Optional custom camouflage path (e.g. "/api/v2/events")
	Priority       int    `json:"priority,omitempty"`         // Lower = preferred (0=primary, 1=fallback)
	BindInterface  string `json:"bind_interface,omitempty"`   // Optional Linux interface (e.g. "eth0") to bypass local TUN
	RecordSplit    bool   `json:"record_split,omitempty"`     // SNI-targeted TLS ClientHello record splitting
	WireMask       bool   `json:"wire_mask,omitempty"`        // PSK-derived ChaCha20 outer frame masking (all protocols)
	TOTPEnabled    bool   `json:"totp_enabled,omitempty"`     // Dynamic 5-min HMAC-TOTP path refresh on HTTP-POST / strand heal
	SpectraMode    string `json:"spectra_mode,omitempty"`     // Aether-Spectra mode: "auto" (default) | "edge" | "direct"
	RealitySNI     string `json:"reality_sni,omitempty"`      // Optional REALITY cover SNI for Direct VPS mode (e.g. "www.microsoft.com")
	DirectPort     int    `json:"direct_port,omitempty"`      // Optional Direct VPS UDP/TCP port (default 443)
	DirectZeroCopy bool   `json:"direct_zero_copy,omitempty"` // Opt-in Direct VPS Vision zero-copy after opening schedule
	DomainMode     string `json:"domain_mode,omitempty"`      // "main" (default, 1 domain) | "split" (2 domains: upload_url + download_url)
	UploadURL      string `json:"upload_url,omitempty"`       // Optional Upload-leg domain or URL for Split 2-Domain mode
	DownloadURL    string `json:"download_url,omitempty"`     // Optional Download-leg domain or URL for Split 2-Domain mode
	TOTPSlot       int    `json:"-"`                          // Internal TOTP path slot (0..3)
	PSK            string `json:"-"`                          // Internal runtime PSK for wire masking & TOTP (never serialized!)
}

// IsHTMLDecoyResponse reports whether an HTTP response is a Honey-Trap decoy HTML page
// (prevents HTTP-POST uplinks from silently treating 200 OK decoy HTML as a successful write!).
func IsHTMLDecoyResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

// RefreshTOTPURL updates rawURL's base path to the live 5-minute HMAC-TOTP path + suffix
// whenever ep.TOTPEnabled is true, eliminating the 5-10 minute uplink blackhole on HTTP-POST transports!
func RefreshTOTPURL(rawURL string, ep Endpoint, suffix string) string {
	if !ep.TOTPEnabled || strings.TrimSpace(ep.PSK) == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	base := TOTPPathForSlot([]byte(ep.PSK), time.Now(), ep.TOTPSlot)
	if suffix != "" && !strings.HasSuffix(base, suffix) {
		u.Path = strings.TrimSuffix(base, "/") + suffix
	} else {
		u.Path = base
	}
	return u.String()
}

func effectiveSNI(ep Endpoint, fallbackHost string) string {
	if s := strings.TrimSpace(ep.SNIHost); s != "" {
		return s
	}
	return fallbackHost
}

func applyHostHeader(req *http.Request, ep Endpoint) {
	if h := strings.TrimSpace(ep.HostHeader); h != "" {
		req.Host = h
	}
}

func effectiveALPN(ep Endpoint, defaultALPN []string) []string {
	switch strings.ToLower(strings.TrimSpace(ep.ALPNMode)) {
	case "h3", "http/3", "http3", "quic":
		// On TCP-only transports (defaultALPN without h3), keep defaultALPN so TLS handshake succeeds cleanly.
		for _, p := range defaultALPN {
			if p == "h3" {
				return []string{"h3"}
			}
		}
		return defaultALPN
	case "h2":
		return []string{"h2"}
	case "http/1.1", "http1", "h1":
		return []string{"http/1.1"}
	default:
		return defaultALPN
	}
}

// applyStealthHeaders aligns User-Agent, Sec-Ch-Ua, Accept-Language, Sec-Fetch-*, and optional Referer/Origin
// with the chosen HTTP persona (strictly locked to the concrete uTLS browser fingerprint via ResolveEndpointPersona).
func applyStealthHeaders(h http.Header, ep Endpoint) {
	ep = ResolveEndpointPersona(ep)
	profile := strings.ToLower(strings.TrimSpace(ep.UAProfile))
	if profile == "" || profile == "auto" {
		profile = ep.Fingerprint
	}
	switch profile {
	case "firefox":
		h.Set("User-Agent", "Mozilla/5.0 (Android 16; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0")
		h.Set("Accept-Language", "en-US,en;q=0.5")
		h.Del("Sec-Ch-Ua")
		h.Del("Sec-Ch-Ua-Mobile")
		h.Del("Sec-Ch-Ua-Platform")
		if h.Get("Sec-Fetch-Site") == "" {
			h.Set("Sec-Fetch-Site", "same-origin")
		}
	case "safari":
		h.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15")
		h.Set("Accept-Language", "en-US,en;q=0.9")
		h.Del("Sec-Ch-Ua")
		h.Del("Sec-Ch-Ua-Mobile")
		h.Del("Sec-Ch-Ua-Platform")
		h.Del("Priority")
		if h.Get("Sec-Fetch-Site") == "" {
			h.Set("Sec-Fetch-Site", "same-origin")
		}
	case "ios":
		h.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1")
		h.Set("Accept-Language", "en-US,en;q=0.9")
		h.Del("Sec-Ch-Ua")
		h.Del("Sec-Ch-Ua-Mobile")
		h.Del("Sec-Ch-Ua-Platform")
		h.Del("Priority")
		if h.Get("Sec-Fetch-Site") == "" {
			h.Set("Sec-Fetch-Site", "same-origin")
		}
	case "api_sdk":
		h.Set("User-Agent", "OpenAI/JS 5.12.0")
		h.Set("Accept-Language", "en-US")
		h.Del("Sec-Ch-Ua")
		h.Del("Sec-Ch-Ua-Mobile")
		h.Del("Sec-Ch-Ua-Platform")
	default: // chrome
		h.Set("User-Agent", defaultUserAgent)
		h.Set("Accept-Language", "en-US,en;q=0.9")
		h.Set("Sec-Ch-Ua", `"Chromium";v="144", "Not-A.Brand";v="8", "Google Chrome";v="144"`)
		h.Set("Sec-Ch-Ua-Mobile", "?1")
		h.Set("Sec-Ch-Ua-Platform", `"Android"`)
		if h.Get("Sec-Fetch-Site") == "" {
			h.Set("Sec-Fetch-Site", "same-origin")
		}
		// HTTP/1.1 WebSocket Upgrade requests in Chrome never carry HTTP/2/3 Priority or Fetch Mode/Dest headers
		if ep.Transport != "ws" && ep.Transport != "helix" {
			if h.Get("Priority") == "" {
				h.Set("Priority", "u=1, i")
			}
			if h.Get("Sec-Fetch-Mode") == "" {
				h.Set("Sec-Fetch-Mode", "cors")
			}
			if h.Get("Sec-Fetch-Dest") == "" {
				h.Set("Sec-Fetch-Dest", "empty")
			}
		}
	}
	if ref := strings.TrimSpace(ep.CustomReferer); ref != "" {
		h.Set("Referer", ref)
		if ru, err := url.Parse(ref); err == nil && ru.Scheme != "" && ru.Host != "" {
			h.Set("Origin", ru.Scheme+"://"+ru.Host)
			if eu, eerr := url.Parse(ep.URL); eerr == nil && eu.Hostname() != "" && !strings.EqualFold(ru.Hostname(), eu.Hostname()) {
				h.Set("Sec-Fetch-Site", "cross-site")
			}
		}
	}
}

func resolveEndpointURL(rawURL, customPath string) string {
	cp := strings.TrimSpace(customPath)
	if cp == "" {
		return rawURL
	}
	if !strings.HasPrefix(cp, "/") {
		cp = "/" + cp
	}
	cp = strings.TrimSuffix(cp, "/")
	if cp == "" || cp == "/health" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.Path = cp
	return u.String()
}

// RuntimeTuning carries per-session client tuning knobs inside an authenticated, masked
// 12-byte handshake slot so the server applies the exact requested download settings immediately
// on connect (even when Auto-Sync is OFF!) with 100% rolling-upgrade backwards compatibility.
type RuntimeTuning struct {
	Present         bool
	WindowProfile   string // "auto" | "gaming" | "balanced" | "max"
	StripedMode     string // "smart" | "pinned" | "striped"
	PaddingMode     string // "balanced" | "stealth" | "off"
	MorphMode       string // "off" | "https" | "video" | "phantom"
	FECMode         string // "auto" | "off" | "always"
	RedundantCtrl   bool
	AsymmetricSwarm bool
	StrataMode      bool // Multi-ALPN plane affinity on server (prevents cross-ALPN striping on downloads!)
}

const (
	tuningSlotSize = 12 // 8B encrypted payload + 4B truncated HMAC tag inside pad[0:12]
	tuningMagic0   = 0xAE
	tuningMagic1   = 0x15
)

func packRuntimeTuning(rt RuntimeTuning) [8]byte {
	var b [8]byte
	b[0] = tuningMagic0
	b[1] = tuningMagic1
	switch strings.ToLower(strings.TrimSpace(rt.WindowProfile)) {
	case "gaming", "low_latency":
		b[2] = 1
	case "balanced":
		b[2] = 2
	case "max":
		b[2] = 3
	default:
		b[2] = 0 // auto
	}
	switch strings.ToLower(strings.TrimSpace(rt.StripedMode)) {
	case "pinned":
		b[3] = 1
	case "striped", "always", "on":
		b[3] = 2
	default:
		b[3] = 0 // smart
	}
	switch strings.ToLower(strings.TrimSpace(rt.PaddingMode)) {
	case "off", "none":
		b[4] = 1
	case "stealth", "high":
		b[4] = 2
	default:
		b[4] = 0 // balanced
	}
	switch strings.ToLower(strings.TrimSpace(rt.MorphMode)) {
	case "https", "web":
		b[5] = 1
	case "video", "hls", "stream":
		b[5] = 2
	case "phantom", "markov":
		b[5] = 3
	default:
		b[5] = 0 // off
	}
	switch strings.ToLower(strings.TrimSpace(rt.FECMode)) {
	case "off", "none":
		b[6] = 1
	case "always", "on":
		b[6] = 2
	default:
		b[6] = 0 // auto
	}
	var flags byte
	if rt.RedundantCtrl {
		flags |= 0x01
	}
	if rt.AsymmetricSwarm {
		flags |= 0x02
	}
	if rt.StrataMode {
		flags |= 0x04
	}
	b[7] = flags
	return b
}

func unpackRuntimeTuning(b [8]byte) (RuntimeTuning, bool) {
	if b[0] != tuningMagic0 || b[1] != tuningMagic1 {
		return RuntimeTuning{}, false
	}
	rt := RuntimeTuning{Present: true}
	switch b[2] {
	case 1:
		rt.WindowProfile = "gaming"
	case 2:
		rt.WindowProfile = "balanced"
	case 3:
		rt.WindowProfile = "max"
	default:
		rt.WindowProfile = "auto"
	}
	switch b[3] {
	case 1:
		rt.StripedMode = "pinned"
	case 2:
		rt.StripedMode = "striped"
	default:
		rt.StripedMode = "smart"
	}
	switch b[4] {
	case 1:
		rt.PaddingMode = "off"
	case 2:
		rt.PaddingMode = "stealth"
	default:
		rt.PaddingMode = "balanced"
	}
	switch b[5] {
	case 1:
		rt.MorphMode = "https"
	case 2:
		rt.MorphMode = "video"
	case 3:
		rt.MorphMode = "phantom"
	default:
		rt.MorphMode = "off"
	}
	switch b[6] {
	case 1:
		rt.FECMode = "off"
	case 2:
		rt.FECMode = "always"
	default:
		rt.FECMode = "auto"
	}
	rt.RedundantCtrl = (b[7] & 0x01) != 0
	rt.AsymmetricSwarm = (b[7] & 0x02) != 0
	rt.StrataMode = (b[7] & 0x04) != 0
	return rt, true
}

// SealTuningSlot produces a uniform-random 12-byte masked & authenticated slot for embedding inside handshake padding.
func SealTuningSlot(psk, contextBytes []byte, rt RuntimeTuning) [tuningSlotSize]byte {
	var out [tuningSlotSize]byte
	if !rt.Present || len(psk) == 0 {
		_, _ = rand.Read(out[:])
		return out
	}
	plain := packRuntimeTuning(rt)
	mask := acrypto.ComputeAuthTag(psk, []byte("aether-tune-mask-v15"), contextBytes)
	for i := 0; i < 8; i++ {
		out[i] = plain[i] ^ mask[i]
	}
	mac := acrypto.ComputeAuthTag(psk, []byte("aether-tune-mac-v15"), contextBytes, out[:8])
	copy(out[8:12], mac[:4])
	return out
}

// OpenTuningSlot verifies and decodes a 12-byte handshake tuning slot (returns ok=false cleanly for legacy v14 peers).
func OpenTuningSlot(psk, contextBytes, slot []byte) (RuntimeTuning, bool) {
	if len(psk) == 0 || len(slot) < tuningSlotSize {
		return RuntimeTuning{}, false
	}
	mac := acrypto.ComputeAuthTag(psk, []byte("aether-tune-mac-v15"), contextBytes, slot[:8])
	if !acrypto.VerifyAuthTag(mac[:4], slot[8:12]) {
		return RuntimeTuning{}, false
	}
	mask := acrypto.ComputeAuthTag(psk, []byte("aether-tune-mask-v15"), contextBytes)
	var plain [8]byte
	for i := 0; i < 8; i++ {
		plain[i] = slot[i] ^ mask[i]
	}
	return unpackRuntimeTuning(plain)
}

// ClientHello is the first binary message sent on a newly established carrier.
type ClientHello struct {
	Version      byte
	Mode         byte // ModeNewSession (0), ModeAttachCarrier (1), or ModeZeroRTT (2, v5 only)
	CipherID     byte // High nibble of wire Mode byte: 0=XChaCha20, 1=AES256GCM, 2=AES128GCM, 3=ChaCha20, 4=None
	SessionID    [16]byte
	PubKey       [acrypto.KeySize]byte
	Timestamp    int64
	AuthTag      [acrypto.AuthSize]byte // Verified HMAC-SHA256 tag (used by server ReplayGuard)
	PQEncapKey   []byte                 // Optional 1184B (ML-KEM-768) or 1568B (ML-KEM-1024) encapsulation key
	Ticket       []byte                 // Optional v5 0-RTT encrypted resumption ticket (ModeZeroRTT)
	BlindedSID   bool                   // Mask SessionID on the wire so parallel carriers are unlinkable
	TranscriptV4 bool                   // Request v4/v5 full-transcript SHA-256 HKDF key binding
	Tuning       RuntimeTuning          // Optional v15 authenticated per-session runtime tuning (embedded in pad)
}

func randomPadLen(minLen, maxLen int) int {
	if maxLen <= minLen {
		return minLen
	}
	return minLen + mathrand.IntN(maxLen-minLen+1)
}

// EncodeClientHello serializes and authenticates a variable-length ClientHello supporting
// v1..v4 AND PHANTOM v5 (clean bit layout + optional 0-RTT Ticket + ML-KEM-768/1024 + blinded SID).
func EncodeClientHello(h ClientHello, psk []byte) []byte {
	hasPQ := len(h.PQEncapKey) == acrypto.MLKEM768EncapKeySize || len(h.PQEncapKey) == acrypto.MLKEM1024EncapKeySize
	isV5 := h.Version == proto.VersionV5
	hasTicket := isV5 && h.Mode == ModeZeroRTT && len(h.Ticket) > 0 && len(h.Ticket) <= acrypto.TicketBlobMaxSize

	padLen := randomPadLen(38, 255)
	total := ClientHelloSize + 1 + padLen
	if hasPQ {
		total += len(h.PQEncapKey)
	}
	if hasTicket {
		total += 2 + len(h.Ticket)
	}
	buf := make([]byte, total)
	buf[0] = h.Version

	var modeWire byte
	if isV5 {
		modeWire = h.Mode & 0x03
		if h.BlindedSID {
			modeWire |= V5FlagBlindedSID
		}
		if hasPQ {
			modeWire |= FlagPQHybrid
		}
	} else {
		modeWire = h.Mode & 0x01
		if h.BlindedSID {
			modeWire |= FlagBlindedSID
		}
		if h.TranscriptV4 {
			modeWire |= FlagTranscriptV4
		}
		if hasPQ {
			modeWire |= FlagPQHybrid
		}
	}
	buf[1] = (h.CipherID << 4) | modeWire
	copy(buf[18:50], h.PubKey[:])
	binary.BigEndian.PutUint64(buf[50:58], uint64(h.Timestamp))
	wireSID := h.SessionID
	if h.BlindedSID {
		wireSID = acrypto.MaskSessionID(psk, h.SessionID, buf[50:58], buf[18:50])
	}
	copy(buf[2:18], wireSID[:])

	var tag [acrypto.AuthSize]byte
	if isV5 {
		parts := [][]byte{[]byte("aether-ch-v5"), buf[:58]}
		if hasPQ {
			parts = append(parts, h.PQEncapKey)
		}
		if hasTicket {
			parts = append(parts, h.Ticket)
		}
		tag = acrypto.ComputeAuthTag(psk, parts...)
	} else if hasPQ {
		tag = acrypto.ComputeAuthTag(psk, []byte("aether-ch-v1"), buf[:58], h.PQEncapKey)
	} else {
		tag = acrypto.ComputeAuthTag(psk, []byte("aether-ch-v1"), buf[:58])
	}
	copy(buf[58:90], tag[:])
	buf[ClientHelloSize] = byte(padLen)
	_, _ = rand.Read(buf[ClientHelloSize+1 : ClientHelloSize+1+padLen])
	if h.Tuning.Present && padLen >= tuningSlotSize {
		slot := SealTuningSlot(psk, buf[:90], h.Tuning)
		copy(buf[ClientHelloSize+1:ClientHelloSize+1+tuningSlotSize], slot[:])
	}
	off := ClientHelloSize + 1 + padLen
	if hasPQ {
		copy(buf[off:], h.PQEncapKey)
		off += len(h.PQEncapKey)
	}
	if hasTicket {
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(h.Ticket)))
		copy(buf[off+2:], h.Ticket)
	}
	return buf
}

// DecodeClientHello verifies PSK HMAC and timestamp window for v1..v4 AND PHANTOM v5 ClientHello messages.
func DecodeClientHello(data, psk []byte) (ClientHello, error) {
	if len(data) < ClientHelloSize {
		return ClientHello{}, ErrHandshakeFail
	}
	ver := data[0]
	if ver != proto.Version && ver != proto.VersionV5 {
		return ClientHello{}, fmt.Errorf("%w: unsupported version %d", ErrHandshakeFail, ver)
	}
	isV5 := ver == proto.VersionV5
	hasPQ := (data[1] & FlagPQHybrid) != 0
	modeBits := data[1] & 0x01
	if isV5 {
		modeBits = data[1] & 0x03
	}
	hasTicket := isV5 && modeBits == ModeZeroRTT

	var pqKey, ticket []byte
	if isV5 {
		if len(data) <= ClientHelloSize {
			return ClientHello{}, ErrHandshakeFail
		}
		padLen := int(data[ClientHelloSize])
		off := ClientHelloSize + 1 + padLen
		if off > len(data) {
			return ClientHello{}, ErrHandshakeFail
		}
		rem := len(data) - off
		if hasPQ {
			var pqLen int
			switch {
			case !hasTicket && (rem == acrypto.MLKEM768EncapKeySize || rem == acrypto.MLKEM1024EncapKeySize):
				pqLen = rem
			case hasTicket && rem > acrypto.MLKEM1024EncapKeySize+2:
				tLen := int(binary.BigEndian.Uint16(data[off+acrypto.MLKEM1024EncapKeySize : off+acrypto.MLKEM1024EncapKeySize+2]))
				if off+acrypto.MLKEM1024EncapKeySize+2+tLen == len(data) {
					pqLen = acrypto.MLKEM1024EncapKeySize
				} else {
					tLen768 := int(binary.BigEndian.Uint16(data[off+acrypto.MLKEM768EncapKeySize : off+acrypto.MLKEM768EncapKeySize+2]))
					if off+acrypto.MLKEM768EncapKeySize+2+tLen768 == len(data) {
						pqLen = acrypto.MLKEM768EncapKeySize
					}
				}
			case hasTicket && rem > acrypto.MLKEM768EncapKeySize+2:
				tLen768 := int(binary.BigEndian.Uint16(data[off+acrypto.MLKEM768EncapKeySize : off+acrypto.MLKEM768EncapKeySize+2]))
				if off+acrypto.MLKEM768EncapKeySize+2+tLen768 == len(data) {
					pqLen = acrypto.MLKEM768EncapKeySize
				}
			}
			if pqLen == 0 {
				return ClientHello{}, ErrHandshakeFail
			}
			pqKey = append([]byte(nil), data[off:off+pqLen]...)
			off += pqLen
		}
		if hasTicket {
			if off+2 > len(data) {
				return ClientHello{}, ErrHandshakeFail
			}
			tLen := int(binary.BigEndian.Uint16(data[off : off+2]))
			if tLen == 0 || tLen > acrypto.TicketBlobMaxSize || off+2+tLen != len(data) {
				return ClientHello{}, ErrHandshakeFail
			}
			ticket = append([]byte(nil), data[off+2:off+2+tLen]...)
			off += 2 + tLen
		}
		if off != len(data) {
			return ClientHello{}, ErrHandshakeFail
		}
		parts := [][]byte{[]byte("aether-ch-v5"), data[:58]}
		if len(pqKey) > 0 {
			parts = append(parts, pqKey)
		}
		if len(ticket) > 0 {
			parts = append(parts, ticket)
		}
		expected := acrypto.ComputeAuthTag(psk, parts...)
		if !acrypto.VerifyAuthTag(expected[:], data[58:90]) {
			return ClientHello{}, acrypto.ErrAuthFailed
		}
	} else if hasPQ {
		if len(data) <= ClientHelloSize {
			return ClientHello{}, ErrHandshakeFail
		}
		padLen := int(data[ClientHelloSize])
		rem := len(data) - (ClientHelloSize + 1 + padLen)
		if rem != acrypto.MLKEM768EncapKeySize && rem != acrypto.MLKEM1024EncapKeySize {
			return ClientHello{}, ErrHandshakeFail
		}
		pqKey = append([]byte(nil), data[ClientHelloSize+1+padLen:]...)
		expected := acrypto.ComputeAuthTag(psk, []byte("aether-ch-v1"), data[:58], pqKey)
		if !acrypto.VerifyAuthTag(expected[:], data[58:90]) {
			return ClientHello{}, acrypto.ErrAuthFailed
		}
	} else {
		if len(data) != ClientHelloSize {
			if len(data) <= ClientHelloSize || len(data) != ClientHelloSize+1+int(data[ClientHelloSize]) {
				return ClientHello{}, ErrHandshakeFail
			}
		}
		expected := acrypto.ComputeAuthTag(psk, []byte("aether-ch-v1"), data[:58])
		if !acrypto.VerifyAuthTag(expected[:], data[58:90]) {
			return ClientHello{}, acrypto.ErrAuthFailed
		}
	}

	ts := int64(binary.BigEndian.Uint64(data[50:58]))
	now := time.Now().Unix()
	maxSkewSec := int64(MaxClockSkew / time.Second)
	if ts < now-maxSkewSec || ts > now+maxSkewSec {
		return ClientHello{}, fmt.Errorf("%w: timestamp skew too large", ErrHandshakeFail)
	}
	var h ClientHello
	h.Version = ver
	h.Mode = modeBits
	if isV5 {
		h.BlindedSID = (data[1] & V5FlagBlindedSID) != 0
		h.TranscriptV4 = true
	} else {
		h.BlindedSID = (data[1] & FlagBlindedSID) != 0
		h.TranscriptV4 = (data[1] & FlagTranscriptV4) != 0
	}
	h.CipherID = (data[1] >> 4) & 0x0F
	copy(h.SessionID[:], data[2:18])
	copy(h.PubKey[:], data[18:50])
	if h.BlindedSID {
		h.SessionID = acrypto.MaskSessionID(psk, h.SessionID, data[50:58], data[18:50])
	}
	h.Timestamp = ts
	copy(h.AuthTag[:], data[58:90])
	h.PQEncapKey = pqKey
	h.Ticket = ticket
	if len(data) > ClientHelloSize+1 {
		padLen := int(data[ClientHelloSize])
		if padLen >= tuningSlotSize && ClientHelloSize+1+padLen <= len(data) {
			if rt, ok := OpenTuningSlot(psk, data[:90], data[ClientHelloSize+1:ClientHelloSize+1+tuningSlotSize]); ok {
				h.Tuning = rt
			}
		}
	}
	return h, nil
}

// ServerHello is the first binary message sent by the server in response to ClientHello.
type ServerHello struct {
	Version       byte
	Status        byte
	PubKey        [acrypto.KeySize]byte
	PQCiphertext  []byte // Optional 1088B (ML-KEM-768) or 1568B (ML-KEM-1024) ciphertext
	TranscriptV4  bool   // True when server binds SHA-256(ClientHello||ServerHello) into HKDF
	EarlyAccepted bool   // True when server accepted 0-RTT early data on a v5 ModeZeroRTT handshake
}

// EncodeServerHello serializes and authenticates a variable-length ServerHello with optional ML-KEM-768/1024 ciphertext.
func EncodeServerHello(h ServerHello, sessionID [16]byte, psk []byte) []byte {
	hasPQ := len(h.PQCiphertext) == acrypto.MLKEM768CiphertextSize || len(h.PQCiphertext) == acrypto.MLKEM1024CiphertextSize
	padLen := randomPadLen(24, 220)
	total := ServerHelloSize + 1 + padLen
	if hasPQ {
		total += len(h.PQCiphertext)
	}
	buf := make([]byte, total)
	buf[0] = h.Version
	statusWire := h.Status & 0x1F
	if h.EarlyAccepted {
		statusWire |= ServerFlagEarlyAccept
	}
	if h.TranscriptV4 {
		statusWire |= ServerFlagTranscriptV4
	}
	if hasPQ {
		statusWire |= ServerFlagPQHybrid
	}
	buf[1] = statusWire
	copy(buf[2:34], h.PubKey[:])
	var tag [acrypto.AuthSize]byte
	if hasPQ {
		tag = acrypto.ComputeAuthTag(psk, []byte("aether-sh-v1"), sessionID[:], buf[:34], h.PQCiphertext)
	} else {
		tag = acrypto.ComputeAuthTag(psk, []byte("aether-sh-v1"), sessionID[:], buf[:34])
	}
	copy(buf[34:66], tag[:])
	buf[ServerHelloSize] = byte(padLen)
	_, _ = rand.Read(buf[ServerHelloSize+1 : ServerHelloSize+1+padLen])
	if hasPQ {
		copy(buf[ServerHelloSize+1+padLen:], h.PQCiphertext)
	}
	return buf
}

// DecodeServerHello verifies PSK HMAC for legacy 66B, v2..v4, and PHANTOM v5 ServerHello.
func DecodeServerHello(data []byte, sessionID [16]byte, psk []byte) (ServerHello, error) {
	if len(data) < ServerHelloSize {
		return ServerHello{}, ErrHandshakeFail
	}
	hasPQ := (data[1] & ServerFlagPQHybrid) != 0
	var pqCT []byte
	if hasPQ {
		if len(data) <= ServerHelloSize {
			return ServerHello{}, ErrHandshakeFail
		}
		padLen := int(data[ServerHelloSize])
		rem := len(data) - (ServerHelloSize + 1 + padLen)
		if rem != acrypto.MLKEM768CiphertextSize && rem != acrypto.MLKEM1024CiphertextSize {
			return ServerHello{}, ErrHandshakeFail
		}
		pqCT = append([]byte(nil), data[ServerHelloSize+1+padLen:]...)
		expected := acrypto.ComputeAuthTag(psk, []byte("aether-sh-v1"), sessionID[:], data[:34], pqCT)
		if !acrypto.VerifyAuthTag(expected[:], data[34:66]) {
			return ServerHello{}, acrypto.ErrAuthFailed
		}
	} else {
		if len(data) != ServerHelloSize {
			if len(data) <= ServerHelloSize || len(data) != ServerHelloSize+1+int(data[ServerHelloSize]) {
				return ServerHello{}, ErrHandshakeFail
			}
		}
		expected := acrypto.ComputeAuthTag(psk, []byte("aether-sh-v1"), sessionID[:], data[:34])
		if !acrypto.VerifyAuthTag(expected[:], data[34:66]) {
			return ServerHello{}, acrypto.ErrAuthFailed
		}
	}
	if data[0] != proto.Version && data[0] != proto.VersionV5 {
		return ServerHello{}, fmt.Errorf("%w: unsupported server version %d", ErrHandshakeFail, data[0])
	}
	var h ServerHello
	h.Version = data[0]
	h.Status = data[1] & 0x1F
	h.EarlyAccepted = (data[1] & ServerFlagEarlyAccept) != 0
	h.TranscriptV4 = (data[1] & ServerFlagTranscriptV4) != 0
	copy(h.PubKey[:], data[2:34])
	h.PQCiphertext = pqCT
	return h, nil
}

type queuedPacket struct {
	data      []byte
	enqMonoNs int64
	enqGen    uint64
	qt        *QueueTelemetry
}

// Carrier wraps a WebSocket connection with an async priority writer queue (zero bufferbloat)
// and a 5-second Pong timeout for fast wake-from-sleep recovery.
type Carrier struct {
	ID             uint64
	Endpoint       Endpoint
	conn           *websocket.Conn
	sendMask       *acrypto.WireMask
	recvMask       *acrypto.WireMask
	highCh         chan queuedPacket
	bulkCh         chan queuedPacket
	pongCh         chan struct{}
	onWritten      atomic.Value // func(int)
	queueTelemetry atomic.Pointer[QueueTelemetry]
	gotFirst       atomic.Bool
	degraded       atomic.Bool
	closed         atomic.Bool
	admitMu        sync.RWMutex
	inFlightWrites sync.WaitGroup
	writerDone     chan struct{}
	closeOne       sync.Once
	closeCh        chan struct{}
	closeErr       error
	lastReadDeadNs atomic.Int64
}

// SetQueueTelemetry attaches an optional passive QueueTelemetry observer (zero behavior change).
func (c *Carrier) SetQueueTelemetry(qt *QueueTelemetry) {
	if qt != nil {
		qt.MarkStageAvailable(StageEnqueueToWriterHigh | StageEnqueueToWriterBulk)
	}
	c.queueTelemetry.Store(qt)
}

var nextCarrierID atomic.Uint64

func (c *Carrier) CarrierID() uint64     { return c.ID }
func (c *Carrier) GetEndpoint() Endpoint { return c.Endpoint }
func (c *Carrier) Degraded() bool        { return c.degraded.Load() }
func (c *Carrier) QueueLen() int         { return len(c.bulkCh) }

func (c *Carrier) SetOnWritten(fn func(int)) {
	if fn != nil {
		c.onWritten.Store(fn)
	}
}

// WrapConn creates a Carrier with high-throughput async priority write lanes.
func WrapConn(conn *websocket.Conn, ep Endpoint) *Carrier {
	return WrapConnWithWireMask(conn, ep, nil, "", false)
}

// WrapConnWithWireMask creates a WebSocket Carrier with optional directional PSK ChaCha20 outer frame masking.
func WrapConnWithWireMask(conn *websocket.Conn, ep Endpoint, psk []byte, maskID string, isClient bool) *Carrier {
	conn.SetReadLimit(256 * 1024)
	if tc, ok := conn.UnderlyingConn().(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	var sendMask, recvMask *acrypto.WireMask
	if len(psk) > 0 && len(maskID) >= 12 {
		c2s, err1 := acrypto.NewWireMask(psk, maskID, "ws-c2s")
		s2c, err2 := acrypto.NewWireMask(psk, maskID, "ws-s2c")
		if err1 == nil && err2 == nil {
			if isClient {
				sendMask, recvMask = c2s, s2c
			} else {
				sendMask, recvMask = s2c, c2s
			}
		}
	}
	c := &Carrier{
		ID:         nextCarrierID.Add(1),
		Endpoint:   ep,
		conn:       conn,
		sendMask:   sendMask,
		recvMask:   recvMask,
		highCh:     make(chan queuedPacket, 256),
		bulkCh:     make(chan queuedPacket, 8),
		pongCh:     make(chan struct{}, 1),
		closeCh:    make(chan struct{}),
		writerDone: make(chan struct{}),
	}
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		c.degraded.Store(false)
		select {
		case c.pongCh <- struct{}{}:
		default:
		}
		return nil
	})

	go c.writerLoop()
	return c
}

func (c *Carrier) writerLoop() {
	if c.writerDone != nil {
		defer close(c.writerDone)
	}
	var lastDeadline time.Time
	writeBin := func(item queuedPacket, high bool) bool {
		data := item.data
		n := len(data)
		if item.qt != nil {
			if item.enqMonoNs > 0 {
				age := time.Duration(MonotonicNowNs() - item.enqMonoNs)
				if age < 0 {
					age = 0
				}
				item.qt.RecordEnqueueToWriter(item.enqGen, high, age)
			}
			item.qt.AddOutstandingBytes(-int64(n))
		}
		t0 := time.Now()
		if t0.Sub(lastDeadline) > time.Second {
			_ = c.conn.SetWriteDeadline(t0.Add(30 * time.Second))
			lastDeadline = t0
		}
		out := data
		var pooled []byte
		if c.sendMask != nil {
			pooled = AcquireFrameBuf(len(data))[:len(data)]
			c.sendMask.XORKeyStream(pooled, data)
			out = pooled
		}
		writeStartNs := MonotonicNowNs()
		err := c.conn.WriteMessage(websocket.BinaryMessage, out)
		if item.qt != nil {
			wd := time.Duration(MonotonicNowNs() - writeStartNs)
			if wd < 0 {
				wd = 0
			}
			item.qt.RecordSocketWrite(item.enqGen, high, wd)
		}
		if pooled != nil {
			ReleaseFrameBuf(pooled)
		}
		ReleaseFrameBuf(data)
		if err != nil {
			c.closeNoWait()
			return false
		}
		if fn, ok := c.onWritten.Load().(func(int)); ok && fn != nil {
			fn(n)
		}
		c.degraded.Store(time.Since(t0) > 220*time.Millisecond)
		return true
	}

	for {
		// Strict priority: always drain high-priority lane (DNS/QUIC/Ping/WindowUpdate/Rst) first!
		select {
		case <-c.closeCh:
			return
		case item := <-c.highCh:
			if !writeBin(item, true) {
				return
			}
			continue
		default:
		}

		select {
		case <-c.closeCh:
			return
		case item := <-c.highCh:
			if !writeBin(item, true) {
				return
			}
		case item := <-c.bulkCh:
			if !writeBin(item, false) {
				return
			}
		}
	}
}

// Partitioned uTLS session ticket caches (h2 vs h1) prevent cross-ALPN TLS 1.3 resumption mismatches
// on carrier rotations & roaming (e.g. an H2 ticket never poisons an HTTP/1.1 WebSocket upgrade).
var (
	utlsSessionCacheH2 = utls.NewLRUClientSessionCache(128)
	utlsSessionCacheH1 = utls.NewLRUClientSessionCache(128)
)

// dialUTLS performs a TLS handshake impersonating the selected browser fingerprint (chrome/firefox/safari/ios/randomized)
// with optional SNI-targeted TLS record splitting and TCP fragmentation to defeat DPI on port 443.
func dialUTLSEndpoint(ctx context.Context, rawConn net.Conn, serverName string, ep Endpoint, defaultALPN []string) (net.Conn, error) {
	return dialUTLSWithOptions(ctx, rawConn, serverName, ep.Fingerprint, ep.FragmentMode, ep.FragDelayMs, ep.RecordSplit, effectiveALPN(ep, defaultALPN))
}

func dialUTLS(ctx context.Context, rawConn net.Conn, serverName, fingerprint, fragmentMode string, alpn []string) (net.Conn, error) {
	return dialUTLSWithOptions(ctx, rawConn, serverName, fingerprint, fragmentMode, 0, false, alpn)
}

func dialUTLSWithDelay(ctx context.Context, rawConn net.Conn, serverName, fingerprint, fragmentMode string, fragDelayMs int, alpn []string) (net.Conn, error) {
	return dialUTLSWithOptions(ctx, rawConn, serverName, fingerprint, fragmentMode, fragDelayMs, false, alpn)
}

func dialUTLSWithOptions(ctx context.Context, rawConn net.Conn, serverName, fingerprint, fragmentMode string, fragDelayMs int, recordSplit bool, alpn []string) (net.Conn, error) {
	connForTLS := wrapTLSFragmentWithOptions(rawConn, fragmentMode, fragDelayMs, recordSplit)
	var helloID utls.ClientHelloID
	switch strings.ToLower(strings.TrimSpace(fingerprint)) {
	case "firefox":
		helloID = utls.HelloFirefox_Auto
	case "safari":
		helloID = utls.HelloSafari_Auto
	case "ios":
		helloID = utls.HelloIOS_Auto
	case "randomized", "random":
		// Randomly rotate among 100%-valid real browser specs on every connection!
		// Avoids utls.HelloRandomizedALPN's occasional invalid CurvePreferences handshake errors.
		pool := []utls.ClientHelloID{
			utls.HelloChrome_Auto,
			utls.HelloFirefox_Auto,
			utls.HelloSafari_Auto,
			utls.HelloIOS_Auto,
		}
		helloID = pool[mathrand.IntN(len(pool))]
	default:
		helloID = utls.HelloChrome_Auto
	}

	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	hasH2 := false
	if len(alpn) > 0 {
		for _, p := range alpn {
			if p == "h2" {
				hasH2 = true
				break
			}
		}
	} else {
		hasH2 = true
	}

	filtered := spec.Extensions[:0]
	hasPSK := false
	for _, ext := range spec.Extensions {
		if len(alpn) > 0 {
			if a, ok := ext.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = alpn
			}
		}
		// Never advertise HTTP/2 ALPS extension on HTTP/1.1-only handshakes (eliminates http/1.1 + ALPS=h2 DPI leak!).
		if !hasH2 {
			switch ext.(type) {
			case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
				continue
			}
		}
		switch ext.(type) {
		case *utls.UtlsPreSharedKeyExtension, *utls.FakePreSharedKeyExtension:
			hasPSK = true
		}
		filtered = append(filtered, ext)
	}
	// Enable real TLS 1.3 session ticket resumption when the preset omitted an empty PSK placeholder.
	if !hasPSK {
		filtered = append(filtered, &utls.UtlsPreSharedKeyExtension{OmitEmptyPsk: true})
	}
	spec.Extensions = filtered

	sessCache := utlsSessionCacheH1
	if hasH2 {
		sessCache = utlsSessionCacheH2
	}
	uConn := utls.UClient(connForTLS, &utls.Config{
		ServerName:                         serverName,
		RootCAs:                            extraTestRootCAs.Load(),
		ClientSessionCache:                 sessCache,
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

var wsWritePool = &sync.Pool{}

// Dial connects a carrier using Endpoint.Transport ("auto", "prism", "helix", "ws", "h3", "xhttp", "grpc", "h2", "rpc", "wsh2", "asset", "range", "pulse", "doh").
func Dial(ctx context.Context, ep Endpoint, timeout time.Duration) (Conn, error) {
	wrap := func(c Conn, err error) (Conn, error) {
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	trMode := strings.ToLower(strings.TrimSpace(ep.Transport))
	alpnMode := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
	switch trMode {
	case "helix":
		return wrap(DialHelix(ctx, ep, timeout))
	case "vortex", "xhttp", "h2":
		return DialVortex(ctx, ep, timeout)
	case "grpc":
		return wrap(DialGRPC(ctx, ep, timeout))
	case "h3":
		return DialH3(ctx, ep, timeout)
	case "quic", "quic_multi":
		return DialQUICMulti(ctx, ep, timeout)
	case "range", "sse": // Legacy "sse" transparently upgraded to Aether-Range (206 Partial Content)
		return wrap(DialRange(ctx, ep, timeout))
	case "rpc":
		return wrap(DialRPC(ctx, ep, timeout))
	case "wsh2", "ws_h2":
		return wrap(DialWSH2(ctx, ep, timeout))
	case "doh":
		return wrap(DialDoH(ctx, ep, timeout))
	case "asset":
		return wrap(DialAsset(ctx, ep, timeout))
	case "pulse":
		return wrap(DialPulse(ctx, ep, timeout))
	case "strata", "prism", "multi_alpn", "multialpn", "media", "video", "stream":
		// Single-carrier direct dial for Strata defaults to Vortex (full Multi-ALPN Strata pool runs in session/pool.go!)
		return DialVortex(ctx, ep, timeout)
	case "ws":
		return wrap(DialWS(ctx, ep, timeout))
	default: // "auto": Happy-Eyeballs staggered parallel racer (wins in <300ms even if primary transport is blocked!)
		perTry := timeout
		if perTry <= 0 || perTry > 4*time.Second {
			perTry = 4 * time.Second
		}
		raceWave := func(names []string, stagger time.Duration) (Conn, error) {
			wctx, wcancel := context.WithTimeout(ctx, perTry+time.Duration(len(names))*stagger)
			defer wcancel()
			type res struct {
				conn Conn
				err  error
			}
			ch := make(chan res, len(names))
			for idx, trName := range names {
				go func(i int, tr string) {
					if i > 0 && stagger > 0 {
						t := time.NewTimer(time.Duration(i) * stagger)
						select {
						case <-t.C:
						case <-wctx.Done():
							t.Stop()
							ch <- res{nil, wctx.Err()}
							return
						}
					}
					epCopy := ep
					epCopy.Transport = tr
					// When Auto falls back past QUIC/H3-capable transports, allow TCP transports to dial normally instead of re-forcing H3.
					if tr != "quic" && tr != "h3" && tr != "vortex" && (alpnMode == "h3" || alpnMode == "http/3" || alpnMode == "http3" || alpnMode == "quic") {
						epCopy.ALPNMode = "auto"
					}
					c, err := Dial(wctx, epCopy, perTry)
					if err == nil && wctx.Err() != nil {
						_ = c.Close()
						ch <- res{nil, wctx.Err()}
						return
					}
					ch <- res{c, err}
				}(idx, trName)
			}
			var lastErr error
			var winner Conn
			for i := 0; i < len(names); i++ {
				r := <-ch
				if r.err == nil && r.conn != nil {
					if winner == nil {
						winner = r.conn
						wcancel()
						// Drain late losers asynchronously so no socket ever leaks
						rem := len(names) - i - 1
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
						return winner, nil
					}
					_ = r.conn.Close()
				} else if r.err != nil {
					lastErr = r.err
				}
			}
			return nil, lastErr
		}

		// Wave 1: Elite non-PHANTOM transports (Helix -> Vortex -> WS -> H3, staggered 180ms).
		// When ALPN explicitly requests h3/h2, prioritize H3/Vortex first!
		wave1 := []string{"helix", "vortex", "ws", "h3"}
		if alpnMode == "h3" || alpnMode == "http/3" || alpnMode == "http3" || alpnMode == "quic" {
			wave1 = []string{"h3", "vortex", "helix", "ws"}
		} else if alpnMode == "h2" {
			wave1 = []string{"vortex", "helix", "ws"}
		}
		c, err := raceWave(wave1, 180*time.Millisecond)
		if err == nil {
			return c, nil
		}
		return nil, fmt.Errorf("all transports failed: %w", err)
	}
}

// DialWS connects a WebSocket carrier using uTLS ClientHello fingerprint + optional TLS fragmentation + TCP_NODELAY.
func DialWS(ctx context.Context, ep Endpoint, timeout time.Duration) (*Carrier, error) {
	ep = ResolveEndpointPersona(ep)
	ep.Transport = "ws"
	dialURL := resolveEndpointURL(ep.URL, ep.CustomPath)
	u, err := url.Parse(dialURL)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	var wsMaskID string
	if ep.WireMask && strings.TrimSpace(ep.PSK) != "" {
		var rid [12]byte
		_, _ = rand.Read(rid[:])
		wsMaskID = hex.EncodeToString(rid[:])
		q := u.Query()
		q.Set("xm", wsMaskID)
		u.RawQuery = q.Encode()
	}
	dialURL = u.String()
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "wss" || u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	netDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 25 * time.Second,
	}
	setDialerInterface(netDialer, ep.BindInterface)

	dialer := &websocket.Dialer{
		HandshakeTimeout:  timeout,
		ReadBufferSize:    256 * 1024,
		WriteBufferSize:   256 * 1024,
		WriteBufferPool:   wsWritePool,
		EnableCompression: false,
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			target := addr
			if resolved := ResolveEndpointDialAddr(dctx, ep, host, port); resolved != "" {
				target = resolved
			}
			conn, err := netDialer.DialContext(dctx, network, target)
			if err != nil {
				ReportCleanIPFailure(target)
			} else {
				ReportCleanIPSuccess(target)
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			return conn, err
		},
		NetDialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			target := addr
			if resolved := ResolveEndpointDialAddr(dctx, ep, host, port); resolved != "" {
				target = resolved
			}
			// WebSocket RFC 6455 requires HTTP/1.1 Upgrade; never negotiate ALPN h2 on WS sockets.
			epWS := ep
			epWS.ALPNMode = "http/1.1"
			conn, err := dialTCPWithTLS(dctx, netDialer, network, target, effectiveSNI(ep, host), epWS, []string{"http/1.1"})
			if err != nil {
				ReportCleanIPFailure(target)
			} else {
				ReportCleanIPSuccess(target)
			}
			return conn, err
		},
	}

	headers := http.Header{}
	applyStealthHeaders(headers, ep)
	if hh := strings.TrimSpace(ep.HostHeader); hh != "" {
		headers.Set("Host", hh)
	}

	conn, resp, err := dialer.DialContext(ctx, dialURL, headers)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("ws dial %s failed (HTTP %d): %w", ep.URL, resp.StatusCode, err)
		}
		return nil, fmt.Errorf("ws dial %s failed: %w", ep.URL, err)
	}
	if wsMaskID != "" && resp != nil && resp.Header.Get("X-Wire-Mask") == "1" {
		return WrapConnWithWireMask(conn, ep, []byte(ep.PSK), wsMaskID, true), nil
	}
	return WrapConn(conn, ep), nil
}

// WritePacket enqueues a packet on the high-priority lane (used during handshake).
func (c *Carrier) WritePacket(data []byte) error {
	return c.WritePacketPriority(data, true)
}

// WritePacketPriority enqueues a binary packet onto the high-priority or bulk async writer lane.
// OutstandingBytes accounting policy: bytes are reserved before publishing to the lane channel
// (so blocked producers waiting on queue capacity count as in-flight backpressure) and unwound
// immediately if closeCh cancels admission; dequeue or shutdown reconciliation subtracts each
// admitted packet's bytes from the exact QueueTelemetry owner stamped at admission.
func (c *Carrier) WritePacketPriority(data []byte, high bool) error {
	c.admitMu.RLock()
	if c.closed.Load() {
		c.admitMu.RUnlock()
		return net.ErrClosed
	}
	c.inFlightWrites.Add(1)
	c.admitMu.RUnlock()
	defer c.inFlightWrites.Done()

	qt := c.queueTelemetry.Load()
	n := int64(len(data))
	var enqNs int64
	var enqGen uint64
	if qt != nil {
		enqNs = MonotonicNowNs()
		enqGen = qt.Generation()
		qt.AddOutstandingBytes(n)
	}
	item := queuedPacket{
		data:      data,
		enqMonoNs: enqNs,
		enqGen:    enqGen,
		qt:        qt,
	}
	if high {
		select {
		case c.highCh <- item:
			return nil
		case <-c.closeCh:
			if qt != nil {
				qt.AddOutstandingBytes(-n)
			}
			return net.ErrClosed
		}
	}
	select {
	case c.bulkCh <- item:
		return nil
	case <-c.closeCh:
		if qt != nil {
			qt.AddOutstandingBytes(-n)
		}
		return net.ErrClosed
	}
}

// ReadPacket reads the next binary WebSocket message.
func (c *Carrier) ReadPacket() ([]byte, error) {
	now := time.Now()
	if !c.gotFirst.Load() {
		_ = c.conn.SetReadDeadline(now.Add(12 * time.Second))
		c.lastReadDeadNs.Store(0)
	} else {
		nowNs := now.UnixNano()
		if nowNs-c.lastReadDeadNs.Load() >= int64(time.Second) {
			_ = c.conn.SetReadDeadline(now.Add(90 * time.Second))
			c.lastReadDeadNs.Store(nowNs)
		}
	}
	for {
		mt, data, err := c.conn.ReadMessage()
		if err != nil {
			return nil, err
		}
		if mt == websocket.BinaryMessage {
			if !c.gotFirst.Swap(true) {
				t := time.Now()
				_ = c.conn.SetReadDeadline(t.Add(90 * time.Second))
				c.lastReadDeadNs.Store(t.UnixNano())
			}
			if c.recvMask != nil && len(data) > 0 {
				c.recvMask.XORKeyStream(data, data)
			}
			return data, nil
		}
	}
}

func (c *Carrier) reconcileAbandoned() {
	drain := func(ch chan queuedPacket) {
		if ch == nil {
			return
		}
		for {
			select {
			case item := <-ch:
				if item.qt != nil {
					item.qt.AddOutstandingBytes(-int64(len(item.data)))
				}
			default:
				return
			}
		}
	}
	drain(c.highCh)
	drain(c.bulkCh)
}

func (c *Carrier) closeNoWait() {
	c.closeOne.Do(func() {
		c.admitMu.Lock()
		c.closed.Store(true)
		if c.closeCh != nil {
			close(c.closeCh)
		}
		c.admitMu.Unlock()
		if c.conn != nil {
			c.closeErr = c.conn.Close()
		}
		c.inFlightWrites.Wait()
		c.reconcileAbandoned()
	})
}

// Close closes the underlying WebSocket connection, stops admission, waits for in-flight
// producers and the writer goroutine, and reconciles any abandoned queued bytes exactly once.
func (c *Carrier) Close() error {
	c.closeNoWait()
	if c.writerDone != nil {
		<-c.writerDone
	}
	c.reconcileAbandoned()
	return c.closeErr
}

// IsClosed returns true if the carrier has been closed.
func (c *Carrier) IsClosed() bool {
	return c.closed.Load()
}
