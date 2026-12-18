package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/aether-vpn/aether/core/adblock"
	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	adns "github.com/aether-vpn/aether/core/dns"
	"github.com/aether-vpn/aether/core/netguard"
	"github.com/aether-vpn/aether/core/phantom"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/quanta"
	"github.com/aether-vpn/aether/core/session"
	"github.com/aether-vpn/aether/core/spectra"
)

const (
	decoyHTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Edge Sync Service</title>
<style>body{font-family:system-ui,sans-serif;max-width:600px;margin:80px auto;color:#222;line-height:1.6}code{background:#f3f4f6;padding:2px 6px;border-radius:4px}</style>
</head>
<body><h1>Edge Sync API</h1><p>Status: <code>operational</code></p><p>Realtime telemetry ingestion node.</p></body>
</html>`

	serverUDPIdleTTL  = 65 * time.Second
	maxServerUDP      = 256
	maxActiveCarriers = 512
	maxConcurrentDNS  = 128
)

type serverSession struct {
	sess       *session.Session
	createdAt  time.Time
	lastActive time.Time
	udpMu      sync.Mutex
	closed     bool
	udpFlows   map[uint32]*udpRelay
}

type dnsInflight struct {
	done chan struct{}
	resp []byte
}

type udpRelay struct {
	conn       *net.UDPConn
	lastActive time.Time
	cancel     context.CancelFunc
	dstHost    string
	dstPort    uint16
	dstAddr    *net.UDPAddr
}

type SyncConfig struct {
	UpdatedAt         int64    `json:"updated_at"`
	SyncAckSeq        int64    `json:"sync_ack_seq,omitempty"`
	ProtocolProfile   string   `json:"protocol_profile"` // spectra | quanta | strata | phantom | mux | fast | ghost | custom
	DNSPreset         string   `json:"dns_preset"`
	UpstreamDNS       []string `json:"upstream_dns"`
	CustomDNS         string   `json:"custom_dns,omitempty"`
	BlockDoT          bool     `json:"block_dot"`
	AdblockSNI        bool     `json:"adblock_sni"`
	AdblockPreset     string   `json:"adblock_preset"` // off | hagezi_light | hagezi_pro | oisd_small | oisd_big
	AdblockCustomURLs []string `json:"adblock_custom_urls"`
	AdblockDomains    int      `json:"adblock_domains,omitempty"`
	AdblockBlocked    uint64   `json:"adblock_blocked,omitempty"`
	AdblockBlock      []string `json:"adblock_block"`
	AdblockAllow      []string `json:"adblock_allow"`
	GamingMode        bool     `json:"gaming_mode"`
	FilterAAAA        bool     `json:"filter_aaaa"`
	Cipher            string   `json:"cipher"`
	Transport         string   `json:"transport"`
	ECHEnabled        bool     `json:"ech_enabled"` // Genuine TLS 1.3 ECH
	ECHDomain         string   `json:"ech_domain"`  // auto | cloudflare-ech.com | steamdb.info | ...
	PQEnabled         bool     `json:"pq_enabled"`  // Post-Quantum Hybrid X25519 + ML-KEM-768/1024
	PQLevel           string   `json:"pq_level"`    // 768 | 1024 | off
	FakeIP            bool     `json:"fake_ip"`     // FakeIP zero-latency local DNS (<0.5ms)
	Fingerprint       string   `json:"fingerprint"`
	PaddingMode       string   `json:"padding_mode"`
	FragmentMode      string   `json:"fragment_mode"`    // off | balanced | strict | record
	FragDelayMs       int      `json:"frag_delay_ms"`    // 0 | 5 | 20
	RecordSplit       bool     `json:"record_split"`     // SNI-targeted TLS ClientHello record splitting
	WireMask          bool     `json:"wire_mask"`        // PSK-derived ChaCha20 outer frame masking
	MorphMode         string   `json:"morph_mode"`       // off | https | video | phantom
	RedundantCtrl     bool     `json:"redundant_ctrl"`   // Mirror tiny control/DNS frames across 2 fast carriers
	FECMode           string   `json:"fec_mode"`         // auto | off | always
	TOTPPaths         bool     `json:"totp_paths"`       // HMAC-TOTP 5-min rotating camouflage paths
	ZeroRTT           bool     `json:"zero_rtt"`         // PHANTOM v5 0-RTT encrypted resumption tickets
	AsymmetricSwarm   bool     `json:"asymmetric_swarm"` // Split UL/DL across separate swarm carriers
	DirectZeroCopy    bool     `json:"direct_zero_copy"` // Opt-in Spectra Direct VPS Vision zero-copy
	UAProfile         string   `json:"ua_profile"`       // auto | chrome | firefox | safari | ios | api_sdk | random
	CustomReferer     string   `json:"custom_referer"`   // optional custom Referer / Origin
	ALPNMode          string   `json:"alpn_mode"`                  // auto | h2 | http/1.1 | h3
	OuterPolicy       string   `json:"outer_policy,omitempty"`     // "" | adaptive | prefer_h3 | require_h3 | require_h2
	QUICMode          string   `json:"quic_mode"`        // full | force_tcp | dns_only
	WindowProfile     string   `json:"window_profile"`   // max | balanced | gaming | auto
	StripedMode       string   `json:"striped_mode"`     // pinned | smart | striped
	CustomPath        string   `json:"custom_path"`      // e.g. /ws/sync, /api/v2/events, /cdn/assets/sync
	SNIHost           string   `json:"sni_host"`         // optional custom TLS SNI hostname
	HostHeader        string   `json:"host_header"`      // optional custom HTTP Host header
	RotatePaths       bool     `json:"rotate_paths"`     // rotate camouflage endpoint path per carrier
	ChaffMode         string   `json:"chaff_mode"`       // off | light | heavy
	ConnRotateSec     int      `json:"conn_rotate_sec"`  // 0=auto(SSE 75s), -1=off, 75|180|300
	PingIntervalSec   int      `json:"ping_interval_sec"`
	RekeyIntervalMin  int      `json:"rekey_interval_min"` // -1=off, 2|5|10|30
	DialTimeoutSec    int      `json:"dial_timeout_sec"`   // 5|8|15
	AutoReturnPrimary bool     `json:"auto_return_primary"`
	AutoHealIP        bool     `json:"auto_heal_ip"`
	ShadowProbe       bool     `json:"shadow_probe"`
	H2CWNDReuse       bool     `json:"h2_cwnd_reuse"`
	DomainMode        string   `json:"domain_mode"` // "main" | "split"
	MainDomain        string   `json:"main_domain,omitempty"`
	UploadDomain      string   `json:"upload_domain"`
	DownloadDomain    string   `json:"download_domain"`
	DomainPool        []string `json:"domain_pool"`
	SessionTTLSec     int      `json:"session_ttl_sec"` // 60|90|180
	DecoyURL          string   `json:"decoy_url"`       // live reverse-proxy decoy website URL
	IdlePower         bool     `json:"idle_power"`
	Carriers          int      `json:"carriers"` // 1..8
	FallbackURL       string   `json:"fallback_url"`
}

// FlexibleStringList accepts either a JSON array (["a.com","b.com"]) or a comma/newline string ("a.com, b.com").
type FlexibleStringList []string

func (f *FlexibleStringList) UnmarshalJSON(data []byte) error {
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		*f = arr
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		if strings.TrimSpace(s) == "" {
			*f = nil
		} else {
			*f = []string{s}
		}
		return nil
	}
	return errors.New("expected string or []string")
}

type SyncPatch struct {
	ProtocolProfile   string              `json:"protocol_profile"`
	DNSPreset         string              `json:"dns_preset"`
	CustomDNS         string              `json:"custom_dns"`
	BlockDoT          *bool               `json:"block_dot"`
	AdblockSNI        *bool               `json:"adblock_sni"`
	AdblockPreset     string              `json:"adblock_preset"`
	AdblockCustomURLs *FlexibleStringList `json:"adblock_custom_urls"`
	AdblockBlock      *FlexibleStringList `json:"adblock_block"`
	AdblockAllow      *FlexibleStringList `json:"adblock_allow"`
	GamingMode        *bool               `json:"gaming_mode"`
	FilterAAAA        *bool               `json:"filter_aaaa"`
	Cipher            string              `json:"cipher"`
	Transport         string              `json:"transport"`
	ECHEnabled        *bool               `json:"ech_enabled"`
	ECHDomain         *string             `json:"ech_domain"`
	PQEnabled         *bool               `json:"pq_enabled"`
	PQLevel           string              `json:"pq_level"`
	FakeIP            *bool               `json:"fake_ip"`
	Fingerprint       string              `json:"fingerprint"`
	PaddingMode       string              `json:"padding_mode"`
	FragmentMode      string              `json:"fragment_mode"`
	FragDelayMs       *int                `json:"frag_delay_ms"`
	RecordSplit       *bool               `json:"record_split"`
	WireMask          *bool               `json:"wire_mask"`
	MorphMode         string              `json:"morph_mode"`
	RedundantCtrl     *bool               `json:"redundant_ctrl"`
	FECMode           string              `json:"fec_mode"`
	TOTPPaths         *bool               `json:"totp_paths"`
	ZeroRTT           *bool               `json:"zero_rtt"`
	AsymmetricSwarm   *bool               `json:"asymmetric_swarm"`
	DirectZeroCopy    *bool               `json:"direct_zero_copy"`
	UAProfile         string              `json:"ua_profile"`
	CustomReferer     *string             `json:"custom_referer"`
	ALPNMode          string              `json:"alpn_mode"`
	OuterPolicy       *string             `json:"outer_policy,omitempty"`
	QUICMode          string              `json:"quic_mode"`
	WindowProfile     string              `json:"window_profile"`
	StripedMode       string              `json:"striped_mode"`
	CustomPath        *string             `json:"custom_path"`
	SNIHost           *string             `json:"sni_host"`
	HostHeader        *string             `json:"host_header"`
	RotatePaths       *bool               `json:"rotate_paths"`
	ChaffMode         string              `json:"chaff_mode"`
	ConnRotateSec     *int                `json:"conn_rotate_sec"`
	PingIntervalSec   *int                `json:"ping_interval_sec"`
	RekeyIntervalMin  *int                `json:"rekey_interval_min"`
	DialTimeoutSec    *int                `json:"dial_timeout_sec"`
	AutoReturnPrimary *bool               `json:"auto_return_primary"`
	AutoHealIP        *bool               `json:"auto_heal_ip"`
	ShadowProbe       *bool               `json:"shadow_probe"`
	H2CWNDReuse       *bool               `json:"h2_cwnd_reuse"`
	DomainMode        string              `json:"domain_mode"`
	MainDomain        *string             `json:"main_domain"`
	UploadDomain      *string             `json:"upload_domain"`
	DownloadDomain    *string             `json:"download_domain"`
	DomainPool        *FlexibleStringList `json:"domain_pool"`
	SessionTTLSec     *int                `json:"session_ttl_sec"`
	DecoyURL          *string             `json:"decoy_url"`
	IdlePower         *bool               `json:"idle_power"`
	Carriers          *int                `json:"carriers"`
	FallbackURL       *string             `json:"fallback_url"`
	Pull              bool                `json:"pull,omitempty"`
	SyncSeq           int64               `json:"sync_seq,omitempty"`
}

type rateSample struct {
	at time.Time
	tx uint64
	rx uint64
}

type Server struct {
	psk         []byte
	adminKey    []byte
	path        string
	startedAt   time.Time
	guard       *netguard.Guard
	dnsCache    *adns.Cache
	udpDNSCache *adns.UDPCache
	decoyProxy  *httputil.ReverseProxy
	upgrader    websocket.Upgrader

	// Runtime-configurable settings protected by cfgMu (synced bidirectionally with clients!)
	cfgMu             sync.RWMutex
	upstreamDNS       []string
	dnsPreset         string
	customDNS         string
	blockDoT          bool
	adblockSNI        bool
	adblockPreset     string
	adblockCustomURLs []string
	adblockBlock      []string
	adblockAllow      []string
	gamingMode        bool
	filterAAAA        bool
	adblockMgr        *adblock.ListManager
	blocker           *adblock.Blocker
	protocolProfile   string
	cipherName        string
	transport         string
	echEnabled        bool
	echDomain         string
	pqEnabled         bool
	pqLevel           string
	fakeIP            bool
	fingerprint       string
	paddingMode       string
	fragmentMode      string
	fragDelayMs       int
	recordSplit       bool
	wireMask          bool
	morphMode         string
	redundantCtrl     bool
	fecMode           string
	totpPaths         bool
	zeroRTT           bool
	asymmetricSwarm   bool
	directZeroCopy    bool
	uaProfile         string
	customReferer     string
	alpnMode          string
	outerPolicy       string
	quicMode          string
	windowProfile     string
	stripedMode       string
	customPath        string
	sniHost           string
	hostHeader        string
	rotatePaths       bool
	chaffMode         string
	connRotateSec     int
	pingIntervalSec   int
	rekeyIntervalMin  int
	dialTimeoutSec    int
	autoReturnPrimary bool
	autoHealIP        bool
	shadowProbe       bool
	h2CWNDReuse       bool
	domainMode        string
	mainDomain        string
	uploadDomain      string
	downloadDomain    string
	domainPool        []string
	sessionTTLSec     int
	decoyURL          string
	idlePower         bool
	carriers          int
	fallbackURL       string
	cfgUpdated        int64
	cfgModified       bool
	statePath           string
	stateMu             sync.Mutex
	persistStatusMu     sync.Mutex
	loadingState        atomic.Bool
	store               *StateStore
	cfMgr               *CloudflaredManager
	lastSavedUpdatedAt  int64
	lastFailedUpdatedAt int64
	lastPersistErr      string

	// Smooth 3-second rolling throughput meter (eliminates Envoy burst & browser poll jitter!)
	rateMu      sync.RWMutex
	rateHistory []rateSample
	liveDownBps float64
	liveUpBps   float64

	// Active Turbo-Duplex (H2/H3/QUIC/XHTTP/gRPC/RPC/WS-H2/Asset), Burst, Aether-Helix v2.1, and Aether-Vortex carriers
	xhttpMu      sync.Mutex
	turboMap     map[string]*carrier.TurboServerCarrier
	burstMap     map[string]*carrier.BurstServerCarrier
	helixMap     map[string]*carrier.HelixCarrier
	vortexMap    map[string]*carrier.VortexServerCarrier
	replayGuard  *carrier.ReplayGuard
	ticketReplay *acrypto.TicketReplayGuard

	// Bounded DNS forwarder concurrency + singleflight deduplication
	dnsSem        chan struct{}
	dnsInflightMu sync.Mutex
	dnsInflight   map[string]*dnsInflight

	// Telemetry counters
	archivedTx      atomic.Uint64
	archivedRx      atomic.Uint64
	dnsQueries      atomic.Uint64
	dnsCacheHits    atomic.Uint64
	dnsAAAAFiltered atomic.Uint64

	stopCh   chan struct{}
	stopOnce sync.Once

	mu           sync.Mutex
	sessions     map[[16]byte]*serverSession
	phantomSrv        *phantom.Server
	phantomUDPMu      sync.Mutex
	phantomUDP        map[[16]byte]map[uint32]*udpRelay
	phantomUDPWatched map[[16]byte]struct{}
	quantaSrv         *quanta.Server
	quantaUDPMu       sync.Mutex
	quantaUDP         map[[16]byte]map[uint32]*udpRelay
	quantaUDPWatched  map[[16]byte]struct{}
	spectraSrv        *spectra.Server
	spectraUDPMu      sync.Mutex
	spectraUDP        map[[16]byte]map[uint32]*udpRelay
	spectraUDPWatched map[[16]byte]struct{}
}

func buildDecoyProxy(decoyURL string, guard *netguard.Guard) (*httputil.ReverseProxy, error) {
	raw := strings.TrimSpace(decoyURL)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("decoy_url must be a valid http(s) URL")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("decoy_url missing host")
	}
	if ip := net.ParseIP(host); ip != nil && guard != nil && !guard.AllowPrivate && netguard.IsBlockedIP(ip) {
		return nil, errors.New("decoy_url points to a blocked/private address")
	}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, pStr, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			pNum, convErr := strconv.Atoi(pStr)
			if convErr != nil || pNum <= 0 || pNum > 65535 {
				return nil, errors.New("invalid decoy port")
			}
			if guard != nil {
				return guard.DialTCP(ctx, h, uint16(pNum), 8*time.Second)
			}
			d := &net.Dialer{Timeout: 8 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
		ResponseHeaderTimeout: 8 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   8,
	}

	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.Transport = tr
	orig := proxy.Director
	proxy.Director = func(req *http.Request) {
		orig(req)
		req.Host = u.Host
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		resp.Header.Del("Server")
		resp.Header.Del("X-Powered-By")
		if loc := resp.Header.Get("Location"); loc != "" {
			if lu, lerr := url.Parse(loc); lerr == nil && lu.Host == u.Host {
				lu.Scheme = ""
				lu.Host = ""
				resp.Header.Set("Location", lu.String())
			}
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, _ error) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(decoyHTML))
	}
	return proxy, nil
}

func NewServer(psk, adminKey, tunnelPath string, allowPrivate, adblockSNI, blockDoT bool, upstreamDNS []string, decoyURL string) *Server {
	adns.SetRestrictPrivateUpstreams(!allowPrivate)
	dnsCache := adns.NewCache(60 * time.Second)
	dnsCache.SetUpstreams(upstreamDNS)
	dnsCache.SetFilterAAAA(true)
	guard := &netguard.Guard{AllowPrivate: allowPrivate, LookupFn: dnsCache.LookupIP}
	proxy, _ := buildDecoyProxy(decoyURL, guard)

	preset := "adguard"
	customDNS := ""
	if len(upstreamDNS) > 0 {
		first := strings.ToLower(strings.TrimSpace(upstreamDNS[0]))
		switch {
		case strings.HasPrefix(first, "94.140.14.14"):
			preset = "adguard"
		case strings.HasPrefix(first, "1.1.1.1"):
			preset = "cloudflare"
		case strings.HasPrefix(first, "8.8.8.8"):
			preset = "google"
		case strings.Contains(first, "dns.adguard-dns.com/dns-query"):
			preset = "adguard_doh"
		case strings.HasPrefix(first, "https://1.1.1.1/dns-query") || strings.Contains(first, "cloudflare-dns.com/dns-query"):
			preset = "cloudflare_doh"
		case strings.Contains(first, "dns.quad9.net/dns-query") || strings.HasPrefix(first, "https://9.9.9.9"):
			preset = "quad9_doh"
		case strings.HasPrefix(first, "quic://dns.adguard-dns.com"):
			preset = "adguard_doq"
		default:
			preset = "custom"
			customDNS = strings.Join(upstreamDNS, ",")
		}
	}
	statePath := resolveStatePath()
	fallback := strings.TrimSpace(os.Getenv("FALLBACK_URL"))
	adblockPreset := adblock.PresetOff
	if adblockSNI {
		adblockPreset = adblock.DefaultPreset
	}
	if envPreset := adblock.NormalizePreset(os.Getenv("ADBLOCK_PRESET")); envPreset != "" {
		adblockPreset = envPreset
		adblockSNI = adblockPreset != adblock.PresetOff
	}
	adblockClient := &http.Client{
		Timeout: 25 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				h, pStr, splitErr := net.SplitHostPort(addr)
				if splitErr != nil {
					return nil, splitErr
				}
				pNum, convErr := strconv.Atoi(pStr)
				if convErr != nil || pNum <= 0 || pNum > 65535 {
					return nil, errors.New("invalid filter list port")
				}
				return guard.DialTCP(ctx, h, uint16(pNum), 10*time.Second)
			},
			ResponseHeaderTimeout: 12 * time.Second,
			IdleConnTimeout:       30 * time.Second,
		},
	}
	adblockMgr := adblock.NewListManager(adblockClient, func(ctx context.Context, rawURL string) error {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
			return errors.New("invalid filter URL")
		}
		if _, err := guard.ResolveAndValidate(ctx, u.Hostname()); err != nil {
			return err
		}
		return nil
	})
	adblockMgr.Configure(adblockPreset, nil, nil, nil, adblockSNI)

	s := &Server{
		psk:               []byte(strings.TrimSpace(psk)),
		adminKey:          []byte(strings.TrimSpace(adminKey)),
		path:              tunnelPath,
		startedAt:         time.Now(),
		guard:             guard,
		dnsCache:          dnsCache,
		udpDNSCache:       adns.NewUDPCache(60 * time.Second),
		dnsSem:            make(chan struct{}, maxConcurrentDNS),
		dnsInflight:       make(map[string]*dnsInflight),
		stopCh:            make(chan struct{}),
		upstreamDNS:       upstreamDNS,
		dnsPreset:         preset,
		customDNS:         customDNS,
		blockDoT:          blockDoT,
		adblockSNI:        adblockSNI,
		adblockPreset:     adblockPreset,
		gamingMode:        false,
		filterAAAA:        true,
		adblockMgr:        adblockMgr,
		blocker:           adblockMgr.Blocker(),
		protocolProfile:   "mux",
		cipherName:        "xchacha20-poly1305",
		transport:         "auto",
		echEnabled:        false,
		echDomain:         "auto",
		pqEnabled:         true,
		pqLevel:           "768",
		fakeIP:            true,
		fingerprint:       "chrome",
		paddingMode:       "balanced",
		fragmentMode:      "off",
		fragDelayMs:       0,
		recordSplit:       false,
		wireMask:          false,
		morphMode:         "off",
		redundantCtrl:     false,
		fecMode:           "auto",
		totpPaths:         false,
		zeroRTT:           true,
		asymmetricSwarm:   strings.EqualFold(strings.TrimSpace(os.Getenv("DOMAIN_MODE")), "split"),
		uaProfile:         "auto",
		alpnMode:          "auto",
		quicMode:          "auto",
		windowProfile:     "auto",
		stripedMode:       "smart",
		customPath:        tunnelPath,
		chaffMode:         "off",
		connRotateSec:     0,
		pingIntervalSec:   15,
		rekeyIntervalMin:  10,
		dialTimeoutSec:    8,
		autoReturnPrimary: true,
		autoHealIP:        true,
		shadowProbe:       true,
		h2CWNDReuse:       true,
		domainMode:        normalizeDomainMode(os.Getenv("DOMAIN_MODE")),
		mainDomain:        cleanDomainValue(os.Getenv("MAIN_DOMAIN")),
		uploadDomain:      cleanDomainValue(os.Getenv("UPLOAD_DOMAIN")),
		downloadDomain:    cleanDomainValue(os.Getenv("DOWNLOAD_DOMAIN")),
		domainPool:        parseDomainPool(strings.Split(os.Getenv("DOMAIN_POOL"), ",")),
		sessionTTLSec:     90,
		decoyURL:          strings.TrimSpace(decoyURL),
		idlePower:         false,
		carriers:          4,
		fallbackURL:       fallback,
		cfgUpdated:        time.Now().UnixMilli(),
		statePath:         statePath,
		store:             NewStateStore([]byte(psk), statePath),
		decoyProxy:        proxy,
		upgrader: websocket.Upgrader{
			ReadBufferSize:    128 * 1024,
			WriteBufferSize:   128 * 1024,
			WriteBufferPool:   &sync.Pool{},
			EnableCompression: false,
			Subprotocols:      []string{"graphql-transport-ws"},
			CheckOrigin:       func(r *http.Request) bool { return true },
		},
		turboMap:     make(map[string]*carrier.TurboServerCarrier),
		burstMap:     make(map[string]*carrier.BurstServerCarrier),
		helixMap:     make(map[string]*carrier.HelixCarrier),
		vortexMap:    make(map[string]*carrier.VortexServerCarrier),
		replayGuard:  carrier.NewReplayGuard(carrier.MaxClockSkew * 2),
		ticketReplay: acrypto.NewTicketReplayGuard(),
		sessions:     make(map[[16]byte]*serverSession),
	}
	guard.FilterIPv6Fn = func() bool {
		s.cfgMu.RLock()
		v := s.filterAAAA
		s.cfgMu.RUnlock()
		return v
	}
	s.loadPersistedConfig()
	s.adblockMgr.Start(s.stopCh)
	s.initPhantomServer()
	s.initQuantaServer()
	s.initSpectraServer()
	go s.gcLoop()
	go s.rateLoop()
	return s
}

func resolveStatePath() string {
	if p := strings.TrimSpace(os.Getenv("STATE_PATH")); p != "" {
		return p
	}
	if p := strings.TrimSpace(os.Getenv("CONFIG_FILE")); p != "" {
		return p
	}
	if info, err := os.Stat("/data"); err == nil && info.IsDir() {
		return "/data/aether-config.json"
	}
	return ""
}

func (s *Server) loadPersistedConfig() {
	if s.store == nil || !s.store.Persisted() {
		return
	}
	raw, err := s.store.Load("config")
	if err != nil || len(raw) == 0 {
		return
	}
	var patch SyncPatch
	if err := json.Unmarshal(raw, &patch); err != nil {
		return
	}
	// Apply loaded state silently without broadcasting or re-writing to storage,
	// and mark the loaded revision as already persisted so Pending starts false.
	s.loadingState.Store(true)
	loadedCfg, applyErr := s.applySyncPatch(patch, [16]byte{}, false, true)
	s.loadingState.Store(false)
	if applyErr == nil && loadedCfg.UpdatedAt > 0 {
		s.persistStatusMu.Lock()
		s.lastSavedUpdatedAt = loadedCfg.UpdatedAt
		s.persistStatusMu.Unlock()
	}
}

type ConfigPersistStatus struct {
	Backend             string `json:"backend"`
	AppliedUpdatedAt    int64  `json:"applied_updated_at"`
	SavedUpdatedAt      int64  `json:"saved_updated_at"`
	LastFailedUpdatedAt int64  `json:"last_failed_updated_at,omitempty"`
	Pending             bool   `json:"pending"`
	LastError           string `json:"last_error,omitempty"`
	PreviousError       string `json:"previous_error,omitempty"`
}

func (s *Server) configPersistStatus() ConfigPersistStatus {
	backend := stateBackendNone
	persisted := false
	if s.store != nil {
		backend = s.store.Backend()
		persisted = s.store.Persisted()
	}
	s.cfgMu.RLock()
	applied := s.cfgUpdated
	s.cfgMu.RUnlock()

	s.persistStatusMu.Lock()
	saved := s.lastSavedUpdatedAt
	failedAt := s.lastFailedUpdatedAt
	rawErr := s.lastPersistErr
	s.persistStatusMu.Unlock()

	currentFailed := rawErr != "" && failedAt > 0 && failedAt >= applied && saved < applied
	var curErr, prevErr string
	if currentFailed {
		curErr = rawErr
	} else if rawErr != "" && failedAt > 0 && failedAt < applied {
		prevErr = rawErr
	}

	return ConfigPersistStatus{
		Backend:             backend,
		AppliedUpdatedAt:    applied,
		SavedUpdatedAt:      saved,
		LastFailedUpdatedAt: failedAt,
		Pending:             persisted && applied > 0 && saved < applied && !currentFailed,
		LastError:           curErr,
		PreviousError:       prevErr,
	}
}

func (s *Server) savePersistedConfig(_ SyncConfig) {
	if s.store == nil || !s.store.Persisted() {
		return
	}
	// Serialize persistence under stateMu and ALWAYS persist the latest monotonic SyncConfig snapshot
	// so an older goroutine can never overwrite a newer configuration revision!
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	latest := s.getSyncConfig()
	s.persistStatusMu.Lock()
	alreadySaved := latest.UpdatedAt > 0 && latest.UpdatedAt <= s.lastSavedUpdatedAt && s.lastFailedUpdatedAt < latest.UpdatedAt
	s.persistStatusMu.Unlock()
	if alreadySaved {
		return
	}
	raw, err := json.MarshalIndent(latest, "", "  ")
	if err != nil {
		s.persistStatusMu.Lock()
		s.lastFailedUpdatedAt = latest.UpdatedAt
		s.lastPersistErr = err.Error()
		s.persistStatusMu.Unlock()
		return
	}
	if err := s.store.Save("config", raw); err != nil {
		s.persistStatusMu.Lock()
		s.lastFailedUpdatedAt = latest.UpdatedAt
		s.lastPersistErr = err.Error()
		s.persistStatusMu.Unlock()
		return
	}
	s.persistStatusMu.Lock()
	s.lastSavedUpdatedAt = latest.UpdatedAt
	s.lastFailedUpdatedAt = 0
	s.lastPersistErr = ""
	s.persistStatusMu.Unlock()
}

func (s *Server) closeServerSession(ss *serverSession) {
	if ss == nil {
		return
	}
	ss.udpMu.Lock()
	if ss.closed {
		ss.udpMu.Unlock()
		return
	}
	ss.closed = true
	flows := ss.udpFlows
	ss.udpFlows = nil
	ss.udpMu.Unlock()

	for _, u := range flows {
		u.cancel()
		_ = u.conn.Close()
	}
	if ss.sess != nil {
		st := ss.sess.Stats()
		s.archivedTx.Add(st.TxBytes)
		s.archivedRx.Add(st.RxBytes)
		_ = ss.sess.Close()
	}
}

// CloseAll cleanly terminates all sessions, carriers, and background loops before HTTP shutdown.
func (s *Server) CloseAll() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.xhttpMu.Lock()
	for k, c := range s.turboMap {
		_ = c.Close()
		delete(s.turboMap, k)
	}
	for k, c := range s.burstMap {
		_ = c.Close()
		delete(s.burstMap, k)
	}
	for k, c := range s.helixMap {
		_ = c.Close()
		delete(s.helixMap, k)
	}
	for k, c := range s.vortexMap {
		_ = c.Close()
		delete(s.vortexMap, k)
	}
	s.xhttpMu.Unlock()

	if s.phantomSrv != nil {
		s.phantomSrv.CloseAll()
	}
	s.phantomUDPMu.Lock()
	for sid, flows := range s.phantomUDP {
		for _, r := range flows {
			r.cancel()
			_ = r.conn.Close()
		}
		delete(s.phantomUDP, sid)
	}
	s.phantomUDPMu.Unlock()

	if s.quantaSrv != nil {
		s.quantaSrv.CloseAll()
	}
	s.quantaUDPMu.Lock()
	for sid, flows := range s.quantaUDP {
		for _, r := range flows {
			r.cancel()
			_ = r.conn.Close()
		}
		delete(s.quantaUDP, sid)
	}
	s.quantaUDPMu.Unlock()

	if s.spectraSrv != nil {
		_ = s.spectraSrv.Close()
	}
	s.spectraUDPMu.Lock()
	for sid, flows := range s.spectraUDP {
		for _, r := range flows {
			r.cancel()
			_ = r.conn.Close()
		}
		delete(s.spectraUDP, sid)
	}
	s.spectraUDPMu.Unlock()

	s.mu.Lock()
	all := make([]*serverSession, 0, len(s.sessions))
	for id, ss := range s.sessions {
		all = append(all, ss)
		delete(s.sessions, id)
	}
	s.mu.Unlock()
	for _, ss := range all {
		s.closeServerSession(ss)
	}
}

func (s *Server) currentTotals() (uint64, uint64) {
	var liveTx, liveRx uint64
	s.mu.Lock()
	for _, ss := range s.sessions {
		st := ss.sess.Stats()
		liveTx += st.TxBytes
		liveRx += st.RxBytes
	}
	s.mu.Unlock()
	var pArchTx, pArchRx, qArchTx, qArchRx, sArchTx, sArchRx uint64
	if s.phantomSrv != nil {
		for _, ps := range s.phantomSrv.SessionSnapshots() {
			liveTx += ps.Stats.TxBytes
			liveRx += ps.Stats.RxBytes
		}
		pArchTx, pArchRx = s.phantomSrv.ArchivedBytes()
	}
	if s.quantaSrv != nil {
		for _, qs := range s.quantaSrv.SessionSnapshots() {
			liveTx += qs.Stats.TxBytes
			liveRx += qs.Stats.RxBytes
		}
		qArchTx, qArchRx = s.quantaSrv.ArchivedBytes()
	}
	if s.spectraSrv != nil {
		for _, sp := range s.spectraSrv.Snapshots() {
			liveTx += sp.Stats.TxBytes
			liveRx += sp.Stats.RxBytes
		}
		sArchTx, sArchRx = s.spectraSrv.ArchivedBytes()
	}
	return s.archivedTx.Load() + pArchTx + qArchTx + sArchTx + liveTx, s.archivedRx.Load() + pArchRx + qArchRx + sArchRx + liveRx
}

// rateLoop computes a smooth 3-second sliding-window Mbps rate on the server's monotonic clock.
func (s *Server) rateLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			tx, rx := s.currentTotals()
			s.rateMu.Lock()
			s.rateHistory = append(s.rateHistory, rateSample{at: now, tx: tx, rx: rx})
			if len(s.rateHistory) > 4 {
				s.rateHistory = s.rateHistory[len(s.rateHistory)-4:]
			}
			if len(s.rateHistory) >= 2 {
				first := s.rateHistory[0]
				dt := now.Sub(first.at).Seconds()
				if dt >= 0.5 && tx >= first.tx && rx >= first.rx {
					s.liveDownBps = float64(tx-first.tx) / dt
					s.liveUpBps = float64(rx-first.rx) / dt
				}
			}
			s.rateMu.Unlock()
		}
	}
}

func (s *Server) activeBlocker() *adblock.Blocker {
	if s.adblockMgr != nil {
		if b := s.adblockMgr.Blocker(); b != nil {
			return b
		}
	}
	s.cfgMu.RLock()
	b := s.blocker
	s.cfgMu.RUnlock()
	return b
}

func (s *Server) getSyncConfig() SyncConfig {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	adblockCustomURLs := make([]string, len(s.adblockCustomURLs))
	copy(adblockCustomURLs, s.adblockCustomURLs)
	adblockBlock := make([]string, len(s.adblockBlock))
	copy(adblockBlock, s.adblockBlock)
	adblockAllow := make([]string, len(s.adblockAllow))
	copy(adblockAllow, s.adblockAllow)
	domainPool := make([]string, len(s.domainPool))
	copy(domainPool, s.domainPool)
	var adDomains int
	var adBlocked uint64
	if s.adblockMgr != nil {
		st := s.adblockMgr.Stats()
		adDomains = st.DomainCount
		adBlocked = st.BlockedTotal
	}
	return SyncConfig{
		UpdatedAt:         s.cfgUpdated,
		ProtocolProfile:   s.protocolProfile,
		DNSPreset:         s.dnsPreset,
		UpstreamDNS:       append([]string(nil), s.upstreamDNS...),
		CustomDNS:         s.customDNS,
		BlockDoT:          s.blockDoT,
		AdblockSNI:        s.adblockSNI,
		AdblockPreset:     s.adblockPreset,
		AdblockCustomURLs: adblockCustomURLs,
		AdblockDomains:    adDomains,
		AdblockBlocked:    adBlocked,
		AdblockBlock:      adblockBlock,
		AdblockAllow:      adblockAllow,
		GamingMode:        s.gamingMode,
		FilterAAAA:        s.filterAAAA,
		Cipher:            s.cipherName,
		Transport:         s.transport,
		ECHEnabled:        s.echEnabled,
		ECHDomain:         s.echDomain,
		PQEnabled:         s.pqEnabled,
		PQLevel:           s.pqLevel,
		FakeIP:            s.fakeIP,
		Fingerprint:       s.fingerprint,
		PaddingMode:       s.paddingMode,
		FragmentMode:      s.fragmentMode,
		FragDelayMs:       s.fragDelayMs,
		RecordSplit:       s.recordSplit,
		WireMask:          s.wireMask,
		MorphMode:         s.morphMode,
		RedundantCtrl:     s.redundantCtrl,
		FECMode:           s.fecMode,
		TOTPPaths:         s.totpPaths,
		ZeroRTT:           s.zeroRTT,
		AsymmetricSwarm:   s.asymmetricSwarm,
		DirectZeroCopy:    s.directZeroCopy,
		UAProfile:         s.uaProfile,
		CustomReferer:     s.customReferer,
		ALPNMode:          s.alpnMode,
		OuterPolicy:       s.outerPolicy,
		QUICMode:          s.quicMode,
		WindowProfile:     s.windowProfile,
		StripedMode:       s.stripedMode,
		CustomPath:        s.customPath,
		SNIHost:           s.sniHost,
		HostHeader:        s.hostHeader,
		RotatePaths:       s.rotatePaths,
		ChaffMode:         s.chaffMode,
		ConnRotateSec:     s.connRotateSec,
		PingIntervalSec:   s.pingIntervalSec,
		RekeyIntervalMin:  s.rekeyIntervalMin,
		DialTimeoutSec:    s.dialTimeoutSec,
		AutoReturnPrimary: s.autoReturnPrimary,
		AutoHealIP:        s.autoHealIP,
		ShadowProbe:       s.shadowProbe,
		H2CWNDReuse:       s.h2CWNDReuse,
		DomainMode:        s.domainMode,
		MainDomain:        s.mainDomain,
		UploadDomain:      s.uploadDomain,
		DownloadDomain:    s.downloadDomain,
		DomainPool:        domainPool,
		SessionTTLSec:     s.sessionTTLSec,
		DecoyURL:          s.decoyURL,
		IdlePower:         s.idlePower,
		Carriers:          s.carriers,
		FallbackURL:       s.fallbackURL,
	}
}

func (s *Server) broadcastSyncConfig(excludeID [16]byte, hasExclude bool) {
	cfg := s.getSyncConfig()
	raw, err := json.Marshal(cfg)
	if err != nil {
		return
	}
	padBytes := 24
	switch cfg.PaddingMode {
	case "off":
		padBytes = 0
	case "stealth":
		padBytes = 96
	}
	s.mu.Lock()
	targets := make([]*session.Session, 0, len(s.sessions))
	for id, ss := range s.sessions {
		ss.sess.SetMaxPad(padBytes)
		ss.sess.SetWindowProfile(cfg.WindowProfile)
		ss.sess.SetStripedMode(cfg.StripedMode)
		ss.sess.SetMorphMode(cfg.MorphMode)
		ss.sess.SetRedundantCtrl(cfg.RedundantCtrl)
		ss.sess.SetFECMode(cfg.FECMode)
		ss.sess.SetAsymmetricSwarm(cfg.AsymmetricSwarm)
		if hasExclude && id == excludeID {
			continue
		}
		targets = append(targets, ss.sess)
	}
	s.mu.Unlock()
	for _, sess := range targets {
		go func(target *session.Session) {
			_ = target.SendConfigSync(raw)
		}(sess)
	}
	if s.phantomSrv != nil {
		s.phantomSrv.ApplyRuntimeConfig(cfg.PaddingMode, cfg.MorphMode, cfg.WindowProfile, cfg.StripedMode, cfg.FECMode, cfg.RedundantCtrl, cfg.AsymmetricSwarm)
		go s.phantomSrv.BroadcastSync(raw, excludeID, hasExclude)
	}
	if s.quantaSrv != nil {
		s.quantaSrv.ApplyRuntimeConfig(cfg.PaddingMode, cfg.MorphMode, cfg.WindowProfile)
		var excl [16]byte
		if hasExclude {
			excl = excludeID
		}
		go s.quantaSrv.BroadcastSync(raw, excl)
	}
	if s.spectraSrv != nil {
		s.spectraSrv.ApplyRuntimeSettings(cfg.PaddingMode, cfg.MorphMode, cfg.WindowProfile)
		s.spectraSrv.ApplyGamingMode(cfg.GamingMode)
		var excl [16]byte
		if hasExclude {
			excl = excludeID
		}
		go s.spectraSrv.BroadcastSync(raw, excl)
	}
}

func sanitizeTunnelPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimSuffix(p, "/")
	if p == "" || p == "/health" {
		return ""
	}
	return p
}

func validatePublicUpstreams(addrs []string, allowPrivate bool) []string {
	var out []string
	for _, a := range addrs {
		norm, host, ok := adns.ValidateUpstreamHost(a)
		if !ok || host == "" {
			continue
		}
		lowHost := strings.ToLower(host)
		if !allowPrivate && (lowHost == "localhost" || strings.HasSuffix(lowHost, ".local") || strings.HasSuffix(lowHost, ".internal")) {
			continue
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			if !allowPrivate && netguard.IsBlockedIP(ip) {
				continue
			}
		}
		out = append(out, norm)
	}
	return out
}

func (s *Server) applySyncPatch(patch SyncPatch, excludeID [16]byte, hasExclude, isAdmin bool) (SyncConfig, error) {
	// Pre-validate decoy_url before mutating state so admin API can return HTTP 400 cleanly.
	var newDecoyProxy *httputil.ReverseProxy
	var newDecoyURL string
	updateDecoy := false
	if isAdmin && patch.DecoyURL != nil {
		raw := strings.TrimSpace(*patch.DecoyURL)
		dp, err := buildDecoyProxy(raw, s.guard)
		if err != nil {
			return s.getSyncConfig(), err
		}
		newDecoyProxy = dp
		newDecoyURL = raw
		updateDecoy = true
	}

	s.cfgMu.Lock()
	// Apply 1-tap Aether Protocol Profile presets first (individual fields below can still override)
	if patch.ProtocolProfile != "" {
		switch strings.ToLower(strings.TrimSpace(patch.ProtocolProfile)) {
		case "spectra":
			s.protocolProfile = "spectra"
			s.cipherName = "xchacha20-poly1305"
			s.transport = "spectra"
			s.pqEnabled = true
			s.pqLevel = "1024"
			s.fingerprint = "chrome"
			s.paddingMode = "balanced"
			s.fragmentMode = "off"
			s.recordSplit = false
			s.wireMask = false
			s.morphMode = "off"
			s.fecMode = "off"
			s.totpPaths = false
			s.zeroRTT = true
			s.asymmetricSwarm = false
			s.windowProfile = "auto"
			s.stripedMode = "pinned"
			s.carriers = 1
		case "quanta":
			s.protocolProfile = "quanta"
			s.cipherName = "xchacha20-poly1305"
			s.transport = "quanta"
			s.pqEnabled = true
			s.pqLevel = "1024"
			s.fingerprint = "chrome"
			s.paddingMode = "balanced"
			s.fragmentMode = "off"
			s.recordSplit = false
			s.wireMask = false
			s.morphMode = "off"
			s.fecMode = "off"
			s.totpPaths = false
			s.zeroRTT = true
			s.asymmetricSwarm = false
			s.windowProfile = "auto"
			s.stripedMode = "pinned"
			s.carriers = 1
		case "strata", "prism":
			s.protocolProfile = "strata"
			s.cipherName = "xchacha20-poly1305"
			s.transport = "strata"
			s.pqEnabled = true
			s.pqLevel = "1024"
			s.fingerprint = "chrome"
			s.paddingMode = "balanced"
			s.fragmentMode = "off"
			s.recordSplit = false
			s.wireMask = true
			s.morphMode = "off"
			s.fecMode = "auto"
			s.totpPaths = false
			s.zeroRTT = true
			s.asymmetricSwarm = true
			s.windowProfile = "auto"
			s.stripedMode = "smart"
			s.carriers = 4
		case "phantom":
			s.protocolProfile = "phantom"
			s.cipherName = "xchacha20-poly1305"
			s.transport = "phantom"
			s.pqEnabled = true
			s.pqLevel = "1024"
			s.fingerprint = "randomized"
			s.paddingMode = "balanced"
			s.fragmentMode = "record"
			s.recordSplit = true
			s.wireMask = true
			s.morphMode = "phantom"
			s.fecMode = "auto"
			s.totpPaths = true
			s.zeroRTT = true
			s.asymmetricSwarm = true
			s.windowProfile = "auto"
			s.stripedMode = "smart"
			s.carriers = 4
		case "fast":
			s.protocolProfile = "fast"
			s.cipherName = "none"
			s.transport = "ws"
			s.fingerprint = "chrome"
			s.paddingMode = "off"
			s.fragmentMode = "off"
			s.recordSplit = false
			s.wireMask = false
			s.morphMode = "off"
			s.fecMode = "off"
			s.totpPaths = false
			s.windowProfile = "max"
			s.stripedMode = "pinned"
			s.carriers = 4
		case "ghost":
			s.protocolProfile = "ghost"
			s.cipherName = "xchacha20-poly1305"
			s.transport = "vortex"
			s.fingerprint = "randomized"
			s.paddingMode = "stealth"
			s.fragmentMode = "strict"
			s.recordSplit = true
			s.wireMask = true
			s.morphMode = "https"
			s.fecMode = "auto"
			s.totpPaths = false
			s.windowProfile = "balanced"
			s.stripedMode = "smart"
			s.carriers = 4
		case "mux":
			s.protocolProfile = "mux"
			s.cipherName = "xchacha20-poly1305"
			s.transport = "auto"
			s.fingerprint = "chrome"
			s.paddingMode = "balanced"
			s.fragmentMode = "off"
			s.recordSplit = false
			s.wireMask = false
			s.morphMode = "off"
			s.fecMode = "auto"
			s.totpPaths = false
			s.windowProfile = "auto"
			s.stripedMode = "smart"
			s.carriers = 4
		case "custom":
			s.protocolProfile = "custom"
		}
	}
	// Bidirectional DNS preset sync with SSRF validation on custom upstream IPs.
	if patch.DNSPreset != "" {
		dnsChanged := false
		switch strings.ToLower(strings.TrimSpace(patch.DNSPreset)) {
		case "adguard":
			s.dnsPreset = "adguard"
			s.customDNS = ""
			s.upstreamDNS = []string{"94.140.14.14:53", "94.140.15.15:53"}
			dnsChanged = true
		case "cloudflare":
			s.dnsPreset = "cloudflare"
			s.customDNS = ""
			s.upstreamDNS = []string{"1.1.1.1:53", "1.0.0.1:53"}
			dnsChanged = true
		case "google":
			s.dnsPreset = "google"
			s.customDNS = ""
			s.upstreamDNS = []string{"8.8.8.8:53", "8.8.4.4:53"}
			dnsChanged = true
		case "adguard_doh":
			s.dnsPreset = "adguard_doh"
			s.customDNS = ""
			s.upstreamDNS = []string{"https://dns.adguard-dns.com/dns-query"}
			dnsChanged = true
		case "cloudflare_doh":
			s.dnsPreset = "cloudflare_doh"
			s.customDNS = ""
			s.upstreamDNS = []string{"https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"}
			dnsChanged = true
		case "quad9_doh":
			s.dnsPreset = "quad9_doh"
			s.customDNS = ""
			s.upstreamDNS = []string{"https://dns.quad9.net/dns-query"}
			dnsChanged = true
		case "adguard_doq":
			s.dnsPreset = "adguard_doq"
			s.customDNS = ""
			s.upstreamDNS = []string{"quic://dns.adguard-dns.com:853"}
			dnsChanged = true
		case "custom":
			if strings.TrimSpace(patch.CustomDNS) != "" {
				parsed := parseUpstreams(patch.CustomDNS)
				allowPriv := s.guard != nil && s.guard.AllowPrivate
				if valid := validatePublicUpstreams(parsed, allowPriv); len(valid) > 0 {
					s.dnsPreset = "custom"
					s.customDNS = strings.TrimSpace(patch.CustomDNS)
					s.upstreamDNS = valid
					dnsChanged = true
				}
			}
		}
		if dnsChanged {
			s.udpDNSCache.Flush()
			s.dnsCache.SetUpstreams(s.upstreamDNS)
		}
	}
	if patch.BlockDoT != nil {
		s.blockDoT = *patch.BlockDoT
	}
	adblockChanged := false
	if patch.AdblockPreset != "" {
		if norm := adblock.NormalizePreset(patch.AdblockPreset); norm != "" {
			s.adblockPreset = norm
			s.adblockSNI = norm != adblock.PresetOff
			adblockChanged = true
		}
	} else if patch.AdblockSNI != nil {
		s.adblockSNI = *patch.AdblockSNI
		if !s.adblockSNI {
			s.adblockPreset = adblock.PresetOff
		} else if s.adblockPreset == "" || s.adblockPreset == adblock.PresetOff {
			s.adblockPreset = adblock.DefaultPreset
		}
		adblockChanged = true
	}
	if patch.AdblockCustomURLs != nil {
		s.adblockCustomURLs = adblock.ParseCustomURLs([]string(*patch.AdblockCustomURLs))
		adblockChanged = true
	}
	if patch.AdblockBlock != nil {
		s.adblockBlock = adblock.ParseDomainList([]string(*patch.AdblockBlock))
		adblockChanged = true
	}
	if patch.AdblockAllow != nil {
		s.adblockAllow = adblock.ParseDomainList([]string(*patch.AdblockAllow))
		adblockChanged = true
	}
	if adblockChanged {
		if s.adblockMgr != nil {
			s.adblockMgr.Configure(s.adblockPreset, s.adblockCustomURLs, s.adblockBlock, s.adblockAllow, s.adblockSNI)
			s.blocker = s.adblockMgr.Blocker()
		} else {
			s.blocker = adblock.NewWithRules(s.adblockSNI, s.adblockBlock, s.adblockAllow)
		}
		s.udpDNSCache.Flush()
	}
	if patch.GamingMode != nil {
		s.gamingMode = *patch.GamingMode
	}
	if patch.FilterAAAA != nil {
		s.filterAAAA = *patch.FilterAAAA
		s.dnsCache.SetFilterAAAA(s.filterAAAA)
		s.udpDNSCache.Flush()
	}
	if patch.Cipher != "" {
		s.cipherName = acrypto.CipherName(acrypto.ParseCipher(patch.Cipher))
	}
	if patch.Transport != "" {
		tr := carrier.NormalizeTransport(patch.Transport)
		switch tr {
		case "auto", "spectra", "quanta", "phantom", "strata", "vortex", "helix", "ws", "h3":
			s.transport = tr
		}
	}
	if patch.ECHEnabled != nil {
		s.echEnabled = *patch.ECHEnabled
	}
	if patch.ECHDomain != nil {
		dom := strings.TrimSpace(*patch.ECHDomain)
		if dom == "" {
			dom = "auto"
		}
		s.echDomain = dom
	}
	if patch.PQEnabled != nil {
		s.pqEnabled = *patch.PQEnabled
		if !*patch.PQEnabled {
			s.pqLevel = "off"
		} else if s.pqLevel == "off" || s.pqLevel == "" {
			s.pqLevel = "768"
		}
	}
	if patch.PQLevel != "" {
		lvl := acrypto.NormalizePQLevel(patch.PQLevel, s.pqEnabled)
		s.pqLevel = lvl
		s.pqEnabled = lvl != "off"
	}
	if patch.FakeIP != nil {
		s.fakeIP = *patch.FakeIP
	}
	if patch.Fingerprint != "" {
		switch strings.ToLower(strings.TrimSpace(patch.Fingerprint)) {
		case "chrome", "firefox", "safari", "ios", "randomized":
			s.fingerprint = strings.ToLower(strings.TrimSpace(patch.Fingerprint))
		}
	}
	if patch.PaddingMode != "" {
		switch strings.ToLower(strings.TrimSpace(patch.PaddingMode)) {
		case "balanced", "stealth", "off":
			s.paddingMode = strings.ToLower(strings.TrimSpace(patch.PaddingMode))
		}
	}
	if patch.FragmentMode != "" {
		switch strings.ToLower(strings.TrimSpace(patch.FragmentMode)) {
		case "off", "balanced", "strict", "record":
			s.fragmentMode = strings.ToLower(strings.TrimSpace(patch.FragmentMode))
		}
	}
	if patch.FragDelayMs != nil {
		d := *patch.FragDelayMs
		if d < 0 {
			d = 0
		}
		if d > 100 {
			d = 100
		}
		s.fragDelayMs = d
	}
	if patch.RecordSplit != nil {
		s.recordSplit = *patch.RecordSplit
	}
	if patch.WireMask != nil {
		s.wireMask = *patch.WireMask
	}
	if patch.MorphMode != "" {
		switch strings.ToLower(strings.TrimSpace(patch.MorphMode)) {
		case "off", "https", "video", "phantom":
			s.morphMode = strings.ToLower(strings.TrimSpace(patch.MorphMode))
		}
	}
	if patch.RedundantCtrl != nil {
		s.redundantCtrl = *patch.RedundantCtrl
	}
	if patch.FECMode != "" {
		switch strings.ToLower(strings.TrimSpace(patch.FECMode)) {
		case "auto", "off", "always":
			s.fecMode = strings.ToLower(strings.TrimSpace(patch.FECMode))
		}
	}
	if patch.TOTPPaths != nil {
		s.totpPaths = *patch.TOTPPaths
	}
	if patch.ZeroRTT != nil {
		s.zeroRTT = *patch.ZeroRTT
	}
	if patch.AsymmetricSwarm != nil {
		s.asymmetricSwarm = *patch.AsymmetricSwarm
	}
	if patch.DirectZeroCopy != nil {
		s.directZeroCopy = *patch.DirectZeroCopy
	}
	if patch.UAProfile != "" {
		switch strings.ToLower(strings.TrimSpace(patch.UAProfile)) {
		case "auto", "chrome", "firefox", "safari", "ios", "api_sdk", "random":
			s.uaProfile = strings.ToLower(strings.TrimSpace(patch.UAProfile))
		}
	}
	if patch.CustomReferer != nil {
		s.customReferer = strings.TrimSpace(*patch.CustomReferer)
	}
	if patch.ALPNMode != "" {
		switch strings.ToLower(strings.TrimSpace(patch.ALPNMode)) {
		case "auto", "h2", "http/1.1", "h3":
			s.alpnMode = strings.ToLower(strings.TrimSpace(patch.ALPNMode))
		}
	}
	if patch.OuterPolicy != nil {
		switch strings.ToLower(strings.TrimSpace(*patch.OuterPolicy)) {
		case "":
			s.outerPolicy = ""
		case "adaptive", "prefer_h3", "require_h3", "require_h2":
			s.outerPolicy = strings.ToLower(strings.TrimSpace(*patch.OuterPolicy))
		}
	}
	if patch.QUICMode != "" {
		switch strings.ToLower(strings.TrimSpace(patch.QUICMode)) {
		case "auto", "full", "force_tcp", "dns_only":
			s.quicMode = strings.ToLower(strings.TrimSpace(patch.QUICMode))
		}
	}
	if patch.WindowProfile != "" {
		switch strings.ToLower(strings.TrimSpace(patch.WindowProfile)) {
		case "max", "balanced", "gaming", "auto":
			s.windowProfile = strings.ToLower(strings.TrimSpace(patch.WindowProfile))
		}
	}
	if patch.StripedMode != "" {
		switch strings.ToLower(strings.TrimSpace(patch.StripedMode)) {
		case "pinned", "smart", "striped":
			s.stripedMode = strings.ToLower(strings.TrimSpace(patch.StripedMode))
		case "auto":
			s.stripedMode = "smart"
		}
	}
	if patch.CustomPath != nil {
		if clean := sanitizeTunnelPath(*patch.CustomPath); clean != "" {
			s.customPath = clean
		}
	}
	if patch.SNIHost != nil {
		s.sniHost = strings.TrimSpace(*patch.SNIHost)
	}
	if patch.HostHeader != nil {
		s.hostHeader = strings.TrimSpace(*patch.HostHeader)
	}
	if patch.RotatePaths != nil {
		s.rotatePaths = *patch.RotatePaths
	}
	if patch.ChaffMode != "" {
		switch strings.ToLower(strings.TrimSpace(patch.ChaffMode)) {
		case "off", "light", "heavy":
			s.chaffMode = strings.ToLower(strings.TrimSpace(patch.ChaffMode))
		}
	}
	if patch.ConnRotateSec != nil {
		v := *patch.ConnRotateSec
		if v < -1 {
			v = -1
		}
		if v > 3600 {
			v = 3600
		}
		s.connRotateSec = v
	}
	if patch.PingIntervalSec != nil {
		v := *patch.PingIntervalSec
		if v < 5 {
			v = 5
		}
		if v > 120 {
			v = 120
		}
		s.pingIntervalSec = v
	}
	if patch.RekeyIntervalMin != nil {
		v := *patch.RekeyIntervalMin
		if v < -1 {
			v = -1
		}
		if v > 120 {
			v = 120
		}
		s.rekeyIntervalMin = v
	}
	if patch.DialTimeoutSec != nil {
		v := *patch.DialTimeoutSec
		if v < 3 {
			v = 3
		}
		if v > 30 {
			v = 30
		}
		s.dialTimeoutSec = v
	}
	if patch.AutoReturnPrimary != nil {
		s.autoReturnPrimary = *patch.AutoReturnPrimary
	}
	if patch.AutoHealIP != nil {
		s.autoHealIP = *patch.AutoHealIP
	}
	if patch.ShadowProbe != nil {
		s.shadowProbe = *patch.ShadowProbe
	}
	if patch.H2CWNDReuse != nil {
		s.h2CWNDReuse = *patch.H2CWNDReuse
	}
	if strings.TrimSpace(patch.DomainMode) != "" {
		s.domainMode = normalizeDomainMode(patch.DomainMode)
		// Auto-drive internal AsymmetricSwarm strictly from DomainMode (split => true, main => false).
		s.asymmetricSwarm = s.domainMode == "split"
	}
	if patch.MainDomain != nil {
		s.mainDomain = cleanDomainValue(*patch.MainDomain)
		s.domainPool = addToDomainPool(s.domainPool, s.mainDomain)
	}
	if patch.UploadDomain != nil {
		s.uploadDomain = cleanDomainValue(*patch.UploadDomain)
		s.domainPool = addToDomainPool(s.domainPool, s.uploadDomain)
	}
	if patch.DownloadDomain != nil {
		s.downloadDomain = cleanDomainValue(*patch.DownloadDomain)
		s.domainPool = addToDomainPool(s.domainPool, s.downloadDomain)
	}
	if patch.DomainPool != nil {
		s.domainPool = parseDomainPool([]string(*patch.DomainPool))
		s.domainPool = addToDomainPool(s.domainPool, s.mainDomain)
		s.domainPool = addToDomainPool(s.domainPool, s.uploadDomain)
		s.domainPool = addToDomainPool(s.domainPool, s.downloadDomain)
	}
	if patch.SessionTTLSec != nil {
		v := *patch.SessionTTLSec
		if v < 30 {
			v = 30
		}
		if v > 600 {
			v = 600
		}
		s.sessionTTLSec = v
	}
	if updateDecoy {
		s.decoyURL = newDecoyURL
		s.decoyProxy = newDecoyProxy
	}
	if patch.IdlePower != nil {
		s.idlePower = *patch.IdlePower
	}
	if patch.Carriers != nil {
		n := *patch.Carriers
		if n < 1 {
			n = 1
		}
		if n > 8 {
			n = 8
		}
		s.carriers = n
	}
	if isAdmin && patch.FallbackURL != nil {
		s.fallbackURL = strings.TrimSpace(*patch.FallbackURL)
	}
	// Always recompute effective protocol_profile after applying any field overrides
	switch {
	case s.cipherName == "xchacha20-poly1305" && s.transport == "spectra" && s.pqLevel == "1024":
		s.protocolProfile = "spectra"
	case s.cipherName == "xchacha20-poly1305" && s.transport == "quanta" && s.pqLevel == "1024":
		s.protocolProfile = "quanta"
	case s.cipherName == "xchacha20-poly1305" && s.transport == "strata" && s.pqLevel == "1024" && s.wireMask && s.carriers == 4:
		s.protocolProfile = "strata"
	case s.cipherName == "xchacha20-poly1305" && s.transport == "phantom" && s.pqLevel == "1024" && s.morphMode == "phantom" && s.totpPaths && s.carriers == 4:
		s.protocolProfile = "phantom"
	case s.cipherName == "none" && s.transport == "ws" && s.paddingMode == "off" && s.fragmentMode == "off" && s.windowProfile == "max" && s.carriers == 4:
		s.protocolProfile = "fast"
	case s.cipherName == "xchacha20-poly1305" && s.transport == "vortex" && s.fingerprint == "randomized" && s.paddingMode == "stealth" && s.fragmentMode == "strict" && s.windowProfile == "balanced" && s.carriers == 4:
		s.protocolProfile = "ghost"
	case s.cipherName == "xchacha20-poly1305" && s.transport == "auto" && s.fingerprint == "chrome" && s.paddingMode == "balanced" && s.fragmentMode == "off" && (s.windowProfile == "auto" || s.windowProfile == "max") && s.carriers == 4:
		s.protocolProfile = "mux"
	default:
		s.protocolProfile = "custom"
	}
	nowMs := time.Now().UnixMilli()
	if nowMs <= s.cfgUpdated {
		nowMs = s.cfgUpdated + 1
	}
	s.cfgUpdated = nowMs
	s.cfgModified = true
	s.cfgMu.Unlock()

	updated := s.getSyncConfig()
	if !s.loadingState.Load() && s.store != nil && s.store.Persisted() {
		go s.savePersistedConfig(updated)
	}
	s.broadcastSyncConfig(excludeID, hasExclude)
	return updated, nil
}

func (s *Server) matchTunnelRoute(reqPath string) string {
	if reqPath == carrier.GRPCPath || reqPath == carrier.GRPCStealthPath {
		return "grpc"
	}
	if totpRoute := carrier.MatchTOTPPath(s.psk, reqPath, time.Now()); totpRoute != "" {
		return totpRoute
	}
	for _, spPath := range spectra.RotatingEdgePaths {
		if reqPath == spPath {
			return "spectra"
		}
	}
	s.cfgMu.RLock()
	cp := s.customPath
	s.cfgMu.RUnlock()
	bases := []string{
		strings.TrimSuffix(s.path, "/"),
		"/ws/sync",
		"/api/v2/events",
		"/cdn/assets/sync",
		"/v1/telemetry/batch",
		"/v1/chat/stream",
		"/graphql",
		"/v2/sync/delta",
		"/api/v1/rum",
		"/player/heartbeat",
	}
	if cp != "" {
		bases = append(bases, strings.TrimSuffix(cp, "/"))
	}
	for _, b := range bases {
		if b == "" {
			continue
		}
		switch reqPath {
		case b:
			return "ws"
		case b + "/sp":
			return "spectra"
		case b + "/q":
			return "quanta"
		case b + "/p":
			return "phantom"
		case b + "/helix":
			return "helix"
		case b + "/vortex":
			return "vortex"
		case b + "/h2", b + "/h3", b + "/quic":
			return "h2"
		case b + "/xhttp":
			return "xhttp"
		case b + "/grpc":
			return "grpc"
		case b + "/rpc":
			return "rpc"
		case b + "/wsh2":
			return "wsh2"
		case b + "/asset":
			return "asset"
		case b + "/range":
			return "range"
		case b + "/doh":
			return "doh"
		case b + "/pulse":
			return "pulse"
		case b + "/cfg":
			return "cfg"
		}
	}
	return ""
}

func (s *Server) serveDecoy(w http.ResponseWriter, r *http.Request) {
	// Pillar 7B Honey-Trap: subtle timing jitter (8-35ms) masks pre-upgrade auth/TOTP rejects from active probers
	time.Sleep(time.Duration(8+mathrand.IntN(28)) * time.Millisecond)
	s.cfgMu.RLock()
	dp := s.decoyProxy
	s.cfgMu.RUnlock()
	if dp != nil {
		dp.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(decoyHTML))
}

func (s *Server) serveClientSyncRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		s.serveDecoy(w, r)
		return
	}
	tsStr := strings.TrimSpace(r.Header.Get("X-Sync-Ts"))
	authHex := strings.TrimSpace(r.Header.Get("X-Sync-Auth"))
	if tsStr == "" || authHex == "" {
		s.serveDecoy(w, r)
		return
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		s.serveDecoy(w, r)
		return
	}
	now := time.Now().Unix()
	maxSkew := int64(carrier.MaxClockSkew / time.Second)
	if ts < now-maxSkew || ts > now+maxSkew {
		s.serveDecoy(w, r)
		return
	}
	sigBytes, err := hex.DecodeString(authHex)
	if err != nil || len(sigBytes) != sha256.Size {
		s.serveDecoy(w, r)
		return
	}

	var body []byte
	if r.Method == http.MethodPost {
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(r.Body, 64*1024+1))
		if readErr != nil || len(body) > 64*1024 {
			s.serveDecoy(w, r)
			return
		}
	}
	bodySum := sha256.Sum256(body)
	nonce := strings.TrimSpace(r.Header.Get("X-Sync-Nonce"))
	msg := "aether-http-sync-v1:" + r.Method + ":" + tsStr + ":" + hex.EncodeToString(bodySum[:])
	if nonce != "" {
		msg += ":" + nonce
	}
	mac := hmac.New(sha256.New, s.psk)
	mac.Write([]byte(msg))
	expected := mac.Sum(nil)
	if !hmac.Equal(sigBytes, expected) {
		s.serveDecoy(w, r)
		return
	}
	if r.Method == http.MethodPost {
		var replayTag [32]byte
		copy(replayTag[:], sigBytes)
		if !s.replayGuard.CheckAndRecord(replayTag) {
			s.serveDecoy(w, r)
			return
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.getSyncConfig())
		return
	}

	var patch SyncPatch
	if err := json.Unmarshal(body, &patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	updated, _ := s.applySyncPatch(patch, [16]byte{}, false, false)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"sync_config": updated,
	})
}

func (s *Server) serveTurboRoute(w http.ResponseWriter, r *http.Request, prof carrier.TurboProfile) {
	id := r.URL.Query().Get("id")
	if len(id) < 8 || len(id) > 64 {
		s.serveDecoy(w, r)
		return
	}
	key := prof.Name + ":" + id

	if r.Method == http.MethodPost {
		s.xhttpMu.Lock()
		tc, ok := s.turboMap[key]
		s.xhttpMu.Unlock()
		if !ok {
			s.serveDecoy(w, r)
			return
		}
		batchSeq, _ := strconv.ParseUint(r.URL.Query().Get("seq"), 10, 64)
		isExpress := r.URL.Query().Get("e") == "1"
		xmSeq, _ := strconv.ParseUint(r.URL.Query().Get("xm"), 10, 64)
		if err := tc.FeedPostBodyExpress(r.Context(), r.Body, batchSeq, isExpress, xmSeq); err != nil {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodGet {
		s.serveDecoy(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	if r.URL.Query().Get("lane") != "" {
		s.xhttpMu.Lock()
		tc, exists := s.turboMap[key]
		s.xhttpMu.Unlock()
		if !exists {
			s.serveDecoy(w, r)
			return
		}
		w.Header().Set("Content-Type", prof.ContentType)
		w.Header().Set("Cache-Control", "no-cache, no-transform")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		if len(prof.Preamble) > 0 {
			_, _ = w.Write(prof.Preamble)
		}
		flusher.Flush()
		tc.ServeExtraDownlink(r.Context(), w, flusher)
		return
	}

	turboSeq := r.URL.Query().Get("v") == "2"
	tc := carrier.NewTurboServerCarrier(r.Context(), w, flusher, carrier.Endpoint{Name: r.RemoteAddr, Transport: prof.Name}, prof, turboSeq)
	wireMasked := r.URL.Query().Get("xm") == "1" && tc.EnableWireMask(s.psk, id)
	s.xhttpMu.Lock()
	if _, dup := s.turboMap[key]; !dup && len(s.turboMap) >= maxActiveCarriers {
		s.xhttpMu.Unlock()
		_ = tc.Close()
		s.serveDecoy(w, r)
		return
	}
	prev := s.turboMap[key]
	s.turboMap[key] = tc
	s.xhttpMu.Unlock()
	if prev != nil {
		_ = prev.Close()
	}
	defer func() {
		s.xhttpMu.Lock()
		if s.turboMap[key] == tc {
			delete(s.turboMap, key)
		}
		s.xhttpMu.Unlock()
		tc.WaitWriter()
	}()

	w.Header().Set("Content-Type", prof.ContentType)
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	if turboSeq {
		w.Header().Set("X-Turbo-Streams", "1")
	}
	if wireMasked {
		w.Header().Set("X-Wire-Mask", "1")
	}
	w.WriteHeader(http.StatusOK)
	if len(prof.Preamble) > 0 {
		_, _ = w.Write(prof.Preamble)
	}
	flusher.Flush()
	tc.StartDownlink()
	s.serveCarrier(tc)
}

func (s *Server) serveBurstRoute(w http.ResponseWriter, r *http.Request, prof carrier.BurstProfile) {
	id := r.URL.Query().Get("id")
	if len(id) < 8 || len(id) > 64 {
		s.serveDecoy(w, r)
		return
	}
	key := prof.Name + ":" + id
	mode := r.URL.Query().Get("m")

	if mode == "init" && r.Method == http.MethodPost {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
		bc := carrier.NewBurstServerCarrier(carrier.Endpoint{Name: r.RemoteAddr, Transport: prof.Name}, prof)
		s.xhttpMu.Lock()
		if _, dup := s.burstMap[key]; !dup && len(s.burstMap) >= maxActiveCarriers {
			s.xhttpMu.Unlock()
			_ = bc.Close()
			s.serveDecoy(w, r)
			return
		}
		prev := s.burstMap[key]
		s.burstMap[key] = bc
		s.xhttpMu.Unlock()
		if prev != nil {
			_ = prev.Close()
		}
		go func() {
			defer func() {
				s.xhttpMu.Lock()
				if s.burstMap[key] == bc {
					delete(s.burstMap, key)
				}
				s.xhttpMu.Unlock()
				_ = bc.Close()
			}()
			s.serveCarrier(bc)
		}()
		w.Header().Set("Content-Type", prof.ContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}

	s.xhttpMu.Lock()
	bc, ok := s.burstMap[key]
	s.xhttpMu.Unlock()
	if !ok || bc.IsClosed() {
		s.serveDecoy(w, r)
		return
	}

	if mode == "u" && r.Method == http.MethodPost {
		batchSeq, _ := strconv.ParseUint(r.URL.Query().Get("s"), 10, 64)
		if err := bc.FeedPostBodyContext(r.Context(), r.Body, batchSeq); err != nil {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method == http.MethodPost {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
	}
	bc.WriteDownlinkBurst(r.Context(), w, r)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route := s.matchTunnelRoute(r.URL.Path)

	switch {
	case r.URL.Path == "/health":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return

	case route == "spectra" && s.spectraSrv != nil:
		s.spectraSrv.ServeHTTP(w, r)
		return

	case route == "quanta" && s.quantaSrv != nil:
		s.quantaSrv.ServeHTTP(w, r)
		return

	case route == "phantom" && s.phantomSrv != nil:
		s.phantomSrv.ServeHTTP(w, r)
		return

	case route == "helix":
		s.serveHelixRoute(w, r)
		return

	case route == "vortex":
		s.serveVortexRoute(w, r)
		return

	case route == "ws" && websocket.IsWebSocketUpgrade(r):
		xm := strings.TrimSpace(r.URL.Query().Get("xm"))
		var respHdr http.Header
		if len(xm) >= 12 && len(xm) <= 64 {
			respHdr = http.Header{"X-Wire-Mask": []string{"1"}}
		}
		conn, err := s.upgrader.Upgrade(w, r, respHdr)
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		ep := carrier.Endpoint{Name: r.RemoteAddr, Transport: "ws"}
		if respHdr != nil {
			s.serveCarrier(carrier.WrapConnWithWireMask(conn, ep, s.psk, xm, false))
		} else {
			s.serveCarrier(carrier.WrapConn(conn, ep))
		}
		return

	case route == "h2":
		s.serveTurboRoute(w, r, carrier.ProfileH2)
		return

	case route == "xhttp":
		s.serveTurboRoute(w, r, carrier.ProfileXHTTP)
		return

	case route == "grpc":
		s.serveTurboRoute(w, r, carrier.ProfileGRPC)
		return

	case route == "rpc":
		s.serveTurboRoute(w, r, carrier.ProfileRPC)
		return

	case route == "wsh2":
		s.serveTurboRoute(w, r, carrier.ProfileWSH2)
		return

	case route == "asset":
		s.serveTurboRoute(w, r, carrier.ProfileAsset)
		return

	case route == "range":
		s.serveBurstRoute(w, r, carrier.ProfileRange)
		return

	case route == "doh":
		s.serveBurstRoute(w, r, carrier.ProfileDoH)
		return

	case route == "pulse":
		s.serveBurstRoute(w, r, carrier.ProfilePulseBurst)
		return

	case route == "cfg":
		s.serveClientSyncRoute(w, r)
		return
	}

	// Private admin dashboard (constant-time auth; wrong key falls through silently to decoy HTML!)
	if s.handleAdminRoute(w, r) {
		return
	}

	s.serveDecoy(w, r)
}

func (s *Server) serveCarrier(c carrier.Conn) {
	helloBytes, err := c.ReadPacket()
	if err != nil {
		_ = c.Close()
		return
	}
	ch, err := carrier.DecodeClientHello(helloBytes, s.psk)
	if err != nil || !s.replayGuard.CheckAndRecord(ch.AuthTag) {
		// Anti-probe timing normalization: jittered silent close (15-65ms) defeats timing-oracle active probes.
		time.Sleep(time.Duration(15+mathrand.IntN(51)) * time.Millisecond)
		_ = c.Close()
		return
	}

	if ch.Mode == carrier.ModeAttachCarrier {
		s.mu.Lock()
		ss, ok := s.sessions[ch.SessionID]
		if ok {
			ss.lastActive = time.Now()
		}
		s.mu.Unlock()

		if !ok {
			_ = c.WritePacket(carrier.EncodeServerHello(carrier.ServerHello{
				Version: ch.Version,
				Status:  carrier.StatusUnknownSession,
			}, ch.SessionID, s.psk))
			_ = c.Close()
			return
		}

		if err := c.WritePacket(carrier.EncodeServerHello(carrier.ServerHello{
			Version: ch.Version,
			Status:  carrier.StatusOK,
		}, ch.SessionID, s.psk)); err != nil {
			_ = c.Close()
			return
		}
		done := make(chan struct{})
		ss.sess.AttachCarrier(c, func(_ carrier.Conn, _ error) {
			s.touchSession(ch.SessionID)
			close(done)
		})
		<-done
		return
	}

	kp, err := acrypto.GenerateKeyPair()
	if err != nil {
		_ = c.Close()
		return
	}

	var pqShared, pqCT []byte
	var pqLevel string
	switch len(ch.PQEncapKey) {
	case acrypto.MLKEM1024EncapKeySize:
		ssPQ, ctPQ, perr := acrypto.EncapsulatePQ1024(ch.PQEncapKey)
		if perr != nil {
			_ = c.Close()
			return
		}
		pqShared = ssPQ
		pqCT = ctPQ
		pqLevel = "mlkem1024"
	case acrypto.MLKEM768EncapKeySize:
		ssPQ, ctPQ, perr := acrypto.EncapsulatePQ(ch.PQEncapKey)
		if perr != nil {
			_ = c.Close()
			return
		}
		pqShared = ssPQ
		pqCT = ctPQ
		pqLevel = "mlkem768"
	}

	earlyAccepted := false
	if ch.Version == proto.VersionV5 && ch.Mode == carrier.ModeZeroRTT && len(ch.Ticket) > 0 {
		now := time.Now()
		if td, terr := acrypto.OpenTicket(s.psk, ch.Ticket, now); terr == nil && s.ticketReplay != nil && s.ticketReplay.CheckAndBurn(td.TicketID, now) {
			earlyAccepted = true
		}
	}

	shBytes := carrier.EncodeServerHello(carrier.ServerHello{
		Version:       ch.Version,
		Status:        carrier.StatusOK,
		PubKey:        kp.Public,
		PQCiphertext:  pqCT,
		TranscriptV4:  ch.TranscriptV4 || ch.Version == proto.VersionV5,
		EarlyAccepted: earlyAccepted,
	}, ch.SessionID, s.psk)

	var transcriptHash []byte
	if ch.TranscriptV4 || ch.Version == proto.VersionV5 {
		th := acrypto.ComputeTranscriptHash(helloBytes, shBytes)
		transcriptHash = th[:]
	}

	var cipher *acrypto.SessionCipher
	if ch.Version == proto.VersionV5 {
		cipher, err = acrypto.DeriveSessionCipherV5(s.psk, kp.Private, ch.PubKey, pqShared, pqLevel, transcriptHash, ch.SessionID, true, ch.CipherID)
	} else {
		cipher, err = acrypto.DeriveSessionCipherV4(s.psk, kp.Private, ch.PubKey, pqShared, pqLevel, transcriptHash, ch.SessionID, true, ch.CipherID)
	}
	if err != nil {
		_ = c.Close()
		return
	}

	if err := c.WritePacket(shBytes); err != nil {
		_ = c.Close()
		return
	}

	now := time.Now()
	ss := &serverSession{
		createdAt:  now,
		lastActive: now,
		udpFlows:   make(map[uint32]*udpRelay),
	}
	sess := session.New(
		ch.SessionID,
		cipher,
		true,
		func(ctx context.Context, st *session.Stream, addr proto.Address) error {
			return s.handleTCPStream(ctx, ss, st, addr)
		},
		func(flowID uint32, addr proto.Address, payload []byte) {
			s.handleUDPPacket(ss, flowID, addr, payload)
		},
	)
	// Apply current server padding & window profile and wire bidirectional live config sync!
	curCfg := s.getSyncConfig()
	switch curCfg.PaddingMode {
	case "off":
		sess.SetMaxPad(0)
	case "stealth":
		sess.SetMaxPad(96)
	default:
		sess.SetMaxPad(session.DefaultMaxPad)
	}
	sess.SetWindowProfile(curCfg.WindowProfile)
	sess.SetStripedMode(curCfg.StripedMode)
	sess.SetMorphMode(curCfg.MorphMode)
	sess.SetRedundantCtrl(curCfg.RedundantCtrl)
	sess.SetFECMode(curCfg.FECMode)
	sess.SetAsymmetricSwarm(curCfg.AsymmetricSwarm)
	// Per-session authenticated ClientHello tuning TLV always wins over server defaults from packet 0!
	if ch.Tuning.Present {
		sess.ApplyRuntimeTuning(ch.Tuning)
	}
	sess.SetZeroRTTUsed(earlyAccepted)
	if cipher.IsV5() && curCfg.ZeroRTT {
		if blob, _, terr := acrypto.SealTicket(s.psk, cipher.MasterSecret(), ch.CipherID, pqLevel); terr == nil {
			go func(b []byte) {
				time.Sleep(50 * time.Millisecond)
				_ = sess.SendTicket(b)
			}(blob)
		}
	}
	sess.SetConfigSyncHandler(func(payload []byte) {
		var patch SyncPatch
		if err := json.Unmarshal(payload, &patch); err == nil {
			if patch.Pull {
				if raw, merr := json.Marshal(s.getSyncConfig()); merr == nil {
					_ = sess.SendConfigSync(raw)
				}
				return
			}
			updated, err := s.applySyncPatch(patch, ch.SessionID, true, false)
			if err == nil {
				updated.SyncAckSeq = patch.SyncSeq
				if raw, merr := json.Marshal(updated); merr == nil {
					_ = sess.SendConfigSync(raw)
				}
			}
		}
	})
	ss.sess = sess

	s.mu.Lock()
	prevSS := s.sessions[ch.SessionID]
	s.sessions[ch.SessionID] = ss
	s.mu.Unlock()
	if prevSS != nil && prevSS != ss {
		go s.closeServerSession(prevSS)
	}

	done := make(chan struct{})
	sess.AttachCarrier(c, func(_ carrier.Conn, _ error) {
		s.touchSession(ch.SessionID)
		close(done)
	})
	// Push Railway settings down to legacy clients ONLY if settings were explicitly modified
	// and the client did not supply per-session handshake tuning (prevents overwriting client settings on connect!).
	if !ch.Tuning.Present {
		go func() {
			time.Sleep(150 * time.Millisecond)
			s.cfgMu.RLock()
			modified := s.cfgModified
			s.cfgMu.RUnlock()
			if !modified {
				return
			}
			if raw, err := json.Marshal(s.getSyncConfig()); err == nil {
				_ = sess.SendConfigSync(raw)
			}
		}()
	}
	<-done
}

func (s *Server) handleTCPStream(ctx context.Context, ss *serverSession, st *session.Stream, addr proto.Address) error {
	s.cfgMu.RLock()
	blockDoT := s.blockDoT
	dialTimeoutSec := s.dialTimeoutSec
	s.cfgMu.RUnlock()
	blocker := s.activeBlocker()
	if dialTimeoutSec < 3 {
		dialTimeoutSec = 10
	}

	if blockDoT && addr.Port == 853 {
		return errors.New("dot blocked")
	}

	var firstChunk []byte
	if blocker != nil && blocker.Enabled() {
		if blocker.IsBlocked(addr.Host) {
			s.adblockMgr.RecordBlocked(addr.Host)
			ss.sess.RecordBlockedConn(addr.Host, addr.Port)
			return errors.New("blocked by adblock")
		}
		if addr.Port == 443 && net.ParseIP(addr.Host) != nil {
			peekBuf := make([]byte, 2048)
			_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := st.Read(peekBuf)
			_ = st.SetReadDeadline(time.Time{})
			if err != nil {
				return err
			}
			firstChunk = peekBuf[:n]
			if sni, ok := adblock.ExtractTLSSNI(firstChunk); ok && blocker.IsBlocked(sni) {
				s.adblockMgr.RecordBlocked(sni)
				ss.sess.RecordBlockedConn(sni, addr.Port)
				return errors.New("blocked by sni adblock")
			}
		}
	}

	ss.sess.MarkServerUpstreamTelemetryAvailable()
	dialDur := time.Duration(dialTimeoutSec) * time.Second
	dialCtx, cancel := context.WithTimeout(ctx, dialDur)
	defer cancel()

	tDialStart := carrier.MonotonicNowNs()
	remote, err := s.guard.DialTCP(dialCtx, addr.Host, addr.Port, dialDur)
	if err != nil {
		return err
	}
	if dialElapsed := time.Duration(carrier.MonotonicNowNs() - tDialStart); dialElapsed >= 0 {
		ss.sess.RecordServerConnect(dialElapsed)
	}
	tConnReady := carrier.MonotonicNowNs()
	var firstReqMonoNs atomic.Int64
	var firstRespRecorded atomic.Bool
	stopRemoteWatch := context.AfterFunc(ctx, func() { _ = remote.Close() })
	defer stopRemoteWatch()
	ss.sess.ConfirmStreamOpen(st)

	if len(firstChunk) > 0 {
		firstReqMonoNs.CompareAndSwap(0, carrier.MonotonicNowNs())
		if _, err := remote.Write(firstChunk); err != nil {
			_ = remote.Close()
			return err
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			nr, rerr := st.Read(buf)
			if nr > 0 {
				firstReqMonoNs.CompareAndSwap(0, carrier.MonotonicNowNs())
				if _, werr := remote.Write(buf[:nr]); werr != nil {
					_ = remote.Close()
					_ = st.Close()
					return
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					// Client sent FrameStreamRst (e.g. left browser mid-speedtest) -> kill remote immediately!
					_ = remote.Close()
					_ = st.Close()
					return
				}
				break
			}
		}
		if tc, ok := remote.(*net.TCPConn); ok {
			if err := tc.CloseWrite(); err != nil {
				_ = remote.Close()
				_ = st.Close()
			}
		}
	}()

	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		buf := *bufPtr
		// Read first chunk to capture server-monotonic upstream reply latency before steady-state copy.
		nr, rerr := remote.Read(buf)
		if nr > 0 {
			if firstRespRecorded.CompareAndSwap(false, true) {
				startNs := firstReqMonoNs.Load()
				if startNs == 0 {
					startNs = tConnReady
				}
				dur := time.Duration(carrier.MonotonicNowNs() - startNs)
				if dur < 0 {
					dur = 0
				}
				ss.sess.RecordUpstreamReply(dur)
			}
			if _, werr := st.Write(buf[:nr]); werr != nil {
				_ = remote.Close()
				_ = st.Close()
				return
			}
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			_ = remote.Close()
			_ = st.Close()
			return
		}
		if rerr == nil {
			_, cerr := io.CopyBuffer(st, remote, buf)
			if cerr != nil {
				_ = remote.Close()
				_ = st.Close()
				return
			}
		}
		if err := st.CloseWrite(); err != nil {
			_ = remote.Close()
			_ = st.Close()
		}
	}()

	wg.Wait()
	_ = remote.Close()
	_ = st.Close()
	return nil
}

// resolveUDP53 serves cached DNS responses in <0.1ms, blocks ad domains via NXDOMAIN when enabled,
// deduplicates concurrent identical queries, and races upstream DNS servers with a 75ms stagger.
func (s *Server) resolveUDP53(ss *serverSession, flowID uint32, origAddr proto.Address, query []byte, upstreams []string) {
	s.resolveUDP53Reply(query, upstreams,
		func(qname string) { ss.sess.RecordBlockedConn(qname, 53) },
		func(resp []byte) { _ = ss.sess.SendUDP(flowID, origAddr.Host, origAddr.Port, resp) },
	)
}

func (s *Server) resolveUDP53Reply(query []byte, upstreams []string, onBlocked func(string), sendReply func([]byte)) {
	s.dnsQueries.Add(1)

	s.cfgMu.RLock()
	filterAAAA := s.filterAAAA
	s.cfgMu.RUnlock()
	blocker := s.activeBlocker()

	if blocker != nil && blocker.Enabled() {
		if qname, ok := adblock.ExtractDNSQueryName(query); ok && blocker.IsBlocked(qname) {
			s.adblockMgr.RecordBlocked(qname)
			if onBlocked != nil {
				onBlocked(qname)
			}
			if nx := adblock.BuildNXDomain(query); nx != nil {
				sendReply(nx)
			}
			return
		}
	}

	if filterAAAA && adns.IsAAAAQuery(query) {
		s.dnsAAAAFiltered.Add(1)
		if empty := adns.BuildEmptyNoError(query); empty != nil {
			sendReply(empty)
		}
		return
	}

	if cached, ok, needsRefresh := s.udpDNSCache.GetSWR(query); ok {
		s.dnsCacheHits.Add(1)
		sendReply(cached)
		if needsRefresh {
			qCopy := append([]byte(nil), query...)
			ups := append([]string(nil), upstreams...)
			go s.refreshUDP53Background(qCopy, ups)
		}
		return
	}
	cacheGen := s.udpDNSCache.Gen()

	// Singleflight deduplication keyed by normalized question bytes (everything after 2-byte TxID)
	var sfKey string
	if len(query) > 12 {
		sfKey = string(query[2:])
		s.dnsInflightMu.Lock()
		if call, ok := s.dnsInflight[sfKey]; ok {
			s.dnsInflightMu.Unlock()
			<-call.done
			if len(call.resp) >= 12 {
				out := make([]byte, len(call.resp))
				copy(out, call.resp)
				out[0] = query[0]
				out[1] = query[1]
				sendReply(out)
			}
			return
		}
		call := &dnsInflight{done: make(chan struct{})}
		s.dnsInflight[sfKey] = call
		s.dnsInflightMu.Unlock()
		defer func() {
			close(call.done)
			s.dnsInflightMu.Lock()
			delete(s.dnsInflight, sfKey)
			s.dnsInflightMu.Unlock()
		}()
	}

	select {
	case s.dnsSem <- struct{}{}:
		defer func() { <-s.dnsSem }()
	default:
		return // drop gracefully under DNS flood
	}

	qctx, qcancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer qcancel()
	resCh := make(chan []byte, len(upstreams))
	for i, upstream := range upstreams {
		go func(idx int, addr string) {
			if idx > 0 {
				t := time.NewTimer(time.Duration(idx) * 75 * time.Millisecond)
				select {
				case <-t.C:
				case <-qctx.Done():
					t.Stop()
					return
				}
			}
			resp, err := adns.QueryUpstream(qctx, addr, query)
			if err != nil || len(resp) < 12 || (resp[2]&0x80) == 0 {
				return
			}
			select {
			case resCh <- resp:
			default:
			}
		}(i, upstream)
	}

	select {
	case resp := <-resCh:
		qcancel()
		s.udpDNSCache.PutIfGen(cacheGen, query, resp)
		if sfKey != "" {
			s.dnsInflightMu.Lock()
			if call, ok := s.dnsInflight[sfKey]; ok {
				call.resp = resp
			}
			s.dnsInflightMu.Unlock()
		}
		sendReply(resp)
	case <-qctx.Done():
	}
}

// refreshUDP53Background asynchronously refreshes a stale-while-revalidate UDP DNS cache entry
// using singleflight deduplication and the bounded DNS semaphore.
func (s *Server) refreshUDP53Background(query []byte, upstreams []string) {
	if len(query) <= 12 || len(upstreams) == 0 {
		return
	}
	sfKey := string(query[2:])
	s.dnsInflightMu.Lock()
	if _, ok := s.dnsInflight[sfKey]; ok {
		s.dnsInflightMu.Unlock()
		return
	}
	call := &dnsInflight{done: make(chan struct{})}
	s.dnsInflight[sfKey] = call
	s.dnsInflightMu.Unlock()
	defer func() {
		close(call.done)
		s.dnsInflightMu.Lock()
		delete(s.dnsInflight, sfKey)
		s.dnsInflightMu.Unlock()
	}()

	select {
	case s.dnsSem <- struct{}{}:
		defer func() { <-s.dnsSem }()
	default:
		return
	}

	cacheGen := s.udpDNSCache.Gen()
	qctx, qcancel := context.WithTimeout(context.Background(), 2000*time.Millisecond)
	defer qcancel()
	for _, upstream := range upstreams {
		resp, err := adns.QueryUpstream(qctx, upstream, query)
		if err == nil && len(resp) >= 12 && (resp[2]&0x80) != 0 {
			s.udpDNSCache.PutIfGen(cacheGen, query, resp)
			s.dnsInflightMu.Lock()
			call.resp = resp
			s.dnsInflightMu.Unlock()
			return
		}
	}
}

func (s *Server) handleUDPPacket(ss *serverSession, flowID uint32, addr proto.Address, payload []byte) {
	s.cfgMu.RLock()
	blockDoT := s.blockDoT
	upstreams := s.upstreamDNS
	quicMode := s.quicMode
	s.cfgMu.RUnlock()
	blocker := s.activeBlocker()

	if blockDoT && addr.Port == 853 {
		return
	}

	if addr.Port == 53 && len(upstreams) > 0 {
		qCopy := append([]byte(nil), payload...)
		go s.resolveUDP53(ss, flowID, addr, qCopy, upstreams)
		return
	}

	if blocker != nil && blocker.Enabled() && net.ParseIP(addr.Host) == nil && blocker.IsBlocked(addr.Host) {
		s.adblockMgr.RecordBlocked(addr.Host)
		ss.sess.RecordBlockedConn(addr.Host, addr.Port)
		return
	}

	if quicMode == "dns_only" || ((quicMode == "force_tcp" || quicMode == "auto") && addr.Port == 443) {
		return
	}

	// Fast-path: check cached relay destination or inline IP literal with zero DNS blocking
	// so QUIC/UDP image bursts never stall session.readLoop for concurrent TCP streams!
	ss.udpMu.Lock()
	relay, ok := ss.udpFlows[flowID]
	if ok && relay.dstAddr != nil && relay.dstHost == addr.Host && relay.dstPort == addr.Port {
		relay.lastActive = time.Now()
		dst := relay.dstAddr
		conn := relay.conn
		ss.udpMu.Unlock()
		_, _ = conn.WriteToUDP(payload, dst)
		return
	}
	ss.udpMu.Unlock()

	if ip := net.ParseIP(addr.Host); ip != nil {
		if !s.guard.AllowPrivate && netguard.IsBlockedIP(ip) {
			return
		}
		s.sendValidatedUDP(ss, flowID, addr.Host, addr.Port, ip, payload)
		return
	}

	// Offload domain DNS resolution off session.readLoop
	pktCopy := append([]byte(nil), payload...)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ip, err := s.guard.ResolveAndValidate(ctx, addr.Host)
		cancel()
		if err != nil {
			return
		}
		s.sendValidatedUDP(ss, flowID, addr.Host, addr.Port, ip, pktCopy)
	}()
}

func (s *Server) sendValidatedUDP(ss *serverSession, flowID uint32, host string, port uint16, ip net.IP, payload []byte) {
	dst := &net.UDPAddr{IP: ip, Port: int(port)}
	ss.udpMu.Lock()
	if ss.closed {
		ss.udpMu.Unlock()
		return
	}
	relay, ok := ss.udpFlows[flowID]
	if !ok {
		if len(ss.udpFlows) >= maxServerUDP {
			ss.udpMu.Unlock()
			return
		}
		udpConn, err := net.ListenUDP("udp", nil)
		if err != nil {
			ss.udpMu.Unlock()
			return
		}
		_ = udpConn.SetReadBuffer(1 << 20)
		_ = udpConn.SetWriteBuffer(1 << 20)
		rctx, rcancel := context.WithCancel(context.Background())
		relay = &udpRelay{
			conn:       udpConn,
			lastActive: time.Now(),
			cancel:     rcancel,
			dstHost:    host,
			dstPort:    port,
			dstAddr:    dst,
		}
		ss.udpFlows[flowID] = relay
		go s.udpReadLoop(rctx, ss, flowID, relay)
	} else {
		relay.lastActive = time.Now()
		relay.dstHost = host
		relay.dstPort = port
		relay.dstAddr = dst
	}
	conn := relay.conn
	ss.udpMu.Unlock()

	_, _ = conn.WriteToUDP(payload, dst)
}

func (s *Server) udpReadLoop(ctx context.Context, ss *serverSession, flowID uint32, relay *udpRelay) {
	defer func() {
		relay.cancel()
		_ = relay.conn.Close()
		ss.udpMu.Lock()
		if ss.udpFlows[flowID] == relay {
			delete(ss.udpFlows, flowID)
		}
		ss.udpMu.Unlock()
	}()

	buf := make([]byte, 16*1024)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = relay.conn.SetReadDeadline(time.Now().Add(serverUDPIdleTTL))
		n, src, err := relay.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if src == nil || (!s.guard.AllowPrivate && netguard.IsBlockedIP(src.IP)) {
			continue
		}
		ss.udpMu.Lock()
		relay.lastActive = time.Now()
		ss.udpMu.Unlock()

		_ = ss.sess.SendUDP(flowID, src.IP.String(), uint16(src.Port), buf[:n])
	}
}

func (s *Server) touchSession(id [16]byte) {
	s.mu.Lock()
	if ss, ok := s.sessions[id]; ok {
		ss.lastActive = time.Now()
	}
	s.mu.Unlock()
}

func (s *Server) gcLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			s.cfgMu.RLock()
			ttlSec := s.sessionTTLSec
			s.cfgMu.RUnlock()
			if ttlSec < 30 {
				ttlSec = 90
			}
			ttl := time.Duration(ttlSec) * time.Second
			var expired []*serverSession
			s.mu.Lock()
			for id, ss := range s.sessions {
				if ss.sess.ActiveCarriers() == 0 && now.Sub(ss.lastActive) > ttl {
					delete(s.sessions, id)
					expired = append(expired, ss)
				}
			}
			s.mu.Unlock()
			for _, target := range expired {
				go s.closeServerSession(target)
			}
		}
	}
}

func parseUpstreams(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{"94.140.14.14:53", "94.140.15.15:53"}
	}
	if strings.EqualFold(strings.TrimSpace(raw), "off") {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if adns.IsEncryptedUpstream(p) {
			out = append(out, p)
			continue
		}
		if !strings.Contains(p, ":") {
			p += ":53"
		}
		out = append(out, p)
	}
	return out
}

func main() {
	// Keep production container stdout/stderr completely silent unless DEBUG_LOGS=1 is explicitly set.
	debugLogs, _ := strconv.ParseBool(os.Getenv("DEBUG_LOGS"))
	if !debugLogs {
		log.SetOutput(io.Discard)
	}

	psk := strings.TrimSpace(os.Getenv("AETHER_PSK"))
	if psk == "" {
		if debugLogs {
			log.Fatal("AETHER_PSK environment variable is required")
		}
		os.Exit(1)
	}
	adminKey := os.Getenv("ADMIN_KEY")
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	tunnelPath := os.Getenv("TUNNEL_PATH")
	if tunnelPath == "" {
		tunnelPath = "/ws/sync"
	}
	if !strings.HasPrefix(tunnelPath, "/") {
		tunnelPath = "/" + tunnelPath
	}
	allowPrivate, _ := strconv.ParseBool(os.Getenv("ALLOW_PRIVATE"))
	adblockSNI := true
	if v := os.Getenv("ADBLOCK_SNI"); v != "" {
		adblockSNI, _ = strconv.ParseBool(v)
	}
	blockDoT := true
	if v := os.Getenv("BLOCK_DOT"); v != "" {
		blockDoT, _ = strconv.ParseBool(v)
	}
	upstreamDNS := parseUpstreams(os.Getenv("UPSTREAM_DNS"))
	decoyURL := os.Getenv("DECOY_URL")

	srv := NewServer(psk, adminKey, tunnelPath, allowPrivate, adblockSNI, blockDoT, upstreamDNS, decoyURL)
	h2s := &http2.Server{
		MaxConcurrentStreams:         1024,
		MaxReadFrameSize:             256 * 1024,
		MaxUploadBufferPerConnection: 16 << 20,
		MaxUploadBufferPerStream:     4 << 20,
		ReadIdleTimeout:              30 * time.Second,
		PingTimeout:                  10 * time.Second,
		IdleTimeout:                  120 * time.Second,
	}
	httpSrv := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           h2c.NewHandler(srv, h2s),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	if debugLogs {
		httpSrv.ErrorLog = nil
	}

	go func() {
		if debugLogs {
			log.Printf("[service] v%s listening on 0.0.0.0:%s", serverVersion, port)
		}
		ln, lerr := listenServerTCP("0.0.0.0:" + port)
		if lerr != nil {
			if debugLogs {
				log.Fatalf("server listen error: %v", lerr)
			}
			os.Exit(1)
		}
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			if debugLogs {
				log.Fatalf("server error: %v", err)
			}
			os.Exit(1)
		}
	}()

	// Optional embedded Cloudflare Tunnel connector (supports CF_TUNNEL_TOKEN env OR live Dashboard override!).
	var localH2Once sync.Once
	var localH2Mu sync.Mutex
	var localH2Srv *http.Server
	ensureLocalH2 := func() {
		localH2Once.Do(func() {
			s := startLocalH2Listener(srv, h2s, debugLogs)
			localH2Mu.Lock()
			localH2Srv = s
			localH2Mu.Unlock()
		})
	}
	srv.cfMgr = NewCloudflaredManager(srv.psk, srv.store, debugLogs, ensureLocalH2)
	srv.cfMgr.SetHostsCallback(srv.mergeDiscoveredCFHosts)
	srv.cfMgr.StartIfConfigured()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	if srv.cfMgr != nil {
		srv.cfMgr.Stop()
	}
	srv.CloseAll()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	localH2Mu.Lock()
	lh2 := localH2Srv
	localH2Mu.Unlock()
	if lh2 != nil {
		_ = lh2.Shutdown(ctx)
	}
	_ = httpSrv.Shutdown(ctx)
}

func (s *Server) mergeDiscoveredCFHosts(hosts []string) {
	if len(hosts) == 0 {
		return
	}
	s.cfgMu.Lock()
	combined := make([]string, 0, len(s.domainPool)+len(hosts))
	combined = append(combined, s.domainPool...)
	combined = append(combined, hosts...)
	s.domainPool = parseDomainPool(combined)
	if s.mainDomain == "" {
		// Prefer a non-up/non-down hostname as Main if present, else the first discovered host.
		picked := ""
		for _, h := range hosts {
			low := strings.ToLower(h)
			if !strings.HasPrefix(low, "up.") && !strings.HasPrefix(low, "ul.") &&
				!strings.HasPrefix(low, "down.") && !strings.HasPrefix(low, "dl.") {
				picked = h
				break
			}
		}
		if picked == "" {
			picked = hosts[0]
		}
		s.mainDomain = cleanDomainValue(picked)
	}
	if s.uploadDomain == "" {
		for _, h := range hosts {
			low := strings.ToLower(h)
			if strings.HasPrefix(low, "up.") || strings.HasPrefix(low, "ul.") || strings.HasPrefix(low, "tx.") {
				s.uploadDomain = cleanDomainValue(h)
				break
			}
		}
	}
	if s.downloadDomain == "" {
		for _, h := range hosts {
			low := strings.ToLower(h)
			if strings.HasPrefix(low, "down.") || strings.HasPrefix(low, "dl.") || strings.HasPrefix(low, "rx.") {
				s.downloadDomain = cleanDomainValue(h)
				break
			}
		}
	}
	s.cfgMu.Unlock()
}

func normalizeDomainMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "split") {
		return "split"
	}
	return "main"
}

func cleanDomainValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return strings.ToLower(strings.TrimSuffix(u.Host, "."))
		}
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func parseDomainPool(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ';' || r == ' ' || r == '\t'
		}) {
			d := cleanDomainValue(tok)
			if d == "" {
				continue
			}
			if _, dup := seen[d]; dup {
				continue
			}
			seen[d] = struct{}{}
			out = append(out, d)
			if len(out) >= 16 {
				return out
			}
		}
	}
	return out
}

func addToDomainPool(pool []string, dom string) []string {
	d := cleanDomainValue(dom)
	if d == "" {
		return pool
	}
	for _, existing := range pool {
		if strings.EqualFold(existing, d) {
			return pool
		}
	}
	if len(pool) >= 16 {
		return pool
	}
	return append(pool, d)
}
