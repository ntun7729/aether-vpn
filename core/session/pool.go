package session

import (
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/phantom"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/quanta"
	"github.com/aether-vpn/aether/core/spectra"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

var rotatePathsList = []string{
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

var (
	strataTCPPool  = []string{"ws", "vortex", "ws", "ws"}
	strataQUICPool = []string{"h3", "vortex", "ws", "ws"}
)

func isTCPOnlyURL(raw string) bool {
	low := strings.ToLower(raw)
	return strings.Contains(low, ".railway.app") || strings.Contains(low, ".onrender.com") ||
		strings.HasPrefix(low, "ws://") || strings.HasPrefix(low, "http://") ||
		strings.Contains(low, "127.0.0.1") || strings.Contains(low, "localhost")
}

// strataPlanForSlot maps a Strata carrier slot index to its (transport, plane, asymmetricRole).
// Total sockets ALWAYS equal targetCarriers (never 4xN socket explosion!) and strictly honor ALPNMode.
func strataPlanForSlot(ep carrier.Endpoint, slotIdx, totalCarriers int, asym bool) (transport, plane, role string) {
	alpn := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
	tcpOnly := isTCPOnlyURL(ep.URL)

	switch {
	case totalCarriers <= 1:
		plane = "bulk"
	case slotIdx == 0:
		plane = "express"
	case slotIdx == 1 && totalCarriers >= 3:
		plane = "media"
	default:
		plane = "bulk"
	}

	switch alpn {
	case "h2":
		transport = "vortex"
	case "h3", "http/3", "http3", "quic":
		if tcpOnly {
			transport = "vortex"
		} else {
			transport = "h3"
		}
	case "http/1.1", "http1", "h1":
		transport = "ws"
	default: // "auto": full heterogeneous Multi-ALPN Swarm!
		if totalCarriers <= 1 {
			transport = "vortex"
		} else {
			switch plane {
			case "express":
				if tcpOnly {
					transport = "ws"
				} else {
					transport = "h3"
				}
			case "media":
				transport = "vortex"
			default:
				transport = "ws"
			}
		}
	}

	role = RoleBoth
	if asym && totalCarriers >= 3 {
		switch plane {
		case "media":
			role = RoleUL
		case "bulk":
			role = RoleDL
		}
	}
	return transport, plane, role
}

// ClientConfig configures the multi-endpoint Aether client manager.
type ClientConfig struct {
	PSK               string             `json:"psk"`
	Endpoints         []carrier.Endpoint `json:"endpoints"`                  // Ordered by priority: Railway (0), CF Worker / Render (1)
	Carriers          int                `json:"carriers"`                   // Parallel carriers per session (1..8, default 4)
	Cipher            string             `json:"cipher"`                     // xchacha20-poly1305 | aes-256-gcm | aes-128-gcm | chacha20-poly1305 | none
	PaddingMode       string             `json:"padding_mode"`               // balanced (default) | stealth | off
	WindowProfile     string             `json:"window_profile"`             // max (default) | balanced | gaming
	StripedMode       string             `json:"striped_mode"`               // pinned (default) | smart | striped
	MorphMode         string             `json:"morph_mode,omitempty"`       // off (default) | https | video | phantom
	RedundantCtrl     bool               `json:"redundant_ctrl"`             // Mirror tiny control/DNS frames across 2 fast carriers
	FECMode           string             `json:"fec_mode,omitempty"`         // auto (default) | off | always
	TOTPPaths         bool               `json:"totp_paths"`                 // HMAC-TOTP 5-min rotating camouflage paths
	ZeroRTT           *bool              `json:"zero_rtt,omitempty"`         // Enable v5 0-RTT encrypted resumption tickets (default true)
	AsymmetricSwarm   *bool              `json:"asymmetric_swarm,omitempty"` // Split UL/DL across separate swarm carriers (default true in phantom)
	ChaffMode         string             `json:"chaff_mode"`                 // off (default) | light | heavy
	RotatePaths       bool               `json:"rotate_paths"`               // Rotate camouflage endpoint path per carrier
	ConnRotateSec     int                `json:"conn_rotate_sec"`            // 0=auto (75s for SSE only), -1=off, >0=rotate ALL protocols every N sec
	PingIntervalSec   int                `json:"ping_interval_sec"`          // 10 | 15 (default) | 30 | 60
	RekeyIntervalMin  int                `json:"rekey_interval_min"`         // 0=off, 2 | 5 | 10 (default) | 30
	DialTimeoutSec    int                `json:"dial_timeout_sec"`           // 5 | 8 (default) | 15
	AutoReturnPrimary *bool              `json:"auto_return_primary"`        // Auto-switch back to primary when it recovers (default true)
	AutoHealIP        *bool              `json:"auto_heal_ip,omitempty"`     // Silent background Clean-IP auto-heal on RTT spike/stall (default true)
	ShadowProbe       *bool              `json:"shadow_probe,omitempty"`     // Bounded internal background shadow probe for adaptive H3/H2 (nil inherits env/package default)
	H2CWNDReuse       *bool              `json:"h2_cwnd_reuse,omitempty"`    // Reuse idle clean-EOF H2 lane CWND for sequential downloads (nil inherits env/package default)
	PQEnabled         *bool              `json:"pq_enabled"`                 // Post-Quantum Hybrid X25519 + ML-KEM-768/1024 (default true)
	PQLevel           string             `json:"pq_level,omitempty"`         // "768" (default) | "1024" | "off"
	IdlePower         bool               `json:"idle_power"`                 // Auto-scale carriers N->1 when idle >60s
	GamingMode        bool               `json:"gaming_mode"`                // Anti-bufferbloat QoS + Spectra anti-loss Gaming UDP mirroring
	DialTimeout       time.Duration      `json:"-"`
	MaxPad            int                `json:"max_pad"`
	OnConfigSync      ConfigSyncHandler  `json:"-"`
}

func paddingBytesForMode(mode string, fallback int) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off", "none":
		return 0
	case "stealth", "high":
		return 96
	case "balanced", "default":
		return DefaultMaxPad
	default:
		if fallback > 0 {
			return fallback
		}
		return DefaultMaxPad
	}
}

// ClientManager maintains a resilient Aether Session across multiple carriers and endpoints,
// with instant Wi-Fi<->5G roaming (TriggerRoaming) and automatic recovery back to primary.
type ClientManager struct {
	cfg   ClientConfig
	psk   []byte
	onUDP UDPHandler

	mu          sync.RWMutex
	failoverMu  sync.Mutex
	sess        *Session
	phantomSess *phantom.Session
	quantaSess  *quanta.ClientSession
	spectraSess *spectra.ClientSession
	epIndex     int

	lastActivity      atomic.Int64
	idleMode          atomic.Bool
	idlePower         atomic.Bool
	autoReturnPrimary atomic.Bool
	autoHealIP        atomic.Bool
	shadowProbeMode   atomic.Int32 // 0=inherit, 1=off, 2=on
	h2CWNDReuseMode   atomic.Int32 // 0=inherit, 1=off, 2=on
	// Test-only barrier hooks invoked between dial snapshot and m.mu publication.
	beforeInstallSpectraHook func(*spectra.ClientSession)
	beforeInstallQuantaHook  func(*quanta.ClientSession)
	autoHealing              atomic.Bool
	autoHeals                atomic.Uint64
	healedIP                 atomic.Value // string
	connRotateSec            atomic.Int64
	pingIntervalSec          atomic.Int64
	rekeyIntervalMin         atomic.Int64
	chaffMode                atomic.Value // string: off | light | heavy
	chaffWakeCh              chan struct{}
	pathSeq                  atomic.Uint64
	hybridSeq                atomic.Uint64
	inFlightDials            atomic.Int32
	lastRoamNs               atomic.Int64
	roaming                  atomic.Bool
	recoveringPrimary        atomic.Bool

	// Structured roaming transition state & generation fencing so clients (Android/UI)
	// only report Connected after a matching new-path handshake confirms.
	roamStateMu        sync.Mutex
	roamGen            uint64
	roamConfirmedGen   uint64
	roamCommandID      int64
	roamState          string // ""/"connected" | "reconnecting" | "failed" | "stopped"
	roamDebounceWindow time.Duration
	roamCancel         context.CancelFunc
	roamRecoverFn      func(ctx context.Context, gen uint64) error
	roamFailoverFn     func(ctx context.Context, gen uint64) error

	// Optional carrier rotation reservation & v3 drain coalescing (failure recovery is exempt).
	optRotMu             sync.Mutex
	optRotInFlight       bool
	optRotWaitingDrain   bool
	optRotPending        *optionalRotationReq
	optRotBatchesStarted atomic.Uint64
	optRotCoalesced      atomic.Uint64
	dialExtraCarrierFn   func(*Session, carrier.Endpoint) (uint64, error)

	// Standalone PHANTOM & legacy v5 0-RTT ticket cache
	ticketMu         sync.Mutex
	cachedTicket     []byte
	v5Downgraded     map[string]bool
	phantomTicket    []byte
	phantomRoot      [32]byte
	phantomLaneSeq   atomic.Uint32
	phantomFailovers atomic.Uint64
	quantaFailovers  atomic.Uint64
	spectraFailovers atomic.Uint64
	v5Failovers      atomic.Uint64
	archivedTx       atomic.Uint64
	archivedRx       atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc
	closed atomic.Bool
}

// NewClientManager creates a ClientManager and sorts endpoints by Priority.
func NewClientManager(cfg ClientConfig, onUDP UDPHandler) (*ClientManager, error) {
	if cfg.PSK == "" {
		return nil, errors.New("aether: PSK is required")
	}
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("aether: at least one endpoint is required")
	}
	if cfg.Carriers <= 0 {
		cfg.Carriers = 3
	}
	if cfg.Carriers > 8 {
		cfg.Carriers = 8
	}
	if cfg.DialTimeout <= 0 {
		if cfg.DialTimeoutSec > 0 {
			sec := cfg.DialTimeoutSec
			if sec < 3 {
				sec = 3
			}
			if sec > 30 {
				sec = 30
			}
			cfg.DialTimeout = time.Duration(sec) * time.Second
		} else {
			cfg.DialTimeout = 8 * time.Second
		}
	}

	eps := make([]carrier.Endpoint, len(cfg.Endpoints))
	copy(eps, cfg.Endpoints)
	sort.SliceStable(eps, func(i, j int) bool {
		return eps[i].Priority < eps[j].Priority
	})
	// When the user explicitly chose QUIC/HTTP3 (h3, quic, or ALPN=h3), automatically prioritize
	// UDP/443 QUIC-capable endpoints (e.g. Cloudflare) ahead of TCP-only PaaS hosts (Railway/Render)
	// so QUIC runs natively over UDP/443 instead of timing out on Railway and downgrading!
	if len(eps) > 1 {
		wantQUIC := func(e carrier.Endpoint) bool {
			tr := strings.ToLower(strings.TrimSpace(e.Transport))
			al := strings.ToLower(strings.TrimSpace(e.ALPNMode))
			op := transportpolicy.NormalizeOuterPolicy(e.OuterPolicy)
			return tr == "h3" || tr == "quic" || tr == "quic_multi" ||
				al == "h3" || al == "http/3" || al == "http3" ||
				op == transportpolicy.OuterRequireH3 || op == transportpolicy.OuterPreferH3
		}
		if wantQUIC(eps[0]) {
			sort.SliceStable(eps, func(i, j int) bool {
				return !isTCPOnlyURL(eps[i].URL) && isTCPOnlyURL(eps[j].URL)
			})
		}
	}
	cfg.Endpoints = eps

	ctx, cancel := context.WithCancel(context.Background())
	cm := &ClientManager{
		cfg:          cfg,
		psk:          []byte(cfg.PSK),
		onUDP:        onUDP,
		chaffWakeCh:  make(chan struct{}, 1),
		v5Downgraded: make(map[string]bool),
		ctx:          ctx,
		cancel:       cancel,
	}
	cm.lastActivity.Store(time.Now().Unix())
	cm.idlePower.Store(cfg.IdlePower)
	cm.autoReturnPrimary.Store(cfg.AutoReturnPrimary == nil || *cfg.AutoReturnPrimary)
	cm.autoHealIP.Store(cfg.AutoHealIP == nil || *cfg.AutoHealIP)
	if cfg.ShadowProbe != nil {
		if *cfg.ShadowProbe {
			cm.shadowProbeMode.Store(2)
		} else {
			cm.shadowProbeMode.Store(1)
		}
	}
	if cfg.H2CWNDReuse != nil {
		if *cfg.H2CWNDReuse {
			cm.h2CWNDReuseMode.Store(2)
		} else {
			cm.h2CWNDReuseMode.Store(1)
		}
	}
	cm.connRotateSec.Store(int64(cfg.ConnRotateSec))
	pingSec := cfg.PingIntervalSec
	if pingSec <= 0 {
		pingSec = 15
	}
	cm.pingIntervalSec.Store(int64(pingSec))
	rekeyMin := cfg.RekeyIntervalMin
	if rekeyMin == 0 {
		rekeyMin = 10
	} else if rekeyMin < 0 {
		rekeyMin = -1
	}
	cm.rekeyIntervalMin.Store(int64(rekeyMin))
	cm.chaffMode.Store(normalizeChaffMode(cfg.ChaffMode))
	return cm, nil
}

func normalizeChaffMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "light", "heavy":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "off"
	}
}

// Start establishes the initial session + parallel carrier pool and starts the watchdog.
func (m *ClientManager) Start(ctx context.Context) error {
	if err := m.connectAnyEndpoint(ctx); err != nil {
		return err
	}
	go m.watchdogLoop()
	go m.chaffLoop()
	return nil
}

// SetChaffMode updates live traffic-shaping chaff emission (off | light | heavy) without reconnecting.
func (m *ClientManager) SetChaffMode(mode string) {
	norm := normalizeChaffMode(mode)
	m.mu.Lock()
	m.cfg.ChaffMode = norm
	m.mu.Unlock()
	m.chaffMode.Store(norm)
	select {
	case m.chaffWakeCh <- struct{}{}:
	default:
	}
}

// SetStripedMode updates single-stream multi-carrier striping live (pinned | smart | striped).
func (m *ClientManager) SetStripedMode(mode string) {
	m.mu.Lock()
	m.cfg.StripedMode = mode
	s := m.sess
	ps := m.phantomSess
	m.mu.Unlock()
	if ps != nil {
		ps.SetStripedMode(mode)
	}
	if s != nil {
		s.SetStripedMode(mode)
	}
}

// SetMorphMode updates statistical traffic morphing live (off | https | video | phantom).
func (m *ClientManager) SetMorphMode(mode string) {
	m.mu.Lock()
	m.cfg.MorphMode = mode
	s := m.sess
	ps := m.phantomSess
	if m.spectraSess != nil {
		m.spectraSess.SetMorphMode(mode)
	}
	if m.quantaSess != nil {
		m.quantaSess.SetMorphMode(mode)
	}
	m.mu.Unlock()
	if ps != nil {
		ps.SetMorphMode(mode)
	}
	if s != nil {
		s.SetMorphMode(mode)
	}
}

// SetRedundantCtrl toggles redundant express-lane control/DNS mirroring live.
func (m *ClientManager) SetRedundantCtrl(enabled bool) {
	m.mu.Lock()
	m.cfg.RedundantCtrl = enabled
	s := m.sess
	ps := m.phantomSess
	m.mu.Unlock()
	if ps != nil {
		ps.SetRedundantCtrl(enabled)
	}
	if s != nil {
		s.SetRedundantCtrl(enabled)
	}
}

// SetFECMode updates adaptive cross-carrier XOR-FEC mode live ("auto" | "off" | "always").
func (m *ClientManager) SetFECMode(mode string) {
	m.mu.Lock()
	m.cfg.FECMode = mode
	s := m.sess
	ps := m.phantomSess
	m.mu.Unlock()
	if ps != nil {
		ps.SetFECMode(mode)
	}
	if s != nil {
		s.SetFECMode(mode)
	}
}

// SetAsymmetricSwarm toggles asymmetric UL/DL split-path bias live.
func (m *ClientManager) SetAsymmetricSwarm(enabled bool) {
	m.mu.Lock()
	b := enabled
	m.cfg.AsymmetricSwarm = &b
	s := m.sess
	ps := m.phantomSess
	m.mu.Unlock()
	if ps != nil {
		ps.SetAsymmetricSwarm(enabled)
	}
	if s != nil {
		s.SetAsymmetricSwarm(enabled)
	}
}

// SetAutoHealIP toggles Silent Clean-IP Auto-Heal live.
func (m *ClientManager) SetAutoHealIP(enabled bool) {
	m.autoHealIP.Store(enabled)
}

func decodeFlagMode(mode int32) *bool {
	switch mode {
	case 1:
		v := false
		return &v
	case 2:
		v := true
		return &v
	default:
		return nil
	}
}

// SetShadowProbe toggles bounded internal adaptive H3/H2 shadow probing live.
func (m *ClientManager) SetShadowProbe(enabled bool) {
	v := enabled
	m.mu.Lock()
	if enabled {
		m.shadowProbeMode.Store(2)
	} else {
		m.shadowProbeMode.Store(1)
	}
	if m.spectraSess != nil {
		m.spectraSess.SetShadowProbeOverride(&v)
	}
	if m.quantaSess != nil {
		m.quantaSess.SetShadowProbeOverride(&v)
	}
	m.mu.Unlock()
}

// SetH2CWNDReuse toggles idle clean-EOF H2 lane CWND reuse live.
func (m *ClientManager) SetH2CWNDReuse(enabled bool) {
	v := enabled
	m.mu.Lock()
	if enabled {
		m.h2CWNDReuseMode.Store(2)
	} else {
		m.h2CWNDReuseMode.Store(1)
	}
	if m.spectraSess != nil {
		m.spectraSess.SetH2CWNDReuseOverride(&v)
	}
	if m.quantaSess != nil {
		m.quantaSess.SetH2CWNDReuseOverride(&v)
	}
	m.mu.Unlock()
}

// AutoHealCount returns how many times Silent Clean-IP Auto-Heal rotated to a healthier edge IP.
func (m *ClientManager) AutoHealCount() uint64 {
	return m.autoHeals.Load()
}

// ActiveCleanIP returns the most recent Auto-Healed Cloudflare clean IP (empty if unchanged).
func (m *ClientManager) ActiveCleanIP() string {
	v, _ := m.healedIP.Load().(string)
	return v
}

// SetConnRotateSec updates seamless connection rotation interval live (0=SSE-only 75s, -1=off, >0=all protocols).
func (m *ClientManager) SetConnRotateSec(sec int) {
	m.connRotateSec.Store(int64(sec))
}

// SetPingIntervalSec updates keepalive ping cadence live (10..60s).
func (m *ClientManager) SetPingIntervalSec(sec int) {
	if sec < 5 {
		sec = 5
	}
	if sec > 120 {
		sec = 120
	}
	m.pingIntervalSec.Store(int64(sec))
}

// SetRekeyIntervalMin updates live AEAD/PQ forward-secret rotation interval (<=0 disables, else minutes).
func (m *ClientManager) SetRekeyIntervalMin(min int) {
	v := min
	if v <= 0 {
		v = -1
	}
	sMin := v
	if sMin < 0 {
		sMin = 0
	}
	m.mu.Lock()
	m.rekeyIntervalMin.Store(int64(v))
	s := m.sess
	if m.spectraSess != nil {
		m.spectraSess.SetRekeyIntervalMin(sMin)
	}
	if m.quantaSess != nil {
		m.quantaSess.SetRekeyIntervalMin(sMin)
	}
	m.mu.Unlock()
	if s != nil {
		s.SetRekeyIntervalMin(v)
	}
}

// SetAutoReturnPrimary toggles automatic switchback to primary endpoint after failover recovery.
func (m *ClientManager) SetAutoReturnPrimary(enabled bool) {
	m.autoReturnPrimary.Store(enabled)
}

// runtimeTuning builds the authenticated per-session ClientHello/ClientInit tuning TLV from ClientConfig.
func (m *ClientManager) runtimeTuning() carrier.RuntimeTuning {
	m.mu.RLock()
	var ep carrier.Endpoint
	if len(m.cfg.Endpoints) > 0 {
		ep = m.cfg.Endpoints[0]
	}
	m.mu.RUnlock()
	return m.runtimeTuningFor(ep)
}

func (m *ClientManager) runtimeTuningFor(ep carrier.Endpoint) carrier.RuntimeTuning {
	m.mu.RLock()
	defer m.mu.RUnlock()
	wp := strings.TrimSpace(m.cfg.WindowProfile)
	if wp == "" {
		wp = "auto"
	}
	sm := strings.TrimSpace(m.cfg.StripedMode)
	if sm == "" {
		sm = "smart"
	}
	pm := strings.TrimSpace(m.cfg.PaddingMode)
	if pm == "" {
		pm = "balanced"
	}
	mm := strings.TrimSpace(m.cfg.MorphMode)
	if mm == "" {
		mm = "off"
	}
	fm := strings.TrimSpace(m.cfg.FECMode)
	if fm == "" {
		fm = "auto"
	}
	asym := m.cfg.AsymmetricSwarm == nil || *m.cfg.AsymmetricSwarm
	strataMode := carrier.NormalizeTransport(ep.Transport) == "strata"
	return carrier.RuntimeTuning{
		Present:         true,
		WindowProfile:   wp,
		StripedMode:     sm,
		PaddingMode:     pm,
		MorphMode:       mm,
		FECMode:         fm,
		RedundantCtrl:   m.cfg.RedundantCtrl,
		AsymmetricSwarm: asym,
		StrataMode:      strataMode,
	}
}

func (m *ClientManager) effectiveAsym(ep carrier.Endpoint) bool {
	if ep.IsSplitDomain() {
		return true
	}
	if m.cfg.AsymmetricSwarm != nil {
		return *m.cfg.AsymmetricSwarm
	}
	return false
}

func (m *ClientManager) endpointForDial(ep carrier.Endpoint) (carrier.Endpoint, string, string) {
	normTr := carrier.NormalizeTransport(ep.Transport)
	isSplit := ep.IsSplitDomain()
	tcpOnly := isTCPOnlyURL(ep.URL)
	m.mu.RLock()
	asym := m.effectiveAsym(ep)
	totalCarriers := m.cfg.Carriers
	totpPaths := m.cfg.TOTPPaths
	rotatePaths := m.cfg.RotatePaths
	cfgPSK := m.cfg.PSK
	m.mu.RUnlock()
	if isSplit && totalCarriers < 2 {
		totalCarriers = 2
	}

	plane := ""
	role := RoleBoth
	slotIdx := 0

	if normTr == "strata" {
		seq := int(m.hybridSeq.Add(1) - 1)
		slotIdx = seq
		total := totalCarriers
		if total < 1 {
			total = 1
		}
		if seq < total {
			tr, pl, rl := strataPlanForSlot(ep, seq, total, asym)
			ep.Transport = tr
			plane = pl
			role = rl
		} else {
			// Rotation / self-heal: let PathBrain UCB pick the highest-reward healthy ALPN!
			slot := seq % total
			_, pl, rl := strataPlanForSlot(ep, slot, total, asym)
			plane = pl
			role = rl
			pool := strataQUICPool
			if tcpOnly {
				pool = strataTCPPool
			}
			alpn := strings.ToLower(strings.TrimSpace(ep.ALPNMode))
			switch alpn {
			case "h2":
				ep.Transport = "vortex"
			case "h3", "http/3", "http3", "quic":
				if tcpOnly {
					ep.Transport = "vortex"
				} else {
					ep.Transport = "h3"
				}
			case "http/1.1", "http1", "h1":
				ep.Transport = "ws"
			default:
				m.mu.RLock()
				s := m.sess
				m.mu.RUnlock()
				if s != nil && s.PathBrain() != nil {
					ep.Transport = s.PathBrain().PickBestTransport(pool)
				} else {
					ep.Transport = pool[slot%len(pool)]
				}
			}
		}
		// In Split 2-Domain mode, route non-Vortex/H3 slots (ws/helix) strictly to UploadURL (odd) vs DownloadURL (even).
		// Vortex and H3 carriers already split GET-DL / POST-UL natively across DownloadURL and UploadURL!
		if isSplit && ep.Transport != "vortex" && ep.Transport != "h3" {
			if slotIdx%2 == 1 {
				role = RoleUL
				ep = ep.EndpointForUpload()
			} else {
				role = RoleDL
				ep = ep.EndpointForDownload()
			}
		}
	} else {
		if isSplit && normTr != "vortex" && normTr != "h3" {
			slot := int(m.hybridSeq.Add(1) - 1)
			if slot%2 == 1 {
				role = RoleUL
				ep = ep.EndpointForUpload()
			} else {
				role = RoleDL
				ep = ep.EndpointForDownload()
			}
		} else if (asym || totalCarriers >= 4) && totalCarriers >= 3 {
			slot := int(m.hybridSeq.Add(1)-1) % totalCarriers
			if slot%2 == 1 {
				role = RoleUL
			} else {
				role = RoleDL
			}
		}
	}

	if totpPaths {
		slot := int(m.pathSeq.Add(1)-1) % carrier.TOTPSlotCount
		ep.CustomPath = carrier.TOTPPathForSlot(m.psk, time.Now(), slot)
		ep.TOTPEnabled = true
		ep.TOTPSlot = slot
	} else if rotatePaths {
		idx := int(m.pathSeq.Add(1)-1) % len(rotatePathsList)
		ep.CustomPath = rotatePathsList[idx]
		ep.TOTPEnabled = false
	} else {
		ep.TOTPEnabled = false
	}
	if ep.PSK == "" {
		ep.PSK = cfgPSK
	}
	return ep, plane, role
}

func randBetween(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return minVal + int(binary.BigEndian.Uint32(b[:])%uint32(maxVal-minVal+1))
}

func (m *ClientManager) chaffLoop() {
	for {
		mode, _ := m.chaffMode.Load().(string)
		if mode != "light" && mode != "heavy" {
			select {
			case <-m.chaffWakeCh:
				continue
			case <-m.ctx.Done():
				return
			}
		}

		var waitMs, minLen, maxLen int
		if mode == "heavy" {
			waitMs = randBetween(350, 1200)
			minLen, maxLen = 128, 1024
		} else {
			waitMs = randBetween(1500, 4000)
			minLen, maxLen = 64, 512
		}

		timer := time.NewTimer(time.Duration(waitMs) * time.Millisecond)
		select {
		case <-m.ctx.Done():
			timer.Stop()
			return
		case <-m.chaffWakeCh:
			timer.Stop()
			continue
		case <-timer.C:
		}

		if m.idleMode.Load() {
			continue
		}
		m.mu.RLock()
		ps := m.phantomSess
		m.mu.RUnlock()
		if ps != nil {
			_ = ps.SendChaff(minLen, maxLen)
		} else if s, err := m.Session(); err == nil {
			_ = s.SendChaff(minLen, maxLen)
		}
	}
}

// NetworkTransitionResult describes the structured outcome of a network handoff request
// or current roaming state, enabling exact generation/command-ID fencing on Android.
type NetworkTransitionResult struct {
	CommandID           int64  `json:"command_id"`
	Accepted            bool   `json:"accepted"`
	Debounced           bool   `json:"debounced"`
	Generation          uint64 `json:"generation"`
	ConfirmedGeneration uint64 `json:"confirmed_generation"`
	State               string `json:"state"`
	PathReady           bool   `json:"path_ready"`
}

func (m *ClientManager) roamDebounceDur() time.Duration {
	if m.roamDebounceWindow > 0 {
		return m.roamDebounceWindow
	}
	return 500 * time.Millisecond
}

// SetRoamRecoverHookForTesting installs a deterministic recovery hook for unit tests.
func (m *ClientManager) SetRoamRecoverHookForTesting(fn func(ctx context.Context, gen uint64) error) {
	m.roamStateMu.Lock()
	m.roamRecoverFn = fn
	m.roamStateMu.Unlock()
}

// RoamingStatus returns the current structured roaming generation and path readiness state.
func (m *ClientManager) RoamingStatus() NetworkTransitionResult {
	m.roamStateMu.Lock()
	defer m.roamStateMu.Unlock()
	if m.closed.Load() {
		return NetworkTransitionResult{
			CommandID:           m.roamCommandID,
			Generation:          m.roamGen,
			ConfirmedGeneration: m.roamConfirmedGen,
			State:               "stopped",
			PathReady:           false,
		}
	}
	st := m.roamState
	if st == "" {
		st = "connected"
	}
	ready := st == "connected" && m.roamConfirmedGen >= m.roamGen
	return NetworkTransitionResult{
		CommandID:           m.roamCommandID,
		Generation:          m.roamGen,
		ConfirmedGeneration: m.roamConfirmedGen,
		State:               st,
		PathReady:           ready,
	}
}

func (m *ClientManager) finishRoamTransition(gen uint64, cmdID int64, ok bool) bool {
	m.roamStateMu.Lock()
	defer m.roamStateMu.Unlock()
	// Reject late completion after Close(), after a newer accepted roam generation, or mismatched command ID.
	if m.closed.Load() || m.roamGen != gen || m.roamCommandID != cmdID {
		return false
	}
	if ok {
		m.mu.RLock()
		hasLive := m.sess != nil || m.phantomSess != nil || m.quantaSess != nil || m.spectraSess != nil || m.roamRecoverFn != nil
		m.mu.RUnlock()
		if !hasLive {
			m.roamState = "failed"
			return false
		}
		m.roamConfirmedGen = gen
		m.roamState = "connected"
	} else {
		m.roamState = "failed"
	}
	return true
}

// TriggerRoaming is called on Android Wi-Fi <-> 5G network changes or laptop wake.
// Debounces rapid OS network callback bursts and proactively attaches fresh carriers on the new interface.
func (m *ClientManager) TriggerRoaming() {
	_ = m.TriggerRoamingWithResult(0)
}

// TriggerRoamingWithResult admits or debounces a network handoff transition and tracks its
// asynchronous recovery generation so callers never report Connected before recovery confirms.
func (m *ClientManager) TriggerRoamingWithResult(commandID int64) NetworkTransitionResult {
	if m.closed.Load() {
		return m.RoamingStatus()
	}
	nowNs := time.Now().UnixNano()
	debounceNs := m.roamDebounceDur().Nanoseconds()

	m.mu.RLock()
	hasActiveSession := m.sess != nil || m.phantomSess != nil || m.quantaSess != nil || m.spectraSess != nil
	m.mu.RUnlock()

	m.roamStateMu.Lock()
	if m.closed.Load() {
		m.roamStateMu.Unlock()
		return m.RoamingStatus()
	}
	if !hasActiveSession && m.roamRecoverFn == nil {
		curGen := m.roamGen
		curConf := m.roamConfirmedGen
		m.roamStateMu.Unlock()
		return NetworkTransitionResult{
			CommandID:           commandID,
			Accepted:            false,
			Debounced:           false,
			Generation:          curGen,
			ConfirmedGeneration: curConf,
			State:               "failed",
			PathReady:           false,
		}
	}
	prevNs := m.lastRoamNs.Load()
	if prevNs > 0 && nowNs-prevNs < debounceNs {
		curGen := m.roamGen
		curConf := m.roamConfirmedGen
		curCmd := m.roamCommandID
		curState := m.roamState
		if curState == "" {
			curState = "connected"
		}
		ready := curState == "connected" && curConf >= curGen
		m.roamStateMu.Unlock()
		return NetworkTransitionResult{
			CommandID:           curCmd,
			Accepted:            false,
			Debounced:           true,
			Generation:          curGen,
			ConfirmedGeneration: curConf,
			State:               curState,
			PathReady:           ready,
		}
	}
	if m.roamCancel != nil {
		m.roamCancel()
	}
	roamCtx, roamCancel := context.WithCancel(m.ctx)
	m.roamGen++
	gen := m.roamGen
	m.roamCommandID = commandID
	m.roamState = "reconnecting"
	m.roamCancel = roamCancel
	m.roaming.Store(true)
	m.lastRoamNs.Store(nowNs)
	recoverHook := m.roamRecoverFn
	failoverHook := m.roamFailoverFn
	curConf := m.roamConfirmedGen
	m.roamStateMu.Unlock()

	m.idleMode.Store(false)
	// Single owner of pool eviction & roaming recovery: only evict AFTER admitting a debounced transition!
	carrier.EvictSharedH3All()
	carrier.EvictSharedH2All()
	carrier.InvalidateRecentTransportWinners()
	carrier.ClearCleanDomainCache()

	acceptedRes := NetworkTransitionResult{
		CommandID:           commandID,
		Accepted:            true,
		Debounced:           false,
		Generation:          gen,
		ConfirmedGeneration: curConf,
		State:               "reconnecting",
		PathReady:           false,
	}

	if recoverHook != nil {
		go func(myGen uint64, myCmd int64, rctx context.Context, rcancel context.CancelFunc) {
			defer rcancel()
			defer func() {
				m.roamStateMu.Lock()
				if m.roamGen == myGen {
					m.roaming.Store(false)
				}
				m.roamStateMu.Unlock()
			}()
			err := recoverHook(rctx, myGen)
			m.finishRoamTransition(myGen, myCmd, err == nil && rctx.Err() == nil)
		}(gen, commandID, roamCtx, roamCancel)
		return acceptedRes
	}

	m.mu.RLock()
	s := m.sess
	ps := m.phantomSess
	qs := m.quantaSess
	ss := m.spectraSess
	epIdx := m.epIndex
	targetCarriers := m.cfg.Carriers
	var ep carrier.Endpoint
	hasEp := epIdx < len(m.cfg.Endpoints)
	if hasEp {
		ep = m.cfg.Endpoints[epIdx]
	}
	m.mu.RUnlock()

	releaseRoaming := func(myGen uint64) {
		m.roamStateMu.Lock()
		if m.roamGen == myGen {
			m.roaming.Store(false)
		}
		m.roamStateMu.Unlock()
	}

	if ss != nil {
		go func(myGen uint64, myCmd int64, rctx context.Context, rcancel context.CancelFunc) {
			defer rcancel()
			defer releaseRoaming(myGen)
			didFailover := false
			switched := false
			err := ss.TriggerRoamingSync(rctx)
			if errors.Is(err, spectra.ErrDirectRedialRequired) || (err != nil && rctx.Err() == nil && !m.closed.Load()) {
				didFailover = true
				if failoverHook != nil {
					err = failoverHook(rctx, myGen)
					switched = err == nil
				} else if hasEp && rctx.Err() == nil && !m.closed.Load() {
					fctx, fcancel := context.WithTimeout(rctx, 15*time.Second)
					switched, err = m.failoverForWithOutcome(fctx, true, nil, nil, nil, ss)
					fcancel()
				}
			}
			if err == nil && rctx.Err() == nil && !m.closed.Load() {
				// For in-place resume, require the exact same session pointer; for failover,
				// accept cross-protocol replacement (e.g. Spectra -> PHANTOM/V5/Quanta) ONLY when
				// this failover actually installed a live replacement session!
				m.mu.RLock()
				curSS := m.spectraSess
				hasLive := m.spectraSess != nil || m.quantaSess != nil || m.phantomSess != nil || (m.sess != nil && m.sess.ActiveCarriers() > 0)
				m.mu.RUnlock()
				identityOK := (!didFailover && curSS != nil && curSS == ss) || (didFailover && switched && hasLive)
				if identityOK {
					m.lastRoamNs.Store(time.Now().UnixNano())
					m.finishRoamTransition(myGen, myCmd, true)
					return
				}
			}
			m.finishRoamTransition(myGen, myCmd, false)
		}(gen, commandID, roamCtx, roamCancel)
		return acceptedRes
	}
	if qs != nil {
		go func(myGen uint64, myCmd int64, rctx context.Context, rcancel context.CancelFunc) {
			defer rcancel()
			defer releaseRoaming(myGen)
			didFailover := false
			switched := false
			err := qs.TriggerRoamingSync(rctx)
			if err != nil && rctx.Err() == nil && !m.closed.Load() {
				didFailover = true
				if failoverHook != nil {
					err = failoverHook(rctx, myGen)
					switched = err == nil
				} else if hasEp && rctx.Err() == nil && !m.closed.Load() {
					fctx, fcancel := context.WithTimeout(rctx, 15*time.Second)
					switched, err = m.failoverForWithOutcome(fctx, true, nil, nil, qs, nil)
					fcancel()
				}
			}
			if err == nil && rctx.Err() == nil && !m.closed.Load() {
				m.mu.RLock()
				curQS := m.quantaSess
				hasLive := m.spectraSess != nil || m.quantaSess != nil || m.phantomSess != nil || (m.sess != nil && m.sess.ActiveCarriers() > 0)
				m.mu.RUnlock()
				identityOK := (!didFailover && curQS != nil && curQS == qs) || (didFailover && switched && hasLive)
				if identityOK {
					m.lastRoamNs.Store(time.Now().UnixNano())
					m.finishRoamTransition(myGen, myCmd, true)
					return
				}
			}
			m.finishRoamTransition(myGen, myCmd, false)
		}(gen, commandID, roamCtx, roamCancel)
		return acceptedRes
	}
	if ps != nil && hasEp {
		go func(myGen uint64, myCmd int64, rctx context.Context, rcancel context.CancelFunc) {
			defer rcancel()
			defer releaseRoaming(myGen)
			// Make-Before-Break PHANTOM roaming: dial a fresh lane on the new Wi-Fi/5G interface,
			// verify end-to-end encrypted data plane with PingLane, then immediately retire dead old lanes!
			firstLaneID, err := m.attachExtraPhantomLaneWithID(ps, ep, 0)
			if err != nil {
				if ps.LaneCount() == 0 {
					ctx, cancel := context.WithTimeout(rctx, 15*time.Second)
					ferr := m.failoverFor(ctx, true, nil, ps, nil, nil)
					cancel()
					m.finishRoamTransition(myGen, myCmd, ferr == nil && rctx.Err() == nil)
				} else {
					ps.PingAllLanes()
					m.finishRoamTransition(myGen, myCmd, false)
				}
				return
			}
			if _, perr := ps.PingLane(firstLaneID, 1500*time.Millisecond); perr != nil {
				ps.RetireLane(firstLaneID)
				if ps.LaneCount() == 0 {
					ctx, cancel := context.WithTimeout(rctx, 15*time.Second)
					ferr := m.failoverFor(ctx, true, nil, ps, nil, nil)
					cancel()
					m.finishRoamTransition(myGen, myCmd, ferr == nil && rctx.Err() == nil)
				} else {
					ps.PingAllLanes()
					m.finishRoamTransition(myGen, myCmd, false)
				}
				return
			}
			if !m.finishRoamTransition(myGen, myCmd, rctx.Err() == nil) {
				ps.RetireLane(firstLaneID)
				return
			}
			m.lastRoamNs.Store(time.Now().UnixNano())
			ps.ReplaceOldLanes(firstLaneID)
			missing := targetCarriers - ps.LaneCount()
			for k := 0; k < missing; k++ {
				go m.attachExtraPhantomLane(ps, ep, k+1)
			}
		}(gen, commandID, roamCtx, roamCancel)
		return acceptedRes
	}
	if s == nil || !hasEp {
		roamCancel()
		releaseRoaming(gen)
		m.finishRoamTransition(gen, commandID, false)
		return m.RoamingStatus()
	}
	go func(myGen uint64, myCmd int64, rctx context.Context, rcancel context.CancelFunc) {
		defer rcancel()
		defer releaseRoaming(myGen)
		// Dial at least one fresh carrier on the new network first so live streams survive seamlessly.
		firstNewID, err := m.attachExtraCarrierWithID(s, ep)
		if err != nil {
			if errors.Is(err, carrier.ErrUnknownSession) || s.ActiveCarriers() == 0 {
				ctx, cancel := context.WithTimeout(rctx, 15*time.Second)
				ferr := m.failoverFor(ctx, true, s, nil, nil, nil)
				cancel()
				m.finishRoamTransition(myGen, myCmd, ferr == nil && rctx.Err() == nil)
				return
			}
			// Fall back to probing existing carriers if the new network isn't ready yet (don't stamp lastRoamNs so immediate retry succeeds!).
			_ = s.Ping()
			m.finishRoamTransition(myGen, myCmd, false)
			return
		}
		// Make-Before-Break: verify end-to-end encrypted data plane on the new carrier before retiring old ones!
		if _, perr := s.PingCarrier(firstNewID, 1500*time.Millisecond); perr != nil {
			s.CloseCarrier(firstNewID)
			if s.ActiveCarriers() == 0 {
				ctx, cancel := context.WithTimeout(rctx, 15*time.Second)
				ferr := m.failoverFor(ctx, true, s, nil, nil, nil)
				cancel()
				m.finishRoamTransition(myGen, myCmd, ferr == nil && rctx.Err() == nil)
			} else {
				_ = s.Ping()
				m.finishRoamTransition(myGen, myCmd, false)
			}
			return
		}
		if !m.finishRoamTransition(myGen, myCmd, rctx.Err() == nil) {
			s.CloseCarrier(firstNewID)
			return
		}
		m.lastRoamNs.Store(time.Now().UnixNano())
		// Advance network generation once per accepted roam on a surviving session so pre-roam
		// queue/stream samples never contaminate post-roam telemetry windows.
		s.BumpNetworkGeneration()
		// Immediately retire old sockets bound to the previous Wi-Fi/5G IP!
		s.ReplaceOldCarriers(firstNewID)
		missing := targetCarriers - s.ActiveCarriers()
		for k := 0; k < missing; k++ {
			go func() { _, _ = m.attachExtraCarrierWithID(s, ep) }()
		}
	}(gen, commandID, roamCtx, roamCancel)
	return acceptedRes
}

// Session returns the currently active Session.
func (m *ClientManager) Session() (*Session, error) {
	m.mu.RLock()
	s := m.sess
	m.mu.RUnlock()
	if s == nil {
		return nil, ErrNoCarriers
	}
	return s, nil
}

// SpectraEdgeMetrics returns the passive Spectra EdgeMetrics snapshot when Spectra is active.
func (m *ClientManager) SpectraEdgeMetrics() (spectra.EdgeMetricsSnapshot, bool) {
	m.mu.RLock()
	ss := m.spectraSess
	m.mu.RUnlock()
	if ss == nil {
		return spectra.EdgeMetricsSnapshot{}, false
	}
	return ss.EdgeMetrics(), true
}

// OpenStream opens a multiplexed TCP stream on the active session (Spectra, Quanta, standalone PHANTOM, or V5).
func (m *ClientManager) OpenStream(ctx context.Context, host string, port uint16) (*Stream, error) {
	m.lastActivity.Store(time.Now().Unix())
	m.mu.RLock()
	ss := m.spectraSess
	qs := m.quantaSess
	ps := m.phantomSess
	s := m.sess
	epIdx := m.epIndex
	m.mu.RUnlock()

	if ss != nil {
		m.idleMode.Store(false)
		sst, err := ss.OpenStream(ctx, host, port)
		if err != nil {
			return nil, err
		}
		return WrapSpectraStream(sst), nil
	}

	if qs != nil {
		m.idleMode.Store(false)
		qst, err := qs.OpenStream(ctx, host, port)
		if err != nil {
			return nil, err
		}
		return WrapQuantaStream(qst), nil
	}

	if ps != nil {
		if m.idleMode.Swap(false) && epIdx < len(m.cfg.Endpoints) {
			ep := m.cfg.Endpoints[epIdx]
			missing := m.cfg.Carriers - ps.LaneCount()
			for k := 0; k < missing; k++ {
				go m.attachExtraPhantomLane(ps, ep, ps.LaneCount()+k)
			}
		}
		pst, err := ps.OpenStream(ctx, host, port)
		if err != nil {
			return nil, err
		}
		return WrapPhantomStream(pst), nil
	}

	if s == nil {
		return nil, ErrNoCarriers
	}
	if m.idleMode.Swap(false) {
		ep := m.cfg.Endpoints[epIdx]
		missing := m.cfg.Carriers - s.ActiveCarriers()
		for k := 0; k < missing; k++ {
			go m.attachExtraCarrier(s, ep)
		}
	}
	return s.OpenStream(ctx, host, port)
}

// OpenStreamWithEarlyData opens a 0-RTT stream and piggybacks initial client bytes (e.g. TLS ClientHello)
// in the opening flight across all 8 protocols (Spectra, Quanta, PHANTOM, Strata, Vortex, Helix, H3, WS).
func (m *ClientManager) OpenStreamWithEarlyData(ctx context.Context, host string, port uint16, earlyData []byte) (*Stream, error) {
	if len(earlyData) == 0 {
		return m.OpenStream(ctx, host, port)
	}
	m.mu.RLock()
	ss := m.spectraSess
	qs := m.quantaSess
	ps := m.phantomSess
	s := m.sess
	m.mu.RUnlock()
	if ss == nil && qs == nil && ps == nil && s != nil {
		m.lastActivity.Store(time.Now().Unix())
		return s.OpenStreamWithEarlyData(ctx, host, port, earlyData)
	}
	st, err := m.OpenStream(ctx, host, port)
	if err != nil {
		return nil, err
	}
	if _, werr := st.Write(earlyData); werr != nil {
		_ = st.Close()
		return nil, werr
	}
	return st, nil
}

// HasNativeDatagrams reports whether the active session transports UDP via true unreliable
// RFC 9221 QUIC datagrams (Direct VPS) rather than tunneling UDP inside a reliable HTTP/3/H2/WS stream.
func (m *ClientManager) HasNativeDatagrams() bool {
	m.mu.RLock()
	ss := m.spectraSess
	m.mu.RUnlock()
	return ss != nil && ss.DatagramActive()
}

// SendUDP sends a UDP datagram on the active session (Spectra, Quanta, standalone PHANTOM, or V5).
func (m *ClientManager) SendUDP(flowID uint32, host string, port uint16, payload []byte) error {
	m.lastActivity.Store(time.Now().Unix())
	m.mu.RLock()
	ss := m.spectraSess
	qs := m.quantaSess
	ps := m.phantomSess
	s := m.sess
	epIdx := m.epIndex
	m.mu.RUnlock()

	if ss != nil {
		m.idleMode.Store(false)
		return ss.SendUDP(flowID, host, port, payload)
	}

	if qs != nil {
		m.idleMode.Store(false)
		return qs.SendUDP(flowID, host, port, payload)
	}

	if ps != nil {
		if m.idleMode.Swap(false) && epIdx < len(m.cfg.Endpoints) {
			ep := m.cfg.Endpoints[epIdx]
			missing := m.cfg.Carriers - ps.LaneCount()
			for k := 0; k < missing; k++ {
				go m.attachExtraPhantomLane(ps, ep, ps.LaneCount()+k)
			}
		}
		return ps.SendUDP(flowID, host, port, payload)
	}

	if s == nil {
		return ErrNoCarriers
	}
	if m.idleMode.Swap(false) {
		ep := m.cfg.Endpoints[epIdx]
		missing := m.cfg.Carriers - s.ActiveCarriers()
		for k := 0; k < missing; k++ {
			go m.attachExtraCarrier(s, ep)
		}
	}
	return s.SendUDP(flowID, host, port, payload)
}

// SetWindowProfile updates chunk size & stream window profile live without reconnecting.
func (m *ClientManager) SetWindowProfile(profile string) {
	m.mu.Lock()
	m.cfg.WindowProfile = profile
	s := m.sess
	ps := m.phantomSess
	if m.spectraSess != nil {
		m.spectraSess.SetWindowProfile(profile)
	}
	if m.quantaSess != nil {
		m.quantaSess.SetWindowProfile(profile)
	}
	m.mu.Unlock()
	if ps != nil {
		ps.SetWindowProfile(profile)
	}
	if s != nil {
		s.SetWindowProfile(profile)
	}
}

// SetIdlePower toggles Idle Power Mode live.
func (m *ClientManager) SetIdlePower(enabled bool) {
	m.idlePower.Store(enabled)
	if !enabled {
		m.idleMode.Store(false)
	}
}

// SetGamingMode toggles Gaming / Anti-Bufferbloat QoS mode live across ALL protocols!
func (m *ClientManager) SetGamingMode(enabled bool) {
	m.mu.Lock()
	m.cfg.GamingMode = enabled
	wp := m.cfg.WindowProfile
	if enabled {
		wp = "gaming"
	} else if wp == "" {
		wp = "auto"
	}
	s := m.sess
	ps := m.phantomSess
	if m.spectraSess != nil {
		m.spectraSess.SetGamingMode(enabled)
		m.spectraSess.SetWindowProfile(wp)
	}
	if m.quantaSess != nil {
		m.quantaSess.SetWindowProfile(wp)
	}
	m.mu.Unlock()
	if ps != nil {
		ps.SetWindowProfile(wp)
	}
	if s != nil {
		s.SetWindowProfile(wp)
	}
}

// SendConfigSync pushes a live encrypted JSON config update to the server over the active session.
func (m *ClientManager) SendConfigSync(payload []byte) error {
	m.mu.RLock()
	ss := m.spectraSess
	qs := m.quantaSess
	ps := m.phantomSess
	s := m.sess
	m.mu.RUnlock()
	if ss != nil {
		return ss.SendConfigSync(payload)
	}
	if qs != nil {
		return qs.SendConfigSync(payload)
	}
	if ps != nil {
		return ps.SendConfigSync(payload)
	}
	if s == nil {
		return ErrNoCarriers
	}
	return s.SendConfigSync(payload)
}

// SetPaddingMode updates anti-DPI padding live on the active session without reconnecting.
func (m *ClientManager) SetPaddingMode(mode string) {
	pad := paddingBytesForMode(mode, DefaultMaxPad)
	m.mu.Lock()
	m.cfg.PaddingMode = mode
	s := m.sess
	ps := m.phantomSess
	if m.spectraSess != nil {
		m.spectraSess.SetPaddingMode(mode)
	}
	if m.quantaSess != nil {
		m.quantaSess.SetPaddingMode(mode)
	}
	m.mu.Unlock()
	if ps != nil {
		ps.SetPaddingMode(mode)
	}
	if s != nil {
		s.SetMaxPad(pad)
	}
}

// RecentConns returns the live Connection Inspector ring buffer from the active session.
func (m *ClientManager) RecentConns() []ConnRecord {
	m.mu.RLock()
	ss := m.spectraSess
	qs := m.quantaSess
	ps := m.phantomSess
	s := m.sess
	m.mu.RUnlock()
	if ss != nil {
		return m.spectraRecentConnsSnapshot(ss)
	}
	if qs != nil {
		return m.quantaRecentConnsSnapshot(qs)
	}
	if ps != nil {
		return m.phantomRecentConnsSnapshot(ps)
	}
	if s == nil {
		return nil
	}
	return s.RecentConns()
}

func (m *ClientManager) archiveOldSessions(oldS *Session, oldPS *phantom.Session, oldQS *quanta.ClientSession, oldSS *spectra.ClientSession) {
	if oldS != nil {
		st := oldS.Stats()
		m.archivedTx.Add(st.TxBytes)
		m.archivedRx.Add(st.RxBytes)
	}
	if oldPS != nil {
		es := oldPS.Stats(0)
		m.archivedTx.Add(es.TxBytes)
		m.archivedRx.Add(es.RxBytes)
	}
	if oldQS != nil {
		es := oldQS.Stats(0)
		m.archivedTx.Add(es.TxBytes)
		m.archivedRx.Add(es.RxBytes)
	}
	if oldSS != nil {
		es := oldSS.Stats(0)
		m.archivedTx.Add(es.TxBytes)
		m.archivedRx.Add(es.RxBytes)
	}
}

func (m *ClientManager) Stats() Stats {
	m.mu.RLock()
	ss := m.spectraSess
	qs := m.quantaSess
	ps := m.phantomSess
	s := m.sess
	epIdx := m.epIndex
	var activeRouteID string
	if epIdx >= 0 && epIdx < len(m.cfg.Endpoints) {
		activeRouteID = m.cfg.Endpoints[epIdx].RouteID
	}
	m.mu.RUnlock()
	var st Stats
	switch {
	case ss != nil:
		st = m.spectraStatsSnapshot(ss)
	case qs != nil:
		st = m.quantaStatsSnapshot(qs)
	case ps != nil:
		st = m.phantomStatsSnapshot(ps)
	case s != nil:
		st = s.Stats()
		if vf := m.v5Failovers.Load(); vf > st.Failovers {
			st.Failovers = vf
		}
	default:
		return Stats{}
	}
	st.RouteID = activeRouteID
	st.TxBytes += m.archivedTx.Load()
	st.RxBytes += m.archivedRx.Load()
	return st
}

// SplitLegsConfirmed reports live confirmation status for split-domain upload and download legs
// on the active session. Returns (false, false) when the active endpoint is not in split mode.
func (m *ClientManager) SplitLegsConfirmed() (ul, dl bool) {
	m.mu.RLock()
	ss := m.spectraSess
	qs := m.quantaSess
	ps := m.phantomSess
	s := m.sess
	epIdx := m.epIndex
	var activeEp carrier.Endpoint
	hasEp := epIdx >= 0 && epIdx < len(m.cfg.Endpoints)
	if hasEp {
		activeEp = m.cfg.Endpoints[epIdx]
	}
	m.mu.RUnlock()
	if !hasEp || !activeEp.IsSplitDomain() {
		return false, false
	}
	switch {
	case ss != nil:
		return ss.SplitLegsConfirmed()
	case qs != nil:
		return qs.SplitLegsConfirmed()
	case ps != nil:
		return ps.HasSplitLanes()
	case s != nil:
		for _, c := range s.Stats().Carriers {
			tr := strings.ToLower(strings.TrimSpace(c.Transport))
			if tr == "vortex" || tr == "h3" {
				return true, true
			}
			switch strings.ToLower(strings.TrimSpace(c.Role)) {
			case RoleUL:
				ul = true
			case RoleDL:
				dl = true
			}
		}
		return ul, dl
	default:
		return false, false
	}
}

// Close shuts down the manager and active session.
func (m *ClientManager) Close() error {
	if m.closed.Swap(true) {
		return nil
	}
	m.roamStateMu.Lock()
	if m.roamCancel != nil {
		m.roamCancel()
		m.roamCancel = nil
	}
	m.roamGen++
	m.roamState = "stopped"
	m.roaming.Store(false)
	m.roamStateMu.Unlock()
	m.cancel()
	m.mu.Lock()
	s := m.sess
	ps := m.phantomSess
	qs := m.quantaSess
	ss := m.spectraSess
	m.sess = nil
	m.phantomSess = nil
	m.quantaSess = nil
	m.spectraSess = nil
	m.mu.Unlock()
	var err error
	if ss != nil {
		err = ss.Close()
	}
	if qs != nil {
		if e := qs.Close(); e != nil && err == nil {
			err = e
		}
	}
	if ps != nil {
		if e := ps.Close(); e != nil && err == nil {
			err = e
		}
	}
	if s != nil {
		if e := s.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

func (m *ClientManager) connectAnyEndpoint(ctx context.Context) error {
	var lastErr error
	m.mu.RLock()
	eps := append([]carrier.Endpoint(nil), m.cfg.Endpoints...)
	carriersCount := m.cfg.Carriers
	m.mu.RUnlock()

	for i, ep := range eps {
		normTr := carrier.NormalizeTransport(ep.Transport)
		// Aether-Spectra: Dual-Mode Adaptive (explicit "spectra" OR first-choice in "auto" mode on clean networks!).
		// When NetBrain previously observed sustained mobile jitter/loss on this network, "auto" mode skips
		// 1:1 Zero-Mux Spectra and starts directly on 4-lane bonded PHANTOM (3x-4x faster under packet loss!).
		preferBonded := normTr == "auto" &&
			transportpolicy.NormalizeOuterPolicy(ep.OuterPolicy) != transportpolicy.OuterRequireH3 &&
			carrier.PreferBondedForNetwork(ep.URL)
		if normTr == "spectra" || (normTr == "auto" && !preferBonded) {
			spCtx := ctx
			var spCancel context.CancelFunc
			if normTr == "auto" {
				spCtx, spCancel = context.WithTimeout(ctx, 3800*time.Millisecond)
			}
			t0 := time.Now()
			ss, serr := m.dialNewSpectraSession(spCtx, ep)
			if spCancel != nil {
				spCancel()
			}
			if serr == nil {
				carrier.RecordNetworkTransportOutcome(ep.URL, "spectra", time.Since(t0).Milliseconds(), true)
				if hook := m.beforeInstallSpectraHook; hook != nil {
					hook(ss)
				}
				m.mu.Lock()
				if m.closed.Load() {
					m.mu.Unlock()
					_ = ss.Close()
					return ErrSessionClosed
				}
				oldS := m.sess
				oldPS := m.phantomSess
				oldQS := m.quantaSess
				oldSS := m.spectraSess
				m.applySpectraRuntimeKnobsLocked(ss)
				m.sess = nil
				m.phantomSess = nil
				m.quantaSess = nil
				m.spectraSess = ss
				m.epIndex = i
				m.archiveOldSessions(oldS, oldPS, oldQS, oldSS)
				m.mu.Unlock()
				if oldS != nil {
					_ = oldS.Close()
				}
				if oldPS != nil {
					_ = oldPS.Close()
				}
				if oldQS != nil {
					_ = oldQS.Close()
				}
				if oldSS != nil {
					m.spectraFailovers.Add(1)
					_ = oldSS.Close()
				}
				return nil
			}
			carrier.RecordNetworkTransportOutcome(ep.URL, "spectra", 0, false)
			lastErr = serr
			if normTr == "auto" && transportpolicy.NormalizeOuterPolicy(ep.OuterPolicy) == transportpolicy.OuterRequireH3 {
				log.Printf("[aether] auto endpoint %s (%s) refused TCP fallback under require_h3: %v", ep.Name, ep.URL, serr)
				continue
			}
			if normTr == "spectra" {
				if !errors.Is(serr, spectra.ErrInvalidPolicy) && errors.Is(serr, spectra.ErrUnsupportedEdge) && transportpolicy.NormalizeOuterPolicy(ep.OuterPolicy) != transportpolicy.OuterRequireH3 {
					ep.Transport = "strata"
					normTr = "strata"
					m.mu.Lock()
					if i < len(m.cfg.Endpoints) {
						m.cfg.Endpoints[i].Transport = "strata"
					}
					m.mu.Unlock()
				} else {
					log.Printf("[aether] spectra endpoint %s (%s) failed: %v", ep.Name, ep.URL, serr)
					continue
				}
			}
		}
		// Aether-Quanta: 1:1 Zero-Mux Native QUIC/H3 & H2 Direct-Stream Protocol!
		// If pointed at a POST-buffering edge (e.g. Cloudflare Worker), seamlessly falls back to Aether-Strata!
		if normTr == "quanta" {
			qs, qerr := m.dialNewQuantaSession(ctx, ep)
			if qerr == nil {
				if hook := m.beforeInstallQuantaHook; hook != nil {
					hook(qs)
				}
				m.mu.Lock()
				if m.closed.Load() {
					m.mu.Unlock()
					_ = qs.Close()
					return ErrSessionClosed
				}
				oldS := m.sess
				oldPS := m.phantomSess
				oldQS := m.quantaSess
				oldSS := m.spectraSess
				m.applyQuantaRuntimeKnobsLocked(qs)
				m.sess = nil
				m.phantomSess = nil
				m.quantaSess = qs
				m.spectraSess = nil
				m.epIndex = i
				m.archiveOldSessions(oldS, oldPS, oldQS, oldSS)
				m.mu.Unlock()
				if oldS != nil {
					_ = oldS.Close()
				}
				if oldPS != nil {
					_ = oldPS.Close()
				}
				if oldSS != nil {
					_ = oldSS.Close()
				}
				if oldQS != nil {
					m.quantaFailovers.Add(1)
					_ = oldQS.Close()
				}
				return nil
			}
			lastErr = qerr
			if !errors.Is(qerr, quanta.ErrInvalidPolicy) && errors.Is(qerr, quanta.ErrUnsupportedEdge) && transportpolicy.NormalizeOuterPolicy(ep.OuterPolicy) != transportpolicy.OuterRequireH3 {
				ep.Transport = "strata"
				normTr = "strata"
				m.mu.Lock()
				if i < len(m.cfg.Endpoints) {
					m.cfg.Endpoints[i].Transport = "strata"
				}
				m.mu.Unlock()
			} else {
				log.Printf("[aether] quanta endpoint %s (%s) failed: %v", ep.Name, ep.URL, qerr)
				continue
			}
		}
		// Standalone PHANTOM (explicit "phantom" OR first-choice in "auto" mode!)
		if normTr == "phantom" || normTr == "auto" {
			psCtx := ctx
			var psCancel context.CancelFunc
			if normTr == "auto" {
				psCtx, psCancel = context.WithTimeout(ctx, 4*time.Second)
			}
			ps, perr := m.dialNewPhantomSession(psCtx, ep)
			if psCancel != nil {
				psCancel()
			}
			if perr == nil {
				m.mu.Lock()
				if m.closed.Load() {
					m.mu.Unlock()
					_ = ps.Close()
					return ErrSessionClosed
				}
				oldS := m.sess
				oldPS := m.phantomSess
				oldQS := m.quantaSess
				oldSS := m.spectraSess
				m.sess = nil
				m.phantomSess = ps
				m.quantaSess = nil
				m.spectraSess = nil
				m.epIndex = i
				m.archiveOldSessions(oldS, oldPS, oldQS, oldSS)
				m.mu.Unlock()
				if oldS != nil {
					_ = oldS.Close()
				}
				if oldQS != nil {
					_ = oldQS.Close()
				}
				if oldSS != nil {
					_ = oldSS.Close()
				}
				if oldPS != nil {
					m.phantomFailovers.Add(1)
					_ = oldPS.Close()
				}
				for k := 1; k < carriersCount; k++ {
					go m.attachExtraPhantomLane(ps, ep, k)
				}
				return nil
			}
			lastErr = perr
			if normTr == "phantom" {
				log.Printf("[aether] standalone phantom endpoint %s (%s) failed: %v", ep.Name, ep.URL, perr)
				continue
			}
		}

		s, err := m.dialNewSession(ctx, ep)
		if err != nil {
			lastErr = err
			log.Printf("[aether] endpoint %s (%s) failed: %v", ep.Name, ep.URL, err)
			continue
		}
		m.mu.Lock()
		if m.closed.Load() {
			m.mu.Unlock()
			_ = s.Close()
			return ErrSessionClosed
		}
		oldS := m.sess
		oldPS := m.phantomSess
		oldQS := m.quantaSess
		oldSS := m.spectraSess
		m.sess = s
		m.phantomSess = nil
		m.quantaSess = nil
		m.spectraSess = nil
		m.epIndex = i
		m.archiveOldSessions(oldS, oldPS, oldQS, oldSS)
		m.mu.Unlock()
		if oldSS != nil {
			_ = oldSS.Close()
		}
		if oldQS != nil {
			_ = oldQS.Close()
		}
		if oldPS != nil {
			_ = oldPS.Close()
		}
		if oldS != nil {
			m.v5Failovers.Add(1)
			s.RecordFailover()
			_ = oldS.Close()
		}
		log.Printf("[aether] session %x established on %s (%s)", s.ID[:6], ep.Name, ep.URL)
		for k := 1; k < carriersCount; k++ {
			go m.attachExtraCarrier(s, ep)
		}
		return nil
	}
	return fmt.Errorf("all endpoints failed: %w", lastErr)
}

func (m *ClientManager) dialNewSession(ctx context.Context, ep carrier.Endpoint) (*Session, error) {
	m.ticketMu.Lock()
	useLegacy := m.v5Downgraded[ep.URL]
	m.ticketMu.Unlock()

	if !useLegacy {
		s, err := m.dialNewSessionVersion(ctx, ep, proto.VersionV5)
		if err == nil {
			return s, nil
		}
		// Rolling-upgrade auto-downgrade: ONLY retry legacy V1 when server explicitly rejected V5 handshake
		// (NEVER burn another full DialTimeout on TCP/DNS/unreachable dead primaries, which starves fallback!)
		if ctx.Err() == nil && !m.closed.Load() && errors.Is(err, carrier.ErrHandshakeFail) {
			if s1, err1 := m.dialNewSessionVersion(ctx, ep, proto.Version); err1 == nil {
				m.ticketMu.Lock()
				m.v5Downgraded[ep.URL] = true
				m.ticketMu.Unlock()
				return s1, nil
			}
		}
		return nil, err
	}
	return m.dialNewSessionVersion(ctx, ep, proto.Version)
}

func (m *ClientManager) dialNewSessionVersion(ctx context.Context, ep carrier.Endpoint, protoVer byte) (*Session, error) {
	t0 := time.Now()
	hsCtx, hsCancel := context.WithTimeout(ctx, m.cfg.DialTimeout)
	defer hsCancel()

	m.hybridSeq.Store(0)
	dialEp, plane, role := m.endpointForDial(ep)
	c, err := carrier.Dial(hsCtx, dialEp, m.cfg.DialTimeout)
	if err != nil && carrier.NormalizeTransport(ep.Transport) == "strata" && dialEp.Transport != "ws" {
		// Graceful Strata fallback: if Express H3 or Media Vortex fails on Slot 0, dial WS cleanly so session never fails!
		fbEp := dialEp
		fbEp.Transport = "ws"
		c, err = carrier.Dial(hsCtx, fbEp, m.cfg.DialTimeout)
	}
	if err != nil {
		return nil, err
	}
	stopWatch := context.AfterFunc(hsCtx, func() { _ = c.Close() })

	kp, err := acrypto.GenerateKeyPair()
	if err != nil {
		stopWatch()
		_ = c.Close()
		return nil, err
	}

	pqLevel := acrypto.NormalizePQLevel(m.cfg.PQLevel, m.cfg.PQEnabled == nil || *m.cfg.PQEnabled)
	var pqDK768 *mlkem.DecapsulationKey768
	var pqDK1024 *mlkem.DecapsulationKey1024
	var pqEncapKey []byte
	switch pqLevel {
	case "1024":
		if dk, perr := acrypto.GeneratePQ1024KeyPair(); perr == nil {
			pqDK1024 = dk
			pqEncapKey = dk.EncapsulationKey().Bytes()
		}
	case "768":
		if dk, perr := acrypto.GeneratePQKeyPair(); perr == nil {
			pqDK768 = dk
			pqEncapKey = dk.EncapsulationKey().Bytes()
		}
	}

	cipherID := acrypto.ParseCipher(m.cfg.Cipher)
	sessID := NewSessionID()
	mode := carrier.ModeNewSession
	var ticket []byte
	zeroRTTAllowed := m.cfg.ZeroRTT == nil || *m.cfg.ZeroRTT
	if protoVer == proto.VersionV5 && zeroRTTAllowed {
		m.ticketMu.Lock()
		if len(m.cachedTicket) > 0 {
			ticket = m.cachedTicket
			m.cachedTicket = nil // single-use ticket consumed
			mode = carrier.ModeZeroRTT
		}
		m.ticketMu.Unlock()
	}

	hello := carrier.EncodeClientHello(carrier.ClientHello{
		Version:      protoVer,
		Mode:         mode,
		CipherID:     cipherID,
		SessionID:    sessID,
		PubKey:       kp.Public,
		Timestamp:    time.Now().Unix(),
		PQEncapKey:   pqEncapKey,
		Ticket:       ticket,
		BlindedSID:   protoVer == proto.VersionV5,
		TranscriptV4: true,
		Tuning:       m.runtimeTuningFor(ep),
	}, m.psk)

	if err := c.WritePacket(hello); err != nil {
		stopWatch()
		_ = c.Close()
		return nil, err
	}
	respBytes, err := c.ReadPacket()
	if !stopWatch() {
		_ = c.Close()
		if err == nil {
			err = hsCtx.Err()
		}
		return nil, err
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	sh, err := carrier.DecodeServerHello(respBytes, sessID, m.psk)
	if err != nil || sh.Status != carrier.StatusOK {
		_ = c.Close()
		if err == nil {
			err = fmt.Errorf("server rejected handshake (status=%d)", sh.Status)
		}
		return nil, err
	}

	var pqShared []byte
	var activePQLevel string
	if pqDK1024 != nil && len(sh.PQCiphertext) == acrypto.MLKEM1024CiphertextSize {
		ss, derr := pqDK1024.Decapsulate(sh.PQCiphertext)
		if derr != nil {
			_ = c.Close()
			return nil, fmt.Errorf("pq ml-kem-1024 decapsulate failed: %w", derr)
		}
		pqShared = ss
		activePQLevel = "mlkem1024"
	} else if pqDK768 != nil && len(sh.PQCiphertext) == acrypto.MLKEM768CiphertextSize {
		ss, derr := pqDK768.Decapsulate(sh.PQCiphertext)
		if derr != nil {
			_ = c.Close()
			return nil, fmt.Errorf("pq ml-kem-768 decapsulate failed: %w", derr)
		}
		pqShared = ss
		activePQLevel = "mlkem768"
	}

	var transcriptHash []byte
	if sh.TranscriptV4 || sh.Version == proto.VersionV5 {
		th := acrypto.ComputeTranscriptHash(hello, respBytes)
		transcriptHash = th[:]
	}

	var cipher *acrypto.SessionCipher
	if sh.Version == proto.VersionV5 {
		cipher, err = acrypto.DeriveSessionCipherV5(m.psk, kp.Private, sh.PubKey, pqShared, activePQLevel, transcriptHash, sessID, false, cipherID)
	} else {
		cipher, err = acrypto.DeriveSessionCipherV4(m.psk, kp.Private, sh.PubKey, pqShared, activePQLevel, transcriptHash, sessID, false, cipherID)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}

	m.mu.RLock()
	padMode := m.cfg.PaddingMode
	winProf := m.cfg.WindowProfile
	stripeMode := m.cfg.StripedMode
	morphMode := m.cfg.MorphMode
	redCtrl := m.cfg.RedundantCtrl
	fecMode := m.cfg.FECMode
	asym := m.cfg.AsymmetricSwarm == nil || *m.cfg.AsymmetricSwarm || m.cfg.Carriers >= 4
	m.mu.RUnlock()

	s := New(sessID, cipher, false, nil, m.onUDP)
	s.SetHandshakeMs(time.Since(t0).Milliseconds())
	s.SetMaxPad(paddingBytesForMode(padMode, m.cfg.MaxPad))
	if strings.TrimSpace(winProf) == "" {
		winProf = "auto"
	}
	s.SetWindowProfile(winProf)
	if strings.TrimSpace(stripeMode) == "" {
		stripeMode = "smart"
	}
	s.SetStripedMode(stripeMode)
	s.SetMorphMode(morphMode)
	s.SetRedundantCtrl(redCtrl)
	s.SetFECMode(fecMode)
	s.SetRekeyIntervalMin(int(m.rekeyIntervalMin.Load()))
	isStrata := carrier.NormalizeTransport(ep.Transport) == "strata"
	s.SetStrataMode(isStrata)
	s.SetAsymmetricSwarm(ep.IsSplitDomain() || (asym && m.cfg.Carriers >= 3))
	s.SetZeroRTTUsed(sh.EarlyAccepted)
	s.SetTicketHandler(func(blob []byte) {
		m.ticketMu.Lock()
		m.cachedTicket = append([]byte(nil), blob...)
		m.ticketMu.Unlock()
	})
	if m.cfg.OnConfigSync != nil {
		s.SetConfigSyncHandler(m.cfg.OnConfigSync)
	}
	if plane != "" {
		s.SetCarrierPlane(c.CarrierID(), plane)
	}
	if role != "" && role != RoleBoth && s.PathBrain() != nil {
		s.PathBrain().AssignRole(c.CarrierID(), role)
	}
	s.AttachCarrier(c, m.onCarrierDetach(s, ep))
	if isStrata {
		s.activeTransport.Store("strata")
	}
	return s, nil
}

func (m *ClientManager) attachExtraCarrier(s *Session, ep carrier.Endpoint) error {
	_, err := m.attachExtraCarrierWithID(s, ep)
	return err
}

func (m *ClientManager) attachExtraCarrierWithID(s *Session, ep carrier.Endpoint) (uint64, error) {
	return m.attachExtraCarrierWithIDReserved(s, ep, nil)
}

func (m *ClientManager) attachExtraCarrierWithIDReserved(s *Session, ep carrier.Endpoint, preReservedRelease func()) (uint64, error) {
	if s.closed.Load() || m.closed.Load() {
		if preReservedRelease != nil {
			preReservedRelease()
		}
		return 0, ErrSessionClosed
	}
	releaseOpening := preReservedRelease
	if releaseOpening == nil {
		releaseOpening = s.ReserveOpeningSlot()
	}
	defer releaseOpening()
	m.inFlightDials.Add(1)
	defer m.inFlightDials.Add(-1)
	if m.dialExtraCarrierFn != nil {
		return m.dialExtraCarrierFn(s, ep)
	}

	ctx, cancel := context.WithTimeout(m.ctx, m.cfg.DialTimeout)
	defer cancel()

	dialEp, plane, role := m.endpointForDial(ep)
	c, err := carrier.Dial(ctx, dialEp, m.cfg.DialTimeout)
	if err != nil && s.PathBrain() != nil {
		s.PathBrain().RecordDialFailure(dialEp.Transport)
	}
	if err != nil && carrier.NormalizeTransport(ep.Transport) == "strata" && dialEp.Transport != "ws" {
		fbEp := dialEp
		fbEp.Transport = "ws"
		c, err = carrier.Dial(ctx, fbEp, m.cfg.DialTimeout)
	}
	if err != nil {
		return 0, err
	}
	stopWatch := context.AfterFunc(ctx, func() { _ = c.Close() })

	// Populate PubKey with 32 random nonce bytes so parallel carrier attaches within the
	// same Unix second produce unique AuthTags and never collide in server ReplayGuard!
	var attachNonce [32]byte
	_, _ = rand.Read(attachNonce[:])

	attachVer := proto.Version
	if s.Cipher != nil && s.Cipher.IsV5() {
		attachVer = proto.VersionV5
	}
	hello := carrier.EncodeClientHello(carrier.ClientHello{
		Version:    attachVer,
		Mode:       carrier.ModeAttachCarrier,
		SessionID:  s.ID,
		PubKey:     attachNonce,
		Timestamp:  time.Now().Unix(),
		BlindedSID: true,
	}, m.psk)

	if err := c.WritePacket(hello); err != nil {
		stopWatch()
		_ = c.Close()
		return 0, err
	}
	respBytes, err := c.ReadPacket()
	if !stopWatch() {
		_ = c.Close()
		if err == nil {
			err = ctx.Err()
		}
		return 0, err
	}
	if err != nil {
		_ = c.Close()
		return 0, err
	}
	sh, err := carrier.DecodeServerHello(respBytes, s.ID, m.psk)
	if err != nil {
		_ = c.Close()
		return 0, err
	}
	if sh.Status == carrier.StatusUnknownSession {
		_ = c.Close()
		return 0, carrier.ErrUnknownSession
	}
	if sh.Status != carrier.StatusOK {
		_ = c.Close()
		return 0, fmt.Errorf("attach rejected (status=%d)", sh.Status)
	}

	if plane != "" {
		s.SetCarrierPlane(c.CarrierID(), plane)
	}
	if s.asymmetricSwarm.Load() && s.PathBrain() != nil && role != "" {
		s.PathBrain().AssignRole(c.CarrierID(), role)
	}
	s.AttachCarrier(c, m.onCarrierDetach(s, ep))
	if carrier.NormalizeTransport(ep.Transport) == "strata" {
		s.activeTransport.Store("strata")
	}
	if s.asymmetricSwarm.Load() && s.Cipher != nil && s.Cipher.IsV5() {
		var dlIDs []uint64
		for _, cs := range s.Stats().Carriers {
			if cs.Role == RoleDL {
				dlIDs = append(dlIDs, cs.ID)
			}
		}
		if len(dlIDs) > 0 {
			go func() { _ = s.SendPathHint(dlIDs) }()
		}
	}
	log.Printf("[aether] carrier #%d attached to %s (active=%d/%d)", c.CarrierID(), ep.Name, s.ActiveCarriers(), m.cfg.Carriers)
	return c.CarrierID(), nil
}

func (m *ClientManager) onCarrierDetach(s *Session, ep carrier.Endpoint) func(carrier.Conn, error) {
	return func(c carrier.Conn, err error) {
		if m.closed.Load() || s.closed.Load() {
			return
		}
		// Never respawn intentionally retired carriers (connection rotation, roaming, or idle scale-down).
		if s.IsCarrierConnRetired(c) {
			return
		}
		log.Printf("[aether] carrier #%d detached from %s: %v (remaining=%d)", c.CarrierID(), ep.Name, err, s.ActiveCarriers())
		go func() {
			timer := time.NewTimer(300 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-m.ctx.Done():
				return
			}
			if m.closed.Load() || s.closed.Load() {
				return
			}
			target := m.cfg.Carriers
			if m.idleMode.Load() {
				target = 1
			}
			if s.ActiveCarriers()+int(m.inFlightDials.Load()) >= target {
				return
			}
			if err := m.attachExtraCarrier(s, ep); err != nil {
				unknown := errors.Is(err, carrier.ErrUnknownSession)
				if unknown || s.ActiveCarriers() == 0 {
					ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
					defer cancel()
					_ = m.failoverFor(ctx, unknown, s, nil, nil, nil)
				}
			}
		}()
	}
}

func (m *ClientManager) failover(ctx context.Context, force bool) error {
	return m.failoverFor(ctx, force, nil, nil, nil, nil)
}

func (m *ClientManager) clearFailedRoamIfRecovered() {
	m.roamStateMu.Lock()
	if m.roamState == "failed" {
		m.roamConfirmedGen = m.roamGen
		m.roamState = "connected"
	}
	m.roamStateMu.Unlock()
}

func (m *ClientManager) failoverFor(ctx context.Context, force bool, deadS *Session, deadPS *phantom.Session, deadQS *quanta.ClientSession, deadSS *spectra.ClientSession) error {
	_, err := m.failoverForWithOutcome(ctx, force, deadS, deadPS, deadQS, deadSS)
	return err
}

func (m *ClientManager) failoverForWithOutcome(ctx context.Context, force bool, deadS *Session, deadPS *phantom.Session, deadQS *quanta.ClientSession, deadSS *spectra.ClientSession) (bool, error) {
	m.failoverMu.Lock()
	defer m.failoverMu.Unlock()
	if m.closed.Load() {
		return false, ErrSessionClosed
	}

	m.mu.RLock()
	curSess := m.sess
	curPS := m.phantomSess
	curQS := m.quantaSess
	curSS := m.spectraSess
	curIdx := m.epIndex
	eps := append([]carrier.Endpoint(nil), m.cfg.Endpoints...)
	carriersCount := m.cfg.Carriers
	m.mu.RUnlock()
	n := len(eps)
	if n == 0 {
		return false, ErrNoCarriers
	}

	// Ignore stale failover triggers from an already-replaced session (stops ErrUnknownSession cascade!).
	if deadS != nil && curSess != deadS {
		return false, nil
	}
	if deadPS != nil && curPS != deadPS {
		return false, nil
	}
	if deadQS != nil && curQS != deadQS {
		return false, nil
	}
	if deadSS != nil && curSS != deadSS {
		return false, nil
	}

	if !force && ((curSess != nil && curSess.ActiveCarriers() > 0) || (curPS != nil && curPS.LaneCount() > 0) || (curQS != nil && curQS.IsAlive()) || (curSS != nil && curSS.IsAlive())) {
		return false, nil
	}

	for offset := 1; offset <= n; offset++ {
		idx := (curIdx + offset) % n
		ep := eps[idx]
		normTr := carrier.NormalizeTransport(ep.Transport)
		if normTr == "spectra" {
			ss, serr := m.dialNewSpectraSession(ctx, ep)
			if serr == nil {
				if hook := m.beforeInstallSpectraHook; hook != nil {
					hook(ss)
				}
				m.mu.Lock()
				if m.closed.Load() {
					m.mu.Unlock()
					_ = ss.Close()
					return false, ErrSessionClosed
				}
				oldS := m.sess
				oldPS := m.phantomSess
				oldQS := m.quantaSess
				oldSS := m.spectraSess
				m.applySpectraRuntimeKnobsLocked(ss)
				m.sess = nil
				m.phantomSess = nil
				m.quantaSess = nil
				m.spectraSess = ss
				m.epIndex = idx
				m.archiveOldSessions(oldS, oldPS, oldQS, oldSS)
				m.mu.Unlock()
				m.spectraFailovers.Add(1)
				if oldS != nil {
					_ = oldS.Close()
				}
				if oldPS != nil {
					_ = oldPS.Close()
				}
				if oldQS != nil {
					_ = oldQS.Close()
				}
				if oldSS != nil {
					_ = oldSS.Close()
				}
				m.clearFailedRoamIfRecovered()
				return true, nil
			}
			if !errors.Is(serr, spectra.ErrInvalidPolicy) && errors.Is(serr, spectra.ErrUnsupportedEdge) && transportpolicy.NormalizeOuterPolicy(ep.OuterPolicy) != transportpolicy.OuterRequireH3 {
				ep.Transport = "strata"
				normTr = "strata"
				m.mu.Lock()
				if idx < len(m.cfg.Endpoints) {
					m.cfg.Endpoints[idx].Transport = "strata"
				}
				m.mu.Unlock()
			} else {
				continue
			}
		}
		if normTr == "quanta" {
			qs, qerr := m.dialNewQuantaSession(ctx, ep)
			if qerr == nil {
				if hook := m.beforeInstallQuantaHook; hook != nil {
					hook(qs)
				}
				m.mu.Lock()
				if m.closed.Load() {
					m.mu.Unlock()
					_ = qs.Close()
					return false, ErrSessionClosed
				}
				oldS := m.sess
				oldPS := m.phantomSess
				oldQS := m.quantaSess
				oldSS := m.spectraSess
				m.applyQuantaRuntimeKnobsLocked(qs)
				m.sess = nil
				m.phantomSess = nil
				m.quantaSess = qs
				m.spectraSess = nil
				m.epIndex = idx
				m.archiveOldSessions(oldS, oldPS, oldQS, oldSS)
				m.mu.Unlock()
				m.quantaFailovers.Add(1)
				if oldS != nil {
					_ = oldS.Close()
				}
				if oldPS != nil {
					_ = oldPS.Close()
				}
				if oldQS != nil {
					_ = oldQS.Close()
				}
				if oldSS != nil {
					_ = oldSS.Close()
				}
				m.clearFailedRoamIfRecovered()
				return true, nil
			}
			if !errors.Is(qerr, quanta.ErrInvalidPolicy) && errors.Is(qerr, quanta.ErrUnsupportedEdge) && transportpolicy.NormalizeOuterPolicy(ep.OuterPolicy) != transportpolicy.OuterRequireH3 {
				ep.Transport = "strata"
				normTr = "strata"
				m.mu.Lock()
				if idx < len(m.cfg.Endpoints) {
					m.cfg.Endpoints[idx].Transport = "strata"
				}
				m.mu.Unlock()
			} else {
				continue
			}
		}
		if normTr == "phantom" || normTr == "auto" {
			psCtx := ctx
			var psCancel context.CancelFunc
			if normTr == "auto" {
				psCtx, psCancel = context.WithTimeout(ctx, 4*time.Second)
			}
			ps, perr := m.dialNewPhantomSession(psCtx, ep)
			if psCancel != nil {
				psCancel()
			}
			if perr == nil {
				m.mu.Lock()
				if m.closed.Load() {
					m.mu.Unlock()
					_ = ps.Close()
					return false, ErrSessionClosed
				}
				oldS := m.sess
				oldPS := m.phantomSess
				oldQS := m.quantaSess
				oldSS := m.spectraSess
				m.sess = nil
				m.phantomSess = ps
				m.quantaSess = nil
				m.spectraSess = nil
				m.epIndex = idx
				m.archiveOldSessions(oldS, oldPS, oldQS, oldSS)
				m.mu.Unlock()
				m.phantomFailovers.Add(1)
				if oldS != nil {
					_ = oldS.Close()
				}
				if oldQS != nil {
					_ = oldQS.Close()
				}
				if oldSS != nil {
					_ = oldSS.Close()
				}
				if oldPS != nil {
					_ = oldPS.Close()
				}
				for k := 1; k < carriersCount; k++ {
					go m.attachExtraPhantomLane(ps, ep, k)
				}
				m.clearFailedRoamIfRecovered()
				return true, nil
			}
			if normTr == "phantom" {
				continue
			}
		}
		s, err := m.dialNewSession(ctx, ep)
		if err != nil {
			log.Printf("[aether] failover candidate %s failed: %v", ep.Name, err)
			continue
		}
		m.mu.Lock()
		if m.closed.Load() {
			m.mu.Unlock()
			_ = s.Close()
			return false, ErrSessionClosed
		}
		oldS := m.sess
		oldPS := m.phantomSess
		oldQS := m.quantaSess
		oldSS := m.spectraSess
		m.sess = s
		m.phantomSess = nil
		m.quantaSess = nil
		m.spectraSess = nil
		m.epIndex = idx
		m.archiveOldSessions(oldS, oldPS, oldQS, oldSS)
		m.mu.Unlock()
		m.v5Failovers.Add(1)
		if oldSS != nil {
			_ = oldSS.Close()
		}
		if oldQS != nil {
			_ = oldQS.Close()
		}
		if oldPS != nil {
			_ = oldPS.Close()
		}
		if oldS != nil {
			s.RecordFailover()
			_ = oldS.Close()
		}
		log.Printf("[aether] failed over to %s (%s)", ep.Name, ep.URL)
		for k := 1; k < carriersCount; k++ {
			go m.attachExtraCarrier(s, ep)
		}
		m.clearFailedRoamIfRecovered()
		return true, nil
	}
	return false, ErrNoCarriers
}

func (m *ClientManager) watchdogLoop() {
	baseTicker := time.NewTicker(2 * time.Second)
	defer baseTicker.Stop()

	now := time.Now()
	lastPingAt := now
	lastPrimaryProbeAt := now
	lastRekeyAt := now
	lastRotateAt := now
	lastShadowHealAt := now
	lastAutoHealAt := time.Time{}
	var baseRTTMs int64
	spikeStreak := 0
	autoLossyStreak := 0
	autoCleanStreak := 0
	lastAutoPromoteAt := time.Time{}

	for {
		select {
		case tickNow := <-baseTicker.C:
			m.mu.RLock()
			s := m.sess
			ps := m.phantomSess
			qs := m.quantaSess
			ss := m.spectraSess
			epIdx := m.epIndex
			targetCarriers := m.cfg.Carriers
			var activeEp carrier.Endpoint
			hasActiveEp := epIdx < len(m.cfg.Endpoints)
			if hasActiveEp {
				activeEp = m.cfg.Endpoints[epIdx]
			}
			var primaryEp carrier.Endpoint
			hasPrimaryEp := len(m.cfg.Endpoints) > 0
			if hasPrimaryEp {
				primaryEp = m.cfg.Endpoints[0]
			}
			m.mu.RUnlock()

			// 1. Live configurable forward-secret key rotation
			// Note: V5 PQ Double-Ratchet is driven exclusively by v5MaintenanceLoop (prevents duplicate concurrent ratchets!).
			if rekeyMin := m.rekeyIntervalMin.Load(); rekeyMin > 0 && tickNow.Sub(lastRekeyAt) >= time.Duration(rekeyMin)*time.Minute {
				lastRekeyAt = tickNow
				if ps != nil {
					go func(target *phantom.Session) { _ = target.TriggerRekey() }(ps)
				} else if s != nil && (s.Cipher == nil || !s.Cipher.IsV5()) {
					go func(target *Session) { _ = target.RotateKeys() }(s)
				}
			}

			// 2. Seamless Make-Before-Break connection rotation (scheduled connRotateSec OR 64 MB edge rollover!)
			if ps != nil && hasActiveEp {
				ep := activeEp
				if dueLanes := ps.LanesNeedingRotation(); len(dueLanes) > 0 {
					for _, oldLaneID := range dueLanes {
						go func(targetPS *phantom.Session, targetEp carrier.Endpoint, retireID uint32) {
							newID, err := m.attachExtraPhantomLaneWithID(targetPS, targetEp, 0)
							if err != nil {
								return
							}
							if _, perr := targetPS.PingLane(newID, 1500*time.Millisecond); perr != nil {
								targetPS.RetireLane(newID)
								return
							}
							targetPS.RetireLane(retireID)
						}(ps, ep, oldLaneID)
					}
				}
				rotSec := m.connRotateSec.Load()
				if rotSec > 0 && tickNow.Sub(lastRotateAt) >= time.Duration(rotSec)*time.Second {
					lastRotateAt = tickNow
					go func(targetPS *phantom.Session, targetEp carrier.Endpoint) {
						newID, err := m.attachExtraPhantomLaneWithID(targetPS, targetEp, 0)
						if err != nil {
							return
						}
						if _, perr := targetPS.PingLane(newID, 1500*time.Millisecond); perr != nil {
							targetPS.RetireLane(newID)
							return
						}
						// Retire oldest previous lane so conn_rotate_sec never leaks lanes unboundedly!
						targetPS.RetireOldestLane(newID)
					}(ps, ep)
				}
			}
			if s != nil && hasActiveEp {
				ep := activeEp
				if dueCarriers := s.CarriersNeedingRotation(); len(dueCarriers) > 0 {
					for _, oldCID := range dueCarriers {
						m.requestOptionalRotation(optionalRotationReq{
							kind:      optRotateSingle,
							sess:      s,
							ep:        ep,
							retireCID: oldCID,
						})
					}
				}
				rotSec := m.connRotateSec.Load()
				lowTr := strings.ToLower(strings.TrimSpace(ep.Transport))
				if rotSec > 0 && lowTr != "pulse" && lowTr != "range" && lowTr != "doh" && tickNow.Sub(lastRotateAt) >= time.Duration(rotSec)*time.Second {
					lastRotateAt = tickNow
					m.requestOptionalRotation(optionalRotationReq{
						kind:        optRotateBatch,
						sess:        s,
						ep:          ep,
						targetCount: targetCarriers,
						drainWait:   6 * time.Second,
					})
				}
			}

			// 3. Stratum Adaptive Keepalive Ping (4s active RTT heartbeat for instant jitter/stall tracking;
			//    relaxes to configured pingIntervalSec when idle, and 3x slower in Idle Power Mode)
			pingSec := m.pingIntervalSec.Load()
			if pingSec < 5 {
				pingSec = 15
			}
			effPing := time.Duration(pingSec) * time.Second
			isActiveTraffic := false
			if ps != nil {
				isActiveTraffic = ps.Stats(0).ActiveStreams > 0
			} else if s != nil {
				isActiveTraffic = s.activeStreams.Load() > 0
			}
			if m.idleMode.Load() {
				effPing *= 3
			} else if isActiveTraffic && effPing > 4*time.Second {
				effPing = 4 * time.Second
			}
			if tickNow.Sub(lastPingAt) >= effPing {
				lastPingAt = tickNow
				if ps != nil {
					ps.PingAllLanes()
				} else if s != nil {
					_ = s.Ping()
				}
			}

			// 3b. Stratum Shadow-Heal: proactively replace any persistently sick edge socket Make-Before-Break!
			if !m.idleMode.Load() && hasActiveEp && tickNow.Sub(lastShadowHealAt) >= 30*time.Second {
				if ps != nil && ps.LaneCount() >= 2 {
					if badLaneID, found := ps.FindOutlierLane(); found {
						lastShadowHealAt = tickNow
						ep := activeEp
						go func(targetPS *phantom.Session, targetEp carrier.Endpoint, badID uint32) {
							if newID, err := m.attachExtraPhantomLaneWithID(targetPS, targetEp, 0); err == nil {
								if _, perr := targetPS.PingLane(newID, 1500*time.Millisecond); perr == nil {
									targetPS.RetireLane(badID)
								} else {
									targetPS.RetireLane(newID)
								}
							}
						}(ps, ep, badLaneID)
					}
				} else if s != nil && s.ActiveCarriers() >= 2 {
					if badCID, found := s.FindOutlierCarrier(); found {
						lastShadowHealAt = tickNow
						ep := activeEp
						m.requestOptionalRotation(optionalRotationReq{
							kind:      optRotateSingle,
							sess:      s,
							ep:        ep,
							retireCID: badCID,
						})
					}
				}
			}

			// 3c. Silent Clean-IP Auto-Heal: when active RTT spikes (>2.5x baseline and >220ms for 3 ticks)
			//     on a Cloudflare Anycast endpoint, silently probe cleaner edge IPs and hot-swap Make-Before-Break!
			if m.autoHealIP.Load() && !m.idleMode.Load() && hasActiveEp && carrier.IsAutoHealEligible(activeEp) &&
				(lastAutoHealAt.IsZero() || tickNow.Sub(lastAutoHealAt) >= 3*time.Minute) {
				var curRTT int64
				switch {
				case ss != nil:
					curRTT = ss.Stats(0).RTTMs
				case qs != nil:
					curRTT = qs.Stats(0).RTTMs
				case ps != nil:
					curRTT = ps.Stats(0).RTTMs
				case s != nil:
					curRTT = s.Stats().RTTMs
				}
				if curRTT > 0 {
					if baseRTTMs == 0 || curRTT < baseRTTMs {
						baseRTTMs = curRTT
					} else {
						// Slowly relax baseline upward over time if link conditions shift
						baseRTTMs = (baseRTTMs*31 + curRTT) / 32
					}
					if curRTT > 220 && baseRTTMs > 0 && curRTT*2 > baseRTTMs*5 {
						spikeStreak++
					} else {
						spikeStreak = 0
					}
				}
				if spikeStreak >= 3 && m.autoHealing.CompareAndSwap(false, true) {
					spikeStreak = 0
					lastAutoHealAt = tickNow
					epCopy := activeEp
					idxCopy := epIdx
					rttSnap := curRTT
					go func() {
						defer m.autoHealing.Store(false)
						pctx, pcancel := context.WithTimeout(m.ctx, 4*time.Second)
						defer pcancel()
						curIP := epCopy.ResolveIP
						if healed, ok := m.healedIP.Load().(string); ok && healed != "" {
							curIP = healed
						}
						bestIP, _, ok := carrier.ProbeBetterCleanIP(pctx, epCopy, curIP, rttSnap, false, nil)
						if !ok || bestIP == "" {
							return
						}
						m.mu.Lock()
						if idxCopy < len(m.cfg.Endpoints) {
							m.cfg.Endpoints[idxCopy].ResolveIP = bestIP
						}
						curSS := m.spectraSess
						curQS := m.quantaSess
						m.mu.Unlock()
						m.healedIP.Store(bestIP)
						m.autoHeals.Add(1)
						if curSS != nil {
							curSS.UpdateResolveIP(bestIP)
						}
						if curQS != nil {
							curQS.UpdateResolveIP(bestIP)
						}
						// Eviction and recovery are admitted centrally by TriggerRoaming() after its debounce gate.
						m.TriggerRoaming()
					}()
				}
			}

			// 3d. Adaptive Auto-Mode Runtime Promotion (Spectra Zero-Mux <-> PHANTOM 4-Lane Bonded):
			// When transport=="auto" and live link shows sustained mobile jitter/loss (jitter>=12ms or RTT>=60ms & jitter>=6ms)
			// on Spectra, promote to 4-lane bonded PHANTOM once streams are quiet (<=2 active) so no video/call drops mid-flight!
			if hasActiveEp && !m.idleMode.Load() && carrier.NormalizeTransport(activeEp.Transport) == "auto" &&
				(lastAutoPromoteAt.IsZero() || tickNow.Sub(lastAutoPromoteAt) >= 45*time.Second) {
				if ss != nil {
					st := ss.Stats(0)
					if st.JitterMs >= 12 || (st.RTTMs >= 60 && st.JitterMs >= 6) {
						autoLossyStreak++
					} else {
						autoLossyStreak = 0
					}
					if autoLossyStreak >= 3 {
						carrier.RecordNetworkBondedPreference(activeEp.URL, true)
						if st.ActiveStreams <= 2 {
							autoLossyStreak = 0
							lastAutoPromoteAt = tickNow
							epCopy := activeEp
							idxCopy := epIdx
							go func(oldSS *spectra.ClientSession) {
								pctx, pcancel := context.WithTimeout(m.ctx, 5*time.Second)
								newPS, perr := m.dialNewPhantomSession(pctx, epCopy)
								pcancel()
								if perr != nil {
									return
								}
								m.mu.Lock()
								if m.closed.Load() || m.spectraSess != oldSS {
									m.mu.Unlock()
									_ = newPS.Close()
									return
								}
								m.spectraSess = nil
								m.phantomSess = newPS
								m.epIndex = idxCopy
								m.archiveOldSessions(nil, nil, nil, oldSS)
								m.mu.Unlock()
								log.Printf("[aether] auto-mode promoted Spectra -> PHANTOM 4-lane bonded (rtt=%dms jit=%dms)", st.RTTMs, st.JitterMs)
								go func() {
									time.Sleep(1500 * time.Millisecond)
									_ = oldSS.Close()
								}()
							}(ss)
						}
					}
				} else if ps != nil {
					st := ps.Stats(0)
					if st.RTTMs > 0 && st.RTTMs <= 25 && ps.MaxJitterMs() <= 2 {
						autoCleanStreak++
						if autoCleanStreak >= 30 {
							autoCleanStreak = 0
							carrier.RecordNetworkBondedPreference(activeEp.URL, false)
						}
					} else {
						autoCleanStreak = 0
					}
				}
			}

			// 4. Carrier / lane / Quanta / Spectra pool healing & Idle Power Mode scaling
			if ss != nil {
				if !ss.IsAlive() {
					ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
					_ = m.failoverFor(ctx, true, nil, nil, nil, ss)
					cancel()
					continue
				}
			} else if qs != nil {
				if !qs.IsAlive() {
					ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
					_ = m.failoverFor(ctx, true, nil, nil, qs, nil)
					cancel()
					continue
				}
			} else if ps != nil {
				active := ps.LaneCount()
				if active == 0 {
					ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
					_ = m.failoverFor(ctx, false, nil, ps, nil, nil)
					cancel()
					continue
				}
				if m.idlePower.Load() && ps.Stats(0).ActiveStreams == 0 && time.Now().Unix()-m.lastActivity.Load() > 60 {
					if !m.idleMode.Swap(true) && active > 1 {
						ps.ScaleDownLanes(1)
						log.Printf("[aether] idle power mode active — scaled PHANTOM lanes %d -> 1", active)
					}
				} else if !m.idleMode.Load() && active+int(m.inFlightDials.Load()) < targetCarriers && hasActiveEp {
					ep := activeEp
					go m.attachExtraPhantomLane(ps, ep, active)
				}
			} else if s != nil {
				active := s.ActiveCarriers()
				if active == 0 {
					ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
					_ = m.failoverFor(ctx, false, s, nil, nil, nil)
					cancel()
					continue
				}
				if m.idlePower.Load() && s.activeStreams.Load() == 0 && time.Now().Unix()-m.lastActivity.Load() > 60 {
					if !m.idleMode.Swap(true) && active > 1 {
						s.ScaleDownCarriers(1)
						log.Printf("[aether] idle power mode active — scaled carriers %d -> 1", active)
					}
				} else if !m.idleMode.Load() && active+int(m.inFlightDials.Load()) < targetCarriers && hasActiveEp {
					ep := activeEp
					go m.attachExtraCarrier(s, ep)
				}
			}

			// 5. Auto-return to primary endpoint when recovered (async via carrier.Dial — respects uTLS/ECH/BindInterface!)
			if m.autoReturnPrimary.Load() && tickNow.Sub(lastPrimaryProbeAt) >= 30*time.Second {
				lastPrimaryProbeAt = tickNow
				if epIdx > 0 && hasPrimaryEp && m.recoveringPrimary.CompareAndSwap(false, true) {
					primary := primaryEp
					go func(prim carrier.Endpoint, count int) {
						defer m.recoveringPrimary.Store(false)
						m.failoverMu.Lock()
						defer m.failoverMu.Unlock()
						m.mu.RLock()
						stillBackup := m.epIndex > 0
						m.mu.RUnlock()
						if !stillBackup || m.closed.Load() {
							return
						}
						ctx, cancel := context.WithTimeout(m.ctx, m.cfg.DialTimeout)
						defer cancel()
						normTr := carrier.NormalizeTransport(prim.Transport)
						if normTr == "spectra" {
							newSS, serr := m.dialNewSpectraSession(ctx, prim)
							if serr == nil {
								if hook := m.beforeInstallSpectraHook; hook != nil {
									hook(newSS)
								}
								m.mu.Lock()
								if m.closed.Load() || m.epIndex == 0 {
									m.mu.Unlock()
									_ = newSS.Close()
									return
								}
								oldS := m.sess
								oldP := m.phantomSess
								oldQ := m.quantaSess
								oldSS := m.spectraSess
								m.applySpectraRuntimeKnobsLocked(newSS)
								m.sess = nil
								m.phantomSess = nil
								m.quantaSess = nil
								m.spectraSess = newSS
								m.epIndex = 0
								m.archiveOldSessions(oldS, oldP, oldQ, oldSS)
								m.mu.Unlock()
								m.spectraFailovers.Add(1)
								if oldS != nil {
									_ = oldS.Close()
								}
								if oldP != nil {
									_ = oldP.Close()
								}
								if oldQ != nil {
									_ = oldQ.Close()
								}
								if oldSS != nil {
									_ = oldSS.Close()
								}
								log.Printf("[aether] primary %s recovered (SPECTRA) — switched back automatically", prim.Name)
								return
							}
							if !errors.Is(serr, spectra.ErrInvalidPolicy) && errors.Is(serr, spectra.ErrUnsupportedEdge) && transportpolicy.NormalizeOuterPolicy(prim.OuterPolicy) != transportpolicy.OuterRequireH3 {
								prim.Transport = "strata"
								normTr = "strata"
							} else {
								return
							}
						}
						if normTr == "quanta" {
							newQ, qerr := m.dialNewQuantaSession(ctx, prim)
							if qerr == nil {
								if hook := m.beforeInstallQuantaHook; hook != nil {
									hook(newQ)
								}
								m.mu.Lock()
								if m.closed.Load() || m.epIndex == 0 {
									m.mu.Unlock()
									_ = newQ.Close()
									return
								}
								oldS := m.sess
								oldP := m.phantomSess
								oldQ := m.quantaSess
								oldSS := m.spectraSess
								m.applyQuantaRuntimeKnobsLocked(newQ)
								m.sess = nil
								m.phantomSess = nil
								m.quantaSess = newQ
								m.spectraSess = nil
								m.epIndex = 0
								m.archiveOldSessions(oldS, oldP, oldQ, oldSS)
								m.mu.Unlock()
								m.quantaFailovers.Add(1)
								if oldS != nil {
									_ = oldS.Close()
								}
								if oldP != nil {
									_ = oldP.Close()
								}
								if oldQ != nil {
									_ = oldQ.Close()
								}
								if oldSS != nil {
									_ = oldSS.Close()
								}
								log.Printf("[aether] primary %s recovered (QUANTA) — switched back automatically", prim.Name)
								return
							}
							if !errors.Is(qerr, quanta.ErrInvalidPolicy) && errors.Is(qerr, quanta.ErrUnsupportedEdge) && transportpolicy.NormalizeOuterPolicy(prim.OuterPolicy) != transportpolicy.OuterRequireH3 {
								prim.Transport = "strata"
								normTr = "strata"
							} else {
								return
							}
						}
						if normTr == "phantom" || normTr == "auto" {
							pCtx, pCancel := context.WithTimeout(ctx, 4*time.Second)
							newP, perr := m.dialNewPhantomSession(pCtx, prim)
							pCancel()
							if perr == nil {
								m.mu.Lock()
								if m.closed.Load() || m.epIndex == 0 {
									m.mu.Unlock()
									_ = newP.Close()
									return
								}
								oldS := m.sess
								oldP := m.phantomSess
								oldQ := m.quantaSess
								oldSS := m.spectraSess
								m.sess = nil
								m.phantomSess = newP
								m.quantaSess = nil
								m.spectraSess = nil
								m.epIndex = 0
								m.archiveOldSessions(oldS, oldP, oldQ, oldSS)
								m.mu.Unlock()
								m.phantomFailovers.Add(1)
								if oldS != nil {
									_ = oldS.Close()
								}
								if oldQ != nil {
									_ = oldQ.Close()
								}
								if oldSS != nil {
									_ = oldSS.Close()
								}
								if oldP != nil {
									_ = oldP.Close()
								}
								log.Printf("[aether] primary %s recovered (PHANTOM) — switched back automatically", prim.Name)
								for k := 1; k < count; k++ {
									go m.attachExtraPhantomLane(newP, prim, k)
								}
								return
							}
							if normTr == "phantom" {
								return
							}
						}
						newS, err := m.dialNewSession(ctx, prim)
						if err != nil {
							return
						}
						m.mu.Lock()
						if m.closed.Load() || m.epIndex == 0 {
							m.mu.Unlock()
							_ = newS.Close()
							return
						}
						old := m.sess
						oldP := m.phantomSess
						oldQ := m.quantaSess
						oldSS := m.spectraSess
						m.sess = newS
						m.phantomSess = nil
						m.quantaSess = nil
						m.spectraSess = nil
						m.epIndex = 0
						m.archiveOldSessions(old, oldP, oldQ, oldSS)
						m.mu.Unlock()
						if oldSS != nil {
							newS.RecordFailover()
							_ = oldSS.Close()
						}
						if oldQ != nil {
							newS.RecordFailover()
							_ = oldQ.Close()
						}
						if old != nil {
							newS.RecordFailover()
							_ = old.Close()
						}
						if oldP != nil {
							newS.RecordFailover()
							_ = oldP.Close()
						}
						log.Printf("[aether] primary %s recovered — switched back automatically", prim.Name)
						for k := 1; k < count; k++ {
							go m.attachExtraCarrier(newS, prim)
						}
					}(primary, targetCarriers)
				}
			}
		case <-m.ctx.Done():
			return
		}
	}
}

type optionalRotationKind uint8

const (
	optRotateSingle optionalRotationKind = iota + 1
	optRotateBatch
)

type optionalRotationReq struct {
	kind        optionalRotationKind
	sess        *Session
	ep          carrier.Endpoint
	retireCID   uint64
	targetCount int
	drainWait   time.Duration
}

// requestOptionalRotation reserves an optional replacement slot under m.optRotMu before dialing.
// On v3 sessions, whenever a drain batch is already outstanding (or an optional rotation is in flight),
// additional optional rotation requests are coalesced to the newest request and re-evaluated after
// drain cleanup finishes. Failure recovery (onCarrierDetach / failoverFor) bypasses this gate.
func (m *ClientManager) requestOptionalRotation(req optionalRotationReq) {
	if m.closed.Load() || req.sess == nil || req.sess.closed.Load() {
		return
	}
	isV3 := !req.sess.useV5Wire()

	m.optRotMu.Lock()
	if m.closed.Load() || req.sess.closed.Load() {
		m.optRotMu.Unlock()
		return
	}
	_, draining, _ := req.sess.CarrierAttachmentCounts()
	if m.optRotInFlight || (isV3 && draining > 0) {
		cp := req
		m.optRotPending = &cp
		m.optRotCoalesced.Add(1)
		if isV3 && draining > 0 && !m.optRotWaitingDrain && !m.optRotInFlight {
			m.optRotWaitingDrain = true
			go m.waitV3DrainAndReeval(req.sess)
		}
		m.optRotMu.Unlock()
		return
	}
	m.optRotInFlight = true
	releaseOpening := req.sess.ReserveOpeningSlot()
	m.optRotBatchesStarted.Add(1)
	m.optRotMu.Unlock()

	go m.runOptionalRotation(req, releaseOpening)
}

func (m *ClientManager) runOptionalRotation(req optionalRotationReq, releaseOpening func()) {
	defer func() {
		if releaseOpening != nil {
			releaseOpening()
		}
		m.optRotMu.Lock()
		m.optRotInFlight = false
		pending := m.optRotPending
		var launchNow *optionalRotationReq
		if pending != nil {
			if m.closed.Load() || pending.sess == nil || pending.sess.closed.Load() {
				m.optRotPending = nil
			} else if !pending.sess.useV5Wire() && pending.sess.DrainingCarriers() > 0 {
				if !m.optRotWaitingDrain {
					m.optRotWaitingDrain = true
					go m.waitV3DrainAndReeval(pending.sess)
				}
			} else {
				m.optRotPending = nil
				launchNow = pending
			}
		}
		m.optRotMu.Unlock()
		if launchNow != nil {
			m.requestOptionalRotation(*launchNow)
		}
	}()

	if m.closed.Load() || req.sess == nil || req.sess.closed.Load() {
		return
	}
	if req.sess.ActiveCarriers() == 0 {
		// Preserve working path and let exempt failure recovery heal an empty pool.
		return
	}
	if req.kind == optRotateSingle && !req.sess.HasActiveCarrier(req.retireCID) {
		return
	}

	newID, err := m.attachExtraCarrierWithIDReserved(req.sess, req.ep, releaseOpening)
	if err != nil {
		return
	}
	if _, perr := req.sess.PingCarrier(newID, 1500*time.Millisecond); perr != nil {
		req.sess.CloseCarrier(newID)
		return
	}

	switch req.kind {
	case optRotateSingle:
		if req.sess.HasActiveCarrier(req.retireCID) {
			req.sess.RetireCarrier(req.retireCID)
		} else {
			// Target carrier already detached while replacement was dialing; do not leak an extra carrier
			// beyond target count if we are already above target.
			target := m.cfg.Carriers
			if m.idleMode.Load() {
				target = 1
			}
			if target > 0 && req.sess.ActiveCarriers() > target {
				req.sess.RetireCarrier(newID)
			}
		}
	case optRotateBatch:
		drainWait := req.drainWait
		if drainWait <= 0 {
			drainWait = 6 * time.Second
		}
		req.sess.DrainOldCarriers(newID, drainWait)
		missing := req.targetCount - req.sess.ActiveCarriers()
		for k := 0; k < missing; k++ {
			if m.closed.Load() || req.sess.closed.Load() {
				break
			}
			_, _ = m.attachExtraCarrierWithID(req.sess, req.ep)
		}
	}
}

func (m *ClientManager) waitV3DrainAndReeval(target *Session) {
	defer func() {
		m.optRotMu.Lock()
		m.optRotWaitingDrain = false
		pending := m.optRotPending
		var launchNow *optionalRotationReq
		if pending != nil {
			if m.closed.Load() || pending.sess == nil || pending.sess.closed.Load() {
				m.optRotPending = nil
			} else if !pending.sess.useV5Wire() && pending.sess.DrainingCarriers() > 0 {
				// Another drain batch became active concurrently; stay armed.
				m.optRotWaitingDrain = true
				go m.waitV3DrainAndReeval(pending.sess)
			} else {
				m.optRotPending = nil
				launchNow = pending
			}
		}
		m.optRotMu.Unlock()
		if launchNow != nil {
			m.requestOptionalRotation(*launchNow)
		}
	}()

	for target.DrainingCarriers() > 0 {
		select {
		case <-target.DrainDoneCh():
		case <-target.ctx.Done():
			return
		case <-m.ctx.Done():
			return
		}
	}
}
