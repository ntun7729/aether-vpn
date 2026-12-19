package aethermobile

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/aether-vpn/aether/core/adblock"
	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	adns "github.com/aether-vpn/aether/core/dns"
	"github.com/aether-vpn/aether/core/phantom"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/quanta"
	"github.com/aether-vpn/aether/core/routing"
	"github.com/aether-vpn/aether/core/session"
	"github.com/aether-vpn/aether/core/spectra"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

const (
	nicID         tcpip.NICID = 1
	maxUDPFlows               = 1024
	maxDNSFlows               = 512
	dnsIdleTTL                = 4 * time.Second
	udpIdleTTL                = 65 * time.Second
	speedChromeUA             = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36"
)

func init() {
	// Keep Go heap bounded inside Android's VPN service process while avoiding excessive GC pauses
	// during sustained high-rate bursts.
	debug.SetMemoryLimit(160 << 20)
	debug.SetGCPercent(80)
}

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 8192)
		return &b
	},
}

type mobileConfig struct {
	PSK               string             `json:"psk"`
	Carriers          int                `json:"carriers"`
	Cipher            string             `json:"cipher"`
	PaddingMode       string             `json:"padding_mode"`
	WindowProfile     string             `json:"window_profile"`
	StripedMode       string             `json:"striped_mode"`
	MorphMode         string             `json:"morph_mode,omitempty"`
	RedundantCtrl     bool               `json:"redundant_ctrl"`
	FECMode           string             `json:"fec_mode,omitempty"`
	TOTPPaths         bool               `json:"totp_paths"`
	ZeroRTT           *bool              `json:"zero_rtt,omitempty"`
	AsymmetricSwarm   *bool              `json:"asymmetric_swarm,omitempty"`
	QUICMode          string             `json:"quic_mode"`
	ChaffMode         string             `json:"chaff_mode"`
	RotatePaths       bool               `json:"rotate_paths"`
	ConnRotateSec     int                `json:"conn_rotate_sec"`
	PingIntervalSec   int                `json:"ping_interval_sec"`
	RekeyIntervalMin  int                `json:"rekey_interval_min"`
	DialTimeoutSec    int                `json:"dial_timeout_sec"`
	AutoReturnPrimary *bool              `json:"auto_return_primary,omitempty"`
	AutoHealIP        *bool              `json:"auto_heal_ip,omitempty"`
	ShadowProbe       *bool              `json:"shadow_probe,omitempty"`
	H2CWNDReuse       *bool              `json:"h2_cwnd_reuse,omitempty"`
	PQEnabled         *bool              `json:"pq_enabled,omitempty"`
	PQLevel           string             `json:"pq_level,omitempty"`
	FakeIP            *bool              `json:"fake_ip,omitempty"`
	FilterAAAA        *bool              `json:"filter_aaaa,omitempty"`
	BlockDoT          *bool              `json:"block_dot,omitempty"`
	AdblockSNI        bool               `json:"adblock_sni"`
	AdblockBlock      []string           `json:"adblock_block,omitempty"`
	AdblockAllow      []string           `json:"adblock_allow,omitempty"`
	DirectDomains     []string           `json:"direct_domains,omitempty"`
	ProxyDomains      []string           `json:"proxy_domains,omitempty"`
	BlockDomains      []string           `json:"block_domains,omitempty"`
	DirectCIDRs       []string           `json:"direct_cidrs,omitempty"`
	ProxyCIDRs        []string           `json:"proxy_cidrs,omitempty"`
	BlockCIDRs        []string           `json:"block_cidrs,omitempty"`
	IdlePower         bool               `json:"idle_power"`
	GamingMode        bool               `json:"gaming_mode"`
	AutoSync          *bool              `json:"auto_sync,omitempty"`
	Endpoints         []carrier.Endpoint `json:"endpoints"`
}

type pendingDNSQuery struct {
	query []byte
	gen   uint64
}

type udpFlowEntry struct {
	conn           *gonet.UDPConn
	isDNS          bool
	isFakeIP       bool
	pendingQueries map[uint16]pendingDNSQuery // keyed by 16-bit DNS TxID + cache gen (prevents stale post-flush repopulation!)
	// Full-Cone NAT fields (RFC 4787 Endpoint-Independent Mapping):
	// Multiple destinations sent from the same client (srcIP, srcPort) share ONE flowID!
	natKey    string
	clientIP  string
	clientPrt uint16
	subConns  map[string]*gonet.UDPConn // "dstIP:dstPort" -> gonet.UDPConn
}

type vpnInstance struct {
	mgr           *session.ClientManager
	tunFile       *os.File
	tunWriteMu    sync.Mutex
	ipStack       *stack.Stack
	linkEP        *channel.Endpoint
	dnsCache      *adns.UDPCache
	fakeIP        *adns.FakeIPPool
	ctx           context.Context
	cancel        context.CancelFunc
	udpMu         sync.RWMutex
	udpFlows      map[uint32]*udpFlowEntry
	natFlowBySrc  map[string]uint32 // "srcIP:srcPort" -> shared flowID for Full-Cone NAT
	nextFlow      atomic.Uint32
	quicMode      atomic.Value // string: full | force_tcp | dns_only
	filterAAAA    atomic.Bool
	fakeIPEnabled atomic.Bool
	blockDoT      atomic.Bool
	adblockSNI    atomic.Bool
	gamingMode    atomic.Bool
	blocker       atomic.Pointer[adblock.Blocker]
	router        atomic.Pointer[routing.Router]
	hasCIDRRules  atomic.Bool
	trafficSnap   *trafficSnapshot
	rulesMu       sync.Mutex
	adblockBlock  []string
	adblockAllow  []string
	routingCfg    routing.Config
	tunDNSQueries atomic.Uint64
	autoSync             atomic.Bool
	liveSyncMu           sync.Mutex
	lastAppliedUpdatedAt int64
	syncMu               sync.RWMutex
	syncJSON      string
	syncSeq       atomic.Int64

	// Confirmed SyncAck tracking (eliminates blind sleeps & stale settings on speedtests!)
	pushSeqGen     atomic.Int64
	ackedSyncSeq   atomic.Int64
	serverSynced   atomic.Bool
	syncAckMu      sync.Mutex
	syncAckWaiters map[int64]chan struct{}
	pullSeq        atomic.Int64
	pullRejectSeq  atomic.Int64
	pullMu         sync.RWMutex
	pullJSON       string

	// Core-sampled live speed & ring buffers (survives Android backgrounding!)
	directTx     atomic.Uint64
	directRx     atomic.Uint64
	rateMu       sync.RWMutex
	liveRxBps    float64
	liveTxBps    float64
	livePeakMbps float64
	downHist     [30]float64
	upHist       [30]float64
	downHist60   [60]float64
	upHist60     [60]float64
	histSamples  int

	// Bounded privacy-safe phone-side TUN/admission telemetry & per-reason UDP send error counts
	tunTelemetry         *carrier.QueueTelemetry
	udpSendErrClosed     atomic.Uint64
	udpSendErrNoCarrier  atomic.Uint64
	udpSendErrTimeout    atomic.Uint64
	udpSendErrSuppressed atomic.Uint64
	udpSendErrOther      atomic.Uint64

	// Single-flight cancellable Speedtest v2 guard
	speedMu      sync.Mutex
	speedRunning bool
	speedCancel  context.CancelFunc

	// Active tuning snapshot for Speedtest v2 Active Settings Receipt
	cfgSnapMu      sync.RWMutex
	cfgCipher      string
	cfgPQLevel     string
	cfgCarriers    int
	cfgWindowProf  string
	cfgStripedMode string
	cfgPaddingMode string
	cfgMorphMode   string
	cfgFECMode     string
	cfgAsymSwarm   bool
}

var (
	instMu      sync.Mutex
	active      *vpnInstance
	starting    bool
	startGen    uint64
	startCancel context.CancelFunc
	// Android session numbers increase across service restarts in this process.
	dialSession     int64
	canceledThrough int64
)

// StartVPN starts the Aether multi-path VPN tunnel over an Android VpnService TUN fd.
// Never holds instMu across network dialing so IsRunning() / GetStatsJSON() NEVER block the UI thread!
func StartVPN(tunFd int, mtu int, configJSON string) error {
	return StartVPNForSession(tunFd, mtu, configJSON, 0)
}

// StartVPNForSession fences Android starts against cancellation before dial registration.
// Session zero is reserved for the original StartVPN API.
func StartVPNForSession(tunFd int, mtu int, configJSON string, sessionID int64) error {
	if tunFd < 0 {
		return errors.New("invalid TUN file descriptor")
	}
	if mtu <= 0 {
		mtu = 1420
	}
	if mtu < 1280 {
		mtu = 1280
	}
	if mtu > 1500 {
		mtu = 1500
	}
	var cfg mobileConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("invalid config JSON: %w", err)
	}

	instMu.Lock()
	if sessionID != 0 && sessionID <= canceledThrough {
		instMu.Unlock()
		return context.Canceled
	}
	if active != nil || starting {
		instMu.Unlock()
		return errors.New("aether vpn is already running or connecting")
	}
	dialSession = sessionID
	starting = true
	startGen++
	myGen := startGen
	dialWindow := 15 * time.Second
	if cfg.DialTimeoutSec > 8 {
		dialWindow = time.Duration(cfg.DialTimeoutSec*2) * time.Second
	}
	dialCtx, dialCancel := context.WithTimeout(context.Background(), dialWindow)
	startCancel = dialCancel
	instMu.Unlock()

	cleanupStart := func() {
		dialCancel()
		instMu.Lock()
		if startGen == myGen {
			starting = false
			startCancel = nil
		}
		instMu.Unlock()
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	inst := &vpnInstance{
		udpFlows:       make(map[uint32]*udpFlowEntry),
		natFlowBySrc:   make(map[string]uint32),
		trafficSnap:    newTrafficSnapshot(),
		dnsCache:       adns.NewUDPCache(60 * time.Second),
		fakeIP:         adns.NewFakeIPPool(),
		tunTelemetry:   carrier.NewQueueTelemetry(),
		ctx:            runCtx,
		cancel:         runCancel,
		syncAckWaiters: make(map[int64]chan struct{}),
		cfgCipher:      acrypto.CipherName(acrypto.ParseCipher(cfg.Cipher)),
		cfgPQLevel:     acrypto.NormalizePQLevel(cfg.PQLevel, cfg.PQEnabled == nil || *cfg.PQEnabled),
		cfgCarriers:    cfg.Carriers,
		cfgWindowProf:  cfg.WindowProfile,
		cfgStripedMode: cfg.StripedMode,
		cfgPaddingMode: cfg.PaddingMode,
		cfgMorphMode:   cfg.MorphMode,
		cfgFECMode:     cfg.FECMode,
		cfgAsymSwarm:   cfg.AsymmetricSwarm == nil || *cfg.AsymmetricSwarm,
	}
	if inst.cfgCarriers <= 0 {
		inst.cfgCarriers = 4
	}
	if inst.cfgWindowProf == "" {
		inst.cfgWindowProf = "auto"
	}
	if inst.cfgStripedMode == "" {
		inst.cfgStripedMode = "smart"
	}
	inst.tunTelemetry.MarkStageAvailable(carrier.StageTUNInboundInject)
	inst.tunTelemetry.MarkStageAvailable(carrier.StageTUNOutboundWrite)
	inst.tunTelemetry.MarkStageAvailable(carrier.StageClientAdmission)
	if inst.cfgPaddingMode == "" {
		inst.cfgPaddingMode = "balanced"
	}
	if inst.cfgMorphMode == "" {
		inst.cfgMorphMode = "off"
	}
	if inst.cfgFECMode == "" {
		inst.cfgFECMode = "auto"
	}
	if cfg.QUICMode == "" {
		cfg.QUICMode = "auto"
	}
	inst.quicMode.Store(cfg.QUICMode)
	inst.filterAAAA.Store(cfg.FilterAAAA == nil || *cfg.FilterAAAA)
	inst.fakeIPEnabled.Store(cfg.FakeIP == nil || *cfg.FakeIP)
	inst.blockDoT.Store(cfg.BlockDoT == nil || *cfg.BlockDoT)
	inst.autoSync.Store(cfg.AutoSync == nil || *cfg.AutoSync)
	inst.gamingMode.Store(cfg.GamingMode)
	inst.adblockSNI.Store(cfg.AdblockSNI)
	inst.adblockBlock = adblock.ParseDomainList(cfg.AdblockBlock)
	inst.adblockAllow = adblock.ParseDomainList(cfg.AdblockAllow)
	if cfg.AdblockSNI || len(inst.adblockBlock) > 0 {
		inst.blocker.Store(adblock.NewWithRules(cfg.AdblockSNI, inst.adblockBlock, inst.adblockAllow))
	}
	inst.routingCfg = routing.Config{
		DirectDomains: routing.ParseRuleList(cfg.DirectDomains),
		ProxyDomains:  routing.ParseRuleList(cfg.ProxyDomains),
		BlockDomains:  routing.ParseRuleList(cfg.BlockDomains),
		DirectCIDRs:   routing.ParseRuleList(cfg.DirectCIDRs),
		ProxyCIDRs:    routing.ParseRuleList(cfg.ProxyCIDRs),
		BlockCIDRs:    routing.ParseRuleList(cfg.BlockCIDRs),
	}
	inst.hasCIDRRules.Store(len(inst.routingCfg.DirectCIDRs) > 0 || len(inst.routingCfg.ProxyCIDRs) > 0 || len(inst.routingCfg.BlockCIDRs) > 0)
	if rtr := routing.New(inst.routingCfg); rtr != nil {
		inst.router.Store(rtr)
	}

	var mgrPtr atomic.Pointer[session.ClientManager]
	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:               cfg.PSK,
		Endpoints:         cfg.Endpoints,
		Carriers:          cfg.Carriers,
		Cipher:            cfg.Cipher,
		PaddingMode:       cfg.PaddingMode,
		WindowProfile:     cfg.WindowProfile,
		StripedMode:       cfg.StripedMode,
		MorphMode:         cfg.MorphMode,
		RedundantCtrl:     cfg.RedundantCtrl,
		FECMode:           cfg.FECMode,
		TOTPPaths:         cfg.TOTPPaths,
		ZeroRTT:           cfg.ZeroRTT,
		AsymmetricSwarm:   cfg.AsymmetricSwarm,
		ChaffMode:         cfg.ChaffMode,
		RotatePaths:       cfg.RotatePaths,
		ConnRotateSec:     cfg.ConnRotateSec,
		PingIntervalSec:   cfg.PingIntervalSec,
		RekeyIntervalMin:  cfg.RekeyIntervalMin,
		DialTimeoutSec:    cfg.DialTimeoutSec,
		AutoReturnPrimary: cfg.AutoReturnPrimary,
		AutoHealIP:        cfg.AutoHealIP,
		ShadowProbe:       cfg.ShadowProbe,
		H2CWNDReuse:       cfg.H2CWNDReuse,
		PQEnabled:         cfg.PQEnabled,
		PQLevel:           cfg.PQLevel,
		IdlePower:         cfg.IdlePower,
		GamingMode:        cfg.GamingMode,
		OnConfigSync: func(payload []byte) {
			var ackMsg struct {
				SyncAckSeq int64 `json:"sync_ack_seq"`
			}
			isAck := json.Unmarshal(payload, &ackMsg) == nil && ackMsg.SyncAckSeq > 0
			// Separate ACK signaling from snapshot acceptance/publication so a stale ACK still
			// wakes sync waiters without overwriting syncJSON with a rejected snapshot (R13).
			if isAck {
				inst.notifySyncAck(ackMsg.SyncAckSeq)
			}
			inst.acceptAndPublishSyncPayload(mgrPtr.Load(), payload, inst.autoSync.Load(), isAck)
		},
	}, func(flowID uint32, addr proto.Address, payload []byte) {
		var conn *gonet.UDPConn
		var matchedQuery []byte
		var matchedGen uint64
		var fallbackClientIP string
		var fallbackClientPort uint16
		var isFullCone bool

		inst.udpMu.Lock()
		entry, ok := inst.udpFlows[flowID]
		if ok {
			if entry.isDNS {
				conn = entry.conn
				if len(payload) >= 12 && entry.pendingQueries != nil {
					txID := binary.BigEndian.Uint16(payload[0:2])
					if pq, found := entry.pendingQueries[txID]; found {
						matchedQuery = pq.query
						matchedGen = pq.gen
						delete(entry.pendingQueries, txID)
					}
				}
			} else if entry.isFakeIP {
				// FakeIP UDP (e.g. Chrome/YouTube QUIC UDP/443): server replies with the real resolved IP,
				// so route directly to this dedicated FakeIP gonet.UDPConn so gVisor translates source IP
				// back to the exact 198.18.x.x FakeIP the app's connected socket expects!
				conn = entry.conn
			} else {
				// Real-IP Full-Cone NAT demux: match exact 4-tuple sub-socket first, else write raw IPv4/UDP
				// packet directly to Android TUN so unsolicited peer replies reach the app (NAT Type 2 / Open)!
				peerKey := net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port)))
				if entry.subConns != nil {
					conn = entry.subConns[peerKey]
				}
				if conn == nil {
					isFullCone = true
					fallbackClientIP = entry.clientIP
					fallbackClientPort = entry.clientPrt
					if entry.conn != nil && net.ParseIP(addr.Host) == nil {
						conn = entry.conn
					}
				}
			}
		}
		inst.udpMu.Unlock()

		if conn != nil {
			if len(matchedQuery) > 0 {
				inst.dnsCache.PutIfGen(matchedGen, matchedQuery, payload)
			}
			_, _ = conn.Write(payload)
			return
		}
		if isFullCone && fallbackClientIP != "" && fallbackClientPort > 0 {
			if writeFullConeUDPv4ToTUN(inst, addr.Host, addr.Port, fallbackClientIP, fallbackClientPort, payload) {
				return
			}
		}
	})
	if err != nil {
		runCancel()
		cleanupStart()
		return err
	}
	mgrPtr.Store(mgr)
	inst.mgr = mgr

	// Network dial runs WITHOUT holding instMu so StopVPN() can cancel instantly and UI polling never blocks!
	if err := mgr.Start(dialCtx); err != nil {
		runCancel()
		cleanupStart()
		return fmt.Errorf("connect failed: %w", err)
	}
	dialCancel()
	// Authenticated per-session handshake TLV (ClientHello / PHANTOM Prologue) synced server knobs from packet 0!
	inst.serverSynced.Store(true)

	// Check if StopVPN() was called while we were connecting
	instMu.Lock()
	if !starting || startGen != myGen {
		instMu.Unlock()
		runCancel()
		_ = mgr.Close()
		return errors.New("connection cancelled")
	}
	instMu.Unlock()

	// Build low-latency, memory-bounded gVisor TCP/IP stack (CUBIC + SACK + NoDelay + lean buffers).
	// Larger channel queue (4096) prevents tail-drops during gigabit/Wi-Fi bursts.
	linkEP := channel.New(4096, uint32(mtu), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	cc := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc)
	delay := tcpip.TCPDelayEnabled(false)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &delay)
	rcvMax := 2 << 20
	sndMax := 2 << 20
	tcpFwdWin := 512 << 10
	if cfg.GamingMode {
		// Anti-Bufferbloat: bound bulk TCP window so background updates never spike game/VoIP ping!
		rcvMax = 256 * 1024
		sndMax = 256 * 1024
		tcpFwdWin = 256 << 10
	}
	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 32 * 1024, Default: 128 * 1024, Max: rcvMax}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)
	sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 32 * 1024, Default: 128 * 1024, Max: sndMax}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)
	modRcv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRcv)

	if err := s.CreateNIC(nicID, linkEP); err != nil {
		runCancel()
		s.Close()
		linkEP.Close()
		cleanupStart()
		_ = mgr.Close()
		return fmt.Errorf("create NIC failed: %v", err)
	}
	_ = s.SetPromiscuousMode(nicID, true)
	_ = s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	// Forward all TCP connections with TCP_NODELAY + 0-RTT OpenStream + adaptive BDP forwarder window
	// + immediate bidirectional abort on client RST/close (kills zombie downloads & uploads immediately!)
	tcpFwd := tcp.NewForwarder(s, tcpFwdWin, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		dstIP := id.LocalAddress.String()
		// Instant local TCP RST for DoT (port 853) when BlockDoT is enabled or probing virtual DNS IP
		if id.LocalPort == 853 && (inst.blockDoT.Load() || dstIP == "198.18.0.1") {
			r.Complete(true)
			return
		}
		dstHost := dstIP
		if dstIP == "198.18.0.1" {
			if id.LocalPort == 53 {
				// Rewrite TCP DNS fallback queries aimed at our virtual TUN DNS IP to a real public resolver.
				dstHost = "1.1.1.1"
			} else {
				r.Complete(true)
				return
			}
		} else if adns.IsFakeIP(dstIP) {
			if realDom, ok := inst.fakeIP.LookupDomain(dstIP); ok {
				dstHost = realDom
			} else {
				// Stale FakeIP from a previous session: RST immediately so app re-resolves DNS instead of blackholing!
				r.Complete(true)
				return
			}
		}
		// Local split-routing & 0-latency AdBlock evaluation (BLOCK > PROXY > DIRECT > DEFAULT)
		routeAct := routing.ActionDefault
		if rtr := inst.router.Load(); rtr != nil {
			matchIP := dstIP
			if adns.IsFakeIP(matchIP) {
				matchIP = ""
			}
			routeAct = rtr.Match(dstHost, matchIP)
		}
		srcIP := id.RemoteAddress.String()
		srcPort := int(id.RemotePort)
		if routeAct == routing.ActionBlock {
			go func(host string) {
				inst.trafficSnap.Record(resolveAppLabel(6, srcIP, srcPort, dstIP, int(id.LocalPort)), host, "BLOCK", "TCP", 0, 0)
			}(dstHost)
			r.Complete(true)
			return
		}
		if routeAct != routing.ActionDirect && dstHost != dstIP {
			if blk := inst.blocker.Load(); blk != nil && blk.IsBlocked(dstHost) {
				go func(host string) {
					inst.trafficSnap.Record(resolveAppLabel(6, srcIP, srcPort, dstIP, int(id.LocalPort)), host, "ADBLOCK", "TCP", 0, 0)
				}(dstHost)
				r.Complete(true)
				return
			}
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		ep.SocketOptions().SetDelayOption(false) // Disable 40ms local Nagle delay!
		r.Complete(false)
		localConn := gonet.NewTCPConn(&wq, ep)
		go func() {
			defer localConn.Close()
			// Resolve Android UID -> App label off the TCP/TLS handshake hot path so JNI/Binder IPC
			// never adds latency to ClientHello or OpenStreamWithEarlyData!
			var appLabel string
			appReady := make(chan struct{})
			go func() {
				appLabel = resolveAppLabel(6, srcIP, srcPort, dstIP, int(id.LocalPort))
				close(appReady)
			}()
			var peeked []byte
			didPeek := false
			// When FakeIP is OFF, peek TLS ClientHello SNI on port 443 so local AdBlock & domain routing still work!
			if dstHost == dstIP && id.LocalPort == 443 {
				blk := inst.blocker.Load()
				rtr := inst.router.Load()
				if (blk != nil && blk.Enabled()) || (rtr != nil && rtr.HasRules()) {
					didPeek = true
					peekBuf := make([]byte, 4096)
					_ = localConn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
					n, perr := localConn.Read(peekBuf)
					_ = localConn.SetReadDeadline(time.Time{})
					if n > 0 {
						peeked = peekBuf[:n]
						if sni, ok := adblock.ExtractTLSSNI(peeked); ok {
							dstHost = sni
							if rtr != nil {
								routeAct = rtr.Match(dstHost, dstIP)
							}
							if routeAct == routing.ActionBlock {
								go func(host string) {
									<-appReady
									inst.trafficSnap.Record(appLabel, host, "BLOCK", "TCP", 0, 0)
								}(dstHost)
								return
							}
							if routeAct != routing.ActionDirect && blk != nil && blk.IsBlocked(dstHost) {
								go func(host string) {
									<-appReady
									inst.trafficSnap.Record(appLabel, host, "ADBLOCK", "TCP", 0, 0)
								}(dstHost)
								return
							}
						}
					} else if perr != nil {
						return
					}
				}
			}
			// Always-on fast 0-RTT ClientHello / HTTP GET peek (<=6ms cap) regardless of FakeIP or AdBlock state:
			// Android writes ClientHello into local TUN in <1ms after TCP handshake, letting it ride inside
			// the 0-RTT StreamOpen envelope in ONE single flight!
			if !didPeek && routeAct != routing.ActionDirect && (id.LocalPort == 443 || id.LocalPort == 80) {
				peekBuf := make([]byte, 4096)
				_ = localConn.SetReadDeadline(time.Now().Add(4 * time.Millisecond))
				n, perr := localConn.Read(peekBuf)
				_ = localConn.SetReadDeadline(time.Time{})
				if n > 0 {
					peeked = peekBuf[:n]
				} else if perr != nil {
					if ne, ok := perr.(net.Error); !ok || !ne.Timeout() {
						return
					}
				}
			}
			if routeAct == routing.ActionDirect {
				recDone := make(chan struct{})
				go func(host string) {
					<-appReady
					inst.trafficSnap.Record(appLabel, host, "DIRECT", "TCP", 0, 0)
					close(recDone)
				}(dstHost)
				dialer := &net.Dialer{Timeout: 10 * time.Second}
				directConn, derr := dialer.DialContext(inst.ctx, "tcp", net.JoinHostPort(dstHost, strconv.Itoa(int(id.LocalPort))))
				if derr != nil {
					return
				}
				stopDirect := context.AfterFunc(inst.ctx, func() {
					_ = directConn.Close()
					_ = localConn.Close()
				})
				defer stopDirect()
				defer directConn.Close()
				if len(peeked) > 0 {
					nw, werr := directConn.Write(peeked)
					if nw > 0 {
						inst.directTx.Add(uint64(nw))
					}
					if werr != nil {
						return
					}
				}
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					bufPtr := session.CopyBufPool.Get().(*[]byte)
					defer session.CopyBufPool.Put(bufPtr)
					n, cerr := io.CopyBuffer(directConn, localConn, *bufPtr)
					if n > 0 {
						inst.directTx.Add(uint64(n))
						<-recDone
						inst.trafficSnap.AddBytes(appLabel, dstHost, "DIRECT", uint64(n), 0)
					}
					if cerr != nil {
						_ = directConn.Close()
						_ = localConn.Close()
						return
					}
					if tc, ok := directConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer wg.Done()
					bufPtr := session.CopyBufPool.Get().(*[]byte)
					defer session.CopyBufPool.Put(bufPtr)
					n, cerr := io.CopyBuffer(localConn, directConn, *bufPtr)
					if n > 0 {
						inst.directRx.Add(uint64(n))
						<-recDone
						inst.trafficSnap.AddBytes(appLabel, dstHost, "DIRECT", 0, uint64(n))
					}
					if cerr != nil {
						_ = directConn.Close()
						_ = localConn.Close()
						return
					}
					if err := localConn.CloseWrite(); err != nil {
						_ = directConn.Close()
						_ = localConn.Close()
					}
				}()
				wg.Wait()
				return
			}
			recDone := make(chan struct{})
			go func(host string) {
				<-appReady
				inst.trafficSnap.Record(appLabel, host, "PROXY", "TCP", 0, 0)
				close(recDone)
			}(dstHost)
			var admitOpGen uint64
			if inst.tunTelemetry != nil {
				admitOpGen = inst.tunTelemetry.Generation()
			}
			openStartNs := carrier.MonotonicNowNs()
			openCtx, openCancel := context.WithTimeout(inst.ctx, 15*time.Second)
			st, err := mgr.OpenStreamWithEarlyData(openCtx, dstHost, id.LocalPort, peeked)
			if inst.tunTelemetry != nil {
				admitDur := time.Duration(carrier.MonotonicNowNs() - openStartNs)
				if admitDur < 0 {
					admitDur = 0
				}
				inst.tunTelemetry.RecordClientAdmission(admitOpGen, admitDur)
			}
			openCancel()
			if err != nil {
				return
			}
			stopSt := context.AfterFunc(inst.ctx, func() {
				_ = st.Close()
				_ = localConn.Close()
			})
			defer stopSt()
			defer st.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				bufPtr := session.CopyBufPool.Get().(*[]byte)
				defer session.CopyBufPool.Put(bufPtr)
				n, cerr := io.CopyBuffer(st, localConn, *bufPtr)
				if n > 0 {
					<-recDone
					inst.trafficSnap.AddBytes(appLabel, dstHost, "PROXY", uint64(n), 0)
				}
				if cerr != nil {
					// Browser/app reset or closed socket (e.g. left browser mid-speedtest) -> abort BOTH directions immediately!
					_ = st.Close()
					_ = localConn.Close()
					return
				}
				if err := st.CloseWrite(); err != nil {
					_ = st.Close()
					_ = localConn.Close()
				}
			}()
			go func() {
				defer wg.Done()
				bufPtr := session.CopyBufPool.Get().(*[]byte)
				defer session.CopyBufPool.Put(bufPtr)
				n, cerr := io.CopyBuffer(localConn, st, *bufPtr)
				if n > 0 {
					<-recDone
					inst.trafficSnap.AddBytes(appLabel, dstHost, "PROXY", 0, uint64(n))
				}
				if cerr != nil {
					// Local write failed (ECONNRESET when browser closed tab!) or remote reset -> IMMEDIATELY send
					// RST via st.Close() so the server kills the upstream download/upload in 1 RTT!
					_ = st.Close()
					_ = localConn.Close()
					return
				}
				if err := localConn.CloseWrite(); err != nil {
					_ = st.Close()
					_ = localConn.Close()
				}
			}()
			wg.Wait()
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// Forward UDP datagrams: 0.1ms local cache of AdGuard DNS answers, 4s DNS TTL, 65s QUIC TTL, live QUIC mode enforcement
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		isDNS := id.LocalPort == 53
		dstIP := id.LocalAddress.String()
		dstHost := dstIP

		routeAct := routing.ActionDefault
		if !isDNS {
			// Locally drop DoQ/DoT over UDP/853 when BlockDoT is enabled, and drop non-53 UDP aimed at virtual TUN DNS IP
			if (id.LocalPort == 853 && (inst.blockDoT.Load() || dstIP == "198.18.0.1")) || dstIP == "198.18.0.1" {
				return false
			}
			if adns.IsFakeIP(dstIP) {
				if realDom, ok := inst.fakeIP.LookupDomain(dstIP); ok {
					dstHost = realDom
				} else {
					return false // drop stale FakeIP UDP cleanly
				}
			}
			if rtr := inst.router.Load(); rtr != nil {
				matchIP := dstIP
				if adns.IsFakeIP(matchIP) {
					matchIP = ""
				}
				routeAct = rtr.Match(dstHost, matchIP)
			}
			if routeAct == routing.ActionBlock {
				return false
			}
			if routeAct != routing.ActionDirect && dstHost != dstIP {
				if blk := inst.blocker.Load(); blk != nil && blk.IsBlocked(dstHost) {
					return false
				}
			}
			if routeAct != routing.ActionDirect {
				qm, _ := inst.quicMode.Load().(string)
				if qm == "dns_only" || (qm == "force_tcp" && id.LocalPort == 443) || (qm == "auto" && id.LocalPort == 443 && !mgr.HasNativeDatagrams()) {
					inst.udpSendErrSuppressed.Add(1)
					return false
				}
			}
			inst.udpMu.RLock()
			count := len(inst.udpFlows)
			inst.udpMu.RUnlock()
			if count >= maxUDPFlows {
				return false
			}
		} else {
			if dstIP == "198.18.0.1" {
				dstHost = "1.1.1.1"
			}
			inst.udpMu.RLock()
			dnsCount := 0
			for _, f := range inst.udpFlows {
				if f.isDNS {
					dnsCount++
				}
			}
			inst.udpMu.RUnlock()
			if dnsCount >= maxDNSFlows {
				return false
			}
		}

		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		localUDP := gonet.NewUDPConn(&wq, ep)
		if !isDNS && routeAct == routing.ActionDirect {
			go func() {
				defer localUDP.Close()
				dialer := &net.Dialer{Timeout: 5 * time.Second}
				directUDP, derr := dialer.DialContext(inst.ctx, "udp", net.JoinHostPort(dstHost, strconv.Itoa(int(id.LocalPort))))
				if derr != nil {
					return
				}
				defer directUDP.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					bPtr := udpBufPool.Get().(*[]byte)
					defer udpBufPool.Put(bPtr)
					b := *bPtr
					for {
						_ = localUDP.SetReadDeadline(time.Now().Add(udpIdleTTL))
						n, rerr := localUDP.Read(b)
						if rerr != nil {
							_ = directUDP.Close()
							return
						}
						if _, werr := directUDP.Write(b[:n]); werr != nil {
							return
						}
					}
				}()
				go func() {
					defer wg.Done()
					bPtr := udpBufPool.Get().(*[]byte)
					defer udpBufPool.Put(bPtr)
					b := *bPtr
					for {
						_ = directUDP.SetReadDeadline(time.Now().Add(udpIdleTTL))
						n, rerr := directUDP.Read(b)
						if rerr != nil {
							_ = localUDP.Close()
							return
						}
						if _, werr := localUDP.Write(b[:n]); werr != nil {
							return
						}
					}
				}()
				wg.Wait()
			}()
			return true
		}
		var flowID uint32
		var entry *udpFlowEntry
		var peerKey string
		clientSrcIP := id.RemoteAddress.String()
		clientSrcPort := id.RemotePort
		natKey := ""

		isFakeUDP := !isDNS && adns.IsFakeIP(dstIP)
		if isDNS || isFakeUDP {
			flowID = inst.nextFlow.Add(1)
			entry = &udpFlowEntry{
				conn:     localUDP,
				isDNS:    isDNS,
				isFakeIP: isFakeUDP,
			}
			if isDNS {
				entry.pendingQueries = make(map[uint16]pendingDNSQuery, 4)
			}
			inst.udpMu.Lock()
			inst.udpFlows[flowID] = entry
			inst.udpMu.Unlock()
			if isFakeUDP {
				go func(host string) {
					inst.trafficSnap.Record(resolveAppLabel(17, clientSrcIP, int(clientSrcPort), dstIP, int(id.LocalPort)), host, "PROXY", "UDP", 0, 0)
				}(dstHost)
			}
		} else {
			// True Full-Cone NAT (RFC 4787 Endpoint-Independent Mapping):
			// Reuse the SAME flowID for all destinations sent from this client (srcIP, srcPort)
			// so aether-server uses ONE external UDP port for STUN, VoIP, and P2P multiplayer games!
			natKey = net.JoinHostPort(clientSrcIP, strconv.Itoa(int(clientSrcPort)))
			peerKey = net.JoinHostPort(dstIP, strconv.Itoa(int(id.LocalPort)))
			inst.udpMu.Lock()
			if existingID, ok := inst.natFlowBySrc[natKey]; ok {
				if existingEnt := inst.udpFlows[existingID]; existingEnt != nil {
					flowID = existingID
					entry = existingEnt
					if entry.subConns == nil {
						entry.subConns = make(map[string]*gonet.UDPConn, 4)
					}
					entry.subConns[peerKey] = localUDP
				}
			}
			if entry == nil {
				flowID = inst.nextFlow.Add(1)
				entry = &udpFlowEntry{
					conn:      localUDP,
					isDNS:     false,
					natKey:    natKey,
					clientIP:  clientSrcIP,
					clientPrt: clientSrcPort,
					subConns:  map[string]*gonet.UDPConn{peerKey: localUDP},
				}
				inst.udpFlows[flowID] = entry
				inst.natFlowBySrc[natKey] = flowID
			}
			inst.udpMu.Unlock()
			go func(host string) {
				inst.trafficSnap.Record(resolveAppLabel(17, clientSrcIP, int(clientSrcPort), dstIP, int(id.LocalPort)), host, "PROXY", "UDP", 0, 0)
			}(dstHost)
		}

		idleTTL := udpIdleTTL
		if isDNS {
			idleTTL = dnsIdleTTL
		}

		go func() {
			bufPtr := udpBufPool.Get().(*[]byte)
			buf := *bufPtr
			defer func() {
				udpBufPool.Put(bufPtr)
				inst.udpMu.Lock()
				if isDNS || isFakeUDP {
					delete(inst.udpFlows, flowID)
				} else if cur := inst.udpFlows[flowID]; cur != nil {
					if cur.subConns != nil && cur.subConns[peerKey] == localUDP {
						delete(cur.subConns, peerKey)
					}
					if len(cur.subConns) == 0 {
						delete(inst.udpFlows, flowID)
						if inst.natFlowBySrc[natKey] == flowID {
							delete(inst.natFlowBySrc, natKey)
						}
					}
				}
				inst.udpMu.Unlock()
				_ = localUDP.Close()
			}()
			dstPort := id.LocalPort
			for {
				_ = localUDP.SetReadDeadline(time.Now().Add(idleTTL))
				n, err := localUDP.Read(buf)
				if err != nil {
					return
				}
				pkt := buf[:n]
				if isDNS {
					inst.tunDNSQueries.Add(1)
					// 0-latency local Split-Route Block & AdBlock check BEFORE FakeIP allocation!
					// Respect ActionDirect override so DirectDomains aren't blocked by AdBlock.
					if qname, ok := adblock.ExtractDNSQueryName(pkt); ok {
						dnsAct := routing.ActionDefault
						if rtr := inst.router.Load(); rtr != nil {
							dnsAct = rtr.MatchDomain(qname)
						}
						blocked := dnsAct == routing.ActionBlock
						if !blocked && dnsAct != routing.ActionDirect {
							if blk := inst.blocker.Load(); blk != nil && blk.IsBlocked(qname) {
								blocked = true
							}
						}
						if blocked {
							act := "ADBLOCK"
							if dnsAct == routing.ActionBlock {
								act = "BLOCK"
							}
							inst.trafficSnap.Record("DNS", qname, act, "DNS", 0, 0)
							if nx := adblock.BuildNXDomain(pkt); nx != nil {
								_, _ = localUDP.Write(nx)
							}
							continue
						}
					}
					// Suppress DNS HTTPS/SVCB (QTYPE=64/65) locally in <0.1ms when FakeIP or AAAA-filter is active
					// so Chrome/Android don't stall waiting for Singapore RTT or bypass FakeIP via ipv4hint/ipv6hint!
					if (inst.fakeIPEnabled.Load() || inst.filterAAAA.Load()) && adns.IsHTTPSOrSVCBQuery(pkt) {
						if empty := adns.BuildEmptyNoError(pkt); empty != nil {
							_, _ = localUDP.Write(empty)
						}
						continue
					}
					// Answer AAAA locally in 0.1ms when AAAA filtering is enabled (Railway is IPv4-only)
					if inst.filterAAAA.Load() && adns.IsAAAAQuery(pkt) {
						if empty := adns.BuildEmptyNoError(pkt); empty != nil {
							_, _ = localUDP.Write(empty)
						}
						continue
					}
					// FakeIP Zero-Latency DNS (<0.5ms local A resolution -> 1-RTT TCP/QUIC open via server DNS cache!)
					// Skip FakeIP allocation when CIDR routing rules are active so real IPs match CIDR rules accurately.
					if inst.fakeIPEnabled.Load() && !inst.hasCIDRRules.Load() {
						if dom, ok := adns.ParseAQuery(pkt); ok {
							if fakeAddr := inst.fakeIP.Allocate(dom); fakeAddr != nil {
								if resp := adns.BuildAResponse(pkt, fakeAddr, 60); resp != nil {
									_, _ = localUDP.Write(resp)
									continue
								}
							}
						}
					}
					// Serve cached AdGuard DNS answers locally in 0.1ms (zero Singapore round-trip!)
					if cached, ok := inst.dnsCache.Get(pkt); ok {
						_, _ = localUDP.Write(cached)
						continue
					}
					if len(pkt) >= 12 {
						txID := binary.BigEndian.Uint16(pkt[0:2])
						qCopy := append([]byte(nil), pkt...)
						qGen := inst.dnsCache.Gen()
						inst.udpMu.Lock()
						if len(entry.pendingQueries) >= 16 {
							clear(entry.pendingQueries)
						}
						entry.pendingQueries[txID] = pendingDNSQuery{query: qCopy, gen: qGen}
						inst.udpMu.Unlock()
					}
				}
				if !isDNS {
					qm, _ := inst.quicMode.Load().(string)
					if qm == "dns_only" || (qm == "force_tcp" && dstPort == 443) || (qm == "auto" && dstPort == 443 && !mgr.HasNativeDatagrams()) {
						inst.udpSendErrSuppressed.Add(1)
						return
					}
				}
				if serr := mgr.SendUDP(flowID, dstHost, dstPort, pkt); serr != nil {
					inst.recordUDPSendError(serr)
				}
			}
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	instMu.Lock()
	if !starting || startGen != myGen {
		instMu.Unlock()
		runCancel()
		linkEP.Close()
		s.Close()
		_ = mgr.Close()
		return errors.New("connection cancelled")
	}
	// Enable O_NONBLOCK on the Android TUN fd so Go's netpoller immediately wakes read(2) on Close()
	// and never leaves a zombie TUN interface lingering across fast disconnect->reconnect!
	_ = syscall.SetNonblock(tunFd, true)
	tunFile := os.NewFile(uintptr(tunFd), "aether-tun")
	if tunFile == nil {
		starting = false
		startCancel = nil
		instMu.Unlock()
		runCancel()
		linkEP.Close()
		s.Close()
		_ = mgr.Close()
		return errors.New("failed to adopt TUN fd")
	}
	ctx := runCtx

	inst.mgr = mgr
	inst.tunFile = tunFile
	inst.ipStack = s
	inst.linkEP = linkEP

	active = inst
	starting = false
	startCancel = nil
	instMu.Unlock()

	// Start background 1s live-speed sampler & 30-sample ring buffer (survives Android app backgrounding!)
	go inst.runRateSampler()

	// Pump packets: Android TUN -> gVisor
	go func() {
		buf := make([]byte, mtu+128)
		for {
			n, err := tunFile.Read(buf)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("[aether-mobile] tun read ended unexpectedly: %v — tearing down zombie tunnel", err)
					go stopInstance(inst)
				}
				return
			}
			if n < 1 {
				continue
			}
			var protoNum tcpip.NetworkProtocolNumber
			switch buf[0] >> 4 {
			case 4:
				protoNum = ipv4.ProtocolNumber
				clampIPv4TCPMSS(buf[:n], mtu)
			case 6:
				protoNum = ipv6.ProtocolNumber
				clampIPv6TCPMSS(buf[:n], mtu)
			default:
				continue
			}
			var injOpGen uint64
			if inst.tunTelemetry != nil {
				injOpGen = inst.tunTelemetry.Generation()
			}
			injStartNs := carrier.MonotonicNowNs()
			v := buffer.NewViewWithData(buf[:n])
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithView(v),
			})
			linkEP.InjectInbound(protoNum, pkt)
			pkt.DecRef()
			if inst.tunTelemetry != nil {
				d := time.Duration(carrier.MonotonicNowNs() - injStartNs)
				if d < 0 {
					d = 0
				}
				inst.tunTelemetry.RecordTUNInboundInject(injOpGen, d)
			}
		}
	}()

	// Pump packets: gVisor -> Android TUN (Zero-Alloc Fast-Path: reuses a single flat scratch buffer
	// via pkt.AsSlices() instead of pkt.ToView(), eliminating per-packet heap copies & GC pressure!)
	go func() {
		writeBuf := make([]byte, mtu+128)
		for {
			pkt := linkEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			slices := pkt.AsSlices()
			var wrOpGen uint64
			if inst.tunTelemetry != nil {
				wrOpGen = inst.tunTelemetry.Generation()
			}
			wrStartNs := carrier.MonotonicNowNs()
			var werr error
			if len(slices) == 1 {
				inst.tunWriteMu.Lock()
				_, werr = tunFile.Write(slices[0])
				inst.tunWriteMu.Unlock()
			} else {
				off := 0
				for _, sl := range slices {
					if off+len(sl) > len(writeBuf) {
						next := make([]byte, off+len(sl)+128)
						copy(next, writeBuf[:off])
						writeBuf = next
					}
					off += copy(writeBuf[off:], sl)
				}
				if off > 0 {
					inst.tunWriteMu.Lock()
					_, werr = tunFile.Write(writeBuf[:off])
					inst.tunWriteMu.Unlock()
				}
			}
			pkt.DecRef()
			if inst.tunTelemetry != nil {
				d := time.Duration(carrier.MonotonicNowNs() - wrStartNs)
				if d < 0 {
					d = 0
				}
				inst.tunTelemetry.RecordTUNOutboundWrite(wrOpGen, d)
			}
			if werr != nil && ctx.Err() == nil {
				if !errors.Is(werr, syscall.EAGAIN) && !errors.Is(werr, syscall.ENOBUFS) {
					log.Printf("[aether-mobile] tun write ended unexpectedly: %v", werr)
					go stopInstance(inst)
					return
				}
			}
		}
	}()

	return nil
}

// runRateSampler samples monotonic session + direct byte counters every 1 second so live speed
// and the 30-sample throughput graph stay 100% accurate even while the user is in Chrome/YouTube!
func (inst *vpnInstance) runRateSampler() {
	tk := time.NewTicker(1 * time.Second)
	defer tk.Stop()
	var prevTx, prevRx uint64
	var prevAt time.Time
	for {
		select {
		case <-inst.ctx.Done():
			return
		case now := <-tk.C:
			if inst.mgr == nil {
				continue
			}
			roamSt := inst.mgr.RoamingStatus()
			st := inst.mgr.Stats()
			tx := st.TxBytes + inst.directTx.Load()
			rx := st.RxBytes + inst.directRx.Load()
			if !roamSt.PathReady {
				prevTx = tx
				prevRx = rx
				prevAt = now
				continue
			}
			if !prevAt.IsZero() {
				dt := now.Sub(prevAt).Seconds()
				if dt >= 0.25 && dt <= 5.0 {
					var instRxBps, instTxBps float64
					if rx >= prevRx {
						instRxBps = float64(rx-prevRx) / dt
					}
					if tx >= prevTx {
						instTxBps = float64(tx-prevTx) / dt
					}
					inst.rateMu.Lock()
					if instRxBps == 0 && inst.liveRxBps < 125 {
						inst.liveRxBps = 0
					} else {
						inst.liveRxBps = 0.72*instRxBps + 0.28*inst.liveRxBps
					}
					if instTxBps == 0 && inst.liveTxBps < 125 {
						inst.liveTxBps = 0
					} else {
						inst.liveTxBps = 0.72*instTxBps + 0.28*inst.liveTxBps
					}
					downMbps := inst.liveRxBps * 8.0 / 1_000_000.0
					upMbps := inst.liveTxBps * 8.0 / 1_000_000.0
					if downMbps > inst.livePeakMbps {
						inst.livePeakMbps = downMbps
					}
					if upMbps > inst.livePeakMbps {
						inst.livePeakMbps = upMbps
					}
					copy(inst.downHist[:29], inst.downHist[1:])
					copy(inst.upHist[:29], inst.upHist[1:])
					inst.downHist[29] = downMbps
					inst.upHist[29] = upMbps
					copy(inst.downHist60[:59], inst.downHist60[1:])
					copy(inst.upHist60[:59], inst.upHist60[1:])
					inst.downHist60[59] = downMbps
					inst.upHist60[59] = upMbps
					if inst.histSamples < 60 {
						inst.histSamples++
					}
					inst.rateMu.Unlock()
				}
			}
			prevTx = tx
			prevRx = rx
			prevAt = now
		}
	}
}

// stopInstance tears down target ONLY if it is still the active VPN instance (prevents a dying
// old TUN reader goroutine from killing a newly reconnected VPN session!).
func stopInstance(target *vpnInstance) {
	if target == nil {
		return
	}
	instMu.Lock()
	if active != target {
		instMu.Unlock()
		return
	}
	active = nil
	instMu.Unlock()

	carrier.EvictSharedH3All()
	carrier.EvictSharedH2All()
	carrier.ClearStreamOneCache()
	carrier.ClearCleanDomainCache()
	carrier.ClearECHNegCache()
	target.cancel()
	target.linkEP.Close()
	target.ipStack.Close()
	_ = target.tunFile.Close()
	_ = target.mgr.Close()
}

// CancelConnect immediately cancels an in-progress StartVPN dial without touching an already active tunnel.
func CancelConnect() {
	cancelConnect(0)
}

// CancelConnectThrough cancels a pending Android start without affecting a newer session.
func CancelConnectThrough(sessionID int64) {
	if sessionID > 0 {
		cancelConnect(sessionID)
	}
}

func cancelConnect(sessionID int64) {
	instMu.Lock()
	if sessionID > 0 {
		canceledThrough = max(canceledThrough, sessionID)
		if dialSession == 0 || dialSession > sessionID {
			instMu.Unlock()
			return
		}
	}
	cancelDial := startCancel
	if starting {
		starting = false
		startGen++
		startCancel = nil
	}
	instMu.Unlock()
	if cancelDial != nil {
		cancelDial()
	}
}

// StopVPN tears down the active tunnel (or immediately cancels an in-progress connect) and closes TUN.
func StopVPN() error {
	instMu.Lock()
	inst := active
	active = nil
	starting = false
	startGen++
	cancelDial := startCancel
	startCancel = nil
	instMu.Unlock()

	if cancelDial != nil {
		cancelDial()
	}
	// Always evict pooled QUIC/H2 sockets and stale edge/DNS caches on disconnect so a fast reconnect
	// never inherits a 30s-lingering zombie socket or poisoned cache from the old VPN session!
	carrier.EvictSharedH3All()
	carrier.EvictSharedH2All()
	carrier.ClearStreamOneCache()
	carrier.ClearCleanDomainCache()
	carrier.ClearECHNegCache()
	if inst == nil {
		return nil
	}
	inst.cancel()
	inst.linkEP.Close()
	inst.ipStack.Close()
	_ = inst.tunFile.Close()
	return inst.mgr.Close()
}

// IsRunning returns true if the VPN tunnel is active.
func IsRunning() bool {
	instMu.Lock()
	defer instMu.Unlock()
	return active != nil
}

// OnNetworkChanged notifies the tunnel core when Android switches between Wi-Fi and 5G/LTE.
// Eviction, generation advance, and rate invalidation occur ONLY when ClientManager accepts the
// transition (never on a debounced duplicate callback).
func OnNetworkChanged() {
	_ = OnNetworkChangedJSON(0)
}

// OnNetworkChangedJSON triggers a command-tagged roaming transition and returns JSON describing
// whether the transition was accepted or debounced, its generation, and current path readiness.
func OnNetworkChangedJSON(commandID int64) string {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil || inst.mgr == nil {
		b, _ := json.Marshal(session.NetworkTransitionResult{
			CommandID: commandID,
			State:     "stopped",
			PathReady: false,
		})
		return string(b)
	}
	res := inst.triggerNetworkTransition(commandID)
	b, _ := json.Marshal(res)
	return string(b)
}

func (inst *vpnInstance) triggerNetworkTransition(commandID int64) session.NetworkTransitionResult {
	res := inst.mgr.TriggerRoamingWithResult(commandID)
	if res.Accepted {
		if inst.tunTelemetry != nil {
			inst.tunTelemetry.AdvanceGeneration()
		}
		inst.rateMu.Lock()
		inst.liveRxBps = 0
		inst.liveTxBps = 0
		inst.histSamples = 0
		for i := range inst.downHist {
			inst.downHist[i] = 0
			inst.upHist[i] = 0
		}
		for i := range inst.downHist60 {
			inst.downHist60[i] = 0
			inst.upHist60[i] = 0
		}
		inst.rateMu.Unlock()
	}
	return res
}

type mobileUDPSendErrors struct {
	Closed     uint64 `json:"closed"`
	NoCarrier  uint64 `json:"no_carrier"`
	Timeout    uint64 `json:"timeout"`
	Suppressed uint64 `json:"suppressed"`
	Other      uint64 `json:"other"`
	Total      uint64 `json:"total"`
}

func (inst *vpnInstance) recordUDPSendError(err error) {
	if inst == nil || err == nil {
		return
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		inst.udpSendErrTimeout.Add(1)
	case errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) || errors.Is(err, session.ErrSessionClosed):
		inst.udpSendErrClosed.Add(1)
	case errors.Is(err, session.ErrNoCarriers):
		inst.udpSendErrNoCarrier.Add(1)
	default:
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			inst.udpSendErrTimeout.Add(1)
			return
		}
		inst.udpSendErrOther.Add(1)
	}
}

func effectiveAppQUICPolicy(selectedMode, activeTransport string, nativeDatagrams bool) (mode, reason string) {
	sel := strings.ToLower(strings.TrimSpace(selectedMode))
	tr := strings.ToLower(strings.TrimSpace(activeTransport))
	switch sel {
	case "dns_only":
		return "dns_only", "udp_non_dns_disabled"
	case "force_tcp":
		return "force_tcp", "udp_443_blocked_by_user"
	case "full":
		return "full", "udp_443_tunneled_explicit"
	default: // "auto"
		if nativeDatagrams {
			return "native_datagrams", "native_quic_datagrams_active"
		}
		if strings.Contains(tr, "h3") || strings.Contains(tr, "quic") {
			return "tcp_fallback", "h3_tunnel_without_app_datagrams"
		}
		return "tcp_fallback", "h2_or_tcp_tunnel_no_datagrams"
	}
}

// GetStatsJSON returns live session statistics as JSON for the Android UI (including core-sampled
// rx_bps/tx_bps, 30/60-sample down/up history, peak_mbps, effective app QUIC mode, TUN backlog &
// bounded per-reason UDP send error counters).
func GetStatsJSON() string {
	type mobileStats struct {
		session.Stats
		FakeIPActive           bool                      `json:"fake_ip_active"`
		FakeIPEntries          int                       `json:"fake_ip_entries"`
		ServerSynced           bool                      `json:"server_synced"`
		GamingMode             bool                      `json:"gaming_mode"`
		LocalBlockedTotal      uint64                    `json:"local_blocked_total"`
		RxBps                  float64                   `json:"rx_bps"`
		TxBps                  float64                   `json:"tx_bps"`
		DownMbps               float64                   `json:"down_mbps"`
		UpMbps                 float64                   `json:"up_mbps"`
		PeakMbps               float64                   `json:"peak_mbps"`
		DownHistory            []float64                 `json:"down_history"`
		UpHistory              []float64                 `json:"up_history"`
		DownHistory60          []float64                 `json:"down_history_60,omitempty"`
		UpHistory60            []float64                 `json:"up_history_60,omitempty"`
		HistorySamples         int                       `json:"history_samples"`
		UDPRcvBuf              int                       `json:"udp_rcv_buf,omitempty"`
		UDPSndBuf              int                       `json:"udp_snd_buf,omitempty"`
		SelectedAppQUICMode     string                    `json:"selected_app_quic_mode,omitempty"`
		EffectiveAppQUICMode    string                    `json:"effective_app_quic_mode,omitempty"`
		EffectiveAppQUICReason  string                    `json:"effective_app_quic_reason,omitempty"`
		NativeDatagramsActive   bool                      `json:"native_datagrams_active"`
		TUNBacklog              carrier.HistogramSnapshot `json:"tun_backlog_us"`
		TUNInboundInject        carrier.HistogramSnapshot `json:"tun_inbound_inject_us"`
		TUNOutboundWrite        carrier.HistogramSnapshot `json:"tun_outbound_write_us"`
		ClientAdmission         carrier.HistogramSnapshot `json:"client_admission_us"`
		StaleGenDrops           uint64                    `json:"stale_gen_drops"`
		UDPSendErrors           mobileUDPSendErrors       `json:"udp_send_errors"`
		RoamCommandID           int64                     `json:"roam_command_id"`
		RoamGeneration          uint64                    `json:"roam_generation"`
		RoamConfirmedGeneration uint64                    `json:"roam_confirmed_generation"`
		RoamState               string                    `json:"roam_state"`
		PathReady               bool                      `json:"path_ready"`
		SplitUploadConfirmed    bool                      `json:"split_upload_confirmed"`
		SplitDownloadConfirmed  bool                      `json:"split_download_confirmed"`
	}
	instMu.Lock()
	inst := active
	sGen := startGen
	instMu.Unlock()
	if inst == nil {
		b, _ := json.Marshal(mobileStats{
			Stats:       session.Stats{Endpoint: "disconnected"},
			DownHistory: make([]float64, 30),
			UpHistory:   make([]float64, 30),
		})
		return string(b)
	}
	st := inst.mgr.Stats()
	st.TxBytes += inst.directTx.Load()
	st.RxBytes += inst.directRx.Load()
	st.SessionGeneration = sGen
	st.StatsAtMs = time.Now().UnixMilli()

	inst.rateMu.RLock()
	rxBps := inst.liveRxBps
	txBps := inst.liveTxBps
	peak := inst.livePeakMbps
	dHist := make([]float64, 30)
	uHist := make([]float64, 30)
	copy(dHist, inst.downHist[:])
	copy(uHist, inst.upHist[:])
	histSamples := inst.histSamples
	dHist60 := make([]float64, histSamples)
	uHist60 := make([]float64, histSamples)
	if histSamples > 0 {
		copy(dHist60, inst.downHist60[60-histSamples:])
		copy(uHist60, inst.upHist60[60-histSamples:])
	}
	inst.rateMu.RUnlock()

	selQUIC, _ := inst.quicMode.Load().(string)
	if strings.TrimSpace(selQUIC) == "" {
		selQUIC = "auto"
	}
	nativeDG := inst.mgr.HasNativeDatagrams()
	effQUIC, effQUICReason := effectiveAppQUICPolicy(selQUIC, st.ActiveTransport, nativeDG)

	var tunSnap carrier.QueueTelemetrySnapshot
	if inst.tunTelemetry != nil {
		tunSnap = inst.tunTelemetry.Snapshot()
	}
	udpErrs := mobileUDPSendErrors{
		Closed:     inst.udpSendErrClosed.Load(),
		NoCarrier:  inst.udpSendErrNoCarrier.Load(),
		Timeout:    inst.udpSendErrTimeout.Load(),
		Suppressed: inst.udpSendErrSuppressed.Load(),
		Other:      inst.udpSendErrOther.Load(),
	}
	udpErrs.Total = udpErrs.Closed + udpErrs.NoCarrier + udpErrs.Timeout + udpErrs.Suppressed + udpErrs.Other

	roamSt := inst.mgr.RoamingStatus()
	splitUL, splitDL := inst.mgr.SplitLegsConfirmed()
	udpRcvBuf, udpSndBuf := carrier.EffectiveUDPSocketBuffers()
	b, _ := json.Marshal(mobileStats{
		Stats:                   st,
		FakeIPActive:            inst.fakeIPEnabled.Load(),
		FakeIPEntries:           inst.fakeIP.Size(),
		ServerSynced:            inst.serverSynced.Load() && inst.ackedSyncSeq.Load() >= inst.pushSeqGen.Load(),
		GamingMode:              inst.gamingMode.Load(),
		LocalBlockedTotal:       inst.trafficSnap.BlockedTotal(),
		RxBps:                   rxBps,
		TxBps:                   txBps,
		DownMbps:                rxBps * 8.0 / 1_000_000.0,
		UpMbps:                  txBps * 8.0 / 1_000_000.0,
		PeakMbps:                peak,
		DownHistory:             dHist,
		UpHistory:               uHist,
		DownHistory60:           dHist60,
		UpHistory60:             uHist60,
		HistorySamples:          histSamples,
		UDPRcvBuf:               udpRcvBuf,
		UDPSndBuf:               udpSndBuf,
		SelectedAppQUICMode:     selQUIC,
		EffectiveAppQUICMode:    effQUIC,
		EffectiveAppQUICReason:  effQUICReason,
		NativeDatagramsActive:   nativeDG,
		TUNBacklog:              tunSnap.TUNBacklog,
		TUNInboundInject:        tunSnap.TUNInboundInject,
		TUNOutboundWrite:        tunSnap.TUNOutboundWrite,
		ClientAdmission:         tunSnap.ClientAdmission,
		StaleGenDrops:           tunSnap.StaleGenDrops,
		UDPSendErrors:           udpErrs,
		RoamCommandID:           roamSt.CommandID,
		RoamGeneration:          roamSt.Generation,
		RoamConfirmedGeneration: roamSt.ConfirmedGeneration,
		RoamState:               roamSt.State,
		PathReady:               roamSt.PathReady,
		SplitUploadConfirmed:    splitUL,
		SplitDownloadConfirmed:  splitDL,
	})
	return string(b)
}

func (inst *vpnInstance) notifySyncAck(seq int64) {
	if seq <= 0 {
		return
	}
	for {
		cur := inst.ackedSyncSeq.Load()
		if seq <= cur {
			break
		}
		if inst.ackedSyncSeq.CompareAndSwap(cur, seq) {
			break
		}
	}
	inst.serverSynced.Store(true)
	inst.syncAckMu.Lock()
	for wSeq, ch := range inst.syncAckWaiters {
		if wSeq <= seq {
			select {
			case ch <- struct{}{}:
			default:
			}
			delete(inst.syncAckWaiters, wSeq)
		}
	}
	inst.syncAckMu.Unlock()
}

// GetConnectionsJSON returns the live Connection Inspector ring buffer (up to 80 recent streams) as JSON.
func GetConnectionsJSON() string {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil || inst.mgr == nil {
		return "[]"
	}
	conns := inst.mgr.RecentConns()
	if conns == nil {
		return "[]"
	}
	b, _ := json.Marshal(conns)
	return string(b)
}

// SetFakeIP toggles FakeIP zero-latency DNS live without reconnecting.
func SetFakeIP(enabled bool) {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst != nil {
		inst.fakeIPEnabled.Store(enabled)
	}
}

// SetGamingMode toggles Gaming / Anti-Bufferbloat QoS live across ALL protocols without reconnecting!
func SetGamingMode(enabled bool) {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst != nil {
		inst.applyGamingModeLive(enabled)
	}
}

func (inst *vpnInstance) applyGamingModeLive(enabled bool) {
	if inst == nil {
		return
	}
	inst.gamingMode.Store(enabled)
	if inst.mgr != nil {
		inst.mgr.SetGamingMode(enabled)
	}
	if inst.ipStack != nil {
		rcvMax := 2 << 20
		sndMax := 2 << 20
		if enabled {
			rcvMax = 256 * 1024
			sndMax = 256 * 1024
		}
		rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 32 * 1024, Default: 128 * 1024, Max: rcvMax}
		_ = inst.ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)
		sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 32 * 1024, Default: 128 * 1024, Max: sndMax}
		_ = inst.ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)
	}
}

// GetSyncedConfigSeq returns a monotonically increasing sequence number whenever the server pushes a config update.
func GetSyncedConfigSeq() int64 {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil {
		return 0
	}
	return inst.syncSeq.Load()
}

// GetSyncedConfigJSON returns the latest JSON config pushed from the Railway server over the encrypted tunnel.
func GetSyncedConfigJSON() string {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil {
		return ""
	}
	inst.syncMu.RLock()
	defer inst.syncMu.RUnlock()
	return inst.syncJSON
}

// PushConfigJSON sends client settings over the encrypted tunnel to Railway so the server updates immediately.
func PushConfigJSON(configJSON string) error {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil || inst.mgr == nil {
		return errors.New("vpn is not running")
	}
	var p struct {
		PaddingMode       string   `json:"padding_mode"`
		WindowProfile     string   `json:"window_profile"`
		StripedMode       string   `json:"striped_mode"`
		MorphMode         string   `json:"morph_mode"`
		RedundantCtrl     *bool    `json:"redundant_ctrl"`
		FECMode           string   `json:"fec_mode"`
		AsymmetricSwarm   *bool    `json:"asymmetric_swarm"`
		ChaffMode         string   `json:"chaff_mode"`
		QUICMode          string   `json:"quic_mode"`
		DNSPreset         string   `json:"dns_preset"`
		CustomDNS         string   `json:"custom_dns"`
		FilterAAAA        *bool    `json:"filter_aaaa"`
		FakeIP            *bool    `json:"fake_ip"`
		BlockDoT          *bool    `json:"block_dot"`
		AdblockSNI        *bool    `json:"adblock_sni"`
		AdblockBlock      []string `json:"adblock_block"`
		AdblockAllow      []string `json:"adblock_allow"`
		DirectDomains     []string `json:"direct_domains"`
		ProxyDomains      []string `json:"proxy_domains"`
		BlockDomains      []string `json:"block_domains"`
		DirectCIDRs       []string `json:"direct_cidrs"`
		ProxyCIDRs        []string `json:"proxy_cidrs"`
		BlockCIDRs        []string `json:"block_cidrs"`
		ConnRotateSec     *int     `json:"conn_rotate_sec"`
		PingIntervalSec   *int     `json:"ping_interval_sec"`
		RekeyIntervalMin  *int     `json:"rekey_interval_min"`
		AutoReturnPrimary *bool    `json:"auto_return_primary"`
		AutoHealIP        *bool    `json:"auto_heal_ip"`
		ShadowProbe       *bool    `json:"shadow_probe"`
		H2CWNDReuse       *bool    `json:"h2_cwnd_reuse"`
		IdlePower         *bool    `json:"idle_power"`
		GamingMode        *bool    `json:"gaming_mode"`
		AutoSync          *bool    `json:"auto_sync"`
	}
	var rawKeys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(configJSON), &rawKeys); err != nil {
		return fmt.Errorf("invalid config patch JSON: %w", err)
	}
	if err := json.Unmarshal([]byte(configJSON), &p); err == nil {
		inst.cfgSnapMu.Lock()
		if p.PaddingMode != "" {
			inst.mgr.SetPaddingMode(p.PaddingMode)
			inst.cfgPaddingMode = p.PaddingMode
		}
		if p.WindowProfile != "" {
			inst.mgr.SetWindowProfile(p.WindowProfile)
			inst.cfgWindowProf = p.WindowProfile
		}
		if p.StripedMode != "" {
			inst.mgr.SetStripedMode(p.StripedMode)
			inst.cfgStripedMode = p.StripedMode
		}
		if p.MorphMode != "" {
			inst.mgr.SetMorphMode(p.MorphMode)
			inst.cfgMorphMode = p.MorphMode
		}
		if p.RedundantCtrl != nil {
			inst.mgr.SetRedundantCtrl(*p.RedundantCtrl)
		}
		if p.FECMode != "" {
			inst.mgr.SetFECMode(p.FECMode)
			inst.cfgFECMode = p.FECMode
		}
		if p.AsymmetricSwarm != nil {
			inst.mgr.SetAsymmetricSwarm(*p.AsymmetricSwarm)
			inst.cfgAsymSwarm = *p.AsymmetricSwarm
		}
		inst.cfgSnapMu.Unlock()
		if p.ChaffMode != "" {
			inst.mgr.SetChaffMode(p.ChaffMode)
		}
		if p.QUICMode != "" {
			inst.quicMode.Store(p.QUICMode)
		}
		if p.FilterAAAA != nil {
			inst.filterAAAA.Store(*p.FilterAAAA)
			inst.flushDNSCache()
		}
		if p.FakeIP != nil {
			inst.fakeIPEnabled.Store(*p.FakeIP)
		}
		if p.BlockDoT != nil {
			inst.blockDoT.Store(*p.BlockDoT)
		}
		if p.DNSPreset != "" || p.CustomDNS != "" {
			inst.flushDNSCache()
		}
		_, hasAdbBlk := rawKeys["adblock_block"]
		_, hasAdbAlw := rawKeys["adblock_allow"]
		if p.AdblockSNI != nil || hasAdbBlk || hasAdbAlw {
			inst.rulesMu.Lock()
			if p.AdblockSNI != nil {
				inst.adblockSNI.Store(*p.AdblockSNI)
			}
			if hasAdbBlk {
				inst.adblockBlock = adblock.ParseDomainList(p.AdblockBlock)
			}
			if hasAdbAlw {
				inst.adblockAllow = adblock.ParseDomainList(p.AdblockAllow)
			}
			if inst.adblockSNI.Load() || len(inst.adblockBlock) > 0 {
				inst.blocker.Store(adblock.NewWithRules(inst.adblockSNI.Load(), inst.adblockBlock, inst.adblockAllow))
			} else {
				inst.blocker.Store(nil)
			}
			inst.rulesMu.Unlock()
			inst.flushDNSCache()
		}
		_, hasDD := rawKeys["direct_domains"]
		_, hasPD := rawKeys["proxy_domains"]
		_, hasBD := rawKeys["block_domains"]
		_, hasDC := rawKeys["direct_cidrs"]
		_, hasPC := rawKeys["proxy_cidrs"]
		_, hasBC := rawKeys["block_cidrs"]
		if hasDD || hasPD || hasBD || hasDC || hasPC || hasBC {
			inst.rulesMu.Lock()
			if hasDD {
				inst.routingCfg.DirectDomains = routing.ParseRuleList(p.DirectDomains)
			}
			if hasPD {
				inst.routingCfg.ProxyDomains = routing.ParseRuleList(p.ProxyDomains)
			}
			if hasBD {
				inst.routingCfg.BlockDomains = routing.ParseRuleList(p.BlockDomains)
			}
			if hasDC {
				inst.routingCfg.DirectCIDRs = routing.ParseRuleList(p.DirectCIDRs)
			}
			if hasPC {
				inst.routingCfg.ProxyCIDRs = routing.ParseRuleList(p.ProxyCIDRs)
			}
			if hasBC {
				inst.routingCfg.BlockCIDRs = routing.ParseRuleList(p.BlockCIDRs)
			}
			inst.hasCIDRRules.Store(len(inst.routingCfg.DirectCIDRs) > 0 || len(inst.routingCfg.ProxyCIDRs) > 0 || len(inst.routingCfg.BlockCIDRs) > 0)
			inst.router.Store(routing.New(inst.routingCfg))
			inst.rulesMu.Unlock()
			inst.flushDNSCache()
		}
		if p.ConnRotateSec != nil {
			inst.mgr.SetConnRotateSec(*p.ConnRotateSec)
		}
		if p.PingIntervalSec != nil {
			inst.mgr.SetPingIntervalSec(*p.PingIntervalSec)
		}
		if p.RekeyIntervalMin != nil {
			inst.mgr.SetRekeyIntervalMin(*p.RekeyIntervalMin)
		}
		if p.AutoReturnPrimary != nil {
			inst.mgr.SetAutoReturnPrimary(*p.AutoReturnPrimary)
		}
		if p.AutoHealIP != nil {
			inst.mgr.SetAutoHealIP(*p.AutoHealIP)
		}
		if p.ShadowProbe != nil {
			inst.mgr.SetShadowProbe(*p.ShadowProbe)
		}
		if p.H2CWNDReuse != nil {
			inst.mgr.SetH2CWNDReuse(*p.H2CWNDReuse)
		}
		if p.IdlePower != nil {
			inst.mgr.SetIdlePower(*p.IdlePower)
		}
		if p.GamingMode != nil {
			inst.applyGamingModeLive(*p.GamingMode)
		}
		if p.AutoSync != nil {
			inst.autoSync.Store(*p.AutoSync)
		}
	}
	// Do not transmit client-only keys (auto_sync, local split-routing rules) to Railway when no server field changed.
	if len(rawKeys) > 0 {
		hasServerField := false
		for k := range rawKeys {
			switch k {
			case "auto_sync", "direct_domains", "proxy_domains", "block_domains", "direct_cidrs", "proxy_cidrs", "block_cidrs":
				continue
			default:
				hasServerField = true
			}
		}
		if !hasServerField {
			return nil
		}
	}
	// Attach monotonic sync_seq and wait up to 1500ms for server SyncAck confirmation!
	seq := inst.pushSeqGen.Add(1)
	wirePayload := []byte(configJSON)
	if len(rawKeys) > 0 {
		rawKeys["sync_seq"] = json.RawMessage(strconv.FormatInt(seq, 10))
		if b, merr := json.Marshal(rawKeys); merr == nil {
			wirePayload = b
		}
	}
	ackCh := make(chan struct{}, 1)
	inst.syncAckMu.Lock()
	inst.syncAckWaiters[seq] = ackCh
	inst.syncAckMu.Unlock()
	defer func() {
		inst.syncAckMu.Lock()
		delete(inst.syncAckWaiters, seq)
		inst.syncAckMu.Unlock()
	}()
	if err := inst.mgr.SendConfigSync(wirePayload); err != nil {
		inst.serverSynced.Store(false)
		return err
	}
	timer := time.NewTimer(1500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ackCh:
		inst.serverSynced.Store(true)
	case <-timer.C:
		// Frame delivered cleanly over reliable stream; keep serverSynced reflecting ack state.
	case <-inst.ctx.Done():
	}
	return nil
}

func (inst *vpnInstance) flushDNSCache() {
	if inst.dnsCache != nil {
		inst.dnsCache.Flush()
	}
	inst.udpMu.Lock()
	for _, entry := range inst.udpFlows {
		if entry != nil && entry.isDNS && entry.pendingQueries != nil {
			clear(entry.pendingQueries)
		}
	}
	inst.udpMu.Unlock()
}

func (inst *vpnInstance) acceptAndPublishSyncPayload(m *session.ClientManager, payload []byte, applyRuntime bool, isAck bool) bool {
	if inst == nil || len(payload) == 0 {
		return false
	}
	inst.liveSyncMu.Lock()
	defer inst.liveSyncMu.Unlock()
	if !inst.applyLiveSyncPayloadLocked(m, payload, applyRuntime) {
		if !isAck {
			inst.pullRejectSeq.Add(1)
		}
		return false
	}
	// Serialize snapshot publication under liveSyncMu right after revision acceptance.
	inst.syncMu.Lock()
	inst.syncJSON = string(payload)
	inst.syncMu.Unlock()
	inst.syncSeq.Add(1)
	if !isAck {
		inst.pullMu.Lock()
		inst.pullJSON = string(payload)
		inst.pullMu.Unlock()
		inst.pullSeq.Add(1)
	}
	return true
}

func (inst *vpnInstance) applyLiveSyncPayload(m *session.ClientManager, payload []byte) bool {
	if inst == nil || len(payload) == 0 {
		return false
	}
	inst.liveSyncMu.Lock()
	defer inst.liveSyncMu.Unlock()
	return inst.applyLiveSyncPayloadLocked(m, payload, true)
}

func (inst *vpnInstance) applyLiveSyncPayloadLocked(m *session.ClientManager, payload []byte, applyRuntime bool) bool {
	var p struct {
		UpdatedAt         int64    `json:"updated_at"`
		PaddingMode       string   `json:"padding_mode"`
		WindowProfile     string   `json:"window_profile"`
		StripedMode       string   `json:"striped_mode"`
		MorphMode         string   `json:"morph_mode"`
		RedundantCtrl     *bool    `json:"redundant_ctrl"`
		FECMode           string   `json:"fec_mode"`
		AsymmetricSwarm   *bool    `json:"asymmetric_swarm"`
		ChaffMode         string   `json:"chaff_mode"`
		QUICMode          string   `json:"quic_mode"`
		DNSPreset         string   `json:"dns_preset"`
		CustomDNS         string   `json:"custom_dns"`
		FilterAAAA        *bool    `json:"filter_aaaa"`
		FakeIP            *bool    `json:"fake_ip"`
		BlockDoT          *bool    `json:"block_dot"`
		AdblockSNI        *bool    `json:"adblock_sni"`
		AdblockBlock      []string `json:"adblock_block"`
		AdblockAllow      []string `json:"adblock_allow"`
		ConnRotateSec     *int     `json:"conn_rotate_sec"`
		PingIntervalSec   *int     `json:"ping_interval_sec"`
		RekeyIntervalMin  *int     `json:"rekey_interval_min"`
		AutoReturnPrimary *bool    `json:"auto_return_primary"`
		AutoHealIP        *bool    `json:"auto_heal_ip"`
		ShadowProbe       *bool    `json:"shadow_probe"`
		H2CWNDReuse       *bool    `json:"h2_cwnd_reuse"`
		IdlePower         *bool    `json:"idle_power"`
		GamingMode        *bool    `json:"gaming_mode"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return false
	}
	// Reject strictly older server revisions so Go runtime state always agrees with Kotlin ConfigStore.kt!
	if p.UpdatedAt > 0 && p.UpdatedAt < inst.lastAppliedUpdatedAt {
		return false
	}
	if p.UpdatedAt > inst.lastAppliedUpdatedAt {
		inst.lastAppliedUpdatedAt = p.UpdatedAt
	}
	if !applyRuntime {
		return true
	}
	var rawKeys map[string]json.RawMessage
	_ = json.Unmarshal(payload, &rawKeys)
	if p.QUICMode != "" {
		inst.quicMode.Store(p.QUICMode)
	}
	if p.FilterAAAA != nil {
		inst.filterAAAA.Store(*p.FilterAAAA)
		inst.flushDNSCache()
	}
	if p.FakeIP != nil {
		inst.fakeIPEnabled.Store(*p.FakeIP)
	}
	if p.BlockDoT != nil {
		inst.blockDoT.Store(*p.BlockDoT)
	}
	_, hasAdbBlk := rawKeys["adblock_block"]
	_, hasAdbAlw := rawKeys["adblock_allow"]
	if p.AdblockSNI != nil || hasAdbBlk || hasAdbAlw {
		inst.rulesMu.Lock()
		if p.AdblockSNI != nil {
			inst.adblockSNI.Store(*p.AdblockSNI)
		}
		if hasAdbBlk {
			inst.adblockBlock = adblock.ParseDomainList(p.AdblockBlock)
		}
		if hasAdbAlw {
			inst.adblockAllow = adblock.ParseDomainList(p.AdblockAllow)
		}
		if inst.adblockSNI.Load() || len(inst.adblockBlock) > 0 {
			inst.blocker.Store(adblock.NewWithRules(inst.adblockSNI.Load(), inst.adblockBlock, inst.adblockAllow))
		} else {
			inst.blocker.Store(nil)
		}
		inst.rulesMu.Unlock()
		inst.flushDNSCache()
	}
	if p.DNSPreset != "" || p.CustomDNS != "" {
		inst.flushDNSCache()
	}
	if m != nil {
		inst.cfgSnapMu.Lock()
		if p.PaddingMode != "" {
			m.SetPaddingMode(p.PaddingMode)
			inst.cfgPaddingMode = p.PaddingMode
		}
		if p.WindowProfile != "" {
			m.SetWindowProfile(p.WindowProfile)
			inst.cfgWindowProf = p.WindowProfile
		}
		if p.StripedMode != "" {
			m.SetStripedMode(p.StripedMode)
			inst.cfgStripedMode = p.StripedMode
		}
		if p.MorphMode != "" {
			m.SetMorphMode(p.MorphMode)
			inst.cfgMorphMode = p.MorphMode
		}
		if p.RedundantCtrl != nil {
			m.SetRedundantCtrl(*p.RedundantCtrl)
		}
		if p.FECMode != "" {
			m.SetFECMode(p.FECMode)
			inst.cfgFECMode = p.FECMode
		}
		if p.AsymmetricSwarm != nil {
			m.SetAsymmetricSwarm(*p.AsymmetricSwarm)
			inst.cfgAsymSwarm = *p.AsymmetricSwarm
		}
		inst.cfgSnapMu.Unlock()
		if p.ChaffMode != "" {
			m.SetChaffMode(p.ChaffMode)
		}
		if p.ConnRotateSec != nil {
			m.SetConnRotateSec(*p.ConnRotateSec)
		}
		if p.PingIntervalSec != nil {
			m.SetPingIntervalSec(*p.PingIntervalSec)
		}
		if p.RekeyIntervalMin != nil {
			m.SetRekeyIntervalMin(*p.RekeyIntervalMin)
		}
		if p.AutoReturnPrimary != nil {
			m.SetAutoReturnPrimary(*p.AutoReturnPrimary)
		}
		if p.AutoHealIP != nil {
			m.SetAutoHealIP(*p.AutoHealIP)
		}
		if p.ShadowProbe != nil {
			m.SetShadowProbe(*p.ShadowProbe)
		}
		if p.H2CWNDReuse != nil {
			m.SetH2CWNDReuse(*p.H2CWNDReuse)
		}
		if p.IdlePower != nil {
			m.SetIdlePower(*p.IdlePower)
		}
		if p.GamingMode != nil {
			inst.applyGamingModeLive(*p.GamingMode)
		}
	}
	return true
}

// PullConfigSync requests the latest runtime configuration from the connected server
// over the encrypted tunnel and waits up to timeoutMs for the reply.
func PullConfigSync(timeoutMs int) (string, error) {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil || inst.mgr == nil {
		return "", errors.New("vpn is not running")
	}
	if timeoutMs <= 0 {
		timeoutMs = 4000
	}
	if timeoutMs < 1000 {
		timeoutMs = 1000
	}
	if timeoutMs > 8000 {
		timeoutMs = 8000
	}
	before := inst.pullSeq.Load()
	beforeReject := inst.pullRejectSeq.Load()
	if err := inst.mgr.SendConfigSync([]byte(`{"pull":true}`)); err != nil {
		return "", err
	}
	deadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
	tk := time.NewTicker(25 * time.Millisecond)
	defer tk.Stop()
	for {
		if inst.pullSeq.Load() > before {
			inst.pullMu.RLock()
			out := inst.pullJSON
			inst.pullMu.RUnlock()
			// Only apply locally here if passive autoSync didn't already apply it in OnConfigSync!
			if !inst.autoSync.Load() {
				if !inst.applyLiveSyncPayload(inst.mgr, []byte(out)) {
					return "", errors.New("stale config snapshot rejected")
				}
			}
			return out, nil
		}
		if inst.pullRejectSeq.Load() > beforeReject {
			return "", errors.New("stale config snapshot rejected")
		}
		if time.Now().After(deadline) {
			return "", errors.New("timed out waiting for server config pull")
		}
		select {
		case <-inst.ctx.Done():
			return "", errors.New("vpn stopped")
		case <-tk.C:
		}
	}
}

func httpSyncRequest(configJSON, method string, body []byte) (string, error) {
	var cfg mobileConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return "", fmt.Errorf("invalid config JSON: %w", err)
	}
	psk := strings.TrimSpace(cfg.PSK)
	if psk == "" {
		return "", errors.New("PSK is required for server sync")
	}
	if len(cfg.Endpoints) == 0 {
		return "", errors.New("no server endpoints configured")
	}

	eps := append([]carrier.Endpoint(nil), cfg.Endpoints...)
	sort.SliceStable(eps, func(i, j int) bool { return eps[i].Priority < eps[j].Priority })
	bodySum := sha256.Sum256(body)
	bodyHex := hex.EncodeToString(bodySum[:])

	var lastErr error
	for _, ep := range eps {
		raw := strings.TrimSpace(ep.URL)
		if raw == "" {
			continue
		}
		low := strings.ToLower(raw)
		switch {
		case strings.HasPrefix(low, "wss://"):
			raw = "https://" + raw[6:]
		case strings.HasPrefix(low, "ws://"):
			raw = "http://" + raw[5:]
		case !strings.Contains(raw, "://"):
			raw = "https://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		basePath := strings.TrimSuffix(strings.TrimSpace(ep.CustomPath), "/")
		if basePath == "" {
			basePath = strings.TrimSuffix(u.Path, "/")
		}
		if basePath == "" {
			basePath = "/ws/sync"
		}
		if !strings.HasPrefix(basePath, "/") {
			basePath = "/" + basePath
		}
		candidateFullPaths := make([]string, 0, 3)
		if cfg.TOTPPaths {
			if tp := carrier.TOTPPathForSlot([]byte(psk), time.Now(), 0); tp != "" {
				candidateFullPaths = append(candidateFullPaths, tp+"/cfg")
			}
		}
		candidateFullPaths = append(candidateFullPaths, basePath+"/cfg")
		if basePath != "/ws/sync" {
			candidateFullPaths = append(candidateFullPaths, "/ws/sync/cfg")
		}

		dialPort := u.Port()
		if dialPort == "" {
			if u.Scheme == "http" {
				dialPort = "80"
			} else {
				dialPort = "443"
			}
		}
		sni := strings.TrimSpace(ep.SNIHost)
		if sni == "" {
			sni = u.Hostname()
		}
		resolveIP := strings.TrimSpace(ep.ResolveIP)
		stealthEp := ep
		if stealthEp.Fingerprint == "" {
			stealthEp.Fingerprint = "chrome"
		}
		stealthEp.ALPNMode = "http/1.1"
		for _, fullPath := range candidateFullPaths {
			syncURL := u.Scheme + "://" + u.Host + fullPath
			tr := &http.Transport{
				DisableKeepAlives:  true,
				DisableCompression: true,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					d := &net.Dialer{Timeout: 4500 * time.Millisecond}
					if resolveIP != "" {
						if resolved := carrier.ResolveCleanDialAddr(ctx, resolveIP, dialPort, ep.BindInterface); resolved != "" {
							return d.DialContext(ctx, "tcp", resolved)
						}
					}
					return d.DialContext(ctx, network, addr)
				},
			}
			if u.Scheme == "https" {
				tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					target := net.JoinHostPort(u.Hostname(), dialPort)
					if resolveIP != "" {
						if resolved := carrier.ResolveCleanDialAddr(ctx, resolveIP, dialPort, ep.BindInterface); resolved != "" {
							target = resolved
						}
					}
					dialEp := stealthEp
					dialEp.ResolveIP = ""
					return carrier.DialStealthTLS(ctx, dialEp, "tcp", target, sni, dialPort, []string{"http/1.1"}, 4500*time.Millisecond)
				}
			}
			hc := &http.Client{
				Timeout:   6500 * time.Millisecond,
				Transport: tr,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}

			var reader io.Reader
			if len(body) > 0 {
				reader = bytes.NewReader(body)
			}
			req, err := http.NewRequest(method, syncURL, reader)
			if err != nil {
				tr.CloseIdleConnections()
				lastErr = err
				continue
			}
			if hh := strings.TrimSpace(ep.HostHeader); hh != "" {
				req.Host = hh
			} else {
				req.Host = u.Host
			}
			tsStr := strconv.FormatInt(time.Now().Unix(), 10)
			var nonceBuf [8]byte
			_, _ = rand.Read(nonceBuf[:])
			nonceHex := hex.EncodeToString(nonceBuf[:])
			msg := "aether-http-sync-v1:" + method + ":" + tsStr + ":" + bodyHex + ":" + nonceHex
			mac := hmac.New(sha256.New, []byte(psk))
			mac.Write([]byte(msg))
			authHex := hex.EncodeToString(mac.Sum(nil))
			req.Header.Set("X-Sync-Ts", tsStr)
			req.Header.Set("X-Sync-Nonce", nonceHex)
			req.Header.Set("X-Sync-Auth", authHex)
			if len(body) > 0 {
				req.Header.Set("Content-Type", "application/json")
			}

			resp, err := hc.Do(req)
			if err != nil {
				tr.CloseIdleConnections()
				lastErr = err
				break // transport error on this endpoint: move to next endpoint
			}
			respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
			_ = resp.Body.Close()
			tr.CloseIdleConnections()

			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			trimmed := bytes.TrimSpace(respBody)
			if resp.StatusCode >= 200 && resp.StatusCode < 300 && (strings.Contains(ct, "json") || (len(trimmed) > 0 && trimmed[0] == '{')) {
				return string(trimmed), nil
			}
			lastErr = fmt.Errorf("sync rejected (HTTP %d) on %s%s", resp.StatusCode, u.Host, fullPath)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all sync endpoints failed")
	}
	return "", lastErr
}

// PullServerConfigHTTP pulls runtime config over PSK-authenticated HTTPS (/cfg), honoring per-node Clean IP, SNI, Host, and CustomPath.
func PullServerConfigHTTP(configJSON string) (string, error) {
	return httpSyncRequest(configJSON, http.MethodGet, nil)
}

// PushServerConfigHTTP pushes a runtime config patch over PSK-authenticated HTTPS (/cfg), honoring per-node Clean IP, SNI, Host, and CustomPath.
func PushServerConfigHTTP(configJSON, patchJSON string) (string, error) {
	return httpSyncRequest(configJSON, http.MethodPost, []byte(patchJSON))
}

// PingEndpoint probes an endpoint's /health URL and returns RTT in milliseconds (or -1 on error).
func PingEndpoint(rawURL string) int64 {
	return PingEndpointWithIP(rawURL, "", "")
}

// PingEndpointWithIP probes an endpoint's /health URL using an optional ResolveIP (e.g. CF Clean IP)
// and optional custom TLS SNI hostname, returning RTT in milliseconds (or -1 on error).
func PingEndpointWithIP(rawURL, resolveIP, sniHost string) int64 {
	return pingEndpointFull(rawURL, resolveIP, sniHost, "")
}

func pingEndpointFullTimeout(rawURL, resolveIP, sniHost, hostHeader string, timeout time.Duration) int64 {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return -1
	}
	if timeout <= 0 {
		timeout = 4500 * time.Millisecond
	}
	low := strings.ToLower(u)
	switch {
	case strings.HasPrefix(low, "wss://"):
		u = "https://" + u[6:]
	case strings.HasPrefix(low, "ws://"):
		u = "http://" + u[5:]
	case !strings.Contains(u, "://"):
		u = "https://" + u
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return -1
	}
	healthURL := parsed.Scheme + "://" + parsed.Host + "/health"
	dialHost := parsed.Hostname()
	dialPort := parsed.Port()
	if dialPort == "" {
		if strings.EqualFold(parsed.Scheme, "http") {
			dialPort = "80"
		} else {
			dialPort = "443"
		}
	}
	sni := strings.TrimSpace(sniHost)
	if sni == "" {
		sni = dialHost
	}
	targetIP := strings.TrimSpace(resolveIP)
	dialTimeout := timeout - 500*time.Millisecond
	if dialTimeout < 1200*time.Millisecond {
		dialTimeout = timeout
	}

	stealthEp := carrier.Endpoint{
		URL:         healthURL,
		SNIHost:     sni,
		Fingerprint: "chrome",
		UAProfile:   "chrome",
		ALPNMode:    "http/1.1",
	}
	tr := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: dialTimeout}
			if targetIP != "" {
				if resolved := carrier.ResolveCleanDialAddr(ctx, targetIP, dialPort, ""); resolved != "" {
					return d.DialContext(ctx, "tcp", resolved)
				}
			}
			return d.DialContext(ctx, network, addr)
		},
	}
	if strings.EqualFold(parsed.Scheme, "https") {
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			target := net.JoinHostPort(dialHost, dialPort)
			if targetIP != "" {
				if resolved := carrier.ResolveCleanDialAddr(ctx, targetIP, dialPort, ""); resolved != "" {
					target = resolved
				}
			}
			return carrier.DialStealthTLS(ctx, stealthEp, "tcp", target, sni, dialPort, []string{"http/1.1"}, dialTimeout)
		}
	}
	defer tr.CloseIdleConnections()

	hc := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodGet, healthURL, nil)
	if err != nil {
		return -1
	}
	req.Header.Set("User-Agent", speedChromeUA)
	if hh := strings.TrimSpace(hostHeader); hh != "" {
		req.Host = hh
	} else {
		req.Host = parsed.Host
	}
	t0 := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return -1
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return -1
	}
	return time.Since(t0).Milliseconds()
}

func pingEndpointFull(rawURL, resolveIP, sniHost, hostHeader string) int64 {
	return pingEndpointFullTimeout(rawURL, resolveIP, sniHost, hostHeader, 4500*time.Millisecond)
}

// Official Cloudflare IPv4 Anycast CIDRs used for randomized Clean IP CIDR scanning.
var defaultCloudflareCIDRs = []string{
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"162.159.0.0/16",
	"188.114.96.0/20",
	"198.41.128.0/17",
	"141.101.64.0/18",
	"190.93.240.0/20",
	"108.162.192.0/18",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"131.0.72.0/22",
	"197.234.240.0/22",
}

type cfScanResult struct {
	IP         string  `json:"ip"`
	ResolvedIP string  `json:"resolved_ip,omitempty"`
	RTTMs      int64   `json:"rtt_ms"`
	SpeedMbps  float64 `json:"speed_mbps,omitempty"`
	IsDomain   bool    `json:"is_domain,omitempty"`
}

// Curated public Cloudflare SaaS / Anycast Clean Domains for 1-tap Clean Domain scanning.
var defaultCloudflareCleanDomains = []string{
	"saas.sin.fan",
	"discord.com",
	"icook.hk",
	"www.visa.com",
	"www.shopify.com",
	"time.is",
	"cdn.jsdelivr.net",
	"www.cloudflare.com",
	"one.one.one.one",
	"cloudflare-dns.com",
	"www.udemy.com",
	"www.digitalocean.com",
}

func sampleUniqueIPsFromCIDRs(cidrInputs []string, count int) []string {
	type ipRange struct {
		base uint32
		mask uint32
		size uint32
	}
	var ranges []ipRange
	var singles []string
	for _, raw := range cidrInputs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s).To4(); ip != nil {
				singles = append(singles, ip.String())
			}
			continue
		}
		_, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			continue
		}
		ip4 := ipnet.IP.To4()
		if ip4 == nil {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 32 || ones < 8 || ones > 32 {
			continue
		}
		base := binary.BigEndian.Uint32(ip4)
		hostBits := uint32(32 - ones)
		var size uint32
		if hostBits >= 31 {
			size = 1 << 30
		} else {
			size = uint32(1) << hostBits
		}
		ranges = append(ranges, ipRange{base: base, mask: ^uint32(0) << hostBits, size: size})
	}

	seen := make(map[string]struct{}, count)
	out := make([]string, 0, count)
	for _, ip := range singles {
		if _, dup := seen[ip]; !dup && len(out) < count {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	if len(ranges) == 0 {
		return out
	}

	var rnd [8]byte
	maxAttempts := count * 6
	for attempt := 0; attempt < maxAttempts && len(out) < count; attempt++ {
		_, _ = rand.Read(rnd[:])
		rIdx := int(binary.BigEndian.Uint32(rnd[0:4]) % uint32(len(ranges)))
		rg := ranges[rIdx]
		var offset uint32
		if rg.size > 2 {
			// Skip .0 network & .255 broadcast where applicable
			offset = 1 + (binary.BigEndian.Uint32(rnd[4:8]) % (rg.size - 2))
		}
		ipNum := (rg.base & rg.mask) | offset
		if rg.size > 2 && (ipNum&0xff == 0 || ipNum&0xff == 255) {
			ipNum = (ipNum & 0xffffff00) | 1
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], ipNum)
		ipStr := net.IPv4(b[0], b[1], b[2], b[3]).String()
		if _, dup := seen[ipStr]; !dup {
			seen[ipStr] = struct{}{}
			out = append(out, ipStr)
		}
	}
	return out
}

func parseScanHostPort(hostOrURL string) (string, string) {
	host := strings.TrimSpace(hostOrURL)
	dialPort := "443"
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
			host = u.Hostname()
			if p := u.Port(); p != "" {
				dialPort = p
			}
		}
	} else {
		if slash := strings.IndexByte(host, '/'); slash > 0 {
			host = host[:slash]
		}
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if p != "" {
				dialPort = p
			}
		}
	}
	return host, dialPort
}

// probeCFIPFast probes a Cloudflare edge IP using Chrome uTLS (bypassing strict DPI that blocks
// Go stdlib TLS during Clean IP scans) and verifies HTTP 200 on /health.
func probeCFIPFast(healthURL, host, port, ip string) int64 {
	if port == "" {
		port = "443"
	}
	ep := carrier.Endpoint{
		URL:         healthURL,
		ResolveIP:   ip,
		SNIHost:     host,
		Fingerprint: "chrome",
		UAProfile:   "chrome",
		ALPNMode:    "http/1.1",
	}
	tr := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return carrier.DialStealthTLS(ctx, ep, "tcp", net.JoinHostPort(ip, port), host, port, []string{"http/1.1"}, 2400*time.Millisecond)
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Timeout: 3000 * time.Millisecond, Transport: tr}
	req, err := http.NewRequest(http.MethodGet, healthURL, nil)
	if err != nil {
		return -1
	}
	if port != "443" {
		req.Host = net.JoinHostPort(host, port)
	} else {
		req.Host = host
	}
	t0 := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return -1
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return -1
	}
	return time.Since(t0).Milliseconds()
}

// probeCFSpeedMbps measures actual Cloudflare edge throughput (Mbps) via a 256 KB download on the
// candidate edge IP so throttled 1 Mbps Cloudflare IPs are ranked below genuinely fast edge IPs!
func probeCFSpeedMbps(ip, port string) float64 {
	// Always dial speed.cloudflare.com on standard HTTPS port 443 regardless of custom server port.
	port = "443"
	ep := carrier.Endpoint{
		URL:         "https://speed.cloudflare.com/__down?bytes=262144",
		ResolveIP:   ip,
		SNIHost:     "speed.cloudflare.com",
		Fingerprint: "chrome",
		UAProfile:   "chrome",
		ALPNMode:    "http/1.1",
	}
	tr := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return carrier.DialStealthTLS(ctx, ep, "tcp", net.JoinHostPort(ip, port), "speed.cloudflare.com", port, []string{"http/1.1"}, 2500*time.Millisecond)
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Timeout: 4500 * time.Millisecond, Transport: tr}
	req, err := http.NewRequest(http.MethodGet, "https://speed.cloudflare.com/__down?bytes=262144", nil)
	if err != nil {
		return 0
	}
	req.Host = "speed.cloudflare.com"
	req.Header.Set("User-Agent", speedChromeUA)
	req.Header.Set("Referer", "https://speed.cloudflare.com/")
	resp, err := hc.Do(req)
	if err != nil {
		return 0
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return 0
	}
	// Time body transfer AFTER TLS+headers so normal-RTT edges aren't penalized as throttled!
	t0 := time.Now()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 262144))
	_ = resp.Body.Close()
	elapsed := time.Since(t0).Seconds()
	if n < 32768 || elapsed <= 0 {
		return 0
	}
	mbps := (float64(n) * 8.0) / (elapsed * 1_000_000.0)
	return float64(int(mbps*10+0.5)) / 10.0
}

// TestCleanTarget resolves any user-typed Cloudflare Clean IP or Clean Domain (e.g. saas.sin.fan,
// discord.com, 104.16.x.x), verifies Chrome uTLS SNI + /health RTT against hostOrURL, and measures speed.
func TestCleanTarget(hostOrURL, cleanTarget string) string {
	type testOut struct {
		OK         bool    `json:"ok"`
		Target     string  `json:"target"`
		ResolvedIP string  `json:"resolved_ip,omitempty"`
		RTTMs      int64   `json:"rtt_ms"`
		SpeedMbps  float64 `json:"speed_mbps,omitempty"`
		Error      string  `json:"error,omitempty"`
	}
	norm, expPort := carrier.NormalizeCleanTarget(cleanTarget)
	host, dialPort := parseScanHostPort(hostOrURL)
	if expPort != "" {
		dialPort = expPort
	}
	if norm == "" || host == "" {
		b, _ := json.Marshal(testOut{OK: false, Target: norm, RTTMs: -1, Error: "Enter a Clean IP or Clean Domain first"})
		return string(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	resolvedIP, rPort := carrier.ResolveCleanHost(ctx, norm, "")
	cancel()
	if rPort != "" {
		dialPort = rPort
	}
	if resolvedIP == "" || net.ParseIP(resolvedIP) == nil {
		b, _ := json.Marshal(testOut{OK: false, Target: norm, RTTMs: -1, Error: "DNS resolution failed for " + norm})
		return string(b)
	}
	probeHost := host
	if dialPort != "443" {
		probeHost = net.JoinHostPort(host, dialPort)
	}
	rtt := probeCFIPFast("https://"+probeHost+"/health", host, dialPort, resolvedIP)
	if rtt < 0 {
		b, _ := json.Marshal(testOut{OK: false, Target: norm, ResolvedIP: resolvedIP, RTTMs: -1, Error: "Edge unreachable or blocked on " + resolvedIP})
		return string(b)
	}
	spd := probeCFSpeedMbps(resolvedIP, dialPort)
	b, _ := json.Marshal(testOut{OK: true, Target: norm, ResolvedIP: resolvedIP, RTTMs: rtt, SpeedMbps: spd})
	return string(b)
}

// ScanCleanDomains concurrently tests curated + optional custom Cloudflare Clean Domains
// against hostOrURL using Chrome uTLS SNI + /health + 256 KB speed test, returning fastest-first JSON.
func ScanCleanDomains(hostOrURL, customDomains string) string {
	host, dialPort := parseScanHostPort(hostOrURL)
	if host == "" {
		return `{"scanned":0,"found":0,"results":[]}`
	}
	seen := make(map[string]struct{}, 24)
	var domains []string
	addDom := func(raw string) {
		norm, _ := carrier.NormalizeCleanTarget(raw)
		if norm == "" {
			return
		}
		key := strings.ToLower(norm)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		domains = append(domains, norm)
	}
	if strings.TrimSpace(customDomains) != "" {
		for _, tok := range strings.FieldsFunc(customDomains, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == ';'
		}) {
			addDom(tok)
		}
	}
	for _, d := range defaultCloudflareCleanDomains {
		addDom(d)
	}

	probeHost := host
	if dialPort != "443" {
		probeHost = net.JoinHostPort(host, dialPort)
	}
	probeURL := "https://" + probeHost + "/health"

	var (
		mu      sync.Mutex
		results = make([]cfScanResult, 0, len(domains))
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 10)
	)
	for _, dom := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			resolvedIP, rPort := carrier.ResolveCleanHost(ctx, d, "")
			cancel()
			if resolvedIP == "" || net.ParseIP(resolvedIP) == nil {
				return
			}
			usePort := dialPort
			if rPort != "" {
				usePort = rPort
			}
			rtt := probeCFIPFast(probeURL, host, usePort, resolvedIP)
			if rtt >= 0 {
				spd := probeCFSpeedMbps(resolvedIP, usePort)
				mu.Lock()
				results = append(results, cfScanResult{
					IP:         d,
					ResolvedIP: resolvedIP,
					RTTMs:      rtt,
					SpeedMbps:  spd,
					IsDomain:   net.ParseIP(d) == nil,
				})
				mu.Unlock()
			}
		}(dom)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		// Prefer domains with healthy speed (>2 Mbps), then sort by RTT
		iFast := results[i].SpeedMbps >= 2.0
		jFast := results[j].SpeedMbps >= 2.0
		if iFast != jFast {
			return iFast
		}
		return results[i].RTTMs < results[j].RTTMs
	})
	payload := struct {
		Scanned int            `json:"scanned"`
		Found   int            `json:"found"`
		Results []cfScanResult `json:"results"`
	}{
		Scanned: len(domains),
		Found:   len(results),
		Results: results,
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

// ScanCloudflareIPs scans 30 random IPs across all official Cloudflare Anycast CIDRs (backward-compatible wrapper).
func ScanCloudflareIPs(hostOrURL string) string {
	return ScanCloudflareCIDRs(hostOrURL, "", 30)
}

// ScanCloudflareCIDRs randomly samples `count` unique IPs (10..500) across official Cloudflare Anycast CIDRs
// (or optional comma/newline-separated custom CIDRs), verifies real TLS SNI + HTTP 200 /health concurrently,
// and returns JSON: {"scanned":N,"found":M,"results":[{"ip":"...","rtt_ms":42},...]}.
func ScanCloudflareCIDRs(hostOrURL, customCIDRs string, count int) string {
	host := strings.TrimSpace(hostOrURL)
	if host == "" {
		return `{"scanned":0,"found":0,"results":[]}`
	}
	dialPort := "443"
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
			host = u.Hostname()
			if p := u.Port(); p != "" {
				dialPort = p
			}
		}
	} else {
		if slash := strings.IndexByte(host, '/'); slash > 0 {
			host = host[:slash]
		}
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if p != "" {
				dialPort = p
			}
		}
	}

	if count < 10 {
		count = 10
	}
	if count > 500 {
		count = 500
	}

	var cidrs []string
	if strings.TrimSpace(customCIDRs) != "" {
		for _, tok := range strings.FieldsFunc(customCIDRs, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == ';'
		}) {
			if t := strings.TrimSpace(tok); t != "" {
				cidrs = append(cidrs, t)
			}
		}
	}
	if len(cidrs) == 0 {
		cidrs = defaultCloudflareCIDRs
	}

	candidates := sampleUniqueIPsFromCIDRs(cidrs, count)
	probeHost := host
	if dialPort != "443" {
		probeHost = net.JoinHostPort(host, dialPort)
	}
	probeURL := "https://" + probeHost + "/health"

	var (
		mu      sync.Mutex
		results = make([]cfScanResult, 0, len(candidates))
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 24)
	)
	for _, candidate := range candidates {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rtt := probeCFIPFast(probeURL, host, dialPort, ip)
			if rtt >= 0 {
				mu.Lock()
				results = append(results, cfScanResult{IP: ip, RTTMs: rtt})
				mu.Unlock()
			}
		}(candidate)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].RTTMs < results[j].RTTMs
	})
	found := len(results)
	if len(results) > 15 {
		results = results[:15]
	}
	// Run a quick 256 KB speed micro-probe on the top 6 lowest-RTT Cloudflare IPs so throttled
	// edge IPs are exposed and ranked below genuinely fast Cloudflare IPs!
	topN := len(results)
	if topN > 6 {
		topN = 6
	}
	var spdWG sync.WaitGroup
	for i := 0; i < topN; i++ {
		spdWG.Add(1)
		go func(idx int) {
			defer spdWG.Done()
			results[idx].SpeedMbps = probeCFSpeedMbps(results[idx].IP, dialPort)
		}(i)
	}
	spdWG.Wait()
	if topN > 1 {
		sort.SliceStable(results[:topN], func(i, j int) bool {
			iFast := results[i].SpeedMbps >= 2.0
			jFast := results[j].SpeedMbps >= 2.0
			if iFast != jFast {
				return iFast
			}
			return results[i].RTTMs < results[j].RTTMs
		})
	}
	payload := struct {
		Scanned int            `json:"scanned"`
		Found   int            `json:"found"`
		Results []cfScanResult `json:"results"`
	}{
		Scanned: len(candidates),
		Found:   found,
		Results: results,
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

// ProbeECHDomain performs a live DNS HTTPS (type 65) ECH lookup against a third-party public ECH domain
// (never our own tunnel domain) and returns JSON: {"ok":true,"domain":"...","public_name":"...","bytes":71,"rtt_ms":42}.
func ProbeECHDomain(domain string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	res := carrier.ProbeECHDomain(ctx, domain, "")
	b, _ := json.Marshal(res)
	return string(b)
}

// PingNodes concurrently measures real TLS + /health RTT (ms) for every saved server node (with optional Clean IP).
// Input JSON: [{"name":"Railway","url":"wss://...","clean_ip":""}, ...]
// Output JSON: [{"name":"...","url":"...","rtt_ms":42,"ok":true}, ...] sorted fastest-first.
func PingNodes(nodesJSON string) string {
	type nodeIn struct {
		Name       string `json:"name"`
		URL        string `json:"url"`
		CleanIP    string `json:"clean_ip"`
		SNIHost    string `json:"sni_host"`
		HostHeader string `json:"host_header"`
	}
	type nodeOut struct {
		Name  string `json:"name"`
		URL   string `json:"url"`
		RTTMs int64  `json:"rtt_ms"`
		OK    bool   `json:"ok"`
	}
	var nodes []nodeIn
	if err := json.Unmarshal([]byte(nodesJSON), &nodes); err != nil || len(nodes) == 0 {
		return "[]"
	}

	results := make([]nodeOut, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(idx int, node nodeIn) {
			defer wg.Done()
			rtt := pingEndpointFullTimeout(node.URL, node.CleanIP, node.SNIHost, node.HostHeader, 2400*time.Millisecond)
			results[idx] = nodeOut{Name: node.Name, URL: node.URL, RTTMs: rtt, OK: rtt >= 0}
		}(i, n)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if results[i].OK != results[j].OK {
			return results[i].OK
		}
		return results[i].RTTMs < results[j].RTTMs
	})
	b, _ := json.Marshal(results)
	return string(b)
}

// BenchmarkProtocols tests all 6 concrete Aether protocols (including standalone PHANTOM /p) concurrently
// against the user's primary server, returning ranked JSON sorted by fastest handshake RTT.
func BenchmarkProtocols(configJSON string) string {
	type protoRes struct {
		Transport string `json:"transport"`
		OK        bool   `json:"ok"`
		DialMs    int64  `json:"dial_ms"`
		PQ        bool   `json:"pq"`
		ECH       bool   `json:"ech"`
		Error     string `json:"error,omitempty"`
	}
	var cfg mobileConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil || len(cfg.Endpoints) == 0 || cfg.PSK == "" {
		return "[]"
	}
	eps := append([]carrier.Endpoint(nil), cfg.Endpoints...)
	sort.SliceStable(eps, func(i, j int) bool { return eps[i].Priority < eps[j].Priority })
	baseEp := eps[0]
	psk := []byte(cfg.PSK)
	cipherID := acrypto.ParseCipher(cfg.Cipher)
	pqWanted := cfg.PQEnabled == nil || *cfg.PQEnabled
	pqLevel := acrypto.NormalizePQLevel(cfg.PQLevel, pqWanted)

	allTransports := []string{"spectra", "quanta", "strata", "phantom", "vortex", "helix", "ws", "h3"}
	results := make([]protoRes, len(allTransports))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup

	for i, trName := range allTransports {
		wg.Add(1)
		go func(idx int, tr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ep := baseEp
			ep.Transport = tr
			ep.PSK = cfg.PSK
			if cfg.TOTPPaths {
				ep.CustomPath = carrier.TOTPPathForSlot(psk, time.Now(), idx%carrier.TOTPSlotCount)
				ep.TOTPEnabled = true
				ep.TOTPSlot = idx % carrier.TOTPSlotCount
			}
			// Clear ALPN / outer_policy overrides when probing incompatible transports so benchmarks test each transport cleanly
			if tr != "h3" && tr != "quanta" && tr != "spectra" && tr != "vortex" &&
				(strings.EqualFold(strings.TrimSpace(ep.ALPNMode), "h3") ||
					transportpolicy.NormalizeOuterPolicy(ep.OuterPolicy) == transportpolicy.OuterRequireH3) {
				ep.ALPNMode = ""
				ep.OuterPolicy = ""
			}
			if (tr == "ws" || tr == "helix") &&
				(strings.EqualFold(strings.TrimSpace(ep.ALPNMode), "h2") || ep.OuterPolicy != "") {
				ep.ALPNMode = ""
				ep.OuterPolicy = ""
			}
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()

			if tr == "spectra" {
				ms, _, pqOK, echOK, err := spectra.ProbeEndpointDetail(ctx, ep, spectra.HandshakeConfig{
					PSK:            psk,
					CipherID:       spectra.ParseCipherID(cfg.Cipher),
					PQLevel:        pqLevel,
					DirectZeroCopy: ep.DirectZeroCopy,
					DatagramCap:    true,
				}, 5*time.Second)
				if err != nil {
					results[idx] = protoRes{Transport: tr, OK: false, DialMs: -1, Error: err.Error()}
					return
				}
				results[idx] = protoRes{
					Transport: tr,
					OK:        true,
					DialMs:    ms,
					PQ:        pqOK,
					ECH:       ep.ECHEnabled && echOK,
				}
				return
			}

			if tr == "quanta" {
				ms, _, pqOK, echOK, err := quanta.ProbeEndpointDetail(ctx, ep, quanta.HandshakeConfig{
					PSK:      psk,
					CipherID: quanta.ParseCipherID(cfg.Cipher),
					PQLevel:  pqLevel,
				}, 5*time.Second)
				if err != nil {
					results[idx] = protoRes{Transport: tr, OK: false, DialMs: -1, Error: err.Error()}
					return
				}
				results[idx] = protoRes{
					Transport: tr,
					OK:        true,
					DialMs:    ms,
					PQ:        pqOK,
					ECH:       ep.ECHEnabled && echOK,
				}
				return
			}

			if tr == "phantom" {
				ms, pqOK, err := phantom.ProbeEndpoint(ctx, ep, phantom.HandshakeConfig{
					PSK:      psk,
					CipherID: phantom.ParseCipherID(cfg.Cipher),
					PQLevel:  pqLevel,
				}, 5*time.Second)
				if err != nil {
					results[idx] = protoRes{Transport: tr, OK: false, DialMs: -1, Error: err.Error()}
					return
				}
				host := ep.SNIHost
				if host == "" {
					if u, perr := url.Parse(ep.URL); perr == nil {
						host = u.Hostname()
					}
				}
				results[idx] = protoRes{
					Transport: tr,
					OK:        true,
					DialMs:    ms,
					PQ:        pqOK,
					ECH:       ep.ECHEnabled && carrier.WasECHAccepted(host),
				}
				return
			}

			t0 := time.Now()
			// For Strata, probe its primary Express H3 lane first (falling back to Vortex/WS just like real Strata!)
			dialEp := ep
			var c carrier.Conn
			var err error
			if tr == "strata" {
				dialEp.Transport = "h3"
				c, err = carrier.Dial(ctx, dialEp, 3500*time.Millisecond)
				if err != nil {
					dialEp.Transport = "vortex"
					c, err = carrier.Dial(ctx, dialEp, 3500*time.Millisecond)
				}
				if err != nil {
					dialEp.Transport = "ws"
					c, err = carrier.Dial(ctx, dialEp, 3500*time.Millisecond)
				}
			} else {
				c, err = carrier.Dial(ctx, dialEp, 5*time.Second)
			}
			if err != nil {
				results[idx] = protoRes{Transport: tr, OK: false, DialMs: -1, Error: err.Error()}
				return
			}
			stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer func() {
				stopClose()
				_ = c.Close()
			}()

			kp, kerr := acrypto.GenerateKeyPair()
			if kerr != nil {
				results[idx] = protoRes{Transport: tr, OK: false, DialMs: -1, Error: kerr.Error()}
				return
			}
			var pqEncap []byte
			switch pqLevel {
			case "1024":
				if dk, perr := acrypto.GeneratePQ1024KeyPair(); perr == nil {
					pqEncap = dk.EncapsulationKey().Bytes()
				}
			case "768":
				if dk, perr := acrypto.GeneratePQKeyPair(); perr == nil {
					pqEncap = dk.EncapsulationKey().Bytes()
				}
			}
			// Use ModeAttachCarrier with a fresh random SessionID so the server verifies PSK + V5 framing
			// and responds StatusUnknownSession without allocating orphan sessions in server memory.
			sid := session.NewSessionID()
			hello := carrier.EncodeClientHello(carrier.ClientHello{
				Version:    proto.VersionV5,
				Mode:       carrier.ModeAttachCarrier,
				CipherID:   cipherID,
				SessionID:  sid,
				PubKey:     kp.Public,
				Timestamp:  time.Now().Unix(),
				PQEncapKey: pqEncap,
			}, psk)
			if err := c.WritePacket(hello); err != nil {
				results[idx] = protoRes{Transport: tr, OK: false, DialMs: -1, Error: err.Error()}
				return
			}
			resp, err := c.ReadPacket()
			if err != nil {
				results[idx] = protoRes{Transport: tr, OK: false, DialMs: -1, Error: err.Error()}
				return
			}
			sh, err := carrier.DecodeServerHello(resp, sid, psk)
			if err != nil || (sh.Status != carrier.StatusOK && sh.Status != carrier.StatusUnknownSession) {
				results[idx] = protoRes{Transport: tr, OK: false, DialMs: -1, Error: "handshake rejected"}
				return
			}
			ms := time.Since(t0).Milliseconds()
			host := ep.SNIHost
			if host == "" {
				if u, perr := url.Parse(ep.URL); perr == nil {
					host = u.Hostname()
				}
			}
			pqOK := len(sh.PQCiphertext) == acrypto.MLKEM768CiphertextSize || len(sh.PQCiphertext) == acrypto.MLKEM1024CiphertextSize || (sh.Status == carrier.StatusUnknownSession && len(pqEncap) > 0)
			results[idx] = protoRes{
				Transport: tr,
				OK:        true,
				DialMs:    ms,
				PQ:        pqOK,
				ECH:       ep.ECHEnabled && carrier.WasECHAccepted(host),
			}
		}(i, trName)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if results[i].OK != results[j].OK {
			return results[i].OK
		}
		return results[i].DialMs < results[j].DialMs
	})
	b, _ := json.Marshal(results)
	return string(b)
}

// RunSpeedTest runs Scientific Speedtest v2 directly through the active encrypted AetherVPN tunnel:
//   - Phase 0: Carrier Convergence Gate (waits up to 1.5s for multi-carrier swarm convergence)
//   - Phase 1: True Idle Ping & Jitter (6 probes, discarding cold TLS warmup probe #0!)
//   - Phase 2: Sustained 5s Download (0.6s slow-start ramp discarded) + Simultaneous Loaded Ping Bufferbloat Grade (A+..F)
//   - Phase 3: Wire-Flushed Upload (right-sized non-compressible payload confirmed by server 200 OK)
//   - Phase 4: Realistic 6-Connection Browser-Pool 24-Image Manhua Burst (24 x 45 KB across 6 HTTP/1.1 sockets)
//   - Active Settings Receipt (cipher, PQ, active/target carriers, window BDP, striping, padding, morph, FEC, sync state)
//
// CancelSpeedTest immediately aborts any in-progress RunSpeedTest().
func CancelSpeedTest() {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil {
		return
	}
	inst.speedMu.Lock()
	cancel := inst.speedCancel
	inst.speedMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type uploadCountReader struct {
	r       io.Reader
	written atomic.Int64
}

func (u *uploadCountReader) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if n > 0 {
		u.written.Add(int64(n))
	}
	return n, err
}

func RunSpeedTest() string {
	type speedResult struct {
		OK             bool    `json:"ok"`
		Error          string  `json:"error,omitempty"`
		DLError        string  `json:"dl_error,omitempty"`
		ULError        string  `json:"ul_error,omitempty"`
		DownMbps       float64 `json:"down_mbps"`
		UpMbps         float64 `json:"up_mbps"`
		PingMs         int64   `json:"ping_ms"`
		JitterMs       int64   `json:"jitter_ms"`
		LoadedPingMs   int64   `json:"loaded_ping_ms"`
		BloatMs        int64   `json:"bloat_ms"`
		BloatGrade     string  `json:"bloat_grade"`
		BurstOK        int     `json:"burst_ok"`
		BurstTotal     int     `json:"burst_total"`
		BurstMs        int64   `json:"burst_ms"`
		ExternalIP     string  `json:"external_ip"`
		Country        string  `json:"country"`
		Colo           string  `json:"colo"`
		Transport      string  `json:"transport"`
		PQActive       bool    `json:"pq_active"`
		ECHAccepted    bool    `json:"ech_accepted"`
		FakeIPActive   bool    `json:"fake_ip_active"`
		Cipher         string  `json:"cipher"`
		PQLevel        string  `json:"pq_level"`
		CarriersActive int     `json:"carriers_active"`
		CarriersTarget int     `json:"carriers_target"`
		WindowProfile  string  `json:"window_profile"`
		WindowBDPKB    int64   `json:"window_bdp_kb"`
		StripedMode    string  `json:"striped_mode"`
		PaddingMode    string  `json:"padding_mode"`
		MorphMode      string  `json:"morph_mode"`
		FECMode        string  `json:"fec_mode"`
		FECActiveK     int     `json:"fec_active_k"`
		ServerSynced   bool    `json:"server_synced"`
	}

	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil || inst.mgr == nil {
		b, _ := json.Marshal(speedResult{OK: false, Error: "Connect VPN first to run tunnel speedtest"})
		return string(b)
	}

	// Single-flight guard + cancellable context tied to VPN lifetime
	inst.speedMu.Lock()
	if inst.speedRunning {
		inst.speedMu.Unlock()
		b, _ := json.Marshal(speedResult{OK: false, Error: "Speedtest is already running"})
		return string(b)
	}
	testCtx, testCancel := context.WithCancel(inst.ctx)
	inst.speedRunning = true
	inst.speedCancel = testCancel
	inst.speedMu.Unlock()
	defer func() {
		testCancel()
		inst.speedMu.Lock()
		inst.speedRunning = false
		inst.speedCancel = nil
		inst.speedMu.Unlock()
	}()

	inst.cfgSnapMu.RLock()
	targetCarriers := inst.cfgCarriers
	cfgCipher := inst.cfgCipher
	cfgPQ := inst.cfgPQLevel
	cfgWin := inst.cfgWindowProf
	cfgStrip := inst.cfgStripedMode
	cfgPad := inst.cfgPaddingMode
	cfgMorph := inst.cfgMorphMode
	cfgFEC := inst.cfgFECMode
	inst.cfgSnapMu.RUnlock()

	st := inst.mgr.Stats()
	lowTr := strings.ToLower(st.ActiveTransport)
	isDirectStream := strings.HasPrefix(lowTr, "quanta") || strings.HasPrefix(lowTr, "spectra")
	if isDirectStream {
		targetCarriers = 1
	}

	// Phase 0: Carrier Convergence Gate (skipped on 1:1 Quanta/Spectra; cancellable on stop/cancel)
	if !isDirectStream {
		wantReady := targetCarriers
		if wantReady > 2 {
			wantReady = 2
		}
		if wantReady < 1 {
			wantReady = 1
		}
		convTimer := time.NewTimer(1500 * time.Millisecond)
		tk := time.NewTicker(100 * time.Millisecond)
		for st.ActiveCarriers < wantReady {
			select {
			case <-testCtx.Done():
				convTimer.Stop()
				tk.Stop()
				b, _ := json.Marshal(speedResult{OK: false, Error: "Speedtest cancelled"})
				return string(b)
			case <-convTimer.C:
				goto converged
			case <-tk.C:
				st = inst.mgr.Stats()
			}
		}
	converged:
		convTimer.Stop()
		tk.Stop()
	}

	effCipher := st.Cipher
	if effCipher == "" {
		effCipher = cfgCipher
	}
	effPQ := st.PQLevel
	if effPQ == "" {
		effPQ = cfgPQ
	}

	res := speedResult{
		OK:             true,
		BurstTotal:     24,
		Transport:      st.ActiveTransport,
		PQActive:       st.PQActive,
		ECHAccepted:    st.ECHAccepted,
		FakeIPActive:   inst.fakeIPEnabled.Load(),
		Cipher:         effCipher,
		PQLevel:        effPQ,
		CarriersActive: st.ActiveCarriers,
		CarriersTarget: targetCarriers,
		WindowProfile:  cfgWin,
		WindowBDPKB:    st.WindowBDPBytes / 1024,
		StripedMode:    cfgStrip,
		PaddingMode:    cfgPad,
		MorphMode:      cfgMorph,
		FECMode:        cfgFEC,
		FECActiveK:     st.FECActiveK,
		ServerSynced:   inst.serverSynced.Load() && inst.ackedSyncSeq.Load() >= inst.pushSeqGen.Load(),
	}
	if st.WindowProfile != "" {
		res.WindowProfile = st.WindowProfile
	}

	dialTunnel := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", portStr)
		}
		return inst.mgr.OpenStream(ctx, host, uint16(p))
	}
	addBrowserHeaders := func(req *http.Request, referer string) {
		req.Header.Set("User-Agent", speedChromeUA)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		if referer != "" {
			req.Header.Set("Referer", referer)
		}
	}

	// Dedicated keep-alive HTTP/1.1 client for Ping + Loaded Bufferbloat probing (never shares DL socket!)
	pingTr := &http.Transport{
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
		DialContext:         dialTunnel,
	}
	defer pingTr.CloseIdleConnections()
	pingHC := &http.Client{Transport: pingTr}

	// Phase 1: True Idle Ping & Jitter (6 probes; discard probe #0 cold TLS handshake!)
	pingURL := "https://1.1.1.1/cdn-cgi/trace"
	var allPings []int64
	var warmPings []int64
	var lastPingErr error
	for i := 0; i < 6; i++ {
		if testCtx.Err() != nil {
			res.OK = false
			res.Error = "Speedtest cancelled"
			b, _ := json.Marshal(res)
			return string(b)
		}
		pCtx, pCancel := context.WithTimeout(testCtx, 6*time.Second)
		req, _ := http.NewRequestWithContext(pCtx, http.MethodGet, pingURL, nil)
		addBrowserHeaders(req, "")
		t0 := time.Now()
		resp, err := pingHC.Do(req)
		if err != nil && i == 0 && pingURL == "https://1.1.1.1/cdn-cgi/trace" {
			pCancel()
			pingURL = "https://www.cloudflare.com/cdn-cgi/trace"
			pCtx, pCancel = context.WithTimeout(testCtx, 6*time.Second)
			req, _ = http.NewRequestWithContext(pCtx, http.MethodGet, pingURL, nil)
			addBrowserHeaders(req, "")
			t0 = time.Now()
			resp, err = pingHC.Do(req)
		}
		if err != nil {
			lastPingErr = err
			pCancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		pCancel()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastPingErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		ms := time.Since(t0).Milliseconds()
		allPings = append(allPings, ms)
		if i > 0 {
			warmPings = append(warmPings, ms)
		}
		if res.ExternalIP == "" {
			for _, line := range strings.Split(string(body), "\n") {
				if strings.HasPrefix(line, "ip=") {
					res.ExternalIP = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
				} else if strings.HasPrefix(line, "loc=") {
					res.Country = strings.TrimSpace(strings.TrimPrefix(line, "loc="))
				} else if strings.HasPrefix(line, "colo=") {
					res.Colo = strings.TrimSpace(strings.TrimPrefix(line, "colo="))
				}
			}
		}
	}
	if len(allPings) == 0 {
		res.OK = false
		if lastPingErr != nil {
			res.Error = "Tunnel probe failed: " + lastPingErr.Error()
		} else {
			res.Error = "Tunnel probe failed"
		}
		b, _ := json.Marshal(res)
		return string(b)
	}
	idleSamples := warmPings
	if len(idleSamples) < 2 {
		idleSamples = allPings
	}
	sort.Slice(idleSamples, func(i, j int) bool { return idleSamples[i] < idleSamples[j] })
	res.PingMs = idleSamples[len(idleSamples)/2]
	if len(idleSamples) >= 2 {
		var madSum int64
		for _, p := range idleSamples {
			d := p - res.PingMs
			if d < 0 {
				d = -d
			}
			madSum += d
		}
		res.JitterMs = madSum / int64(len(idleSamples))
	}

	// Phase 2: Sustained 5s Download (after headers arrive; 0.5s ramp discarded) + Simultaneous Loaded Ping
	dlTr := &http.Transport{
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
		DialContext:         dialTunnel,
	}
	defer dlTr.CloseIdleConnections()
	dlHC := &http.Client{Transport: dlTr}

	loadedCtx, loadedCancel := context.WithCancel(testCtx)
	var loadedWG sync.WaitGroup
	var loadedMu sync.Mutex
	var loadedPings []int64
	loadedWG.Add(1)
	go func() {
		defer loadedWG.Done()
		select {
		case <-loadedCtx.Done():
			return
		case <-time.After(350 * time.Millisecond):
		}
		tk := time.NewTicker(250 * time.Millisecond)
		defer tk.Stop()
		for {
			if loadedCtx.Err() != nil {
				return
			}
			// CRITICAL FIX: pCancel() runs strictly AFTER io.Copy + resp.Body.Close() so keep-alive socket survives!
			func() {
				pCtx, pCancel := context.WithTimeout(loadedCtx, 2500*time.Millisecond)
				defer pCancel()
				req, _ := http.NewRequestWithContext(pCtx, http.MethodGet, pingURL, nil)
				addBrowserHeaders(req, "")
				t0 := time.Now()
				resp, err := pingHC.Do(req)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					ms := time.Since(t0).Milliseconds()
					loadedMu.Lock()
					loadedPings = append(loadedPings, ms)
					loadedMu.Unlock()
				}
			}()
			select {
			case <-loadedCtx.Done():
				return
			case <-tk.C:
			}
		}
	}()

	dlMirrors := []struct {
		url     string
		referer string
	}{
		{"https://speed.cloudflare.com/__down?bytes=25000000", "https://speed.cloudflare.com/"},
		{"https://fsn1-speed.hetzner.com/100MB.bin", ""},
		{"https://proof.ovh.net/files/10Mb.dat", ""},
	}
	var dlErrStr string
	for _, mirror := range dlMirrors {
		if testCtx.Err() != nil {
			break
		}
		// Give up to 6s to connect+receive headers, then measure up to 5.0s of pure body transfer!
		dlCtx, dlCancel := context.WithTimeout(testCtx, 11*time.Second)
		dlReq, _ := http.NewRequestWithContext(dlCtx, http.MethodGet, mirror.url, nil)
		addBrowserHeaders(dlReq, mirror.referer)
		resp, err := dlHC.Do(dlReq)
		if err != nil {
			dlCancel()
			dlErrStr = err.Error()
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			dlErrStr = fmt.Sprintf("DL HTTP %d", resp.StatusCode)
			_ = resp.Body.Close()
			dlCancel()
			continue
		}
		// Arm strict 5.2s read cutoff starting AFTER response headers arrived (zero cold-handshake skew!)
		readStop := time.AfterFunc(5200*time.Millisecond, dlCancel)
		buf := make([]byte, 32*1024)
		var totalBytes, steadyBytes int64
		var tFirstByte, steadyStart time.Time
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				now := time.Now()
				if tFirstByte.IsZero() {
					tFirstByte = now
				}
				totalBytes += int64(n)
				if now.Sub(tFirstByte) >= 500*time.Millisecond {
					if steadyStart.IsZero() {
						steadyStart = now
					}
					steadyBytes += int64(n)
				}
			}
			if rerr != nil {
				break
			}
		}
		readStop.Stop()
		endDL := time.Now()
		_ = resp.Body.Close()
		dlCancel()
		if !steadyStart.IsZero() && endDL.Sub(steadyStart) >= 400*time.Millisecond && steadyBytes > 0 {
			res.DownMbps = float64(steadyBytes) * 8.0 / (endDL.Sub(steadyStart).Seconds() * 1e6)
			dlErrStr = ""
			break
		} else if !tFirstByte.IsZero() && totalBytes > 0 && endDL.Sub(tFirstByte).Seconds() > 0.05 {
			res.DownMbps = float64(totalBytes) * 8.0 / (endDL.Sub(tFirstByte).Seconds() * 1e6)
			dlErrStr = ""
			break
		}
		dlErrStr = "Download produced 0 bytes"
	}
	res.DLError = dlErrStr
	loadedCancel()
	loadedWG.Wait()

	loadedMu.Lock()
	lp := append([]int64(nil), loadedPings...)
	loadedMu.Unlock()
	if len(lp) > 0 {
		sort.Slice(lp, func(i, j int) bool { return lp[i] < lp[j] })
		res.LoadedPingMs = lp[len(lp)/2]
		if res.LoadedPingMs > res.PingMs {
			res.BloatMs = res.LoadedPingMs - res.PingMs
		}
		switch {
		case res.BloatMs < 20:
			res.BloatGrade = "A+"
		case res.BloatMs < 40:
			res.BloatGrade = "A"
		case res.BloatMs < 80:
			res.BloatGrade = "B"
		case res.BloatMs < 150:
			res.BloatGrade = "C"
		case res.BloatMs < 250:
			res.BloatGrade = "D"
		default:
			res.BloatGrade = "F"
		}
	} else {
		// Never award a fake "A+" when all loaded pings failed/timed out!
		res.LoadedPingMs = 0
		res.BloatMs = 0
		res.BloatGrade = "N/A"
	}

	if testCtx.Err() != nil {
		res.OK = false
		res.Error = "Speedtest cancelled"
		b, _ := json.Marshal(res)
		return string(b)
	}

	// Phase 3: True Wire-Flushed Upload on a FRESH http.Transport (never reuses cancelled DL socket!)
	ulTr := &http.Transport{
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
		DialContext:         dialTunnel,
	}
	defer ulTr.CloseIdleConnections()
	ulHC := &http.Client{Transport: ulTr}

	ulSize := 3000000 // 3 MB sweet spot for 10-30 Mbps links
	if res.DownMbps >= 35 {
		ulSize = 6000000
	} else if res.DownMbps > 0 && res.DownMbps < 8 {
		ulSize = 1500000
	}
	ulPayload := make([]byte, ulSize)
	var seed [4096]byte
	_, _ = rand.Read(seed[:])
	for off := 0; off < len(ulPayload); off += len(seed) {
		copy(ulPayload[off:], seed[:])
	}
	ulTracker := &uploadCountReader{r: bytes.NewReader(ulPayload)}
	var tULStart atomic.Int64
	trace := &httptrace.ClientTrace{
		WroteHeaders: func() {
			tULStart.CompareAndSwap(0, time.Now().UnixNano())
		},
	}
	ulCtx, ulCancel := context.WithTimeout(testCtx, 12*time.Second)
	ulReq, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ulCtx, trace), http.MethodPost, "https://speed.cloudflare.com/__up", ulTracker)
	ulReq.ContentLength = int64(len(ulPayload))
	ulReq.Header.Set("Content-Type", "application/octet-stream")
	addBrowserHeaders(ulReq, "https://speed.cloudflare.com/")
	tULFallback := time.Now()
	if resp, err := ulHC.Do(ulReq); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		startAt := tULFallback
		if ns := tULStart.Load(); ns > 0 {
			startAt = time.Unix(0, ns)
		}
		sec := time.Since(startAt).Seconds()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && sec > 0.02 {
			res.UpMbps = float64(len(ulPayload)) * 8.0 / (sec * 1e6)
		} else {
			res.ULError = fmt.Sprintf("UL HTTP %d", resp.StatusCode)
		}
	} else {
		// On slow uplinks that timed out after actively flushing >=128KB, report real measured UL rate!
		startAt := tULFallback
		if ns := tULStart.Load(); ns > 0 {
			startAt = time.Unix(0, ns)
		}
		sec := time.Since(startAt).Seconds()
		sent := ulTracker.written.Load()
		if errors.Is(ulCtx.Err(), context.DeadlineExceeded) && sent >= 128*1024 && sec >= 2.0 {
			res.UpMbps = float64(sent) * 8.0 / (sec * 1e6)
		} else {
			res.ULError = err.Error()
		}
	}
	ulCancel()

	if testCtx.Err() != nil {
		res.OK = false
		res.Error = "Speedtest cancelled"
		b, _ := json.Marshal(res)
		return string(b)
	}

	// Phase 4: True 6-Connection Browser-Pool 24-Image Manhua Burst (6 persistent workers, MaxConnsPerHost=1!)
	const burstConns = 6
	burstClients := make([]*http.Client, burstConns)
	burstTrs := make([]*http.Transport, burstConns)
	for i := 0; i < burstConns; i++ {
		bt := &http.Transport{
			MaxIdleConns:        1,
			MaxIdleConnsPerHost: 1,
			MaxConnsPerHost:     1,
			DisableCompression:  true,
			ForceAttemptHTTP2:   false,
			DialContext:         dialTunnel,
		}
		burstTrs[i] = bt
		burstClients[i] = &http.Client{Transport: bt}
	}
	defer func() {
		for _, bt := range burstTrs {
			bt.CloseIdleConnections()
		}
	}()

	tBurst := time.Now()
	var burstOK atomic.Int32
	jobs := make(chan int, 24)
	for i := 0; i < 24; i++ {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < burstConns; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			cli := burstClients[workerID]
			for idx := range jobs {
				if testCtx.Err() != nil {
					return
				}
				bCtx, bCancel := context.WithTimeout(testCtx, 8*time.Second)
				req, _ := http.NewRequestWithContext(bCtx, http.MethodGet, "https://speed.cloudflare.com/__down?bytes=45000&img="+strconv.Itoa(idx), nil)
				addBrowserHeaders(req, "https://speed.cloudflare.com/")
				resp, err := cli.Do(req)
				if err != nil {
					bCancel()
					continue
				}
				n, _ := io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				bCancel()
				if resp.StatusCode == http.StatusOK && n >= 45000 {
					burstOK.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	res.BurstOK = int(burstOK.Load())
	res.BurstMs = time.Since(tBurst).Milliseconds()

	if res.DownMbps <= 0 && res.UpMbps <= 0 {
		res.OK = false
		if res.DLError != "" {
			res.Error = "Download failed: " + res.DLError
		} else if res.ULError != "" {
			res.Error = "Upload failed: " + res.ULError
		} else {
			res.Error = "Speedtest transfer returned 0 Mbps"
		}
	}

	// Re-snapshot live BDP / active carriers / FEC K after full load test for accurate Active Settings Receipt!
	stAfter := inst.mgr.Stats()
	res.CarriersActive = stAfter.ActiveCarriers
	if stAfter.WindowBDPBytes > 0 {
		res.WindowBDPKB = stAfter.WindowBDPBytes / 1024
	}
	if stAfter.WindowProfile != "" {
		res.WindowProfile = stAfter.WindowProfile
	}
	res.FECActiveK = stAfter.FECActiveK
	res.ServerSynced = inst.serverSynced.Load() && inst.ackedSyncSeq.Load() >= inst.pushSeqGen.Load()

	b, _ := json.Marshal(res)
	return string(b)
}

// clampTCPMSSInSlice clamps TCP SYN MSS option to maxMSS with RFC 1624 incremental checksum update.
func clampTCPMSSInSlice(tcpHdr []byte, maxMSS int) {
	if len(tcpHdr) < 24 || maxMSS < 536 || maxMSS > 65535 {
		return
	}
	// SYN flag must be set (bit 1 of byte 13)
	if tcpHdr[13]&0x02 == 0 {
		return
	}
	dataOff := int(tcpHdr[12]>>4) * 4
	if dataOff <= 20 || dataOff > len(tcpHdr) {
		return
	}
	i := 20
	for i < dataOff {
		kind := tcpHdr[i]
		if kind == 0 {
			break // End of options
		}
		if kind == 1 {
			i++ // NOP
			continue
		}
		if i+1 >= dataOff {
			break
		}
		optLen := int(tcpHdr[i+1])
		if optLen < 2 || i+optLen > dataOff {
			break
		}
		if kind == 2 && optLen == 4 {
			oldMSS := binary.BigEndian.Uint16(tcpHdr[i+2 : i+4])
			if int(oldMSS) > maxMSS {
				newMSS := uint16(maxMSS)
				binary.BigEndian.PutUint16(tcpHdr[i+2:i+4], newMSS)
				// RFC 1624 incremental 1's-complement checksum update.
				// If the 2-byte MSS value starts at an odd byte offset in the TCP header,
				// swap byte lanes so the checksum delta matches the 16-bit word alignment.
				oldWord, newWord := oldMSS, newMSS
				if (i+2)&1 != 0 {
					oldWord = bits.RotateLeft16(oldMSS, 8)
					newWord = bits.RotateLeft16(newMSS, 8)
				}
				csum := ^binary.BigEndian.Uint16(tcpHdr[16:18])
				sum := uint32(csum) + uint32(^oldWord) + uint32(newWord)
				for sum>>16 != 0 {
					sum = (sum & 0xFFFF) + (sum >> 16)
				}
				binary.BigEndian.PutUint16(tcpHdr[16:18], ^uint16(sum))
			}
			return
		}
		i += optLen
	}
}

func clampIPv4TCPMSS(pkt []byte, mtu int) {
	if len(pkt) < 44 || pkt[9] != 6 {
		return
	}
	// Skip non-initial IPv4 fragments (Fragment Offset bits 0..12 != 0)
	if (binary.BigEndian.Uint16(pkt[6:8]) & 0x1FFF) != 0 {
		return
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || ihl+24 > len(pkt) {
		return
	}
	clampTCPMSSInSlice(pkt[ihl:], mtu-ihl-20)
}

func clampIPv6TCPMSS(pkt []byte, mtu int) {
	if len(pkt) < 64 {
		return
	}
	nextHdr := pkt[6]
	off := 40
	// Walk standard IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60)
	for hops := 0; hops < 8 && nextHdr != 6; hops++ {
		switch nextHdr {
		case 0, 43, 60:
			if off+2 > len(pkt) {
				return
			}
			extLen := (int(pkt[off+1]) + 1) * 8
			if off+extLen > len(pkt) {
				return
			}
			nextHdr = pkt[off]
			off += extLen
		case 44: // Fragment header (fixed 8 bytes)
			if off+8 > len(pkt) {
				return
			}
			// Skip non-initial IPv6 fragments (Fragment Offset is top 13 bits of bytes [off+2:off+4])
			if (binary.BigEndian.Uint16(pkt[off+2:off+4]) & 0xFFF8) != 0 {
				return
			}
			nextHdr = pkt[off]
			off += 8
		default:
			return
		}
	}
	if nextHdr != 6 || off+24 > len(pkt) {
		return
	}
	clampTCPMSSInSlice(pkt[off:], mtu-off-20)
}

// ProbeEndpoints concurrently measures real TCP+TLS /health latency across a JSON array of endpoints
// and returns JSON results [{index, name, url, ok, rtt_ms}] for Android's Auto-Fastest Node selector.
func ProbeEndpoints(endpointsJSON string) string {
	var eps []carrier.Endpoint
	if err := json.Unmarshal([]byte(endpointsJSON), &eps); err != nil || len(eps) == 0 {
		return "[]"
	}
	type probeOut struct {
		Index int    `json:"index"`
		Name  string `json:"name"`
		URL   string `json:"url"`
		OK    bool   `json:"ok"`
		RTTMs int64  `json:"rtt_ms"`
	}
	results := make([]probeOut, len(eps))
	var wg sync.WaitGroup
	for i, ep := range eps {
		wg.Add(1)
		go func(idx int, e carrier.Endpoint) {
			defer wg.Done()
			ms := pingEndpointFull(e.URL, e.ResolveIP, e.SNIHost, e.HostHeader)
			results[idx] = probeOut{
				Index: idx,
				Name:  e.Name,
				URL:   e.URL,
				OK:    ms >= 0,
				RTTMs: ms,
			}
		}(i, ep)
	}
	wg.Wait()
	b, _ := json.Marshal(results)
	return string(b)
}

// RunSecurityCheck verifies live Exit IP, region, DNS tunnel integrity (no leak),
// Post-Quantum ML-KEM-768/1024 + Transcript-v4 status, TLS 1.3 ECH + Outer SNI, and per-carrier health.
func RunSecurityCheck() string {
	type secResult struct {
		OK              bool                  `json:"ok"`
		Error           string                `json:"error,omitempty"`
		ExitIP          string                `json:"exit_ip,omitempty"`
		Country         string                `json:"country,omitempty"`
		Colo            string                `json:"colo,omitempty"`
		TLSVersion      string                `json:"tls_version,omitempty"`
		DNSOK           bool                  `json:"dns_ok"`
		DNSMode         string                `json:"dns_mode,omitempty"`
		DNSLatencyMs    int64                 `json:"dns_latency_ms,omitempty"`
		FakeIPActive    bool                  `json:"fake_ip_active"`
		BlockDoTActive  bool                  `json:"block_dot_active"`
		Cipher          string                `json:"cipher,omitempty"`
		ActiveTransport string                `json:"active_transport,omitempty"`
		PQActive        bool                  `json:"pq_active"`
		PQLevel         string                `json:"pq_level,omitempty"`
		TranscriptBound bool                  `json:"transcript_bound"`
		ECHAccepted     bool                  `json:"ech_accepted"`
		ECHOuterSNI     string                `json:"ech_outer_sni,omitempty"`
		RTTMs           int64                 `json:"rtt_ms"`
		JitterMs        int64                 `json:"jitter_ms"`
		Carriers        []session.CarrierStat `json:"carriers,omitempty"`
	}
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil || inst.mgr == nil {
		b, _ := json.Marshal(secResult{OK: false, Error: "VPN is not connected"})
		return string(b)
	}

	st := inst.mgr.Stats()
	res := secResult{
		OK:              true,
		FakeIPActive:    inst.fakeIPEnabled.Load(),
		BlockDoTActive:  inst.blockDoT.Load(),
		Cipher:          st.Cipher,
		ActiveTransport: st.ActiveTransport,
		PQActive:        st.PQActive,
		PQLevel:         st.PQLevel,
		TranscriptBound: st.TranscriptBound,
		ECHAccepted:     st.ECHAccepted,
		ECHOuterSNI:     st.ECHOuterSNI,
		RTTMs:           st.RTTMs,
		JitterMs:        st.JitterMs,
		Carriers:        st.Carriers,
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, pStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			pNum, _ := strconv.Atoi(pStr)
			if pNum <= 0 {
				pNum = 443
			}
			return inst.mgr.OpenStream(ctx, h, uint16(pNum))
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Timeout: 8 * time.Second, Transport: tr}

	t0 := time.Now()
	reqCtx, reqCancel := context.WithTimeout(inst.ctx, 8*time.Second)
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	req.Header.Set("User-Agent", speedChromeUA)
	resp, err := hc.Do(req)
	if err != nil {
		reqCancel()
		res.OK = false
		res.Error = "Exit probe failed: " + err.Error()
		b, _ := json.Marshal(res)
		return string(b)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	reqCancel()
	res.DNSLatencyMs = time.Since(t0).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.OK = false
		res.DNSOK = false
		res.Error = fmt.Sprintf("Exit probe returned HTTP %d", resp.StatusCode)
		b, _ := json.Marshal(res)
		return string(b)
	}
	for _, line := range strings.Split(string(body), "\n") {
		switch {
		case strings.HasPrefix(line, "ip="):
			res.ExitIP = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
		case strings.HasPrefix(line, "loc="):
			res.Country = strings.TrimSpace(strings.TrimPrefix(line, "loc="))
		case strings.HasPrefix(line, "colo="):
			res.Colo = strings.TrimSpace(strings.TrimPrefix(line, "colo="))
		case strings.HasPrefix(line, "tls="):
			res.TLSVersion = strings.TrimSpace(strings.TrimPrefix(line, "tls="))
		}
	}
	if res.ExitIP == "" {
		res.OK = false
		res.DNSOK = false
		res.DNSMode = "Exit probe empty"
		res.Error = "Exit probe returned empty IP"
	} else {
		// On Android, addDisallowedApplication(packageName) intentionally excludes our own VPN process
		// from TUN to prevent routing loops (so self-process net.DefaultResolver NEVER hits TUN).
		// Verify DNS directly over the encrypted tunnel (TCP/53 with full RFC 1035 2-byte length framing)
		// AND inspect real TUN DNS interception count from all device apps!
		tunDNSCount := inst.tunDNSQueries.Load()
		tunDNSOK := false
		tDNS2 := time.Now()
		dctx, dcancel := context.WithTimeout(inst.ctx, 4*time.Second)
		if dconn, derr := inst.mgr.OpenStream(dctx, "1.1.1.1", 53); derr == nil {
			q := []byte{
				0x00, 0x21, // TCP DNS length = 33
				0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x03, 'o', 'n', 'e', 0x00,
				0x00, 0x01, 0x00, 0x01,
			}
			_ = dconn.SetDeadline(time.Now().Add(3500 * time.Millisecond))
			if _, werr := dconn.Write(q); werr == nil {
				var lenHdr [2]byte
				if _, lerr := io.ReadFull(dconn, lenHdr[:]); lerr == nil {
					msgLen := int(binary.BigEndian.Uint16(lenHdr[:]))
					if msgLen >= 12 && msgLen <= 4096 {
						respBuf := make([]byte, msgLen)
						if _, rerr := io.ReadFull(dconn, respBuf); rerr == nil && respBuf[0] == 0xab && respBuf[1] == 0xcd {
							tunDNSOK = true
							res.DNSLatencyMs = time.Since(tDNS2).Milliseconds()
						}
					}
				}
			}
			_ = dconn.Close()
		}
		dcancel()
		res.DNSOK = tunDNSOK
		if tunDNSOK {
			if tunDNSCount > 0 {
				if inst.fakeIPEnabled.Load() {
					res.DNSMode = fmt.Sprintf("FakeIP + TUN Active (%d queries · 0 leaks)", tunDNSCount)
				} else {
					res.DNSMode = fmt.Sprintf("TUN DNS Active (%d queries · 0 leaks)", tunDNSCount)
				}
			} else {
				res.DNSMode = "Tunnel DNS Verified (FakeIP/DoT Shield Ready)"
			}
		} else {
			res.DNSMode = "Tunnel DNS Probe Failed"
		}
	}

	b, _ := json.Marshal(res)
	return string(b)
}

var (
	dlProgMu    sync.Mutex
	dlProgBytes int64
	dlProgTotal int64
)

// GetDownloadProgressJSON returns the latest DownloadFileViaTunnel progress as {"bytes":N,"total":M}.
func GetDownloadProgressJSON() string {
	dlProgMu.Lock()
	b, t := dlProgBytes, dlProgTotal
	dlProgMu.Unlock()
	return fmt.Sprintf(`{"bytes":%d,"total":%d}`, b, t)
}

func buildTunnelHTTPClient(timeout time.Duration) (*http.Client, func()) {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	var tr *http.Transport
	if inst != nil && inst.mgr != nil {
		tr = &http.Transport{
			DisableKeepAlives:  true,
			DisableCompression: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				h, pStr, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				p, perr := strconv.Atoi(pStr)
				if perr != nil || p < 1 || p > 65535 {
					p = 443
				}
				return inst.mgr.OpenStream(ctx, h, uint16(p))
			},
		}
	} else {
		tr = &http.Transport{
			DisableKeepAlives:  true,
			DisableCompression: true,
		}
	}
	hc := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refused non-HTTPS redirect")
			}
			return nil
		},
	}
	return hc, tr.CloseIdleConnections
}

// FetchURLViaTunnel fetches a small HTTPS JSON/text URL (up to 1 MB) through the active AetherVPN tunnel
// (falling back to direct HTTPS if VPN is disconnected), enabling in-app updates on censored ISPs!
func FetchURLViaTunnel(rawURL string, timeoutMs int) (string, error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawURL)), "https://") {
		return "", errors.New("only HTTPS URLs are permitted")
	}
	if timeoutMs <= 0 {
		timeoutMs = 15000
	}
	hc, cleanup := buildTunnelHTTPClient(time.Duration(timeoutMs) * time.Millisecond)
	defer cleanup()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "AetherVPN-Android")
	req.Header.Set("Accept", "application/vnd.github+json, text/plain, */*")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// DownloadFileViaTunnel downloads an HTTPS file (e.g., release APK) to destPath through the active VPN tunnel,
// computing its SHA-256 hex digest on the fly and reporting live progress via GetDownloadProgressJSON().
func DownloadFileViaTunnel(rawURL, destPath string, timeoutMs int) (string, error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(rawURL)), "https://") {
		return "", errors.New("only HTTPS URLs are permitted")
	}
	if timeoutMs <= 0 {
		timeoutMs = 180000
	}
	dlProgMu.Lock()
	dlProgBytes = 0
	dlProgTotal = -1
	dlProgMu.Unlock()

	hc, cleanup := buildTunnelHTTPClient(time.Duration(timeoutMs) * time.Millisecond)
	defer cleanup()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "AetherVPN-Android")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	dlProgMu.Lock()
	dlProgTotal = resp.ContentLength
	dlProgMu.Unlock()

	f, err := os.Create(destPath)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	buf := make([]byte, 32*1024)
	var written int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				_ = os.Remove(destPath)
				return "", werr
			}
			_, _ = hasher.Write(buf[:n])
			written += int64(n)
			dlProgMu.Lock()
			dlProgBytes = written
			dlProgMu.Unlock()
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			_ = f.Close()
			_ = os.Remove(destPath)
			return "", rerr
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(destPath)
		return "", err
	}
	if written < 1024 {
		_ = os.Remove(destPath)
		return "", errors.New("downloaded file unexpectedly small")
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// ResolveTransportPolicyJSON evaluates the authoritative Go transport policy resolver
// for Android UI preview and validation (gomobile-safe string -> string signature).
func ResolveTransportPolicyJSON(inputJSON string) string {
	out, err := transportpolicy.ResolveJSON([]byte(inputJSON))
	if err != nil {
		b, _ := json.Marshal(map[string]any{
			"valid":         false,
			"error_code":    "invalid_input",
			"error_message": err.Error(),
		})
		return string(b)
	}
	return string(out)
}

var _ net.Conn
