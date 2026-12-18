package spectra

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/http2"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

// RotatingEdgePaths are realistic, neutral HTTPS endpoints accepted by Spectra Edge Mode
// (zero hardcoded /spectra or /q wire signature!).
var RotatingEdgePaths = []string{
	"/api/v3/telemetry/ingest",
	"/cdn/v2/chunks",
	"/v2/realtime/sync",
	"/v1/edge/metrics",
}

// ConnRecord records an active or recently closed 1:1 Spectra stream for Diagnostics Inspector.
type ConnRecord struct {
	ID                uint32 `json:"id"`
	Host              string `json:"host"`
	Port              uint16 `json:"port"`
	Transport         string `json:"transport"`
	ControlTransport  string `json:"control_transport,omitempty"`
	UploadTransport   string `json:"upload_transport,omitempty"`
	DownloadTransport string `json:"download_transport,omitempty"`
	Status            string `json:"status"`
	StartedAt         int64  `json:"started_at"`
	TxBytes           uint64 `json:"tx_bytes"`
	RxBytes           uint64 `json:"rx_bytes"`
}

// EngineStats is the live telemetry snapshot for a Spectra client or server session.
type EngineStats struct {
	Endpoint                string `json:"endpoint"`
	Transport               string `json:"active_transport"` // spectra-quic | spectra-reality | spectra-h3-dgram | spectra-h3 | spectra-h2
	UDPMode                 string `json:"udp_mode"`         // datagram | priority-lane | control
	ZeroCopyActive          bool   `json:"zero_copy_active"`
	RealityActive           bool   `json:"reality_active"`
	Cipher                  string `json:"cipher"`
	PQActive                bool   `json:"pq_active"`
	PQLevel                 string `json:"pq_level"`
	RatchetEpoch            uint32 `json:"ratchet_epoch"`
	HandshakeMs             int64  `json:"handshake_ms"`
	ActiveStreams           int    `json:"streams"`
	RTTMs                   int64  `json:"rtt_ms"`
	JitterMs                int64  `json:"jitter_ms"`
	TxBytes                 uint64 `json:"tx_bytes"`
	RxBytes                 uint64 `json:"rx_bytes"`
	Failovers               uint64 `json:"failovers"`
	WindowProfile           string `json:"window_profile,omitempty"`
	ActiveH3Streams         int    `json:"active_h3_streams,omitempty"`
	ActiveH2Streams         int    `json:"active_h2_streams,omitempty"`
	DataTransport           string `json:"data_transport,omitempty"`
	LastDataTransport       string `json:"last_data_transport,omitempty"`
	LastDataAtMs            int64  `json:"last_data_at_ms,omitempty"`
	DataOpensH3             uint64 `json:"data_opens_h3,omitempty"`
	DataOpensH2             uint64 `json:"data_opens_h2,omitempty"`
	DataFallbacksToH2       uint64 `json:"data_fallbacks_to_h2,omitempty"`
	H3FallbackReason        string `json:"h3_fallback_reason,omitempty"`
	ResolvedOuterPolicy     string `json:"resolved_outer_policy,omitempty"`
	NetworkGeneration       uint64 `json:"network_generation,omitempty"`
	SplitUploadTransport    string `json:"split_upload_transport,omitempty"`
	SplitDownloadTransport  string `json:"split_download_transport,omitempty"`
	ShadowProbesStartedH3   uint64 `json:"shadow_probes_started_h3,omitempty"`
	ShadowProbesStartedH2   uint64 `json:"shadow_probes_started_h2,omitempty"`
	ShadowProbesSucceeded   uint64 `json:"shadow_probes_succeeded,omitempty"`
	ShadowProbesTimedOut    uint64 `json:"shadow_probes_timed_out,omitempty"`
	ShadowProbesUnsupported uint64 `json:"shadow_probes_unsupported,omitempty"`
	ShadowProbeBytesRx      uint64 `json:"shadow_probe_bytes_rx,omitempty"`
}

type ctrlMsg struct {
	msgType byte
	payload []byte
}

type connRecEntry struct {
	id                uint32
	host              string
	port              uint16
	mu                sync.RWMutex
	transport         string
	controlTransport  string
	uploadTransport   string
	downloadTransport string
	startedAt         int64
	status            atomic.Int32 // 0=open, 1=closed, 2=blocked
	txBytes           atomic.Uint64
	rxBytes           atomic.Uint64
}

func shortSpectraLegLabel(tr string) string {
	return strings.TrimPrefix(tr, "spectra-")
}

func formatSpectraSplitTransport(ul, dl string) string {
	if ul != "" && dl != "" {
		if ul == dl {
			return dl
		}
		return "spectra-ul:" + shortSpectraLegLabel(ul) + "/dl:" + shortSpectraLegLabel(dl)
	}
	if dl != "" {
		return "spectra-dl:" + shortSpectraLegLabel(dl)
	}
	if ul != "" {
		return "spectra-ul:" + shortSpectraLegLabel(ul)
	}
	return "pending"
}

func (r *connRecEntry) setDataTransport(tr string) {
	if r == nil || tr == "" {
		return
	}
	r.mu.Lock()
	r.transport = tr
	r.mu.Unlock()
}

func (r *connRecEntry) setSplitUploadTransport(tr string) {
	if r == nil || tr == "" {
		return
	}
	r.mu.Lock()
	r.uploadTransport = tr
	r.transport = formatSpectraSplitTransport(r.uploadTransport, r.downloadTransport)
	r.mu.Unlock()
}

func (r *connRecEntry) setSplitDownloadTransport(tr string) {
	if r == nil || tr == "" {
		return
	}
	r.mu.Lock()
	r.downloadTransport = tr
	r.transport = formatSpectraSplitTransport(r.uploadTransport, r.downloadTransport)
	r.mu.Unlock()
}

func (r *connRecEntry) snapshotTransports() (transport, ctrl, ul, dl string) {
	r.mu.RLock()
	transport = r.transport
	ctrl = r.controlTransport
	ul = r.uploadTransport
	dl = r.downloadTransport
	r.mu.RUnlock()
	return transport, ctrl, ul, dl
}

type ctrlPipe struct {
	ctx      context.Context
	cancel   context.CancelFunc
	qStream  *quic.Stream
	pr       *io.PipeReader
	pw       *io.PipeWriter
	dlBody   io.ReadCloser
	sc       *StreamCipher
	h3Lease  *carrier.SharedH3Lease
	h2Lease  *carrier.SharedH2Lease
	netGen   uint64
	openedAt time.Time
	txBytes  atomic.Int64
	writeMu  sync.Mutex
	closed   atomic.Bool
}

func (c *ctrlPipe) close() {
	if c == nil || !c.closed.CompareAndSwap(false, true) {
		return
	}
	if c.cancel != nil {
		c.cancel()
	}
	if c.qStream != nil {
		c.qStream.CancelRead(0)
		c.qStream.CancelWrite(0)
		_ = c.qStream.Close()
	}
	if c.pr != nil {
		_ = c.pr.Close()
	}
	if c.pw != nil {
		_ = c.pw.Close()
	}
	if c.dlBody != nil {
		_ = c.dlBody.Close()
	}
	if c.h3Lease != nil {
		c.h3Lease.Release()
	}
	if c.h2Lease != nil {
		c.h2Lease.Release()
	}
}

func (c *ctrlPipe) writeFrame(msgType byte, payload []byte) error {
	if c == nil || c.closed.Load() {
		return ErrSessionClosed
	}
	frame := make([]byte, 1+len(payload))
	frame[0] = msgType
	copy(frame[1:], payload)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return ErrSessionClosed
	}
	wire, err := c.sc.EncodeChunk(nil, frame, 0, 0)
	if err != nil {
		return err
	}
	var n int
	if c.qStream != nil {
		n, err = c.qStream.Write(wire)
	} else {
		n, err = c.pw.Write(wire)
	}
	if n > 0 {
		c.txBytes.Add(int64(n))
	}
	return err
}

// ClientSession manages one Aether-Spectra session in either Direct VPS Mode
// (Obfuscated Raw QUIC + RFC 9221 Datagrams, or REALITY Borrowed TLS 1.3 H2)
// or Edge Mode (Rotating Camouflage H3/H2 with zero-magic envelopes + priority UDP lane).
type ClientSession struct {
	ep          carrier.Endpoint
	baseURL     string
	host        string
	port        string
	isCleartext bool
	splitDomain bool
	ulEp        carrier.Endpoint
	ulBaseURL   string
	ulHost      string
	ulPort      string
	ulCleartext bool
	dlEp        carrier.Endpoint
	dlBaseURL   string
	dlHost      string
	dlPort      string
	dlCleartext bool
	directMode  bool
	psk         []byte
	hsCfg       HandshakeConfig
	dialTimeout time.Duration

	sid                    [16]byte
	cipherID               byte
	pqActive               bool
	pqLevel                string
	zeroCopyActive         bool
	realityActive          bool
	datagramActive         atomic.Bool
	handshakeMs            int64
	useH3                  atomic.Bool
	activeTransport        atomic.Value // spectra-quic | spectra-reality | spectra-h3-dgram | spectra-h3 | spectra-h2
	udpMode                atomic.Value // datagram | priority-lane | control
	pathSeq                atomic.Uint64
	h3LaneRR               atomic.Uint64
	h2LaneRR               atomic.Uint64
	ulLaneRR               atomic.Uint64
	laneStreams            [3]atomic.Int32
	laneBulk               [3]atomic.Int32
	lane2Warming           atomic.Bool
	lastH3WarmNs           atomic.Int64
	h2LaneStreams          [4]atomic.Int32
	h2LaneBulk             [4]atomic.Int32
	h2Warming              atomic.Bool
	lastH2WarmNs           atomic.Int64
	netGen                 atomic.Uint64
	splitUploadConfirmed   atomic.Bool
	splitDownloadConfirmed atomic.Bool
	lastDataTransport      atomic.Value // "" | "h3" | "h2" | "direct-quic" | "reality-h2"
	lastDataAtUnixMs       atomic.Int64
	h3FallbackReason       atomic.Value // "" | "policy_require_h2" | "endpoint_cleartext" | "endpoint_tcp_only_paas" | "h3_dial_failed" | "h3_stream_error_rollover" | "control_resume_h2_fallback"
	splitUploadTransport   atomic.Value // "" | "h3" | "h2"
	splitDownloadTransport atomic.Value // "" | "h3" | "h2"
	edgeMetrics            EdgeMetrics
	hybridBrain            *carrier.HybridTransportBrain

	// Opt-in bounded internal shadow probe state (zero activity when disabled)
	probeUnsupported     atomic.Bool
	probeMu              sync.Mutex
	probeEpoch           uint64
	probeID              uint64
	probeCancel          context.CancelFunc
	probePending         bool
	probePendingEpoch    uint64
	probePendingGen      uint64
	probePendingH3       bool
	probePendingSince    time.Time
	probePendingTimer    *time.Timer
	h2WarmCWNDLane       atomic.Int32
	h2WarmCWNDAtNs       atomic.Int64
	h3PreferLane1UntilNs atomic.Int64
	shadowProbeMode      atomic.Int32
	h2CWNDReuseMode      atomic.Int32

	// Direct VPS QUIC state
	directMu      sync.RWMutex
	directQC      *quic.Conn
	directQTr     *quic.Transport
	directUDPConn *net.UDPConn
	directMaskPC  *MaskedPacketConn

	// Direct VPS REALITY multi-lane H2 pool (lane 0 = control/express, lanes 1..3 = bulk/web isolation)
	realityMu sync.Mutex
	realityH2 [4]*http2.Transport

	// Per-session compact UDP datagram flow tables
	txFlows *FlowTable
	rxFlows *FlowTable

	epochMu      sync.RWMutex
	masterSecret [32]byte
	curEpoch     uint32
	epochs       map[uint32][32]byte
	pendingEpoch uint32
	pendingSalt  [32]byte
	pendingKey   [32]byte
	lastRekeyAt  time.Time

	knobMu           sync.RWMutex
	paddingMode      string
	morphMode        string
	windowProfile    string
	rekeyIntervalMin int

	ctrlMu       sync.Mutex
	ctrl         *ctrlPipe
	udpLaneMu    sync.Mutex
	udpLanes     [2]*ctrlPipe
	udpRolling   [2]atomic.Bool
	udpTxSeq     atomic.Uint32
	rxDedup      udpDedupWindow
	gamingMode   atomic.Bool
	reconnecting atomic.Bool
	roamMu       sync.Mutex
	roamActive   bool
	roamSeq      uint64
	roamWait     chan struct{}
	roamErr      error
	edgeResumeFn func(ctx context.Context, preferH3 bool) error
	ctrlHiCh     chan ctrlMsg
	udpSendCh    [2]chan ctrlMsg
	lastCtrlRxNs atomic.Int64
	lastH3TryNs  atomic.Int64
	h3DataErrs   atomic.Int32

	ctx       context.Context
	cancel    context.CancelFunc
	closed    atomic.Bool
	closeOnce sync.Once

	onUDP  func(flowID uint32, addr Address, payload []byte)
	onSync func(payload []byte)
	onDead func()

	txBytes       atomic.Uint64
	rxBytes       atomic.Uint64
	activeStreams atomic.Int32
	rttMs         atomic.Int64
	jitterMs      atomic.Int64
	rttPingSeen   atomic.Bool
	streamSeq     atomic.Uint32

	recMu   sync.Mutex
	records []*connRecEntry
}

func isPaaSOrCDNHost(host string) bool {
	low := strings.ToLower(strings.TrimSpace(host))
	return strings.HasSuffix(low, ".railway.app") ||
		strings.HasSuffix(low, ".up.railway.app") ||
		strings.HasSuffix(low, ".onrender.com") ||
		strings.HasSuffix(low, ".trycloudflare.com") ||
		strings.HasSuffix(low, ".workers.dev") ||
		strings.HasSuffix(low, ".pages.dev")
}

func isDirectTCPOnlyPaaS(host string) bool {
	low := strings.ToLower(strings.TrimSpace(host))
	return strings.HasSuffix(low, ".railway.app") ||
		strings.HasSuffix(low, ".up.railway.app") ||
		strings.HasSuffix(low, ".onrender.com")
}

func parseSpectraEndpoint(ep carrier.Endpoint) (baseURL, host, port string, isClear bool, err error) {
	raw := carrier.ResolveEndpointURL(ep.URL, ep.CustomPath)
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", "", false, err
	}
	switch strings.ToLower(u.Scheme) {
	case "wss", "":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	}
	host = u.Hostname()
	port = u.Port()
	isClear = strings.EqualFold(u.Scheme, "http")
	if port == "" {
		if isClear {
			port = "80"
		} else {
			port = "443"
		}
	}
	u.RawQuery = ""
	return u.String(), host, port, isClear, nil
}

func resolveSpectraMode(ep carrier.Endpoint, host string, isClear bool) string {
	switch strings.ToLower(strings.TrimSpace(ep.SpectraMode)) {
	case "direct", "vps", "reality", "quic":
		return "direct"
	case "edge", "cdn", "paas":
		return "edge"
	}
	if isClear || isPaaSOrCDNHost(host) || strings.TrimSpace(ep.ResolveIP) != "" {
		return "edge"
	}
	// Bare IP or direct VPS domain with no CDN clean IP: try Direct VPS first, fall back to Edge!
	return "auto"
}

func (s *ClientSession) currentEndpoint() carrier.Endpoint {
	s.knobMu.RLock()
	ep := s.ep
	s.knobMu.RUnlock()
	return ep
}

// NetworkGeneration returns the monotonic network generation counter (bumped on Wi-Fi <-> cellular roaming).
func (s *ClientSession) NetworkGeneration() uint64 {
	if s == nil {
		return 0
	}
	return s.netGen.Load()
}

func resolveSpectraPlan(ep carrier.Endpoint, host string, isClear bool, netGen uint64) transportpolicy.Plan {
	return transportpolicy.Resolve(transportpolicy.Input{
		NetworkGeneration: netGen,
		ProfileTransport:  "spectra",
		SpectraMode:       ep.SpectraMode,
		OuterPolicy:       ep.OuterPolicy,
		LegacyALPNMode:    ep.ALPNMode,
		URL:               ep.URL,
		Host:              host,
		ResolveIP:         ep.ResolveIP,
		DomainMode:        ep.DomainMode,
		UploadURL:         ep.UploadURL,
		DownloadURL:       ep.DownloadURL,
		IsCleartext:       isClear,
		DirectTCPOnlyPaaS: isDirectTCPOnlyPaaS(host),
	})
}

func (s *ClientSession) effectivePolicy() transportpolicy.Plan {
	return resolveSpectraPlan(s.currentEndpoint(), s.host, s.isCleartext, s.netGen.Load())
}

func (s *ClientSession) currentSplitEndpoints() (ul, dl carrier.Endpoint) {
	s.knobMu.RLock()
	ul, dl = s.ulEp, s.dlEp
	s.knobMu.RUnlock()
	return ul, dl
}

func (s *ClientSession) nextEdgeURL() string {
	ep := s.currentEndpoint()
	if ep.TOTPEnabled && strings.TrimSpace(ep.PSK) != "" {
		return carrier.RefreshTOTPURL(s.baseURL, ep, "/sp")
	}
	u, err := url.Parse(s.baseURL)
	if err != nil {
		return s.baseURL
	}
	// Pick a clean rotating camouflage path (zero /spectra or /q wire signature!)
	idx := int(s.pathSeq.Add(1)-1) % len(RotatingEdgePaths)
	u.Path = RotatingEdgePaths[idx]
	u.RawQuery = ""
	return u.String()
}

func (s *ClientSession) directTargetPort() string {
	if s.ep.DirectPort > 0 && s.ep.DirectPort <= 65535 {
		return strconv.Itoa(s.ep.DirectPort)
	}
	return s.port
}

func (s *ClientSession) realityCoverSNI() string {
	if v := strings.TrimSpace(s.ep.RealitySNI); v != "" {
		return v
	}
	if v := strings.TrimSpace(s.ep.SNIHost); v != "" {
		return v
	}
	return "www.microsoft.com"
}

// DialSession establishes a new Aether-Spectra session using Dual-Mode Adaptive selection:
//   - Direct VPS Mode: Obfuscated Raw QUIC (UDP + RFC 9221 Datagrams) -> REALITY Borrowed TLS 1.3 H2
//   - Edge Mode: Rotating Camouflage H3 (+ Datagrams if supported) -> H2 Full-Duplex + Priority UDP Lane
func DialSession(ctx context.Context, ep carrier.Endpoint, hsCfg HandshakeConfig, dialTimeout time.Duration, onDead func()) (*ClientSession, error) {
	if len(hsCfg.PSK) == 0 {
		return nil, ErrAuthFailed
	}
	if dialTimeout <= 0 {
		dialTimeout = 8 * time.Second
	}
	ep = carrier.ResolveEndpointPersona(ep)
	baseURL, host, port, isClear, err := parseSpectraEndpoint(ep)
	if err != nil {
		return nil, err
	}
	plan := resolveSpectraPlan(ep, host, isClear, 0)
	if !plan.Valid {
		return nil, fmt.Errorf("%w (%s): %s", ErrInvalidPolicy, plan.ErrorCode, plan.ErrorMessage)
	}

	sctx, scancel := context.WithCancel(context.Background())
	s := &ClientSession{
		ep:               ep,
		baseURL:          baseURL,
		host:             host,
		port:             port,
		isCleartext:      isClear,
		psk:              append([]byte(nil), hsCfg.PSK...),
		hsCfg:            hsCfg,
		dialTimeout:      dialTimeout,
		cipherID:         hsCfg.CipherID,
		pqLevel:          hsCfg.PQLevel,
		txFlows:          NewFlowTable(),
		rxFlows:          NewFlowTable(),
		epochs:           make(map[uint32][32]byte, 8),
		paddingMode:      "balanced",
		morphMode:        "off",
		windowProfile:    "auto",
		rekeyIntervalMin: 10,
		ctrlHiCh:         make(chan ctrlMsg, 128),
		udpSendCh:        [2]chan ctrlMsg{make(chan ctrlMsg, 1024), make(chan ctrlMsg, 1024)},
		hybridBrain:      carrier.NewHybridTransportBrain(),
		ctx:              sctx,
		cancel:           scancel,
		onDead:           onDead,
	}
	s.activeTransport.Store("spectra-h2")
	s.udpMode.Store("priority-lane")
	if ep.IsSplitDomain() {
		ulEp := carrier.ResolveEndpointPersona(ep.EndpointForUpload())
		dlEp := carrier.ResolveEndpointPersona(ep.EndpointForDownload())
		if ub, uh, up, uc, uerr := parseSpectraEndpoint(ulEp); uerr == nil {
			if db, dh, dp, dc, derr := parseSpectraEndpoint(dlEp); derr == nil {
				ulPlan := resolveSpectraLegPlan(plan, ulEp, uh, uc)
				if !ulPlan.Valid {
					scancel()
					return nil, fmt.Errorf("%w (upload leg %s): %s", ErrInvalidPolicy, ulPlan.ErrorCode, ulPlan.ErrorMessage)
				}
				dlPlan := resolveSpectraLegPlan(plan, dlEp, dh, dc)
				if !dlPlan.Valid {
					scancel()
					return nil, fmt.Errorf("%w (download leg %s): %s", ErrInvalidPolicy, dlPlan.ErrorCode, dlPlan.ErrorMessage)
				}
				s.splitDomain = true
				s.ulEp, s.ulBaseURL, s.ulHost, s.ulPort, s.ulCleartext = ulEp, ub, uh, up, uc
				s.dlEp, s.dlBaseURL, s.dlHost, s.dlPort, s.dlCleartext = dlEp, db, dh, dp, dc
			}
		}
	}

	mode := plan.Mode
	if mode == "" {
		mode = resolveSpectraMode(ep, host, isClear)
	}
	if s.splitDomain {
		s.hybridBrain.SetRouteKey(fmt.Sprintf("spectra|%s:%s|%s|%s|%s",
			strings.ToLower(s.dlHost), s.dlPort, strings.ToLower(carrier.EffectiveSNI(s.dlEp, s.dlHost)),
			strings.TrimSpace(s.dlEp.ResolveIP), strings.TrimSpace(s.dlEp.BindInterface)))
	} else {
		s.hybridBrain.SetRouteKey(fmt.Sprintf("spectra|%s:%s|%s|%s|%s",
			strings.ToLower(host), port, strings.ToLower(carrier.EffectiveSNI(ep, host)),
			strings.TrimSpace(ep.ResolveIP), strings.TrimSpace(ep.BindInterface)))
	}
	if s.splitDomain && mode == "auto" {
		mode = "edge"
	}
	var lastErr error

	// Pre-resolve the fastest reachable IP once before handshake timers start.
	// Also detects custom Cloudflare Anycast domains (e.g. cdn.tfuu.tech) so Auto mode
	// skips futile Direct VPS QUIC/REALITY probes immediately (6.8s -> ~180ms!).
	if !isClear {
		preCtx, preCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		resolved := carrier.ResolveEndpointDialAddr(preCtx, ep, host, port)
		preCancel()
		if mode == "auto" && resolved != "" && carrier.IsCloudflareAnycastIP(resolved) {
			mode = "edge"
		}
	}

	// Phase 1: Try Direct VPS Mode (Obfuscated Raw QUIC -> REALITY TLS 1.3) when mode is "direct" or "auto"
	if mode == "direct" || mode == "auto" {
		directTO := dialTimeout
		if mode == "auto" && directTO > 1800*time.Millisecond {
			directTO = 1800 * time.Millisecond
		}
		var errQ, errR error
		if plan.AllowH3 && !plan.RequireH2 {
			dctx, dcancel := context.WithTimeout(ctx, directTO)
			errQ = s.dialDirectQUIC(dctx)
			dcancel()
			if errQ == nil {
				s.startBackgroundLoops()
				return s, nil
			}
			lastErr = errQ
			if plan.RequireH3 {
				if mode == "direct" {
					scancel()
					return nil, fmt.Errorf("spectra direct mode failed under require_h3 (quic: %v)", errQ)
				}
			}
		}
		if plan.AllowH2 && !plan.RequireH3 {
			rctx, rcancel := context.WithTimeout(ctx, directTO)
			errR = s.dialDirectReality(rctx)
			rcancel()
			if errR == nil {
				if errQ != nil {
					s.h3FallbackReason.Store("h3_dial_failed")
				}
				s.startBackgroundLoops()
				return s, nil
			}
			lastErr = errR
		}
		if mode == "direct" {
			scancel()
			return nil, fmt.Errorf("spectra direct mode failed (quic: %v; reality: %v)", errQ, errR)
		}
	}

	// Phase 2: Edge Mode (Rotating Camouflage H3 -> H2)
	if err := s.dialEdgeSession(ctx); err != nil {
		scancel()
		if lastErr != nil {
			return nil, fmt.Errorf("spectra edge failed (%v) after direct (%v)", err, lastErr)
		}
		return nil, err
	}
	s.startBackgroundLoops()
	if !s.directMode {
		effPlan := s.effectivePolicy()
		if s.splitDomain {
			if effPlan.AllowH2 {
				ulEp, dlEp := s.currentSplitEndpoints()
				carrier.PrewarmSharedH2Lane(dlEp, s.dlHost, s.dlPort, s.dlCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 0)
				carrier.PrewarmSharedH2Lane(dlEp, s.dlHost, s.dlPort, s.dlCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 1)
				carrier.PrewarmSharedH2Lane(ulEp, s.ulHost, s.ulPort, s.ulCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 0)
				carrier.PrewarmSharedH2Lane(ulEp, s.ulHost, s.ulPort, s.ulCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 1)
			}
		} else {
			if effPlan.AllowH3 && s.useH3.Load() {
				carrier.PrewarmSharedH3Lane(s.ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn, 1)
			}
			if effPlan.AllowH2 {
				// Zero-byte TLS prewarm of Express (Lane 0) & Bulk (Lane 1) Kernel-TCP HTTP/2 lanes
				// so Hybrid H3+H2 adaptation can shift off NewReno QUIC under loss with 0ms handshake delay!
				carrier.PrewarmSharedH2Lane(s.ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 0)
				carrier.PrewarmSharedH2Lane(s.ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 1)
			}
		}
	}
	return s, nil
}

func (s *ClientSession) dialDirectQUIC(ctx context.Context) error {
	t0 := time.Now()
	dPort := s.directTargetPort()
	targetAddr := net.JoinHostPort(s.host, dPort)
	if r := carrier.ResolveEndpointDialAddr(ctx, s.ep, s.host, dPort); r != "" {
		targetAddr = r
	}
	rAddr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return err
	}
	_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)

	maskedPC := NewMaskedPacketConn(udpConn, s.psk)
	qtr := &quic.Transport{Conn: maskedPC}

	// Ephemeral server cert is verified indirectly via Spectra's inner PSK+X25519+ML-KEM transcript binding!
	tlsCfg := &tls.Config{
		ServerName:         s.realityCoverSNI(),
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h3"},
	}
	quicCfg := &quic.Config{
		HandshakeIdleTimeout:           3 * time.Second,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                18 * time.Second,
		MaxIncomingStreams:             128,
		EnableDatagrams:                true,
		InitialPacketSize:              randomizedInitialMTU(),
		InitialStreamReceiveWindow:     2 * 1024 * 1024,
		MaxStreamReceiveWindow:         16 * 1024 * 1024,
		InitialConnectionReceiveWindow: 6 * 1024 * 1024,
		MaxConnectionReceiveWindow:     32 * 1024 * 1024,
	}

	qc, err := qtr.Dial(ctx, rAddr, tlsCfg, quicCfg)
	if err != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return err
	}

	ctrlStream, err := qc.OpenStreamSync(ctx)
	if err != nil {
		_ = qc.CloseWithError(0, "ctrl-open-err")
		_ = qtr.Close()
		_ = udpConn.Close()
		return err
	}

	cfg := s.hsCfg
	cfg.DirectMode = true
	cfg.DirectZeroCopy = s.ep.DirectZeroCopy
	cfg.DatagramCap = qc.ConnectionState().SupportsDatagrams.Remote

	envWire, hsState, err := BuildClientControlEnvelope(cfg, ModeNewSession, [16]byte{}, [32]byte{})
	if err != nil {
		_ = ctrlStream.Close()
		_ = qc.CloseWithError(0, "hs-build-err")
		_ = qtr.Close()
		_ = udpConn.Close()
		return err
	}
	if _, err := ctrlStream.Write(envWire); err != nil {
		_ = ctrlStream.Close()
		_ = qc.CloseWithError(0, "hs-write-err")
		_ = qtr.Close()
		_ = udpConn.Close()
		return err
	}

	_ = ctrlStream.SetReadDeadline(time.Now().Add(4 * time.Second))
	status, master, pqAct, dgramOK, zcOK, err := ReadServerControlReply(ctrlStream, s.psk, hsState)
	_ = ctrlStream.SetReadDeadline(time.Time{})
	if err != nil || status != HSStatusOK {
		_ = ctrlStream.Close()
		_ = qc.CloseWithError(0, "hs-auth-err")
		_ = qtr.Close()
		_ = udpConn.Close()
		if err != nil {
			return err
		}
		return ErrAuthFailed
	}

	ctrlSC, err := NewStreamCipher(master, hsState.ClientNonce[:], s.cipherID, false, "ctrl")
	if err != nil {
		_ = ctrlStream.Close()
		_ = qc.CloseWithError(0, "cipher-err")
		_ = qtr.Close()
		_ = udpConn.Close()
		return err
	}

	s.directMu.Lock()
	s.directQC = qc
	s.directQTr = qtr
	s.directUDPConn = udpConn
	s.directMaskPC = maskedPC
	s.directMu.Unlock()

	s.directMode = true
	s.sid = hsState.SessionID
	s.pqActive = pqAct
	s.pqLevel = hsState.PQLevel
	s.zeroCopyActive = zcOK
	s.handshakeMs = time.Since(t0).Milliseconds()

	s.epochMu.Lock()
	s.masterSecret = master
	s.curEpoch = 1
	s.epochs[1] = master
	s.lastRekeyAt = time.Now()
	s.epochMu.Unlock()

	s.activeTransport.Store("spectra-quic")
	if dgramOK && qc.ConnectionState().SupportsDatagrams.Remote {
		s.datagramActive.Store(true)
		s.udpMode.Store("datagram")
	} else {
		s.udpMode.Store("control")
	}

	pctx, pcancel := context.WithCancel(s.ctx)
	cp := &ctrlPipe{
		ctx:      pctx,
		cancel:   pcancel,
		qStream:  ctrlStream,
		sc:       ctrlSC,
		openedAt: time.Now(),
	}
	s.ctrlMu.Lock()
	s.ctrl = cp
	s.ctrlMu.Unlock()
	s.lastCtrlRxNs.Store(time.Now().UnixNano())

	go s.ctrlReadLoop(cp, ctrlStream)
	if s.datagramActive.Load() {
		go s.directDatagramReadLoop(qc)
	}
	return nil
}

func (s *ClientSession) dialDirectReality(ctx context.Context) error {
	t0 := time.Now()
	dPort := s.directTargetPort()
	coverSNI := s.realityCoverSNI()

	h2Tr := &http2.Transport{
		DisableCompression: true,
		ReadIdleTimeout:    20 * time.Second,
		PingTimeout:        6 * time.Second,
		DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return DialReality(dctx, s.ep, s.host, dPort, coverSNI, s.psk, []string{"h2"}, s.dialTimeout)
		},
	}

	cfg := s.hsCfg
	cfg.DirectMode = true
	cfg.DirectZeroCopy = s.ep.DirectZeroCopy
	cfg.DatagramCap = false

	envWire, hsState, err := BuildClientControlEnvelope(cfg, ModeNewSession, [16]byte{}, [32]byte{})
	if err != nil {
		h2Tr.CloseIdleConnections()
		return err
	}

	pr, pw := io.Pipe()
	pctx, pcancel := context.WithCancel(s.ctx)
	reqURL := fmt.Sprintf("https://%s%s", net.JoinHostPort(coverSNI, dPort), RotatingEdgePaths[0])
	req, err := http.NewRequestWithContext(pctx, http.MethodPost, reqURL, pr)
	if err != nil {
		pcancel()
		_ = pr.Close()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return err
	}
	carrier.ApplyStealthHeaders(req.Header, s.ep)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = -1

	writeErrCh := make(chan error, 1)
	go func() {
		_, werr := pw.Write(envWire)
		writeErrCh <- werr
	}()

	type rtRes struct {
		resp *http.Response
		err  error
	}
	rtCh := make(chan rtRes, 1)
	go func() {
		resp, rerr := h2Tr.RoundTrip(req)
		rtCh <- rtRes{resp, rerr}
	}()

	var resp *http.Response
	select {
	case res := <-rtCh:
		if res.err != nil {
			pcancel()
			_ = pw.Close()
			h2Tr.CloseIdleConnections()
			return res.err
		}
		resp = res.resp
	case <-ctx.Done():
		pcancel()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return ctx.Err()
	}

	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return ErrAuthFailed
	}
	if werr := <-writeErrCh; werr != nil {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return werr
	}

	status, master, pqAct, _, zcOK, err := ReadServerControlReply(resp.Body, s.psk, hsState)
	if err != nil || status != HSStatusOK {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		if err != nil {
			return err
		}
		return ErrAuthFailed
	}

	ctrlSC, err := NewStreamCipher(master, hsState.ClientNonce[:], s.cipherID, false, "ctrl")
	if err != nil {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		h2Tr.CloseIdleConnections()
		return err
	}

	s.directMode = true
	s.realityActive = true
	s.realityMu.Lock()
	s.realityH2[0] = h2Tr
	s.realityMu.Unlock()
	s.sid = hsState.SessionID
	s.pqActive = pqAct
	s.pqLevel = hsState.PQLevel
	s.zeroCopyActive = zcOK
	s.handshakeMs = time.Since(t0).Milliseconds()

	s.epochMu.Lock()
	s.masterSecret = master
	s.curEpoch = 1
	s.epochs[1] = master
	s.lastRekeyAt = time.Now()
	s.epochMu.Unlock()

	s.activeTransport.Store("spectra-reality")
	s.udpMode.Store("priority-lane")

	cp := &ctrlPipe{
		ctx:      pctx,
		cancel:   pcancel,
		pr:       pr,
		pw:       pw,
		dlBody:   resp.Body,
		sc:       ctrlSC,
		openedAt: time.Now(),
	}
	s.ctrlMu.Lock()
	s.ctrl = cp
	s.ctrlMu.Unlock()
	s.lastCtrlRxNs.Store(time.Now().UnixNano())

	go s.ctrlReadLoop(cp, resp.Body)
	go s.openPriorityUDPLane(0)
	go s.openPriorityUDPLane(1)
	return nil
}

func (s *ClientSession) candidateEdgeTransports() []bool {
	plan := s.effectivePolicy()
	if !plan.Valid {
		return nil
	}
	return plan.CandidateTryH3()
}

func (s *ClientSession) dialEdgeSession(ctx context.Context) error {
	cands := s.candidateEdgeTransports()
	plan := s.effectivePolicy()
	var lastErr error
	var h3DialFailed bool
	for _, tryH3 := range cands {
		err := s.dialEdgeControl(ctx, tryH3, ModeNewSession)
		if err == nil {
			switch {
			case tryH3:
				s.h3FallbackReason.Store("")
			case h3DialFailed:
				s.h3FallbackReason.Store("h3_dial_failed")
			case plan.RequireH2:
				s.h3FallbackReason.Store("policy_require_h2")
			case s.isCleartext:
				s.h3FallbackReason.Store("endpoint_cleartext")
			case isDirectTCPOnlyPaaS(s.host):
				s.h3FallbackReason.Store("endpoint_tcp_only_paas")
			}
			return nil
		}
		if tryH3 && ctx.Err() == nil {
			h3DialFailed = true
		}
		lastErr = err
		if errors.Is(err, ErrUnsupportedEdge) && !tryH3 {
			return err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("spectra: all edge transports failed")
	}
	return lastErr
}

func (s *ClientSession) dialEdgeControl(ctx context.Context, tryH3 bool, mode byte) error {
	t0 := time.Now()
	dialGen := s.netGen.Load()
	var h3Lease *carrier.SharedH3Lease
	var h2Lease *carrier.SharedH2Lease
	ep := s.currentEndpoint()
	var err error
	if tryH3 {
		h3Lease, err = carrier.AcquireSharedH3WithLimit(ctx, ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn)
		if err != nil {
			return err
		}
	} else {
		h2Lease = carrier.AcquireSharedH2WithLimit(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn)
	}
	release := func() {
		if h3Lease != nil {
			h3Lease.Release()
		}
		if h2Lease != nil {
			h2Lease.Release()
		}
	}

	cfg := s.hsCfg
	cfg.DirectMode = false
	cfg.DirectZeroCopy = false // Strictly forbidden in Edge Mode!
	cfg.DatagramCap = h3Lease != nil && h3Lease.SupportsDatagrams()

	s.epochMu.RLock()
	curMaster := s.masterSecret
	s.epochMu.RUnlock()

	envWire, hsState, err := BuildClientControlEnvelope(cfg, mode, s.sid, curMaster)
	if err != nil {
		release()
		return err
	}

	pr, pw := io.Pipe()
	pctx, pcancel := context.WithCancel(s.ctx)
	req, err := http.NewRequestWithContext(pctx, http.MethodPost, s.nextEdgeURL(), pr)
	if err != nil {
		pcancel()
		_ = pr.Close()
		_ = pw.Close()
		release()
		return err
	}
	carrier.ApplyHostHeader(req, ep)
	carrier.ApplyStealthHeaders(req.Header, ep)
	// Critical Cloudflare Tunnel full-duplex trigger: application/grpc + TE: trailers + no-transform
	// disables edge POST request buffering while keeping response as application/octet-stream!
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")
	req.ContentLength = -1

	writeErrCh := make(chan error, 1)
	go func() {
		_, werr := pw.Write(envWire)
		writeErrCh <- werr
	}()

	type rtRes struct {
		resp *http.Response
		err  error
	}
	rtCh := make(chan rtRes, 1)
	go func() {
		var r *http.Response
		var e error
		if h3Lease != nil {
			r, e = h3Lease.RoundTrip(req)
		} else {
			r, e = h2Lease.RoundTrip(req)
		}
		if e != nil {
			_ = pr.CloseWithError(e)
		}
		rtCh <- rtRes{r, e}
	}()

	var resp *http.Response
	select {
	case res := <-rtCh:
		if res.err != nil {
			pcancel()
			_ = pr.Close()
			_ = pw.Close()
			if ctx.Err() == nil {
				if h3Lease != nil {
					h3Lease.MarkBroken()
				}
				if h2Lease != nil {
					h2Lease.MarkBroken()
				}
			}
			release()
			return res.err
		}
		resp = res.resp
	case <-ctx.Done():
		pcancel()
		_ = pr.Close()
		_ = pw.Close()
		if h3Lease != nil {
			h3Lease.MarkBroken()
		}
		if h2Lease != nil {
			h2Lease.MarkBroken()
		}
		go func() {
			if late := <-rtCh; late.resp != nil && late.resp.Body != nil {
				_ = late.resp.Body.Close()
			}
			release()
		}()
		return ctx.Err()
	}

	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		release()
		if resp.StatusCode == http.StatusNotImplemented || resp.StatusCode == http.StatusMethodNotAllowed {
			return ErrUnsupportedEdge
		}
		return ErrAuthFailed
	}
	stopReplyCancel := context.AfterFunc(ctx, func() {
		pcancel()
		_ = resp.Body.Close()
		_ = pw.Close()
	})
	if werr := <-writeErrCh; werr != nil {
		stopReplyCancel()
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		release()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return werr
	}

	status, master, pqAct, dgramOK, _, err := ReadServerControlReply(resp.Body, s.psk, hsState)
	if !stopReplyCancel() {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		release()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return context.Canceled
	}
	if err != nil {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		release()
		return err
	}
	if status == HSStatusUnknownSess {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		release()
		return ErrUnknownSession
	}
	if status != HSStatusOK {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		release()
		return ErrAuthFailed
	}

	if mode == ModeNewSession {
		s.directMode = false
		s.zeroCopyActive = false
		s.sid = hsState.SessionID
		s.pqActive = pqAct
		s.pqLevel = hsState.PQLevel
		s.handshakeMs = time.Since(t0).Milliseconds()

		s.epochMu.Lock()
		s.masterSecret = master
		s.curEpoch = 1
		s.epochs[1] = master
		s.lastRekeyAt = time.Now()
		s.epochMu.Unlock()
	} else {
		master = curMaster
	}

	ctrlSC, err := NewStreamCipher(master, hsState.ClientNonce[:], s.cipherID, false, "ctrl")
	if err != nil {
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		release()
		return err
	}

	if mode == ModeResume && s.netGen.Load() != dialGen {
		s.edgeMetrics.recordStaleGenDrop()
		_ = resp.Body.Close()
		pcancel()
		_ = pw.Close()
		release()
		return context.Canceled
	}
	s.edgeMetrics.recordControlHandshake(dialGen, tryH3, mode == ModeResume, time.Since(t0))

	s.useH3.Store(tryH3)
	if tryH3 {
		if dgramOK && h3Lease != nil && h3Lease.SupportsDatagrams() {
			s.activeTransport.Store("spectra-h3-dgram")
			s.udpMode.Store("priority-lane")
		} else {
			s.activeTransport.Store("spectra-h3")
			s.udpMode.Store("priority-lane")
		}
	} else {
		s.activeTransport.Store("spectra-h2")
		s.udpMode.Store("priority-lane")
	}

	cp := &ctrlPipe{
		ctx:      pctx,
		cancel:   pcancel,
		pr:       pr,
		pw:       pw,
		dlBody:   resp.Body,
		sc:       ctrlSC,
		h3Lease:  h3Lease,
		h2Lease:  h2Lease,
		netGen:   dialGen,
		openedAt: time.Now(),
	}
	s.ctrlMu.Lock()
	if s.closed.Load() {
		s.ctrlMu.Unlock()
		cp.close()
		return ErrSessionClosed
	}
	old := s.ctrl
	s.ctrl = cp
	s.ctrlMu.Unlock()
	if old != nil {
		old.close()
	}
	s.lastCtrlRxNs.Store(time.Now().UnixNano())

	go s.ctrlReadLoop(cp, resp.Body)
	if mode == ModeNewSession {
		go s.openPriorityUDPLane(0)
		go s.openPriorityUDPLane(1)
	}
	return nil
}

// openPriorityUDPLane opens one of 2 sharded dedicated H3/H2/REALITY streams exclusively for UDP traffic
// so gaming/VoIP/DNS/YouTube UDP never shares head-of-line queue with bulk TCP or across flows!
func (s *ClientSession) openPriorityUDPLane(slot int) {
	slot = slot & 1
	if !s.udpRolling[slot].CompareAndSwap(false, true) {
		return
	}
	defer s.udpRolling[slot].Store(false)
	if s.closed.Load() || s.datagramActive.Load() {
		return
	}
	s.epochMu.RLock()
	epNum := s.curEpoch
	epKey := s.epochs[epNum]
	s.epochMu.RUnlock()

	var salt [12]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return
	}
	// Encode lane slot in LSB of random salt (zero wire format change, 100% rolling-upgrade safe).
	salt[0] = (salt[0] & 0xfe) | byte(slot)
	envWire, err := BuildStreamOpenEnvelope(s.psk, EnvKindUDPLane, s.sid, epNum, salt, false, Address{}, nil)
	if err != nil {
		return
	}
	sc, err := NewStreamCipher(epKey, salt[:], s.cipherID, false, "udp")
	if err != nil {
		return
	}

	var h3Lease *carrier.SharedH3Lease
	var h2Lease *carrier.SharedH2Lease
	var rt http.RoundTripper
	var reqURL string

	ep := s.currentEndpoint()
	plan := s.effectivePolicy()
	dialGen := s.netGen.Load()
	if s.realityActive {
		rtr := s.realityLaneTransport(0)
		if rtr == nil {
			return
		}
		rt = rtr
		reqURL = fmt.Sprintf("https://%s%s", net.JoinHostPort(s.realityCoverSNI(), s.directTargetPort()), RotatingEdgePaths[1+slot])
	} else if plan.AllowH3 && s.useH3.Load() {
		l, lerr := carrier.AcquireSharedH3WithLimit(s.ctx, ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn)
		if lerr != nil {
			return
		}
		h3Lease = l
		rt = l
		reqURL = s.nextEdgeURL()
	} else if plan.AllowH2 {
		l := carrier.AcquireSharedH2WithLimit(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn)
		h2Lease = l
		rt = l
		reqURL = s.nextEdgeURL()
	} else {
		return
	}

	pr, pw := io.Pipe()
	uctx, ucancel := context.WithCancel(s.ctx)
	req, err := http.NewRequestWithContext(uctx, http.MethodPost, reqURL, pr)
	if err != nil {
		ucancel()
		_ = pr.Close()
		_ = pw.Close()
		if h3Lease != nil {
			h3Lease.Release()
		}
		if h2Lease != nil {
			h2Lease.Release()
		}
		return
	}
	carrier.ApplyHostHeader(req, ep)
	carrier.ApplyStealthHeaders(req.Header, ep)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")
	req.ContentLength = -1

	go func() {
		_, _ = pw.Write(envWire)
	}()

	type udpRTRes struct {
		resp *http.Response
		err  error
	}
	rtCh := make(chan udpRTRes, 1)
	go func() {
		r, e := rt.RoundTrip(req)
		if e != nil {
			_ = pr.CloseWithError(e)
		}
		rtCh <- udpRTRes{r, e}
	}()

	openTO := time.NewTimer(8 * time.Second)
	var resp *http.Response
	select {
	case res := <-rtCh:
		openTO.Stop()
		if res.err != nil {
			ucancel()
			_ = pr.Close()
			_ = pw.Close()
			if !s.closed.Load() {
				if h3Lease != nil {
					h3Lease.MarkBroken()
				}
				if h2Lease != nil {
					h2Lease.MarkBroken()
				}
			}
			if h3Lease != nil {
				h3Lease.Release()
			}
			if h2Lease != nil {
				h2Lease.Release()
			}
			return
		}
		resp = res.resp
	case <-openTO.C:
		ucancel()
		_ = pr.Close()
		_ = pw.Close()
		if h3Lease != nil {
			h3Lease.MarkBroken()
		}
		if h2Lease != nil {
			h2Lease.MarkBroken()
		}
		go func() {
			if late := <-rtCh; late.resp != nil && late.resp.Body != nil {
				_ = late.resp.Body.Close()
			}
			if h3Lease != nil {
				h3Lease.Release()
			}
			if h2Lease != nil {
				h2Lease.Release()
			}
		}()
		return
	case <-s.ctx.Done():
		openTO.Stop()
		ucancel()
		_ = pr.Close()
		_ = pw.Close()
		go func() {
			if late := <-rtCh; late.resp != nil && late.resp.Body != nil {
				_ = late.resp.Body.Close()
			}
			if h3Lease != nil {
				h3Lease.Release()
			}
			if h2Lease != nil {
				h2Lease.Release()
			}
		}()
		return
	}
	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		ucancel()
		_ = pr.Close()
		_ = pw.Close()
		if h3Lease != nil {
			h3Lease.Release()
		}
		if h2Lease != nil {
			h2Lease.Release()
		}
		return
	}

	lane := &ctrlPipe{
		ctx:      uctx,
		cancel:   ucancel,
		pr:       pr,
		pw:       pw,
		dlBody:   resp.Body,
		sc:       sc,
		h3Lease:  h3Lease,
		h2Lease:  h2Lease,
		netGen:   dialGen,
		openedAt: time.Now(),
	}
	if s.netGen.Load() != dialGen {
		s.edgeMetrics.recordStaleGenDrop()
		lane.close()
		return
	}
	s.udpLaneMu.Lock()
	old := s.udpLanes[slot]
	s.udpLanes[slot] = lane
	s.udpLaneMu.Unlock()
	if old != nil {
		old.close()
	}
	s.udpMode.Store("priority-lane")
	go s.udpLaneReadLoop(slot, lane, resp.Body)
}

func (s *ClientSession) udpLaneReadLoop(slot int, lane *ctrlPipe, r io.Reader) {
	defer func() {
		lane.close()
		s.udpLaneMu.Lock()
		if s.udpLanes[slot] == lane {
			s.udpLanes[slot] = nil
		}
		s.udpLaneMu.Unlock()
		if !s.closed.Load() && !s.datagramActive.Load() {
			time.AfterFunc(300*time.Millisecond, func() { s.openPriorityUDPLane(slot) })
		}
	}()
	scratch := make([]byte, 8192)
	for {
		_, payload, err := lane.sc.ReadChunk(r, scratch)
		if err != nil {
			return
		}
		if len(payload) < 6 {
			continue
		}
		switch payload[0] {
		case CtrlUDP:
			s.rxBytes.Add(uint64(len(payload)))
			flowID := binary.BigEndian.Uint32(payload[1:5])
			addr, n, derr := decodeAddress(payload[5:])
			if derr == nil && s.onUDP != nil {
				s.onUDP(flowID, addr, append([]byte(nil), payload[5+n:]...))
			}
		case CtrlUDPDedup:
			if len(payload) < 10 {
				continue
			}
			seq := binary.BigEndian.Uint32(payload[1:5])
			if !s.rxDedup.Accept(seq) {
				continue
			}
			s.rxBytes.Add(uint64(len(payload)))
			flowID := binary.BigEndian.Uint32(payload[5:9])
			addr, n, derr := decodeAddress(payload[9:])
			if derr == nil && s.onUDP != nil {
				s.onUDP(flowID, addr, append([]byte(nil), payload[9+n:]...))
			}
		}
	}
}

func (s *ClientSession) directDatagramReadLoop(qc *quic.Conn) {
	for {
		pkt, err := qc.ReceiveDatagram(s.ctx)
		if err != nil {
			return
		}
		flowID, addr, payload, derr := DecodeDatagram(pkt, s.rxFlows)
		if derr != nil {
			continue
		}
		s.rxBytes.Add(uint64(len(payload)))
		if s.onUDP != nil {
			s.onUDP(flowID, addr, append([]byte(nil), payload...))
		}
	}
}

func (s *ClientSession) openDirectQUICStream(ctx context.Context) (*quic.Stream, error) {
	s.directMu.RLock()
	qc := s.directQC
	s.directMu.RUnlock()
	if qc == nil {
		return nil, errors.New("no direct quic conn")
	}
	return qc.OpenStreamSync(ctx)
}

// pickAdaptiveH3Lane chooses a warm QUIC/HTTP3 lane adaptively for every workload:
//   - Single / light interactive flow with no active bulk streams -> warm Lane 0 (zero CWND competition).
//   - Bulk video/download active -> routes new interactive/seek/comment streams onto the uncongested warm lane.
//   - Never stalls a live request on a cold/unprewarmed QUIC handshake; warms Lane 2 asynchronously only under heavy bursts.
func (s *ClientSession) newRealityH2Transport() *http2.Transport {
	ep := s.currentEndpoint()
	dPort := s.directTargetPort()
	coverSNI := s.realityCoverSNI()
	return &http2.Transport{
		DisableCompression: true,
		ReadIdleTimeout:    20 * time.Second,
		PingTimeout:        6 * time.Second,
		DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return DialReality(dctx, ep, s.host, dPort, coverSNI, s.psk, []string{"h2"}, s.dialTimeout)
		},
	}
}

func (s *ClientSession) realityLaneTransport(lane int) *http2.Transport {
	if lane < 0 || lane >= len(s.realityH2) {
		lane = 0
	}
	s.realityMu.Lock()
	defer s.realityMu.Unlock()
	if s.closed.Load() {
		return nil
	}
	if s.realityH2[lane] == nil {
		s.realityH2[lane] = s.newRealityH2Transport()
	}
	return s.realityH2[lane]
}

func (s *ClientSession) pickRealityH2Lane() int {
	start := int(s.h2LaneRR.Add(1) % 4)
	bestLane := start
	bestScore := int32(1 << 30)
	for i := 0; i < 4; i++ {
		l := (start + i) % 4
		sc := s.h2LaneBulk[l].Load()*100 + s.h2LaneStreams[l].Load()
		if sc < bestScore {
			bestScore = sc
			bestLane = l
		}
	}
	return bestLane
}

func (s *ClientSession) pickAdaptiveH3Lane() int {
	return s.pickAdaptiveH3LaneFor(s.currentEndpoint(), s.host, s.port)
}

func (s *ClientSession) pickAdaptiveH3LaneFor(ep carrier.Endpoint, host, port string) int {
	warm1 := carrier.IsSharedH3LaneWarm(ep, host, port, MaxStreamsPerSharedConn, 1)
	warm2 := carrier.IsSharedH3LaneWarm(ep, host, port, MaxStreamsPerSharedConn, 2)
	nowNs := time.Now().UnixNano()
	if !warm2 && s.activeStreams.Load() >= 12 && nowNs-s.lastH3WarmNs.Load() >= int64(5*time.Second) && s.lane2Warming.CompareAndSwap(false, true) {
		s.lastH3WarmNs.Store(nowNs)
		carrier.PrewarmSharedH3Lane(ep, host, port, s.dialTimeout, MaxStreamsPerSharedConn, 2, func() {
			s.lane2Warming.Store(false)
		})
	}
	if !warm1 {
		return 0
	}
	totalBulk := s.laneBulk[0].Load() + s.laneBulk[1].Load() + s.laneBulk[2].Load()
	if nowNs < s.h3PreferLane1UntilNs.Load() && s.laneBulk[1].Load() == 0 {
		return 1
	}
	if totalBulk == 0 && s.activeStreams.Load() <= 2 {
		return 0
	}
	bestLane := 0
	bestScore := s.laneBulk[0].Load()*100 + s.laneStreams[0].Load()
	score1 := s.laneBulk[1].Load()*100 + s.laneStreams[1].Load()
	if score1 < bestScore {
		bestLane = 1
		bestScore = score1
	}
	if warm2 {
		score2 := s.laneBulk[2].Load()*100 + s.laneStreams[2].Load()
		if score2 < bestScore {
			bestLane = 2
		}
	}
	return bestLane
}

func (s *ClientSession) hasWarmH2Lane(ep carrier.Endpoint) bool {
	for lane := 0; lane < 4; lane++ {
		if carrier.IsSharedH2LaneWarm(ep, s.host, s.port, s.isCleartext, MaxStreamsPerSharedConn, lane) {
			return true
		}
	}
	return false
}

func (s *ClientSession) ensureH2LanePrewarmed(ep carrier.Endpoint) {
	nowNs := time.Now().UnixNano()
	prev := s.lastH2WarmNs.Load()
	if nowNs-prev < int64(5*time.Second) || !s.h2Warming.CompareAndSwap(false, true) {
		return
	}
	s.lastH2WarmNs.Store(nowNs)
	carrier.PrewarmSharedH2Lane(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 0, func() {
		s.h2Warming.Store(false)
	})
}

func (s *ClientSession) sampleQUICLossFor(ep carrier.Endpoint, host, port string, gen uint64) {
	if s == nil || s.hybridBrain == nil || s.directMode || !s.useH3.Load() {
		return
	}
	var sent, lost uint64
	if !s.splitDomain {
		s.ctrlMu.Lock()
		cp := s.ctrl
		var hl *carrier.SharedH3Lease
		if cp != nil {
			hl = cp.h3Lease
		}
		s.ctrlMu.Unlock()
		if hl != nil {
			if qc := hl.QUICConn(); qc != nil {
				st := qc.ConnectionStats()
				sent = st.PacketsSent
				lost = st.PacketsLost
			}
		}
	}
	if st, ok := carrier.SharedH3LaneConnStats(ep, host, port, 0); ok && st.PacketsSent > sent {
		sent = st.PacketsSent
		lost = st.PacketsLost
	}
	s.hybridBrain.UpdateQUICLossForGen(gen, sent, lost)
}

func (s *ClientSession) pickAdaptiveH2Lane() int {
	return s.pickAdaptiveH2LaneFor(s.currentEndpoint(), s.host, s.port, s.isCleartext)
}

func (s *ClientSession) pickAdaptiveH2LaneFor(ep carrier.Endpoint, host, port string, isClear bool) int {
	warm0 := carrier.IsSharedH2LaneWarm(ep, host, port, isClear, MaxStreamsPerSharedConn, 0)
	warm1 := carrier.IsSharedH2LaneWarm(ep, host, port, isClear, MaxStreamsPerSharedConn, 1)
	warm2 := carrier.IsSharedH2LaneWarm(ep, host, port, isClear, MaxStreamsPerSharedConn, 2)
	warm3 := carrier.IsSharedH2LaneWarm(ep, host, port, isClear, MaxStreamsPerSharedConn, 3)

	h2Bulk := s.h2LaneBulk[0].Load() + s.h2LaneBulk[1].Load() + s.h2LaneBulk[2].Load() + s.h2LaneBulk[3].Load()
	active := s.activeStreams.Load()
	nowNs := time.Now().UnixNano()
	if (!warm2 || !warm3) && (h2Bulk > 0 || active >= 2) && nowNs-s.lastH2WarmNs.Load() >= int64(5*time.Second) && s.h2Warming.CompareAndSwap(false, true) {
		s.lastH2WarmNs.Store(nowNs)
		var rem atomic.Int32
		rem.Store(2)
		onDone := func() {
			if rem.Add(-1) == 0 {
				s.h2Warming.Store(false)
			}
		}
		carrier.PrewarmSharedH2Lane(ep, host, port, isClear, s.dialTimeout, MaxStreamsPerSharedConn, 2, onDone)
		carrier.PrewarmSharedH2Lane(ep, host, port, isClear, s.dialTimeout, MaxStreamsPerSharedConn, 3, onDone)
	}

	// Never trap a second concurrent stream or interactive probe behind an active/bulk stream on lane 0:
	// allow lane 1 immediately once lane 0 has any active/bulk stream, and allow lanes 2..3 under bulk/multi-web load.
	cands := [4]bool{
		true,
		warm1 || !warm0 || s.h2LaneStreams[0].Load() > 0 || s.h2LaneBulk[0].Load() > 0,
		warm2 || h2Bulk > 0 || active >= 2,
		warm3 || h2Bulk > 0 || active >= 3,
	}
	// Opt-in clean-EOF CWND reuse (AETHER_H2_CWND_REUSE, default OFF): when all candidate lanes are
	// idle, reuse the most recently warmed clean-EOF bulk H2 lane so sequential downloads skip
	// cold IW10 slow-start. Aborted/!cleanEOF streams are NOT penalized; they simply keep the
	// existing round-robin tie-breaker below to dodge draining SO_SNDBUF queues.
	if s.h2CWNDReuseActive() && h2Bulk == 0 {
		if lastAt := s.h2WarmCWNDAtNs.Load(); lastAt > 0 && nowNs-lastAt <= int64(h2CWNDReuseTTL) {
			wl := int(s.h2WarmCWNDLane.Load())
			warms := [4]bool{warm0, warm1, warm2, warm3}
			if wl >= 0 && wl < 4 && cands[wl] && warms[wl] && s.h2LaneStreams[wl].Load() == 0 && s.h2LaneBulk[wl].Load() == 0 {
				return wl
			}
		}
	}
	// Rotate tie-breaking start index across lanes so sequential post-seek requests avoid just-aborted TCP queues.
	start := int(s.h2LaneRR.Add(1) % 4)
	bestLane := 0
	bestScore := int32(1 << 30)
	for i := 0; i < 4; i++ {
		l := (start + i) % 4
		if !cands[l] {
			continue
		}
		sc := s.h2LaneBulk[l].Load()*100 + s.h2LaneStreams[l].Load()
		if sc < bestScore {
			bestScore = sc
			bestLane = l
		}
	}
	return bestLane
}

func (s *ClientSession) launchHTTPDataStream(st *Stream, body *asyncPipe) {
	var rt http.RoundTripper
	var reqURL string
	var h3Lease *carrier.SharedH3Lease
	var h2Lease *carrier.SharedH2Lease
	var usedH3 bool

	ep := s.currentEndpoint()
	plan := s.effectivePolicy()
	dialGen := s.netGen.Load()
	if s.realityActive {
		rLane := s.pickRealityH2Lane()
		rtr := s.realityLaneTransport(rLane)
		if rtr == nil {
			body.CloseBoth()
			st.setHTTPResponse(nil, net.ErrClosed)
			return
		}
		rt = rtr
		st.attachLane(false, rLane)
		reqURL = fmt.Sprintf("https://%s%s", net.JoinHostPort(s.realityCoverSNI(), s.directTargetPort()), RotatingEdgePaths[int(s.pathSeq.Add(1))%len(RotatingEdgePaths)])
	} else {
		h3Bulk := s.laneBulk[0].Load() + s.laneBulk[1].Load() + s.laneBulk[2].Load()
		h2Bulk := s.h2LaneBulk[0].Load() + s.h2LaneBulk[1].Load() + s.h2LaneBulk[2].Load() + s.h2LaneBulk[3].Load()
		h2Warm := plan.AllowH2 && s.hasWarmH2Lane(ep)
		if plan.AllowH2 && !h2Warm && !s.splitDomain && !s.directMode {
			s.ensureH2LanePrewarmed(ep)
		}
		var wantH3 bool
		switch {
		case plan.RequireH3:
			wantH3 = true
		case plan.RequireH2 || !plan.AllowH3:
			wantH3 = false
		default:
			s.sampleQUICLossFor(ep, s.host, s.port, dialGen)
			useShadow := s.shadowProbeActive() && !s.probeUnsupported.Load()
			dec := s.hybridBrain.PickTransportWithProbe(plan.OuterPolicy, s.useH3.Load(), h2Warm, s.activeStreams.Load(), h3Bulk, h2Bulk, useShadow)
			wantH3 = dec.UseH3
			if dec.ShadowProbe {
				s.startShadowProbeWithMode(dialGen, dec.ShadowProbeH3, dec.ShadowProbeConcurrent)
			}
		}
		if wantH3 {
			lane := s.pickAdaptiveH3Lane()
			l, err := carrier.AcquireSharedH3Lane(st.ctx, ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn, lane)
			if err != nil {
				s.hybridBrain.RecordErrorForGen(dialGen, true)
				s.edgeMetrics.recordDataError(true)
				// Seamless H3 -> Multi-Lane H2 data-stream fallback only when permitted by policy AND context is live!
				if !st.closed.Load() && st.ctx.Err() == nil && plan.AllowsH2Fallback() {
					s.edgeMetrics.recordDataFallbackToH2()
					s.h3FallbackReason.Store("h3_dial_failed")
					if s.h3DataErrs.Add(1) >= 2 {
						go s.rolloverEdgeToH2()
					}
					h2Lane := s.pickAdaptiveH2Lane()
					h2l := carrier.AcquireSharedH2Lane(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, h2Lane)
					st.respMu.Lock()
					if st.closed.Load() {
						st.respMu.Unlock()
						h2l.Release()
						body.CloseBoth()
						st.setHTTPResponse(nil, net.ErrClosed)
						return
					}
					st.h2Lease = h2l
					st.respMu.Unlock()
					st.attachLane(false, h2Lane)
					h2Lease = h2l
					rt = h2l
					reqURL = s.nextEdgeURL()
				} else {
					body.CloseBoth()
					st.setHTTPResponse(nil, err)
					return
				}
			} else {
				st.respMu.Lock()
				if st.closed.Load() {
					st.respMu.Unlock()
					l.Release()
					body.CloseBoth()
					st.setHTTPResponse(nil, net.ErrClosed)
					return
				}
				st.h3Lease = l
				st.respMu.Unlock()
				st.attachLane(true, lane)
				h3Lease = l
				usedH3 = true
				rt = l
				reqURL = s.nextEdgeURL()
			}
		} else {
			h2Lane := s.pickAdaptiveH2Lane()
			l := carrier.AcquireSharedH2Lane(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, h2Lane)
			st.respMu.Lock()
			if st.closed.Load() {
				st.respMu.Unlock()
				l.Release()
				body.CloseBoth()
				st.setHTTPResponse(nil, net.ErrClosed)
				return
			}
			st.h2Lease = l
			st.respMu.Unlock()
			st.attachLane(false, h2Lane)
			h2Lease = l
			rt = l
			reqURL = s.nextEdgeURL()
		}
	}

	req, err := http.NewRequestWithContext(st.ctx, http.MethodPost, reqURL, body)
	if err != nil {
		body.CloseBoth()
		st.setHTTPResponse(nil, err)
		return
	}
	carrier.ApplyHostHeader(req, ep)
	carrier.ApplyStealthHeaders(req.Header, ep)
	// Critical Cloudflare Tunnel full-duplex trigger (matches Quanta & Vortex!)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")
	req.ContentLength = -1

	s.edgeMetrics.recordDataOpen(usedH3)
	tRT := time.Now()
	st.openStartNs.Store(tRT.UnixNano())
	resp, err := rt.RoundTrip(req)
	if err != nil {
		if !st.closed.Load() && st.ctx.Err() == nil && s.netGen.Load() == dialGen {
			s.hybridBrain.RecordErrorForGen(dialGen, usedH3)
			s.edgeMetrics.recordDataError(usedH3)
			if h3Lease != nil {
				h3Lease.MarkBroken()
				if plan.AllowsH2Fallback() && s.h3DataErrs.Add(1) >= 2 {
					go s.rolloverEdgeToH2()
				}
			}
			if h2Lease != nil {
				h2Lease.MarkBroken()
			}
		} else if s.netGen.Load() != dialGen {
			s.edgeMetrics.recordStaleGenDrop()
		}
		body.CloseBoth()
		st.setHTTPResponse(nil, err)
		return
	}
	rtDur := time.Since(tRT)
	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		if s.netGen.Load() == dialGen {
			s.edgeMetrics.recordDataError(usedH3)
		} else {
			s.edgeMetrics.recordStaleGenDrop()
		}
		_ = resp.Body.Close()
		body.CloseBoth()
		st.setHTTPResponse(nil, ErrAuthFailed)
		return
	}
	if s.directMode && s.realityActive {
		st.setRecordTransport("spectra-reality")
	} else if usedH3 {
		st.setRecordTransport("spectra-h3")
	} else {
		st.setRecordTransport("spectra-h2")
	}
	if s.netGen.Load() == dialGen {
		s.hybridBrain.RecordTTFBForGen(dialGen, usedH3, rtDur)
		s.edgeMetrics.recordDataRespHeaders(dialGen, rtDur)
		if s.directMode && s.realityActive {
			s.lastDataTransport.Store("reality-h2")
		} else if usedH3 {
			s.lastDataTransport.Store("h3")
		} else {
			s.lastDataTransport.Store("h2")
		}
		s.lastDataAtUnixMs.Store(time.Now().UnixMilli())
	} else {
		s.edgeMetrics.recordStaleGenDrop()
	}
	if h3Lease != nil {
		s.h3DataErrs.Store(0)
	}
	st.setHTTPResponse(resp, nil)
}

func (s *ClientSession) nextEdgeURLFor(base string, ep carrier.Endpoint) string {
	if ep.TOTPEnabled && strings.TrimSpace(ep.PSK) != "" {
		return carrier.RefreshTOTPURL(base, ep, "/sp")
	}
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	idx := int(s.pathSeq.Add(1)-1) % len(RotatingEdgePaths)
	u.Path = RotatingEdgePaths[idx]
	u.RawQuery = ""
	return u.String()
}

func resolveSpectraLegPlan(mainPlan transportpolicy.Plan, ep carrier.Endpoint, host string, isClear bool) transportpolicy.Plan {
	return transportpolicy.Resolve(transportpolicy.Input{
		OuterPolicy:       mainPlan.OuterPolicy,
		LegacyALPNMode:    ep.ALPNMode,
		ProfileTransport:  "spectra",
		NodeTransport:     ep.Transport,
		SpectraMode:       "edge",
		URL:               ep.URL,
		Host:              host,
		ResolveIP:         ep.ResolveIP,
		IsCleartext:       isClear,
		DirectTCPOnlyPaaS: isDirectTCPOnlyPaaS(host),
	})
}

func (s *ClientSession) acquireSplitTransport(st *Stream, ep carrier.Endpoint, host, port string, isClear, isUL bool) (http.RoundTripper, *carrier.SharedH3Lease, *carrier.SharedH2Lease, error) {
	legPlan := resolveSpectraLegPlan(s.effectivePolicy(), ep, host, isClear)
	if !legPlan.Valid {
		return nil, nil, nil, fmt.Errorf("%w (%s): %s", ErrInvalidPolicy, legPlan.ErrorCode, legPlan.ErrorMessage)
	}
	wantH3 := legPlan.AllowH3 && (legPlan.RequireH3 || s.useH3.Load()) && !isClear
	if !isUL && wantH3 && legPlan.AllowH2 && !legPlan.RequireH3 && !legPlan.RequireH2 && legPlan.OuterPolicy != transportpolicy.OuterPreferH3 && s.hybridBrain != nil {
		dialGen := st.netGen
		h3Bulk := s.laneBulk[0].Load() + s.laneBulk[1].Load() + s.laneBulk[2].Load()
		h2Bulk := s.h2LaneBulk[0].Load() + s.h2LaneBulk[1].Load() + s.h2LaneBulk[2].Load() + s.h2LaneBulk[3].Load()
		h2Warm := false
		for lane := 0; lane < 4; lane++ {
			if carrier.IsSharedH2LaneWarm(ep, host, port, isClear, MaxStreamsPerSharedConn, lane) {
				h2Warm = true
				break
			}
		}
		if !h2Warm {
			nowNs := time.Now().UnixNano()
			if nowNs-s.lastH2WarmNs.Load() >= int64(5*time.Second) && s.h2Warming.CompareAndSwap(false, true) {
				s.lastH2WarmNs.Store(nowNs)
				carrier.PrewarmSharedH2Lane(ep, host, port, isClear, s.dialTimeout, MaxStreamsPerSharedConn, 0, func() {
					s.h2Warming.Store(false)
				})
			}
		}
		s.sampleQUICLossFor(ep, host, port, dialGen)
		useShadow := s.shadowProbeActive() && !s.probeUnsupported.Load()
		dec := s.hybridBrain.PickTransportWithProbe(legPlan.OuterPolicy, s.useH3.Load(), h2Warm, s.activeStreams.Load(), h3Bulk, h2Bulk, useShadow)
		wantH3 = dec.UseH3
		if dec.ShadowProbe {
			s.startShadowProbeWithMode(dialGen, dec.ShadowProbeH3, dec.ShadowProbeConcurrent)
		}
	}
	if wantH3 {
		lane := 0
		if !isUL {
			lane = s.pickAdaptiveH3LaneFor(ep, host, port)
		} else {
			lane = int(s.ulLaneRR.Add(1) % 2)
		}
		l, err := carrier.AcquireSharedH3Lane(st.ctx, ep, host, port, s.dialTimeout, MaxStreamsPerSharedConn, lane)
		if err == nil {
			st.respMu.Lock()
			if st.closed.Load() {
				st.respMu.Unlock()
				l.Release()
				return nil, nil, nil, net.ErrClosed
			}
			if isUL {
				st.ulH3Lease = l
			} else {
				st.h3Lease = l
			}
			st.respMu.Unlock()
			if !isUL {
				st.attachLane(true, lane)
			}
			return l, l, nil, nil
		}
		if !legPlan.AllowsH2Fallback() {
			return nil, nil, nil, err
		}
		s.h3FallbackReason.Store("h3_dial_failed")
	}
	if !legPlan.AllowH2 {
		return nil, nil, nil, fmt.Errorf("%w: split transport requires h3 under %s", ErrInvalidPolicy, legPlan.OuterPolicy)
	}
	var h2Lane int
	if !isUL {
		h2Lane = s.pickAdaptiveH2LaneFor(ep, host, port, isClear)
	} else {
		h2Lane = int(s.ulLaneRR.Add(1) % 2)
	}
	h2l := carrier.AcquireSharedH2Lane(ep, host, port, isClear, s.dialTimeout, MaxStreamsPerSharedConn, h2Lane)
	st.respMu.Lock()
	if st.closed.Load() {
		st.respMu.Unlock()
		h2l.Release()
		return nil, nil, nil, net.ErrClosed
	}
	if isUL {
		st.ulH2Lease = h2l
	} else {
		st.h2Lease = h2l
	}
	st.respMu.Unlock()
	if !isUL {
		st.attachLane(false, h2Lane)
	}
	return h2l, nil, h2l, nil
}

// launchSplitDownloadStream opens the Download leg on DownloadURL (tiny fixed open envelope body,
// streaming all remote->client encrypted chunks back in resp.Body).
func (s *ClientSession) launchSplitDownloadStream(st *Stream, dlEnvWire []byte) {
	dialGen := st.netGen
	_, dlEp := s.currentSplitEndpoints()
	rt, h3Lease, h2Lease, err := s.acquireSplitTransport(st, dlEp, s.dlHost, s.dlPort, s.dlCleartext, false)
	if err != nil {
		if s.netGen.Load() == dialGen && st.splitErrRecorded.CompareAndSwap(false, true) {
			s.edgeMetrics.recordSplitError(s.useH3.Load())
		}
		st.abortSplitPair(err)
		return
	}
	usedH3 := h3Lease != nil
	s.edgeMetrics.recordSplitOpen(usedH3)
	reqURL := s.nextEdgeURLFor(s.dlBaseURL, dlEp)
	req, err := http.NewRequestWithContext(st.ctx, http.MethodPost, reqURL, bytes.NewReader(dlEnvWire))
	if err != nil {
		if s.netGen.Load() == dialGen && st.splitErrRecorded.CompareAndSwap(false, true) {
			s.edgeMetrics.recordSplitError(usedH3)
		}
		st.abortSplitPair(err)
		return
	}
	carrier.ApplyHostHeader(req, dlEp)
	carrier.ApplyStealthHeaders(req.Header, dlEp)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")
	req.ContentLength = int64(len(dlEnvWire))

	tRT := time.Now()
	resp, err := rt.RoundTrip(req)
	if err != nil {
		if !st.closed.Load() && st.ctx.Err() == nil {
			if s.netGen.Load() == dialGen && st.splitErrRecorded.CompareAndSwap(false, true) {
				s.edgeMetrics.recordSplitError(usedH3)
			} else if s.netGen.Load() != dialGen {
				s.edgeMetrics.recordStaleGenDrop()
			}
			if h3Lease != nil {
				h3Lease.MarkBroken()
			}
			if h2Lease != nil {
				h2Lease.MarkBroken()
			}
		}
		st.abortSplitPair(err)
		return
	}
	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		if s.netGen.Load() == dialGen && st.splitErrRecorded.CompareAndSwap(false, true) {
			s.edgeMetrics.recordSplitError(usedH3)
		} else if s.netGen.Load() != dialGen {
			s.edgeMetrics.recordStaleGenDrop()
		}
		_ = resp.Body.Close()
		st.abortSplitPair(ErrAuthFailed)
		return
	}
	hdrDur := time.Since(tRT)
	if startNs := st.openStartNs.Load(); startNs > 0 {
		hdrDur = time.Since(time.Unix(0, startNs))
	}
	if usedH3 {
		st.setRecordSplitDownload("spectra-h3")
	} else {
		st.setRecordSplitDownload("spectra-h2")
	}
	if s.netGen.Load() == dialGen {
		s.splitDownloadConfirmed.Store(true)
		if usedH3 {
			s.splitDownloadTransport.Store("h3")
			s.lastDataTransport.Store("h3")
		} else {
			s.splitDownloadTransport.Store("h2")
			s.lastDataTransport.Store("h2")
		}
		s.lastDataAtUnixMs.Store(time.Now().UnixMilli())
		s.edgeMetrics.recordSplitRespHeaders(dialGen, hdrDur)
	} else {
		s.edgeMetrics.recordStaleGenDrop()
	}
	st.setHTTPResponse(resp, nil)
}

// launchSplitUploadStream opens the Upload leg on UploadURL (streaming all client->remote encrypted
// chunks up in req.Body; server returns 200 OK ready chunk and closes cleanly when upload hits FIN).
func (s *ClientSession) launchSplitUploadStream(st *Stream, body *asyncPipe) {
	dialGen := st.netGen
	ulEp, _ := s.currentSplitEndpoints()
	rt, h3Lease, h2Lease, err := s.acquireSplitTransport(st, ulEp, s.ulHost, s.ulPort, s.ulCleartext, true)
	if err != nil {
		if s.netGen.Load() == dialGen && st.splitErrRecorded.CompareAndSwap(false, true) {
			s.edgeMetrics.recordSplitError(s.useH3.Load())
		}
		body.CloseBoth()
		st.abortSplitPair(err)
		return
	}
	usedH3 := h3Lease != nil
	reqURL := s.nextEdgeURLFor(s.ulBaseURL, ulEp)
	req, err := http.NewRequestWithContext(st.ctx, http.MethodPost, reqURL, body)
	if err != nil {
		if s.netGen.Load() == dialGen && st.splitErrRecorded.CompareAndSwap(false, true) {
			s.edgeMetrics.recordSplitError(usedH3)
		}
		body.CloseBoth()
		st.abortSplitPair(err)
		return
	}
	carrier.ApplyHostHeader(req, ulEp)
	carrier.ApplyStealthHeaders(req.Header, ulEp)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")
	req.ContentLength = -1

	resp, err := rt.RoundTrip(req)
	if err != nil {
		if !st.closed.Load() && st.ctx.Err() == nil {
			if s.netGen.Load() == dialGen && st.splitErrRecorded.CompareAndSwap(false, true) {
				s.edgeMetrics.recordSplitError(usedH3)
			} else if s.netGen.Load() != dialGen {
				s.edgeMetrics.recordStaleGenDrop()
			}
			if h3Lease != nil {
				h3Lease.MarkBroken()
			}
			if h2Lease != nil {
				h2Lease.MarkBroken()
			}
		}
		body.CloseBoth()
		st.abortSplitPair(err)
		return
	}
	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		if s.netGen.Load() == dialGen && st.splitErrRecorded.CompareAndSwap(false, true) {
			s.edgeMetrics.recordSplitError(usedH3)
		} else if s.netGen.Load() != dialGen {
			s.edgeMetrics.recordStaleGenDrop()
		}
		_ = resp.Body.Close()
		body.CloseBoth()
		st.abortSplitPair(ErrAuthFailed)
		return
	}
	if usedH3 {
		st.setRecordSplitUpload("spectra-h3")
	} else {
		st.setRecordSplitUpload("spectra-h2")
	}
	if s.netGen.Load() == dialGen {
		s.splitUploadConfirmed.Store(true)
		if usedH3 {
			s.splitUploadTransport.Store("h3")
		} else {
			s.splitUploadTransport.Store("h2")
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

// UpdateResolveIP updates the runtime Cloudflare clean IP for silent background Auto-Heal.
func (s *ClientSession) UpdateResolveIP(ip string) {
	s.knobMu.Lock()
	s.ep.ResolveIP = ip
	if s.splitDomain {
		s.ulEp.ResolveIP = ip
		s.dlEp.ResolveIP = ip
	}
	s.knobMu.Unlock()
}

func (s *ClientSession) rolloverEdgeToH2() {
	if s.closed.Load() || s.directMode || !s.useH3.Load() || !s.effectivePolicy().AllowsH2Fallback() || !s.reconnecting.CompareAndSwap(false, true) {
		return
	}
	defer s.reconnecting.Store(false)
	ctx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	defer cancel()
	if err := s.dialEdgeControl(ctx, false, ModeResume); err == nil {
		s.h3DataErrs.Store(0)
		s.h3FallbackReason.Store("h3_stream_error_rollover")
		s.lastH3TryNs.Store(time.Now().UnixNano())
		go s.openPriorityUDPLane(0)
		go s.openPriorityUDPLane(1)
	}
}

func (s *ClientSession) startBackgroundLoops() {
	go s.ctrlWriteLoop()
	go s.udpWriteLoop(0)
	go s.udpWriteLoop(1)
	go s.maintenanceLoop()
}

func (s *ClientSession) ctrlWriteLoop() {
	for {
		select {
		case <-s.ctx.Done():
			return
		case msg := <-s.ctrlHiCh:
			s.ctrlMu.Lock()
			cp := s.ctrl
			s.ctrlMu.Unlock()
			if cp != nil {
				_ = cp.writeFrame(msg.msgType, msg.payload)
				if !s.directMode && (cp.txBytes.Load() >= EdgeRolloverBytes || time.Since(cp.openedAt) >= EdgeRolloverAge) {
					go s.rolloverEdgeControl()
				}
			}
		}
	}
}

func (s *ClientSession) udpWriteLoop(slot int) {
	ch := s.udpSendCh[slot]
	for {
		select {
		case <-s.ctx.Done():
			return
		case msg := <-ch:
			s.udpLaneMu.Lock()
			lane := s.udpLanes[slot]
			if (lane == nil || lane.closed.Load()) && s.udpLanes[1-slot] != nil && !s.udpLanes[1-slot].closed.Load() {
				lane = s.udpLanes[1-slot]
			}
			s.udpLaneMu.Unlock()
			if lane != nil && !lane.closed.Load() {
				if err := lane.writeFrame(msg.msgType, msg.payload); err == nil {
					if !s.directMode && (lane.txBytes.Load() >= EdgeRolloverBytes || time.Since(lane.openedAt) >= EdgeRolloverAge) {
						go s.openPriorityUDPLane(slot)
					}
					continue
				}
			}
			// Fallback to control stream if priority UDP lanes are reconnecting
			s.ctrlMu.Lock()
			cp := s.ctrl
			s.ctrlMu.Unlock()
			if cp != nil {
				_ = cp.writeFrame(msg.msgType, msg.payload)
			}
		}
	}
}

func (s *ClientSession) ctrlReadLoop(cp *ctrlPipe, r io.Reader) {
	defer func() {
		cp.close()
		if !s.closed.Load() {
			s.handleCtrlDrop(cp)
		}
	}()
	scratch := make([]byte, 8192)
	for {
		_, payload, err := cp.sc.ReadChunk(r, scratch)
		if err != nil {
			return
		}
		if len(payload) == 0 {
			continue
		}
		s.lastCtrlRxNs.Store(time.Now().UnixNano())
		msgType := payload[0]
		body := payload[1:]

		switch msgType {
		case CtrlPong:
			if len(body) >= 8 {
				sentNs := int64(binary.BigEndian.Uint64(body[:8]))
				rtt := (time.Now().UnixNano() - sentNs) / int64(time.Millisecond)
				if rtt >= 0 && rtt < 30000 {
					// Seed RTT from the first genuine 1-RTT CtrlPong so multi-RTT handshakeMs
					// does not inject artificial startup jitter into HybridTransportBrain.
					if s.rttPingSeen.CompareAndSwap(false, true) {
						s.rttMs.Store(rtt)
						s.jitterMs.Store(0)
					} else {
						prev := s.rttMs.Load()
						if prev > 0 {
							diff := rtt - prev
							if diff < 0 {
								diff = -diff
							}
							oldJit := s.jitterMs.Load()
							s.jitterMs.Store((oldJit*3 + diff) / 4)
							s.rttMs.Store((prev*3 + rtt) / 4)
						} else {
							s.rttMs.Store(rtt)
						}
					}
					s.hybridBrain.UpdateControlHealthForGen(cp.netGen, s.rttMs.Load(), s.jitterMs.Load())
					if cp.h3Lease != nil {
						if qc := cp.h3Lease.QUICConn(); qc != nil {
							qst := qc.ConnectionStats()
							s.hybridBrain.UpdateQUICLossForGen(cp.netGen, qst.PacketsSent, qst.PacketsLost)
						}
					}
				}
			}
		case CtrlUDP:
			if len(body) >= 5 {
				flowID := binary.BigEndian.Uint32(body[0:4])
				addr, n, derr := decodeAddress(body[4:])
				if derr == nil && s.onUDP != nil {
					s.rxBytes.Add(uint64(len(body[4+n:])))
					s.onUDP(flowID, addr, append([]byte(nil), body[4+n:]...))
				}
			}
		case CtrlUDPDedup:
			if len(body) >= 9 {
				seq := binary.BigEndian.Uint32(body[0:4])
				if s.rxDedup.Accept(seq) {
					flowID := binary.BigEndian.Uint32(body[4:8])
					addr, n, derr := decodeAddress(body[8:])
					if derr == nil && s.onUDP != nil {
						s.rxBytes.Add(uint64(len(body[8+n:])))
						s.onUDP(flowID, addr, append([]byte(nil), body[8+n:]...))
					}
				}
			}
		case CtrlSync:
			if s.onSync != nil && len(body) > 0 {
				s.onSync(append([]byte(nil), body...))
			}
		case CtrlRekeyAck:
			if len(body) >= 4 {
				ackedEp := binary.BigEndian.Uint32(body[:4])
				s.epochMu.Lock()
				if ackedEp == s.pendingEpoch && s.pendingEpoch > s.curEpoch {
					s.curEpoch = s.pendingEpoch
					s.epochs[s.curEpoch] = s.pendingKey
					s.pendingEpoch = 0
					s.pendingSalt = [32]byte{}
					s.pendingKey = [32]byte{}
					if len(s.epochs) > 4 {
						for k := range s.epochs {
							if k+3 < s.curEpoch {
								delete(s.epochs, k)
							}
						}
					}
					s.lastRekeyAt = time.Now()
				}
				s.epochMu.Unlock()
			}
		}
	}
}

// dialEdgeResumeAdaptive attempts fast ModeResume on the preferred protocol (H3 or H2) and,
// if H3 stalls/drops mid-session (e.g. ISP UDP/443 throttling), seamlessly switches in-place to H2
// without killing the active session or running a new ML-KEM handshake!
func (s *ClientSession) dialEdgeResumeAdaptive(ctx context.Context, preferH3 bool) error {
	startGen := s.netGen.Load()
	plan := s.effectivePolicy()
	if preferH3 && plan.AllowsH3Probe() {
		h3Ctx, h3Cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.dialEdgeControl(h3Ctx, true, ModeResume)
		h3Cancel()
		if err == nil {
			return nil
		}
		if s.netGen.Load() != startGen {
			return context.Canceled
		}
		// Seamless in-place H3 -> H2 fallback only when allowed by effective policy.
		if !s.closed.Load() && plan.AllowsH2Fallback() {
			h2Ctx, h2Cancel := context.WithTimeout(ctx, 5*time.Second)
			h2Err := s.dialEdgeControl(h2Ctx, false, ModeResume)
			h2Cancel()
			if h2Err == nil {
				go s.openPriorityUDPLane(0)
				go s.openPriorityUDPLane(1)
				return nil
			}
		}
		return err
	}
	if !plan.AllowH2 {
		return errors.New("spectra: resume requires h3 under active policy")
	}
	return s.dialEdgeControl(ctx, false, ModeResume)
}

func (s *ClientSession) rolloverEdgeControl() {
	if s.closed.Load() || s.directMode || !s.reconnecting.CompareAndSwap(false, true) {
		return
	}
	defer s.reconnecting.Store(false)
	ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
	defer cancel()
	_ = s.dialEdgeResumeAdaptive(ctx, s.useH3.Load())
}

func (s *ClientSession) handleCtrlDrop(dropped *ctrlPipe) {
	s.ctrlMu.Lock()
	isCurrent := s.ctrl == dropped
	s.ctrlMu.Unlock()
	if !isCurrent || s.closed.Load() {
		return
	}
	if !s.directMode {
		// If roaming or an edge rollover already holds s.reconnecting, let that owner decide
		// recovery outcome instead of firing a spurious onDead() mid-roam!
		if !s.reconnecting.CompareAndSwap(false, true) {
			return
		}
		startGen := s.netGen.Load()
		go func() {
			defer s.reconnecting.Store(false)
			ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
			defer cancel()
			if err := s.dialEdgeResumeAdaptive(ctx, s.useH3.Load()); err == nil {
				return
			}
			// Suppress onDead() if a superseding roam bumped netGen while we were dialing.
			if s.onDead != nil && !s.closed.Load() && s.netGen.Load() == startGen {
				s.onDead()
			}
		}()
		return
	}
	if s.onDead != nil && !s.closed.Load() {
		s.onDead()
	}
}

func (s *ClientSession) tryEdgeH3Upgrade() {
	if s.closed.Load() || s.directMode || s.useH3.Load() || !s.effectivePolicy().AllowsH3Probe() {
		return
	}
	if !s.reconnecting.CompareAndSwap(false, true) {
		return
	}
	defer s.reconnecting.Store(false)
	ctx, cancel := context.WithTimeout(s.ctx, 2500*time.Millisecond)
	defer cancel()
	if err := s.dialEdgeControl(ctx, true, ModeResume); err == nil {
		// UDP/443 recovered — refresh both UDP lanes on native H3 seamlessly!
		go s.openPriorityUDPLane(0)
		go s.openPriorityUDPLane(1)
	}
}

func (s *ClientSession) sendPingNow() {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
	select {
	case s.ctrlHiCh <- ctrlMsg{msgType: CtrlPing, payload: ts[:]}:
	default:
	}
}

func (s *ClientSession) maintenanceLoop() {
	// Two fast startup pings give HybridTransportBrain live RTT & jitter telemetry within ~200ms of connect!
	s.sendPingNow()
	go func() {
		t := time.NewTimer(120 * time.Millisecond)
		defer t.Stop()
		select {
		case <-t.C:
			if !s.closed.Load() {
				s.sendPingNow()
			}
		case <-s.ctx.Done():
		}
	}()
	pingTick := time.NewTicker(15 * time.Second)
	defer pingTick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-pingTick.C:
			if s.closed.Load() {
				return
			}
			s.sendPingNow()
			// Seamless mid-session H3 <-> H2 watchdog:
			// 1) If H3 control went silent (>32s without pong), proactively roll over (with automatic H2 fallback).
			// 2) If currently on H2 edge, probe H3 every 45s so we auto-upgrade back to QUIC/H3 once UDP recovers!
			if !s.directMode {
				lastRx := s.lastCtrlRxNs.Load()
				if lastRx > 0 && time.Since(time.Unix(0, lastRx)) > 32*time.Second {
					go s.rolloverEdgeControl()
				} else if !s.useH3.Load() && !s.isCleartext && !isDirectTCPOnlyPaaS(s.host) {
					nowNs := time.Now().UnixNano()
					if prev := s.lastH3TryNs.Load(); nowNs-prev >= int64(45*time.Second) {
						s.lastH3TryNs.Store(nowNs)
						go s.tryEdgeH3Upgrade()
					}
				}
			}
			// Periodic forward-secret epoch rekeying
			s.knobMu.RLock()
			rekeyMin := s.rekeyIntervalMin
			s.knobMu.RUnlock()
			if rekeyMin > 0 {
				s.epochMu.RLock()
				due := time.Since(s.lastRekeyAt) >= time.Duration(rekeyMin)*time.Minute
				s.epochMu.RUnlock()
				if due {
					s.initiateRekey()
				}
			}
		}
	}
}

func (s *ClientSession) initiateRekey() {
	s.epochMu.Lock()
	nextEp := s.curEpoch + 1
	var salt [32]byte
	if s.pendingEpoch == nextEp {
		// Reuse the exact pending salt on retry so client and server converge on one key.
		salt = s.pendingSalt
	} else {
		if _, err := rand.Read(salt[:]); err != nil {
			s.epochMu.Unlock()
			return
		}
		curKey := s.epochs[s.curEpoch]
		nextKey := DeriveNextEpoch(curKey, nextEp, salt)
		s.pendingEpoch = nextEp
		s.pendingSalt = salt
		s.pendingKey = nextKey
	}
	s.epochMu.Unlock()

	payload := make([]byte, 4+32)
	binary.BigEndian.PutUint32(payload[0:4], nextEp)
	copy(payload[4:], salt[:])
	select {
	case s.ctrlHiCh <- ctrlMsg{msgType: CtrlRekey, payload: payload}:
	default:
	}
}

// OpenStream opens a 0-RTT 1:1 Spectra TCP stream (native QUIC stream in Direct Mode,
// or 1:1 full-duplex H3/H2/REALITY stream in Edge/REALITY Mode).
func (s *ClientSession) OpenStream(ctx context.Context, host string, port uint16) (*Stream, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	s.epochMu.RLock()
	epNum := s.curEpoch
	epKey := s.epochs[epNum]
	s.epochMu.RUnlock()

	addr := Address{Host: host, Port: port}
	ctrlTr, _ := s.activeTransport.Load().(string)
	rec := &connRecEntry{
		id:               s.streamSeq.Add(1),
		host:             host,
		port:             port,
		transport:        "pending",
		controlTransport: ctrlTr,
		startedAt:        time.Now().Unix(),
	}
	s.recordConn(rec)
	s.activeStreams.Add(1)

	st, err := newClientStreamWithRecord(
		s.ctx,
		s,
		addr,
		epNum,
		epKey,
		s.cipherID,
		s.directMode,
		s.zeroCopyActive,
		s.currentShaper,
		rec,
		func(n int64) {
			s.txBytes.Add(uint64(n))
			rec.txBytes.Add(uint64(n))
		},
		func(n int64) {
			s.rxBytes.Add(uint64(n))
			rec.rxBytes.Add(uint64(n))
		},
		func() {
			s.activeStreams.Add(-1)
			rec.status.Store(1)
			s.maybeFlushPendingShadowProbe()
		},
	)
	if err != nil {
		s.activeStreams.Add(-1)
		rec.status.Store(1)
		s.maybeFlushPendingShadowProbe()
		return nil, err
	}
	return st, nil
}

// SendUDP transmits a UDP datagram with zero Head-of-Line blocking:
//   - Direct VPS QUIC: native RFC 9221 unreliable QUIC datagram (5-byte steady-state overhead!)
//   - Edge / REALITY / oversized UDP: dedicated priority UDP stream isolated from bulk TCP
func (s *ClientSession) SendUDP(flowID uint32, host string, port uint16, payload []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	addr := Address{Host: host, Port: port}

	// Fast path: Direct VPS RFC 9221 unreliable QUIC datagram!
	if s.datagramActive.Load() && len(payload) <= MaxUnreliableDatagramPayload {
		s.directMu.RLock()
		qc := s.directQC
		s.directMu.RUnlock()
		if qc != nil {
			full := s.txFlows.ShouldUseFullAddr(flowID, addr)
			wire, err := EncodeDatagram(flowID, addr, payload, full)
			if err == nil {
				if serr := qc.SendDatagram(wire); serr == nil {
					s.txBytes.Add(uint64(len(payload)))
					return nil
				}
			}
		}
	}

	// Priority UDP lane / control stream fallback
	buf := make([]byte, 4, 4+32+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], flowID)
	var err error
	buf, err = encodeAddress(buf, addr)
	if err != nil {
		return err
	}
	buf = append(buf, payload...)
	if len(buf) > MaxCtrlPayload {
		return errors.New("spectra: udp payload too large")
	}
	s.txBytes.Add(uint64(len(payload)))
	// Gaming Mode: mirror tiny critical UDP packets (<= 256B, non-DNS) across both H3/H2 UDP lanes
	// with receiver-side sequence deduplication to neutralize mobile/edge packet loss!
	if s.gamingMode.Load() && port != 53 && len(payload) <= 256 {
		seq := s.udpTxSeq.Add(1)
		dbuf := make([]byte, 4+len(buf))
		binary.BigEndian.PutUint32(dbuf[0:4], seq)
		copy(dbuf[4:], buf)
		msg := ctrlMsg{msgType: CtrlUDPDedup, payload: dbuf}
		select {
		case s.udpSendCh[0] <- msg:
		default:
		}
		select {
		case s.udpSendCh[1] <- msg:
		default:
		}
		return nil
	}
	// Isolate Express Interactive UDP (DNS, Gaming, VoIP, small QUIC control/ACKs) on Slot 0
	// away from Bulk UDP/443 media (YouTube/Instagram QUIC video) on Slot 1!
	slot := 0
	if port == 443 && len(payload) > 600 {
		slot = 1
	}
	select {
	case s.udpSendCh[slot] <- ctrlMsg{msgType: CtrlUDP, payload: buf}:
		return nil
	default:
		return nil
	}
}

// DatagramActive reports whether true unreliable RFC 9221 QUIC datagrams (Direct VPS) are active.
func (s *ClientSession) DatagramActive() bool {
	return s.datagramActive.Load()
}

func (s *ClientSession) SendConfigSync(payload []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	cp := append([]byte(nil), payload...)
	select {
	case s.ctrlHiCh <- ctrlMsg{msgType: CtrlSync, payload: cp}:
		return nil
	case <-s.ctx.Done():
		return ErrSessionClosed
	default:
		return nil
	}
}

func (s *ClientSession) SetHandlers(onUDP func(uint32, Address, []byte), onSync func([]byte)) {
	s.onUDP = onUDP
	s.onSync = onSync
}

func (s *ClientSession) SetPaddingMode(m string) {
	s.knobMu.Lock()
	if strings.TrimSpace(m) != "" {
		s.paddingMode = strings.ToLower(strings.TrimSpace(m))
	}
	s.knobMu.Unlock()
}

func (s *ClientSession) SetMorphMode(m string) {
	s.knobMu.Lock()
	if strings.TrimSpace(m) != "" {
		s.morphMode = strings.ToLower(strings.TrimSpace(m))
	}
	s.knobMu.Unlock()
}

func (s *ClientSession) SetWindowProfile(w string) {
	s.knobMu.Lock()
	if strings.TrimSpace(w) != "" {
		s.windowProfile = strings.ToLower(strings.TrimSpace(w))
		if s.windowProfile == "gaming" {
			s.gamingMode.Store(true)
		}
	}
	s.knobMu.Unlock()
}

func (s *ClientSession) SetGamingMode(enabled bool) {
	s.gamingMode.Store(enabled)
}

func (s *ClientSession) SetRekeyIntervalMin(min int) {
	s.knobMu.Lock()
	s.rekeyIntervalMin = min
	s.knobMu.Unlock()
}

func (s *ClientSession) currentShaper() PaddingShaper {
	s.knobMu.RLock()
	ps := PaddingShaper{PaddingMode: s.paddingMode, MorphMode: s.morphMode}
	s.knobMu.RUnlock()
	return ps
}

// ErrDirectRedialRequired signals that Direct Spectra roaming must synchronously redial a
// replacement session in ClientManager before the handoff may be reported as Connected.
var ErrDirectRedialRequired = errors.New("spectra: direct mode requires session redial")

func (s *ClientSession) resetRoamGeneration() {
	newGen := s.netGen.Add(1)
	s.rttPingSeen.Store(false)
	s.rttMs.Store(0)
	s.jitterMs.Store(0)
	s.h2WarmCWNDAtNs.Store(0)
	s.h3PreferLane1UntilNs.Store(0)
	s.cancelShadowProbe()
	carrier.InvalidateRecentTransportWinners()
	s.splitUploadConfirmed.Store(false)
	s.splitDownloadConfirmed.Store(false)
	s.splitUploadTransport.Store("")
	s.splitDownloadTransport.Store("")
	s.lastDataTransport.Store("")
	s.lastDataAtUnixMs.Store(0)
	s.h3FallbackReason.Store("")
	if s.hybridBrain != nil {
		s.hybridBrain.ResetForGeneration(newGen)
	}
	s.edgeMetrics.ResetForGeneration(newGen)
	s.h3DataErrs.Store(0)
	s.lastH3WarmNs.Store(0)
	s.lastH2WarmNs.Store(0)
}

// SplitLegsConfirmed reports whether split-domain upload and download legs have been confirmed
// in the active network generation.
func (s *ClientSession) SplitLegsConfirmed() (ul, dl bool) {
	if !s.splitDomain {
		return false, false
	}
	return s.splitUploadConfirmed.Load(), s.splitDownloadConfirmed.Load()
}

func (s *ClientSession) TriggerRoaming() {
	if s.closed.Load() {
		return
	}
	// Reset generation & rolling windows synchronously so callers observing post-roam
	// generation immediately after TriggerRoaming() never see stale pre-roam state.
	s.resetRoamGeneration()
	go func() {
		if err := s.triggerRoamingSync(s.ctx, true); err != nil && !s.closed.Load() && s.onDead != nil {
			s.onDead()
		}
	}()
}

// TriggerRoamingSync synchronously completes (or joins) authenticated edge resumption on the new
// network interface, returning nil ONLY after resume succeeds. In Direct VPS mode, returns
// ErrDirectRedialRequired so ClientManager synchronously waits for a verified replacement session.
func (s *ClientSession) TriggerRoamingSync(ctx context.Context) error {
	return s.triggerRoamingSync(ctx, false)
}

func (s *ClientSession) triggerRoamingSync(ctx context.Context, alreadyReset bool) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	if ctx == nil {
		ctx = s.ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !alreadyReset {
		s.resetRoamGeneration()
	}

	if s.directMode {
		return ErrDirectRedialRequired
	}

	// Join an equivalent in-flight edge reconnect; if this call superseded the prior roam
	// (new netGen/roamSeq), NEVER inherit the superseded attempt's stale nil or eviction error —
	// wait for it to unwind, then dial fresh on the new network!
	myNetGen := s.netGen.Load()
	var waitCh chan struct{}
	for {
		s.roamMu.Lock()
		if s.closed.Load() {
			s.roamMu.Unlock()
			return ErrSessionClosed
		}
		if s.roamActive && s.roamWait != nil {
			prevWait := s.roamWait
			prevSeq := s.roamSeq
			s.roamMu.Unlock()
			var sDone <-chan struct{}
			if s.ctx != nil {
				sDone = s.ctx.Done()
			}
			select {
			case <-prevWait:
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if s.closed.Load() {
					return ErrSessionClosed
				}
				// If we bumped netGen (!alreadyReset) or prevSeq was started before our netGen,
				// always loop and dial fresh on the new network rather than inheriting stale results.
				if !alreadyReset || prevSeq < myNetGen {
					continue
				}
				s.roamMu.Lock()
				err := s.roamErr
				s.roamMu.Unlock()
				if err == nil {
					return nil
				}
				if errors.Is(err, context.Canceled) {
					continue
				}
				return err
			case <-ctx.Done():
				return ctx.Err()
			case <-sDone:
				return ErrSessionClosed
			}
		}
		waitCh = make(chan struct{})
		s.roamActive = true
		s.roamSeq = myNetGen
		s.roamWait = waitCh
		s.roamErr = nil
		s.reconnecting.Store(true)
		s.roamMu.Unlock()
		break
	}

	var resErr error
	defer func() {
		s.roamMu.Lock()
		s.roamErr = resErr
		s.roamActive = false
		s.reconnecting.Store(false)
		close(waitCh)
		s.roamMu.Unlock()
	}()

	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	opCtx, opCancel := context.WithCancel(baseCtx)
	stopBridge := context.AfterFunc(ctx, opCancel)
	defer func() {
		stopBridge()
		opCancel()
	}()

	dctx, dcancel := context.WithTimeout(opCtx, 6*time.Second)
	defer dcancel()
	ep := s.currentEndpoint()
	plan := s.effectivePolicy()
	wantH3 := plan.AllowsH3Probe()
	resumeFn := s.dialEdgeResumeAdaptive
	if s.edgeResumeFn != nil {
		resumeFn = s.edgeResumeFn
	}
	if err := resumeFn(dctx, wantH3); err != nil {
		if opCtx.Err() != nil {
			resErr = opCtx.Err()
		} else {
			resErr = err
		}
		return resErr
	}
	if s.closed.Load() || opCtx.Err() != nil {
		resErr = ErrSessionClosed
		if opCtx.Err() != nil {
			resErr = opCtx.Err()
		}
		return resErr
	}
	if s.edgeResumeFn == nil {
		s.sendPingNow()
		go func() {
			t := time.NewTimer(120 * time.Millisecond)
			defer t.Stop()
			select {
			case <-t.C:
				if !s.closed.Load() {
					s.sendPingNow()
				}
			case <-s.ctx.Done():
			}
		}()
		go s.openPriorityUDPLane(0)
		go s.openPriorityUDPLane(1)
		if !s.splitDomain && plan.AllowH3 && s.useH3.Load() {
			go carrier.PrewarmSharedH3Lane(ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn, 1)
		}
		if !s.splitDomain && plan.AllowH2 {
			carrier.PrewarmSharedH2Lane(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 0)
			carrier.PrewarmSharedH2Lane(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 1)
		}
	}
	resErr = nil
	return nil
}

// NewRoamTestSession builds a minimal Spectra ClientSession (Edge or Direct) for roaming unit tests.
func NewRoamTestSession(directMode bool, resumeHook func(ctx context.Context, preferH3 bool) error) (*ClientSession, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &ClientSession{
		ctx:          ctx,
		cancel:       cancel,
		directMode:   directMode,
		dialTimeout:  5 * time.Second,
		edgeResumeFn: resumeHook,
	}
	return s, func() {
		s.closed.Store(true)
		cancel()
	}
}

func (s *ClientSession) ID() [16]byte { return s.sid }

func (s *ClientSession) ECHInfo() (bool, string) {
	acc, pub, _ := carrier.ActiveECHInfo(carrier.EffectiveSNI(s.currentEndpoint(), s.host))
	return acc, pub
}

func (s *ClientSession) IsAlive() bool {
	if s == nil || s.closed.Load() {
		return false
	}
	if s.reconnecting.Load() {
		return true
	}
	s.ctrlMu.Lock()
	ok := s.ctrl != nil && !s.ctrl.closed.Load()
	s.ctrlMu.Unlock()
	return ok
}

func (s *ClientSession) recordConn(rec *connRecEntry) {
	s.recMu.Lock()
	s.records = append(s.records, rec)
	if len(s.records) > 40 {
		s.records = s.records[len(s.records)-40:]
	}
	s.recMu.Unlock()
}

func (s *ClientSession) RecentConns() []ConnRecord {
	s.recMu.Lock()
	out := make([]ConnRecord, 0, len(s.records))
	for i := len(s.records) - 1; i >= 0; i-- {
		r := s.records[i]
		st := "open"
		if r.status.Load() == 1 {
			st = "closed"
		}
		tr, ctrlTr, ulTr, dlTr := r.snapshotTransports()
		out = append(out, ConnRecord{
			ID:                r.id,
			Host:              r.host,
			Port:              r.port,
			Transport:         tr,
			ControlTransport:  ctrlTr,
			UploadTransport:   ulTr,
			DownloadTransport: dlTr,
			Status:            st,
			StartedAt:         r.startedAt,
			TxBytes:           r.txBytes.Load(),
			RxBytes:           r.rxBytes.Load(),
		})
	}
	s.recMu.Unlock()
	return out
}

// EdgeMetrics returns a passive aggregate snapshot of Spectra Edge timings and lane counts.
func (s *ClientSession) EdgeMetrics() EdgeMetricsSnapshot {
	if s == nil {
		return EdgeMetricsSnapshot{}
	}
	var h3S, h3B [3]int32
	for i := 0; i < 3; i++ {
		h3S[i] = s.laneStreams[i].Load()
		h3B[i] = s.laneBulk[i].Load()
	}
	var h2S, h2B [4]int32
	for i := 0; i < 4; i++ {
		h2S[i] = s.h2LaneStreams[i].Load()
		h2B[i] = s.h2LaneBulk[i].Load()
	}
	return s.edgeMetrics.Snapshot(s.netGen.Load(), h3S, h3B, h2S, h2B)
}

func (s *ClientSession) Stats(failovers uint64) EngineStats {
	s.epochMu.RLock()
	epNum := s.curEpoch
	s.epochMu.RUnlock()
	s.knobMu.RLock()
	wp := s.windowProfile
	epName := s.ep.Name
	s.knobMu.RUnlock()
	tr, _ := s.activeTransport.Load().(string)
	um, _ := s.udpMode.Load().(string)
	if epName == "" {
		epName = s.host
	}
	em := s.EdgeMetrics()
	var activeH3, activeH2 int
	for _, n := range em.ActiveH3LaneStreams {
		if n > 0 {
			activeH3 += int(n)
		}
	}
	for _, n := range em.ActiveH2LaneStreams {
		if n > 0 {
			activeH2 += int(n)
		}
	}
	activeStreams := int(s.activeStreams.Load())
	var dataTr string
	switch {
	case s.directMode && !s.realityActive:
		if activeStreams > 0 {
			dataTr = "direct-quic"
		} else {
			dataTr = "idle"
		}
	case s.directMode && s.realityActive:
		if activeStreams > 0 {
			dataTr = "reality-h2"
		} else {
			dataTr = "idle"
		}
	case activeH3 > 0 && activeH2 > 0:
		dataTr = "h3+h2"
	case activeH3 > 0:
		dataTr = "h3"
	case activeH2 > 0:
		dataTr = "h2"
	default:
		dataTr = "idle"
	}
	lastDataTr, _ := s.lastDataTransport.Load().(string)
	fbReason, _ := s.h3FallbackReason.Load().(string)
	splitULTr, _ := s.splitUploadTransport.Load().(string)
	splitDLTr, _ := s.splitDownloadTransport.Load().(string)
	rttMs := s.rttMs.Load()
	if !s.rttPingSeen.Load() {
		rttMs = 0
	}
	plan := s.effectivePolicy()
	return EngineStats{
		Endpoint:                epName,
		Transport:               tr,
		UDPMode:                 um,
		ZeroCopyActive:          s.zeroCopyActive,
		RealityActive:           s.realityActive,
		Cipher:                  CipherName(s.cipherID),
		PQActive:                s.pqActive,
		PQLevel:                 s.pqLevel,
		RatchetEpoch:            epNum,
		HandshakeMs:             s.handshakeMs,
		ActiveStreams:           activeStreams,
		RTTMs:                   rttMs,
		JitterMs:                s.jitterMs.Load(),
		TxBytes:                 s.txBytes.Load(),
		RxBytes:                 s.rxBytes.Load(),
		Failovers:               failovers,
		WindowProfile:           wp,
		ActiveH3Streams:         activeH3,
		ActiveH2Streams:         activeH2,
		DataTransport:           dataTr,
		LastDataTransport:       lastDataTr,
		LastDataAtMs:            s.lastDataAtUnixMs.Load(),
		DataOpensH3:             em.DataOpensH3,
		DataOpensH2:             em.DataOpensH2,
		DataFallbacksToH2:       em.DataFallbacksToH2,
		H3FallbackReason:        fbReason,
		ResolvedOuterPolicy:     plan.OuterPolicy,
		NetworkGeneration:       s.netGen.Load(),
		SplitUploadTransport:    splitULTr,
		SplitDownloadTransport:  splitDLTr,
		ShadowProbesStartedH3:   em.ShadowProbesStartedH3,
		ShadowProbesStartedH2:   em.ShadowProbesStartedH2,
		ShadowProbesSucceeded:   em.ShadowProbesSucceeded,
		ShadowProbesTimedOut:    em.ShadowProbesTimedOut,
		ShadowProbesUnsupported: em.ShadowProbesUnsupported,
		ShadowProbeBytesRx:      em.ShadowProbeBytesRx,
	}
}

func (s *ClientSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.cancelShadowProbe()
		s.cancel()
		s.ctrlMu.Lock()
		cp := s.ctrl
		s.ctrl = nil
		s.ctrlMu.Unlock()
		if cp != nil {
			cp.close()
		}
		s.udpLaneMu.Lock()
		ul0, ul1 := s.udpLanes[0], s.udpLanes[1]
		s.udpLanes[0], s.udpLanes[1] = nil, nil
		s.udpLaneMu.Unlock()
		if ul0 != nil {
			ul0.close()
		}
		if ul1 != nil {
			ul1.close()
		}
		s.directMu.Lock()
		qc, qtr, uc := s.directQC, s.directQTr, s.directUDPConn
		s.directQC, s.directQTr, s.directUDPConn = nil, nil, nil
		s.directMu.Unlock()
		if qc != nil {
			_ = qc.CloseWithError(0, "session-close")
		}
		if qtr != nil {
			_ = qtr.Close()
		}
		if uc != nil {
			_ = uc.Close()
		}
		s.realityMu.Lock()
		rtrs := s.realityH2
		s.realityH2 = [4]*http2.Transport{}
		s.realityMu.Unlock()
		for _, rtr := range rtrs {
			if rtr != nil {
				rtr.CloseIdleConnections()
			}
		}
	})
	return nil
}

// ProbeEndpointDetail performs a live Spectra handshake probe for Android Protocol Benchmark.
func ProbeEndpointDetail(ctx context.Context, ep carrier.Endpoint, hsCfg HandshakeConfig, timeout time.Duration) (ms int64, activeTr string, pqOK bool, echOK bool, err error) {
	t0 := time.Now()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	qs, err := DialSession(pctx, ep, hsCfg, timeout, nil)
	if err != nil {
		return 0, "", false, false, err
	}
	st := qs.Stats(0)
	echAcc, _ := qs.ECHInfo()
	_ = qs.Close()
	return time.Since(t0).Milliseconds(), st.Transport, st.PQActive, echAcc, nil
}
