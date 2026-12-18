package quanta

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

// ConnRecord records an active or recently closed 1:1 Quanta stream for Connection Inspector telemetry.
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

// EngineStats is the live telemetry snapshot for a Quanta client or server session.
type EngineStats struct {
	Endpoint                string `json:"endpoint"`
	Transport               string `json:"active_transport"` // "quanta-h3" or "quanta-h2"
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

type ctrlPipe struct {
	ctx     context.Context
	cancel  context.CancelFunc
	pr      *io.PipeReader
	pw      *io.PipeWriter
	dlBody  io.ReadCloser
	sc      *StreamCipher
	h3Lease *carrier.SharedH3Lease
	h2Lease *carrier.SharedH2Lease
	txBytes atomic.Int64
	writeMu sync.Mutex
	closed  atomic.Bool
}

func (c *ctrlPipe) close() {
	if c == nil || !c.closed.CompareAndSwap(false, true) {
		return
	}
	if c.cancel != nil {
		c.cancel()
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
	n, err := c.pw.Write(wire)
	if n > 0 {
		c.txBytes.Add(int64(n))
	}
	return err
}

// ClientSession manages one Aether-Quanta 1:1 Zero-Mux session over a single shared QUIC/H3 (or H2) connection.
type ClientSession struct {
	ep                     carrier.Endpoint
	baseURL                string
	host                   string
	port                   string
	isCleartext            bool
	isDirect               bool
	splitDomain            bool
	netGen                 atomic.Uint64
	splitUploadConfirmed   atomic.Bool
	splitDownloadConfirmed atomic.Bool
	lastDataTransport      atomic.Value // "" | "h3" | "h2"
	lastDataAtUnixMs       atomic.Int64
	h3FallbackReason       atomic.Value // "" | "policy_require_h2" | "endpoint_cleartext" | "endpoint_tcp_only_paas" | "h3_dial_failed" | "control_resume_h2_fallback"
	splitUploadTransport   atomic.Value // "" | "h3" | "h2"
	splitDownloadTransport atomic.Value // "" | "h3" | "h2"
	dataOpensH3            atomic.Uint64
	dataOpensH2            atomic.Uint64
	dataFallbacksToH2      atomic.Uint64
	ulEp                   carrier.Endpoint
	ulBaseURL              string
	ulHost                 string
	ulPort                 string
	ulCleartext            bool
	dlEp                   carrier.Endpoint
	dlBaseURL              string
	dlHost                 string
	dlPort                 string
	dlCleartext            bool
	psk                    []byte
	hsCfg                  HandshakeConfig
	dialTimeout            time.Duration

	sid             [16]byte
	cipherID        byte
	pqActive        bool
	pqLevel         string
	handshakeMs     int64
	useH3           atomic.Bool
	activeTransport atomic.Value // "quanta-h3" | "quanta-h2"
	h3LaneRR        atomic.Uint64
	h2LaneRR        atomic.Uint64
	laneStreams     [3]atomic.Int32
	laneBulk        [3]atomic.Int32
	lane2Warming    atomic.Bool
	lastH3WarmNs    atomic.Int64
	h2LaneStreams   [4]atomic.Int32
	h2LaneBulk      [4]atomic.Int32
	h2Warming       atomic.Bool
	lastH2WarmNs    atomic.Int64
	hybridBrain     *carrier.HybridTransportBrain

	// Opt-in bounded internal shadow probe state (zero activity when disabled)
	probeUnsupported        atomic.Bool
	probeMu                 sync.Mutex
	probeEpoch              uint64
	probeID                 uint64
	probeCancel             context.CancelFunc
	probePending            bool
	probePendingEpoch       uint64
	probePendingGen         uint64
	probePendingH3          bool
	probePendingSince       time.Time
	probePendingTimer       *time.Timer
	h2WarmCWNDLane          atomic.Int32
	h2WarmCWNDAtNs          atomic.Int64
	h3PreferLane1UntilNs    atomic.Int64
	shadowProbeMode         atomic.Int32
	h2CWNDReuseMode         atomic.Int32
	shadowProbesStartedH3   atomic.Uint64
	shadowProbesStartedH2   atomic.Uint64
	shadowProbesSucceeded   atomic.Uint64
	shadowProbesTimedOut    atomic.Uint64
	shadowProbesUnsupported atomic.Uint64
	shadowProbeBytesRx      atomic.Uint64

	// Optional unit-test dialer hooks (nil in production -> calls core/carrier directly).
	acquireH3LaneFn  func(context.Context, carrier.Endpoint, string, string, time.Duration, int, int) (*carrier.SharedH3Lease, error)
	acquireH2LaneFn  func(carrier.Endpoint, string, string, bool, time.Duration, int, int) *carrier.SharedH2Lease
	acquireH3SplitFn func(context.Context, carrier.Endpoint, string, string, time.Duration, int) (*carrier.SharedH3Lease, error)
	acquireH2SplitFn func(carrier.Endpoint, string, string, bool, time.Duration, int) *carrier.SharedH2Lease
	dialControlFn    func(context.Context, bool, byte) (*ctrlPipe, [32]byte, bool, bool, error)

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
	reconnecting atomic.Bool
	roamMu       sync.Mutex
	roamActive   bool
	roamSeq      uint64
	roamWait     chan struct{}
	roamErr      error
	ctrlHiCh     chan ctrlMsg // High-priority: Ping, Pong, Sync, Rekey, DNS (53), small gaming/VoIP UDP
	ctrlSendCh   chan ctrlMsg // Bulk UDP (e.g. YouTube QUIC UDP/443)
	lastCtrlRxNs atomic.Int64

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
	streamSeq     atomic.Uint32

	recMu   sync.Mutex
	records []*connRecEntry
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
	status            atomic.Int32 // 0 = open, 1 = closed
	txBytes           atomic.Uint64
	rxBytes           atomic.Uint64
}

func shortQuantaLegLabel(tr string) string {
	return strings.TrimPrefix(tr, "quanta-")
}

func formatQuantaSplitTransport(ul, dl string) string {
	if ul != "" && dl != "" {
		if ul == dl {
			return dl
		}
		return "quanta-ul:" + shortQuantaLegLabel(ul) + "/dl:" + shortQuantaLegLabel(dl)
	}
	if dl != "" {
		return "quanta-dl:" + shortQuantaLegLabel(dl)
	}
	if ul != "" {
		return "quanta-ul:" + shortQuantaLegLabel(ul)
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
	r.transport = formatQuantaSplitTransport(r.uploadTransport, r.downloadTransport)
	r.mu.Unlock()
}

func (r *connRecEntry) setSplitDownloadTransport(tr string) {
	if r == nil || tr == "" {
		return
	}
	r.mu.Lock()
	r.downloadTransport = tr
	r.transport = formatQuantaSplitTransport(r.uploadTransport, r.downloadTransport)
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

func buildQuantaBaseURL(ep carrier.Endpoint) (string, *url.URL, string, string, bool, error) {
	raw := carrier.ResolveEndpointURL(ep.URL, ep.CustomPath)
	u, err := url.Parse(raw)
	if err != nil {
		return "", nil, "", "", false, err
	}
	switch strings.ToLower(u.Scheme) {
	case "wss", "":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, "/q") {
		p += "/q"
	}
	u.Path = p
	u.RawQuery = ""

	host := u.Hostname()
	port := u.Port()
	isClear := strings.EqualFold(u.Scheme, "http")
	if port == "" {
		if isClear {
			port = "80"
		} else {
			port = "443"
		}
	}
	return u.String(), u, host, port, isClear, nil
}

func isDirectOriginHost(host string, isClear bool) bool {
	if isClear {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(host))
	return strings.HasSuffix(low, ".railway.app") ||
		strings.HasSuffix(low, ".up.railway.app") ||
		strings.HasSuffix(low, ".onrender.com") ||
		low == "localhost" || low == "127.0.0.1" || low == "::1"
}

func resolveQuantaPlan(ep carrier.Endpoint, host string, isClear bool) transportpolicy.Plan {
	low := strings.ToLower(strings.TrimSpace(host))
	tcpOnly := strings.HasSuffix(low, ".railway.app") || strings.HasSuffix(low, ".onrender.com")
	return transportpolicy.Resolve(transportpolicy.Input{
		ProfileTransport:  "quanta",
		OuterPolicy:       ep.OuterPolicy,
		LegacyALPNMode:    ep.ALPNMode,
		URL:               ep.URL,
		Host:              host,
		DomainMode:        ep.DomainMode,
		UploadURL:         ep.UploadURL,
		DownloadURL:       ep.DownloadURL,
		IsCleartext:       isClear,
		DirectTCPOnlyPaaS: tcpOnly,
	})
}

func resolveQuantaLegPlan(parentPlan transportpolicy.Plan, legEp carrier.Endpoint, legHost string, legIsClear bool) transportpolicy.Plan {
	low := strings.ToLower(strings.TrimSpace(legHost))
	tcpOnly := strings.HasSuffix(low, ".railway.app") || strings.HasSuffix(low, ".onrender.com")
	outer := legEp.OuterPolicy
	if strings.TrimSpace(outer) == "" {
		outer = parentPlan.OuterPolicy
	}
	return transportpolicy.Resolve(transportpolicy.Input{
		ProfileTransport:  "quanta",
		OuterPolicy:       outer,
		LegacyALPNMode:    legEp.ALPNMode,
		URL:               legEp.URL,
		Host:              legHost,
		IsCleartext:       legIsClear,
		DirectTCPOnlyPaaS: tcpOnly,
	})
}

func (s *ClientSession) effectivePolicy() transportpolicy.Plan {
	return resolveQuantaPlan(s.currentEndpoint(), s.host, s.isCleartext)
}

func candidateTransports(ep carrier.Endpoint, host string, isClear bool) []bool {
	plan := resolveQuantaPlan(ep, host, isClear)
	if !plan.Valid {
		return nil
	}
	return plan.CandidateTryH3()
}

// DialSession connects a new Aether-Quanta 1:1 Zero-Mux session (trying H3 QUIC first, then H2).
// Returns ErrUnsupportedEdge if the edge (e.g., Cloudflare Worker) buffers POST bodies and cannot
// sustain full-duplex direct streams, allowing ClientManager to fall back cleanly to Aether-Strata.
func DialSession(
	ctx context.Context,
	ep carrier.Endpoint,
	hsCfg HandshakeConfig,
	timeout time.Duration,
	onDead func(),
) (*ClientSession, error) {
	if len(hsCfg.PSK) == 0 {
		return nil, ErrAuthFailed
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	ep = carrier.ResolveEndpointPersona(ep)
	if ep.PSK == "" {
		ep.PSK = string(hsCfg.PSK)
	}
	baseURL, _, host, port, isClear, err := buildQuantaBaseURL(ep)
	if err != nil {
		return nil, err
	}
	var splitDom bool
	var ulEp, dlEp carrier.Endpoint
	var ulBase, ulHost, ulPort, dlBase, dlHost, dlPort string
	var ulClear, dlClear bool
	if ep.IsSplitDomain() {
		ulEp = carrier.ResolveEndpointPersona(ep.EndpointForUpload())
		dlEp = carrier.ResolveEndpointPersona(ep.EndpointForDownload())
		if ulEp.PSK == "" {
			ulEp.PSK = string(hsCfg.PSK)
		}
		if dlEp.PSK == "" {
			dlEp.PSK = string(hsCfg.PSK)
		}
		if ub, _, uh, up, uc, uerr := buildQuantaBaseURL(ulEp); uerr == nil {
			if db, _, dh, dp, dc, derr := buildQuantaBaseURL(dlEp); derr == nil {
				splitDom = true
				ulBase, ulHost, ulPort, ulClear = ub, uh, up, uc
				dlBase, dlHost, dlPort, dlClear = db, dh, dp, dc
			}
		}
	}

	plan := resolveQuantaPlan(ep, host, isClear)
	if !plan.Valid {
		return nil, fmt.Errorf("%w (%s): %s", ErrInvalidPolicy, plan.ErrorCode, plan.ErrorMessage)
	}
	if splitDom {
		if ulPlan := resolveQuantaLegPlan(plan, ulEp, ulHost, ulClear); !ulPlan.Valid {
			return nil, fmt.Errorf("%w (upload leg %s): %s", ErrInvalidPolicy, ulPlan.ErrorCode, ulPlan.ErrorMessage)
		}
		if dlPlan := resolveQuantaLegPlan(plan, dlEp, dlHost, dlClear); !dlPlan.Valid {
			return nil, fmt.Errorf("%w (download leg %s): %s", ErrInvalidPolicy, dlPlan.ErrorCode, dlPlan.ErrorMessage)
		}
	}

	if !isClear {
		preCtx, preCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		_ = carrier.ResolveEndpointDialAddr(preCtx, ep, host, port)
		preCancel()
	}

	var sid [16]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}

	sctx, scancel := context.WithCancel(context.Background())
	sess := &ClientSession{
		ep:               ep,
		baseURL:          baseURL,
		host:             host,
		port:             port,
		isCleartext:      isClear,
		isDirect:         isDirectOriginHost(host, isClear),
		splitDomain:      splitDom,
		ulEp:             ulEp,
		ulBaseURL:        ulBase,
		ulHost:           ulHost,
		ulPort:           ulPort,
		ulCleartext:      ulClear,
		dlEp:             dlEp,
		dlBaseURL:        dlBase,
		dlHost:           dlHost,
		dlPort:           dlPort,
		dlCleartext:      dlClear,
		psk:              append([]byte(nil), hsCfg.PSK...),
		hsCfg:            hsCfg,
		dialTimeout:      timeout,
		sid:              sid,
		cipherID:         hsCfg.CipherID,
		pqLevel:          acrypto.NormalizePQLevel(hsCfg.PQLevel, hsCfg.PQLevel != "off"),
		curEpoch:         1,
		epochs:           make(map[uint32][32]byte, 4),
		lastRekeyAt:      time.Now(),
		paddingMode:      "balanced",
		morphMode:        "off",
		windowProfile:    "auto",
		rekeyIntervalMin: 5,
		ctrlHiCh:         make(chan ctrlMsg, 128),
		ctrlSendCh:       make(chan ctrlMsg, 128),
		hybridBrain:      carrier.NewHybridTransportBrain(),
		ctx:              sctx,
		cancel:           scancel,
		onDead:           onDead,
	}
	if hsCfg.Tuning.Present {
		if hsCfg.Tuning.PaddingMode != "" {
			sess.paddingMode = hsCfg.Tuning.PaddingMode
		}
		if hsCfg.Tuning.MorphMode != "" {
			sess.morphMode = hsCfg.Tuning.MorphMode
		}
		if hsCfg.Tuning.WindowProfile != "" {
			sess.windowProfile = hsCfg.Tuning.WindowProfile
		}
	}

	if splitDom {
		sess.hybridBrain.SetRouteKey(fmt.Sprintf("quanta|%s:%s|%s|%s|%s",
			strings.ToLower(dlHost), dlPort, strings.ToLower(carrier.EffectiveSNI(dlEp, dlHost)),
			strings.TrimSpace(dlEp.ResolveIP), strings.TrimSpace(dlEp.BindInterface)))
	} else {
		sess.hybridBrain.SetRouteKey(fmt.Sprintf("quanta|%s:%s|%s|%s|%s",
			strings.ToLower(host), port, strings.ToLower(carrier.EffectiveSNI(ep, host)),
			strings.TrimSpace(ep.ResolveIP), strings.TrimSpace(ep.BindInterface)))
	}
	candidates := plan.CandidateTryH3()
	var lastErr error
	var sawEdgeReject bool
	var h3DialFailed bool
	t0 := time.Now()

	for _, tryH3 := range candidates {
		protoTag := "quanta-h2"
		if tryH3 {
			protoTag = "quanta-h3"
		}
		// Skip cached-unsupported edge mode if another candidate exists
		if len(candidates) > 1 && carrier.StreamOneState(host, protoTag) < 0 {
			sawEdgeReject = true
			if tryH3 {
				h3DialFailed = true
			}
			continue
		}
		cp, master, pqAct, edgeRejected, derr := sess.dialControl(ctx, tryH3, ModeNewSession)
		if derr == nil {
			carrier.RecordStreamOne(host, protoTag, true)
			sess.handshakeMs = time.Since(t0).Milliseconds()
			sess.masterSecret = master
			sess.epochs[1] = master
			sess.pqActive = pqAct
			sess.useH3.Store(tryH3)
			sess.activeTransport.Store(protoTag)
			switch {
			case tryH3:
				sess.h3FallbackReason.Store("")
			case h3DialFailed:
				sess.h3FallbackReason.Store("h3_dial_failed")
			case plan.RequireH2:
				sess.h3FallbackReason.Store("policy_require_h2")
			case sess.isCleartext:
				sess.h3FallbackReason.Store("endpoint_cleartext")
			case strings.HasSuffix(strings.ToLower(sess.host), ".railway.app") || strings.HasSuffix(strings.ToLower(sess.host), ".onrender.com"):
				sess.h3FallbackReason.Store("endpoint_tcp_only_paas")
			}
			sess.ctrl = cp
			sess.lastCtrlRxNs.Store(time.Now().UnixNano())

			go sess.ctrlReadLoop(cp)
			go sess.ctrlWriteLoop()
			go sess.pingAndRekeyLoop()
			if !sess.splitDomain {
				if plan.AllowH3 && tryH3 {
					carrier.PrewarmSharedH3Lane(sess.ep, sess.host, sess.port, sess.dialTimeout, MaxStreamsPerSharedConn, 1)
				}
				if plan.AllowH2 {
					carrier.PrewarmSharedH2Lane(sess.ep, sess.host, sess.port, sess.isCleartext, sess.dialTimeout, MaxStreamsPerSharedConn, 0)
					carrier.PrewarmSharedH2Lane(sess.ep, sess.host, sess.port, sess.isCleartext, sess.dialTimeout, MaxStreamsPerSharedConn, 1)
				}
			}
			return sess, nil
		}
		lastErr = derr
		// NEVER negative-cache edge capability when the caller cancelled/timed out!
		if ctx.Err() != nil {
			break
		}
		if tryH3 {
			h3DialFailed = true
		}
		if edgeRejected {
			sawEdgeReject = true
			carrier.RecordStreamOne(host, protoTag, false)
		}
	}

	scancel()
	if sawEdgeReject {
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedEdge, lastErr)
	}
	if lastErr == nil {
		lastErr = ErrUnsupportedEdge
	}
	return nil, lastErr
}

// ProbeEndpoint performs a lightweight 1-RTT Quanta control-stream handshake + ping RTT measurement
// for the 7-protocol Diagnostic Benchmarker, then closes cleanly.
// ProbeEndpointDetail dials Quanta and returns real handshake RTT, mode, negotiated PQ, and ECH state.
func ProbeEndpointDetail(ctx context.Context, ep carrier.Endpoint, hsCfg HandshakeConfig, timeout time.Duration) (rttMs int64, mode string, pqActive, echAccepted bool, err error) {
	t0 := time.Now()
	sess, err := DialSession(ctx, ep, hsCfg, timeout, nil)
	if err != nil {
		return 0, "", false, false, err
	}
	defer sess.Close()
	mode = sess.ActiveTransport()
	pqActive = sess.pqActive
	echAccepted, _ = sess.ECHInfo()

	_ = sess.sendPingNow()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if r := sess.rttMs.Load(); r > 0 {
			return r, mode, pqActive, echAccepted, nil
		}
		select {
		case <-ctx.Done():
			return time.Since(t0).Milliseconds(), mode, pqActive, echAccepted, nil
		case <-time.After(25 * time.Millisecond):
		}
	}
	ms := sess.handshakeMs
	if ms < 1 {
		ms = time.Since(t0).Milliseconds()
	}
	return ms, mode, pqActive, echAccepted, nil
}

func ProbeEndpoint(ctx context.Context, ep carrier.Endpoint, hsCfg HandshakeConfig, timeout time.Duration) (rttMs int64, mode string, err error) {
	rttMs, mode, _, _, err = ProbeEndpointDetail(ctx, ep, hsCfg, timeout)
	return rttMs, mode, err
}

func (s *ClientSession) currentEndpoint() carrier.Endpoint {
	s.knobMu.RLock()
	ep := s.ep
	s.knobMu.RUnlock()
	return ep
}

func (s *ClientSession) currentSplitEndpoints() (ul, dl carrier.Endpoint) {
	s.knobMu.RLock()
	ul, dl = s.ulEp, s.dlEp
	s.knobMu.RUnlock()
	return ul, dl
}

func (s *ClientSession) ctrlURL() string {
	ep := s.currentEndpoint()
	u := s.baseURL
	if ep.TOTPEnabled {
		u = carrier.RefreshTOTPURL(u, ep, "/q")
	}
	return u + "?m=ctrl"
}

func (s *ClientSession) dataURL() string {
	ep := s.currentEndpoint()
	u := s.baseURL
	if ep.TOTPEnabled {
		u = carrier.RefreshTOTPURL(u, ep, "/q")
	}
	return u + "?m=s"
}

func (s *ClientSession) probeURL() string {
	ep := s.currentEndpoint()
	return s.probeURLFor(s.baseURL, ep)
}

func (s *ClientSession) probeURLFor(base string, ep carrier.Endpoint) string {
	u := base
	if ep.TOTPEnabled {
		u = carrier.RefreshTOTPURL(u, ep, "/q")
	}
	return u + "?m=p"
}

func (s *ClientSession) dialControl(
	ctx context.Context,
	useH3 bool,
	mode byte,
) (cp *ctrlPipe, masterSecret [32]byte, pqActive bool, edgeRejected bool, err error) {
	dialTO := s.dialTimeout
	if dialTO <= 0 {
		dialTO = 8 * time.Second
	}

	var h3Lease *carrier.SharedH3Lease
	var h2Lease *carrier.SharedH2Lease

	// Phase 1: Establish underlying shared QUIC / H2 transport using FULL dialTimeout (ECH + cold QUIC friendly!)
	ep := s.currentEndpoint()
	if useH3 {
		dctx, dcancel := context.WithTimeout(ctx, dialTO)
		h3Lease, err = carrier.AcquireSharedH3WithLimit(dctx, ep, s.host, s.port, dialTO, MaxStreamsPerSharedConn)
		dcancel()
		if err != nil {
			return nil, masterSecret, false, false, err
		}
	} else {
		h2Lease = carrier.AcquireSharedH2WithLimit(ep, s.host, s.port, s.isCleartext, dialTO, MaxStreamsPerSharedConn)
	}

	cleanupLease := func() {
		if h3Lease != nil {
			h3Lease.Release()
		}
		if h2Lease != nil {
			h2Lease.Release()
		}
	}

	// Build opaque ClientHandshake
	s.epochMu.RLock()
	resumeKey := s.masterSecret
	s.epochMu.RUnlock()
	hsWire, hsState, herr := BuildClientHandshake(s.hsCfg, mode, s.sid, resumeKey)
	if herr != nil {
		cleanupLease()
		return nil, masterSecret, false, false, herr
	}

	// Phase 2: Open full-duplex POST /q?m=ctrl stream with strict 3.2s probe timeout
	streamCtx, streamCancel := context.WithCancel(s.ctx)
	pr, pw := io.Pipe()
	req, rerr := http.NewRequestWithContext(streamCtx, http.MethodPost, s.ctrlURL(), pr)
	if rerr != nil {
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		cleanupLease()
		return nil, masterSecret, false, false, rerr
	}
	carrier.ApplyStealthHeaders(req.Header, ep)
	carrier.ApplyHostHeader(req, ep)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Cache-Control", "no-store, no-transform")

	// Phase 2: Open full-duplex POST /q?m=ctrl stream.
	// On H3, QUIC+ECH already finished in Phase 1 so 3.2s is generous; on H2, AcquireSharedH2 dials lazily
	// (DNS + ECH + Fragmentation + uTLS + ML-KEM), so allow full dialTO (up to 7s)!
	probeTO := 3200 * time.Millisecond
	if !useH3 {
		probeTO = dialTO
		if probeTO > 7*time.Second {
			probeTO = 7 * time.Second
		}
	} else if dialTO < probeTO {
		probeTO = dialTO
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, probeTO)
	defer probeCancel()

	// Cancel stream & unblock pipe if probe times out before handshake completes
	stopProbeWatch := context.AfterFunc(probeCtx, func() {
		streamCancel()
		_ = pr.CloseWithError(probeCtx.Err())
		_ = pw.CloseWithError(probeCtx.Err())
	})

	type rtRes struct {
		resp *http.Response
		err  error
	}
	respCh := make(chan rtRes, 1)
	go func() {
		var resp *http.Response
		var rtErr error
		if h3Lease != nil {
			resp, rtErr = h3Lease.RoundTrip(req)
		} else {
			resp, rtErr = h2Lease.RoundTrip(req)
		}
		if rtErr != nil {
			_ = pr.CloseWithError(rtErr)
		}
		respCh <- rtRes{resp: resp, err: rtErr}
	}()

	// Push ClientHandshake immediately onto the full-duplex stream
	writeErrCh := make(chan error, 1)
	go func() {
		_, werr := pw.Write(hsWire)
		writeErrCh <- werr
	}()

	var resp *http.Response
	select {
	case r := <-respCh:
		if r.err != nil {
			stopProbeWatch()
			streamCancel()
			_ = pr.Close()
			_ = pw.Close()
			if h3Lease != nil {
				h3Lease.MarkBroken()
			}
			if h2Lease != nil {
				h2Lease.MarkBroken()
			}
			cleanupLease()
			if ctx.Err() != nil {
				return nil, masterSecret, false, false, ctx.Err()
			}
			// Detect protocol-level incompatibility (e.g., HTTP/1.1-only edge, ALPN mismatch,
			// GOAWAY/RST_STREAM, or connected H3/H2 edge buffering POST bodies until timeout)
			// so ClientManager transparently falls back to Aether-Strata!
			lowErr := strings.ToLower(r.err.Error())
			protoIncompat := (useH3 && errors.Is(r.err, context.DeadlineExceeded)) ||
				strings.Contains(lowErr, "http/1.1") ||
				strings.Contains(lowErr, "frame too large") ||
				strings.Contains(lowErr, "http2:") ||
				strings.Contains(lowErr, "alpn") ||
				strings.Contains(lowErr, "goaway") ||
				strings.Contains(lowErr, "stream error") ||
				strings.Contains(lowErr, "protocol_error")
			return nil, masterSecret, false, protoIncompat, r.err
		}
		resp = r.resp
	case <-probeCtx.Done():
		stopProbeWatch()
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		if h3Lease != nil {
			h3Lease.MarkBroken()
		}
		if h2Lease != nil {
			h2Lease.MarkBroken()
		}
		cleanupLease()
		if ctx.Err() != nil {
			return nil, masterSecret, false, false, ctx.Err()
		}
		return nil, masterSecret, false, useH3, ErrUnsupportedEdge
	}

	if resp.StatusCode != http.StatusOK || carrier.IsHTMLDecoyResponse(resp) {
		stopProbeWatch()
		_ = resp.Body.Close()
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		cleanupLease()
		return nil, masterSecret, false, true, fmt.Errorf("quanta ctrl rejected HTTP %d", resp.StatusCode)
	}

	var pre [4]byte
	if _, perr := io.ReadFull(resp.Body, pre[:]); perr != nil || string(pre[:]) != CtrlPreamble {
		stopProbeWatch()
		_ = resp.Body.Close()
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		cleanupLease()
		return nil, masterSecret, false, true, ErrUnsupportedEdge
	}

	master, _, pqAct, shErr := ReadServerHandshake(resp.Body, s.psk, hsState)
	if shErr != nil {
		stopProbeWatch()
		_ = resp.Body.Close()
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		cleanupLease()
		return nil, masterSecret, false, !errors.Is(shErr, ErrUnknownSession), shErr
	}

	// Ensure initial handshake write finished cleanly
	select {
	case werr := <-writeErrCh:
		if werr != nil {
			stopProbeWatch()
			_ = resp.Body.Close()
			streamCancel()
			_ = pr.Close()
			_ = pw.Close()
			cleanupLease()
			return nil, masterSecret, false, false, werr
		}
	case <-probeCtx.Done():
		stopProbeWatch()
		_ = resp.Body.Close()
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		cleanupLease()
		return nil, masterSecret, false, true, ErrUnsupportedEdge
	}

	// Handshake succeeded! Disarm probe timeout watcher so control stream stays open indefinitely.
	if !stopProbeWatch() {
		// Race: probeCtx fired just as handshake finished
		_ = resp.Body.Close()
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		cleanupLease()
		return nil, masterSecret, false, false, context.DeadlineExceeded
	}

	ctrlKey := master
	if mode == ModeResume {
		ctrlKey = resumeKey
	}
	// Control stream is ALWAYS AEAD-encrypted with XChaCha20-Poly1305 even if data streams use CipherNone!
	sc, serr := NewStreamCipher(ctrlKey, hsState.ClientSalt[:12], acrypto.CipherXChaCha20, false, "ctrl")
	if serr != nil {
		_ = resp.Body.Close()
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		cleanupLease()
		return nil, masterSecret, false, false, serr
	}

	cp = &ctrlPipe{
		ctx:     streamCtx,
		cancel:  streamCancel,
		pr:      pr,
		pw:      pw,
		dlBody:  resp.Body,
		sc:      sc,
		h3Lease: h3Lease,
		h2Lease: h2Lease,
	}
	cp.txBytes.Store(int64(len(hsWire)))
	return cp, master, pqAct, false, nil
}

func (s *ClientSession) pickAdaptiveH3Lane() int {
	ep := s.currentEndpoint()
	warm1 := carrier.IsSharedH3LaneWarm(ep, s.host, s.port, MaxStreamsPerSharedConn, 1)
	warm2 := carrier.IsSharedH3LaneWarm(ep, s.host, s.port, MaxStreamsPerSharedConn, 2)
	nowNs := time.Now().UnixNano()
	if !warm2 && s.activeStreams.Load() >= 12 && nowNs-s.lastH3WarmNs.Load() >= int64(5*time.Second) && s.lane2Warming.CompareAndSwap(false, true) {
		s.lastH3WarmNs.Store(nowNs)
		carrier.PrewarmSharedH3Lane(ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn, 2, func() {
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
	if s == nil || s.hybridBrain == nil || !s.useH3.Load() {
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

	cands := [4]bool{
		true,
		warm1 || !warm0 || s.h2LaneStreams[0].Load() > 0 || s.h2LaneBulk[0].Load() > 0,
		warm2 || h2Bulk > 0 || active >= 2,
		warm3 || h2Bulk > 0 || active >= 3,
	}
	if s.h2CWNDReuseActive() && h2Bulk == 0 {
		if lastAt := s.h2WarmCWNDAtNs.Load(); lastAt > 0 && nowNs-lastAt <= int64(h2CWNDReuseTTL) {
			wl := int(s.h2WarmCWNDLane.Load())
			warms := [4]bool{warm0, warm1, warm2, warm3}
			if wl >= 0 && wl < 4 && cands[wl] && warms[wl] && s.h2LaneStreams[wl].Load() == 0 && s.h2LaneBulk[wl].Load() == 0 {
				return wl
			}
		}
	}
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

func (s *ClientSession) acquireDataLease(ctx context.Context) (string, carrier.Endpoint, *carrier.SharedH3Lease, *carrier.SharedH2Lease, bool, int, error) {
	ep := s.currentEndpoint()
	if s.closed.Load() {
		return "", ep, nil, nil, false, -1, ErrSessionClosed
	}
	if err := ctx.Err(); err != nil {
		return "", ep, nil, nil, false, -1, err
	}
	plan := s.effectivePolicy()
	if !plan.Valid {
		return "", ep, nil, nil, false, -1, fmt.Errorf("%w (%s): %s", ErrInvalidPolicy, plan.ErrorCode, plan.ErrorMessage)
	}
	reqURL := s.dataURL()
	h3Bulk := s.laneBulk[0].Load() + s.laneBulk[1].Load() + s.laneBulk[2].Load()
	h2Bulk := s.h2LaneBulk[0].Load() + s.h2LaneBulk[1].Load() + s.h2LaneBulk[2].Load() + s.h2LaneBulk[3].Load()
	h2Warm := plan.AllowH2 && s.hasWarmH2Lane(ep)
	if plan.AllowH2 && !h2Warm && !s.splitDomain && s.acquireH2LaneFn == nil {
		s.ensureH2LanePrewarmed(ep)
	}
	var wantH3 bool
	switch {
	case plan.RequireH3:
		wantH3 = true
	case plan.RequireH2 || !plan.AllowH3:
		wantH3 = false
	default:
		dialGen := s.netGen.Load()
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
		var lease *carrier.SharedH3Lease
		var err error
		if s.acquireH3LaneFn != nil {
			lease, err = s.acquireH3LaneFn(ctx, ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn, lane)
		} else {
			lease, err = carrier.AcquireSharedH3Lane(ctx, ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn, lane)
		}
		if err == nil {
			return reqURL, ep, lease, nil, true, lane, nil
		}
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", ep, nil, nil, false, -1, err
		}
		s.hybridBrain.RecordError(true)
		if !plan.AllowsH2Fallback() {
			return "", ep, nil, nil, false, -1, err
		}
		s.dataFallbacksToH2.Add(1)
		s.h3FallbackReason.Store("h3_dial_failed")
	}
	if !plan.AllowH2 {
		return "", ep, nil, nil, false, -1, fmt.Errorf("%w: h2 forbidden under %s", ErrInvalidPolicy, plan.OuterPolicy)
	}
	if err := ctx.Err(); err != nil {
		return "", ep, nil, nil, false, -1, err
	}
	h2Lane := s.pickAdaptiveH2Lane()
	var h2Lease *carrier.SharedH2Lease
	if s.acquireH2LaneFn != nil {
		h2Lease = s.acquireH2LaneFn(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, h2Lane)
	} else {
		h2Lease = carrier.AcquireSharedH2Lane(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, h2Lane)
	}
	return reqURL, ep, nil, h2Lease, false, h2Lane, nil
}

func (s *ClientSession) acquireSplitLease(ctx context.Context, isUL bool) (string, carrier.Endpoint, *carrier.SharedH3Lease, *carrier.SharedH2Lease, error) {
	ulEp, dlEp := s.currentSplitEndpoints()
	ep := dlEp
	base := s.dlBaseURL
	host, port, isClear := s.dlHost, s.dlPort, s.dlCleartext
	modeQ := "sd"
	if isUL {
		ep = ulEp
		base = s.ulBaseURL
		host, port, isClear = s.ulHost, s.ulPort, s.ulCleartext
		modeQ = "su"
	}
	if err := ctx.Err(); err != nil {
		return "", ep, nil, nil, err
	}
	legPlan := resolveQuantaLegPlan(s.effectivePolicy(), ep, host, isClear)
	if !legPlan.Valid {
		return "", ep, nil, nil, fmt.Errorf("%w (%s): %s", ErrInvalidPolicy, legPlan.ErrorCode, legPlan.ErrorMessage)
	}
	reqURL := carrier.RefreshTOTPURL(base, ep, "/q") + "?m=" + modeQ
	wantH3 := legPlan.AllowH3 && (legPlan.RequireH3 || s.useH3.Load()) && !isClear
	if !isUL && wantH3 && legPlan.AllowH2 && !legPlan.RequireH3 && !legPlan.RequireH2 && legPlan.OuterPolicy != transportpolicy.OuterPreferH3 && s.hybridBrain != nil {
		dialGen := s.netGen.Load()
		h3Bulk := s.laneBulk[0].Load() + s.laneBulk[1].Load() + s.laneBulk[2].Load()
		h2Bulk := s.h2LaneBulk[0].Load() + s.h2LaneBulk[1].Load() + s.h2LaneBulk[2].Load() + s.h2LaneBulk[3].Load()
		h2Warm := false
		for lane := 0; lane < 4; lane++ {
			if carrier.IsSharedH2LaneWarm(ep, host, port, isClear, MaxStreamsPerSharedConn, lane) {
				h2Warm = true
				break
			}
		}
		if !h2Warm && s.acquireH2SplitFn == nil {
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
		var h3l *carrier.SharedH3Lease
		var err error
		if s.acquireH3SplitFn != nil {
			h3l, err = s.acquireH3SplitFn(ctx, ep, host, port, s.dialTimeout, MaxStreamsPerSharedConn)
		} else {
			h3l, err = carrier.AcquireSharedH3WithLimit(ctx, ep, host, port, s.dialTimeout, MaxStreamsPerSharedConn)
		}
		if err == nil {
			return reqURL, ep, h3l, nil, nil
		}
		if ctx.Err() != nil || !legPlan.AllowsH2Fallback() {
			return "", ep, nil, nil, err
		}
		s.dataFallbacksToH2.Add(1)
		s.h3FallbackReason.Store("h3_dial_failed")
	}
	if !legPlan.AllowH2 {
		return "", ep, nil, nil, fmt.Errorf("%w: split leg requires h3 under %s", ErrInvalidPolicy, legPlan.OuterPolicy)
	}
	var h2l *carrier.SharedH2Lease
	if s.acquireH2SplitFn != nil {
		h2l = s.acquireH2SplitFn(ep, host, port, isClear, s.dialTimeout, MaxStreamsPerSharedConn)
	} else {
		splitLane := int(s.h2LaneRR.Add(1) % 2)
		h2l = carrier.AcquireSharedH2Lane(ep, host, port, isClear, s.dialTimeout, MaxStreamsPerSharedConn, splitLane)
	}
	return reqURL, ep, nil, h2l, nil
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

// OpenStream opens a 1:1 Zero-Mux native QUIC/H3 (or H2) stream directly to host:port.
// Returns immediately; the 0-RTT Open Header coalesces with the very first Write() payload!
func (s *ClientSession) OpenStream(ctx context.Context, host string, port uint16) (*Stream, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.epochMu.RLock()
	ep := s.curEpoch
	epKey := s.epochs[ep]
	s.epochMu.RUnlock()

	rec := &connRecEntry{
		id:               s.streamSeq.Add(1),
		host:             host,
		port:             port,
		transport:        "pending",
		controlTransport: s.ActiveTransport(),
		startedAt:        time.Now().Unix(),
	}
	s.recordConn(rec)
	s.activeStreams.Add(1)

	st, err := newClientStreamWithRecord(
		s.ctx,
		s,
		Address{Host: host, Port: port},
		ep,
		epKey,
		s.cipherID,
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
			rec.status.Store(1)
			s.activeStreams.Add(-1)
			s.maybeFlushPendingShadowProbe()
		},
	)
	if err != nil {
		rec.status.Store(1)
		s.activeStreams.Add(-1)
		s.maybeFlushPendingShadowProbe()
		return nil, err
	}
	return st, nil
}

func (s *ClientSession) recordConn(rec *connRecEntry) {
	s.recMu.Lock()
	s.records = append(s.records, rec)
	if len(s.records) > 40 {
		s.records = s.records[len(s.records)-40:]
	}
	s.recMu.Unlock()
}

func (s *ClientSession) ctrlWriteLoop() {
	sendMsg := func(msg ctrlMsg) {
		s.ctrlMu.Lock()
		cp := s.ctrl
		s.ctrlMu.Unlock()
		if cp == nil {
			return
		}
		if err := cp.writeFrame(msg.msgType, msg.payload); err != nil {
			cp.close()
			go s.reconnectControl(false)
			return
		}
		// Proactive Make-Before-Break control stream rollover before CF Free 100 MB POST cap
		if !s.isDirect && cp.txBytes.Load() >= CtrlRolloverBytes {
			go s.reconnectControl(true)
		}
	}
	for {
		// Strictly prioritize Ping/Pong/Sync/Rekey/DNS ahead of bulk UDP/443 (YouTube QUIC)!
		select {
		case <-s.ctx.Done():
			return
		case msg := <-s.ctrlHiCh:
			sendMsg(msg)
			continue
		default:
		}
		select {
		case <-s.ctx.Done():
			return
		case msg := <-s.ctrlHiCh:
			sendMsg(msg)
		case msg := <-s.ctrlSendCh:
			sendMsg(msg)
		}
	}
}

func (s *ClientSession) ctrlReadLoop(cp *ctrlPipe) {
	var scratch []byte
	for {
		payload, flags, nextScratch, err := cp.sc.ReadChunk(cp.dlBody, scratch)
		scratch = nextScratch
		if err != nil || flags&FlagFIN != 0 {
			cp.close()
			s.ctrlMu.Lock()
			isCurrent := s.ctrl == cp
			s.ctrlMu.Unlock()
			if isCurrent && !s.closed.Load() {
				go s.reconnectControl(false)
			}
			return
		}
		if len(payload) == 0 {
			continue
		}
		s.lastCtrlRxNs.Store(time.Now().UnixNano())
		msgType := payload[0]
		body := payload[1:]
		s.handleCtrlMessage(msgType, body)
	}
}

func (s *ClientSession) handleCtrlMessage(msgType byte, body []byte) {
	switch msgType {
	case CtrlPing:
		if len(body) == 8 {
			echo := append([]byte(nil), body...)
			s.enqueueCtrl(CtrlPong, echo, false)
		}
	case CtrlPong:
		if len(body) == 8 {
			sentNs := int64(binary.BigEndian.Uint64(body))
			sampleMs := (time.Now().UnixNano() - sentNs) / int64(time.Millisecond)
			if sampleMs < 1 {
				sampleMs = 1
			}
			if sampleMs > 10000 {
				sampleMs = 10000
			}
			prev := s.rttMs.Load()
			if prev == 0 {
				s.rttMs.Store(sampleMs)
			} else {
				ewma := (prev*3 + sampleMs) / 4
				s.rttMs.Store(ewma)
				diff := sampleMs - prev
				if diff < 0 {
					diff = -diff
				}
				pj := s.jitterMs.Load()
				s.jitterMs.Store((pj*3 + diff) / 4)
			}
			gen := s.netGen.Load()
			s.hybridBrain.UpdateControlHealthForGen(gen, s.rttMs.Load(), s.jitterMs.Load())
			if !s.splitDomain {
				s.sampleQUICLossFor(s.currentEndpoint(), s.host, s.port, gen)
			}
		}
	case CtrlUDP:
		if len(body) < 8 || s.onUDP == nil {
			return
		}
		flowID := binary.BigEndian.Uint32(body[0:4])
		addr, n, err := decodeAddress(body[4:])
		if err != nil {
			return
		}
		data := append([]byte(nil), body[4+n:]...)
		s.rxBytes.Add(uint64(len(data)))
		s.onUDP(flowID, addr, data)
	case CtrlSync:
		if s.onSync != nil && len(body) > 0 {
			cp := append([]byte(nil), body...)
			go s.onSync(cp)
		}
	case CtrlRekeyAck:
		if len(body) == 4 {
			acked := binary.BigEndian.Uint32(body[0:4])
			s.epochMu.Lock()
			if acked == s.pendingEpoch && acked > s.curEpoch {
				s.epochs[acked] = s.pendingKey
				s.curEpoch = acked
				s.pendingEpoch = 0
				s.pendingSalt = [32]byte{}
				s.pendingKey = [32]byte{}
				s.lastRekeyAt = time.Now()
				// Trim epochs older than curEpoch-2
				for ep := range s.epochs {
					if ep+2 < s.curEpoch {
						delete(s.epochs, ep)
					}
				}
			}
			s.epochMu.Unlock()
		}
	}
}

func (s *ClientSession) enqueueCtrl(msgType byte, payload []byte, dropOnFull bool) error {
	return s.enqueueCtrlPrio(msgType, payload, dropOnFull, true)
}

func (s *ClientSession) enqueueCtrlPrio(msgType byte, payload []byte, dropOnFull bool, highPrio bool) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	ch := s.ctrlSendCh
	if highPrio {
		ch = s.ctrlHiCh
	}
	if dropOnFull {
		select {
		case ch <- ctrlMsg{msgType: msgType, payload: payload}:
			return nil
		default:
			return nil
		}
	}
	select {
	case ch <- ctrlMsg{msgType: msgType, payload: payload}:
		return nil
	case <-s.ctx.Done():
		return ErrSessionClosed
	case <-time.After(2 * time.Second):
		return errors.New("quanta: control queue full")
	}
}

func (s *ClientSession) sendPingNow() error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	return s.enqueueCtrlPrio(CtrlPing, b[:], true, true)
}

func (s *ClientSession) pingAndRekeyLoop() {
	// Immediate dual startup pings (0ms + 120ms) so UI gets live RTT and HybridTransportBrain
	// measures real link jitter within 150ms of connect!
	_ = s.sendPingNow()
	time.AfterFunc(120*time.Millisecond, func() {
		if !s.closed.Load() {
			_ = s.sendPingNow()
		}
	})

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			// Fast dead-control detection: if no control frame/pong arrived for 25s, evict stale
			// QUIC/H2 connection and reconnect control proactively instead of stalling for 75s!
			if lastRx := s.lastCtrlRxNs.Load(); lastRx > 0 && time.Since(time.Unix(0, lastRx)) > 25*time.Second {
				s.ctrlMu.Lock()
				cp := s.ctrl
				s.ctrlMu.Unlock()
				if cp != nil {
					if cp.h3Lease != nil {
						cp.h3Lease.MarkBroken()
					}
					if cp.h2Lease != nil {
						cp.h2Lease.MarkBroken()
					}
					cp.close()
				}
				go s.reconnectControl(false)
				continue
			}
			_ = s.sendPingNow()

			s.knobMu.RLock()
			rekeyMin := s.rekeyIntervalMin
			s.knobMu.RUnlock()
			s.epochMu.RLock()
			pendingRetry := s.pendingEpoch == s.curEpoch+1
			due := pendingRetry || (rekeyMin > 0 && time.Since(s.lastRekeyAt) >= time.Duration(rekeyMin)*time.Minute)
			s.epochMu.RUnlock()
			if due {
				_ = s.TriggerRekey()
			}
		}
	}
}

func (s *ClientSession) reconnectControl(makeBeforeBreak bool) {
	_ = s.reconnectControlSync(s.ctx, makeBeforeBreak)
}

func (s *ClientSession) reconnectControlSync(ctx context.Context, makeBeforeBreak bool) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	if ctx == nil {
		ctx = s.ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Join an equivalent in-flight control reconnect; if the prior attempt was canceled
	// (e.g. superseded by our newer roam) while our ctx is still live, loop and start fresh!
	var waitCh chan struct{}
	for {
		s.roamMu.Lock()
		if s.closed.Load() {
			s.roamMu.Unlock()
			return ErrSessionClosed
		}
		if s.roamActive && s.roamWait != nil {
			prevWait := s.roamWait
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
				// A non-MBB reconnect (roaming handoff) must ALWAYS dial fresh on the new network
				// once the prior attempt unwinds, never inheriting a stale nil or eviction error!
				if !makeBeforeBreak {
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
		s.roamSeq++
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

	dialTimeout := s.dialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 8 * time.Second
	}

	var lastErr error
	for attempt := 0; attempt < 3 && !s.closed.Load() && opCtx.Err() == nil; attempt++ {
		if attempt > 0 {
			select {
			case <-opCtx.Done():
				resErr = opCtx.Err()
				return resErr
			case <-time.After(time.Duration(attempt*300) * time.Millisecond):
			}
		}
		plan := s.effectivePolicy()
		tryH3 := plan.RequireH3 || plan.AllowsH3Probe()
		dialFn := s.dialControl
		if s.dialControlFn != nil {
			dialFn = s.dialControlFn
		}
		dctx, dcancel := context.WithTimeout(opCtx, dialTimeout)
		cp, _, _, _, err := dialFn(dctx, tryH3, ModeResume)
		dcancel()
		if err == nil && tryH3 {
			s.useH3.Store(true)
			s.activeTransport.Store("quanta-h3")
			s.h3FallbackReason.Store("")
		}
		if err != nil && tryH3 && !errors.Is(err, ErrUnknownSession) && opCtx.Err() == nil && plan.AllowsH2Fallback() {
			// Fallback to H2 only when permitted by effective policy and context is live.
			dctx2, dcancel2 := context.WithTimeout(opCtx, dialTimeout)
			cp, _, _, _, err = dialFn(dctx2, false, ModeResume)
			dcancel2()
			if err == nil {
				s.useH3.Store(false)
				s.activeTransport.Store("quanta-h2")
				s.h3FallbackReason.Store("control_resume_h2_fallback")
			}
		}
		if err == nil && cp != nil {
			s.ctrlMu.Lock()
			if s.closed.Load() || opCtx.Err() != nil {
				s.ctrlMu.Unlock()
				cp.close()
				if s.closed.Load() {
					resErr = ErrSessionClosed
				} else {
					resErr = opCtx.Err()
				}
				return resErr
			}
			old := s.ctrl
			s.ctrl = cp
			s.ctrlMu.Unlock()
			go s.ctrlReadLoop(cp)
			if old != nil && old != cp {
				if makeBeforeBreak {
					go func(oc *ctrlPipe) {
						time.Sleep(500 * time.Millisecond)
						oc.close()
					}(old)
				} else {
					old.close()
				}
			}
			_ = s.sendPingNow()
			resErr = nil
			return nil
		}
		if cp != nil {
			cp.close()
		}
		if err == nil && cp == nil {
			err = errors.New("quanta: resume returned nil control pipe")
		}
		if err == nil && opCtx.Err() != nil {
			err = opCtx.Err()
		}
		lastErr = err
		if errors.Is(err, ErrUnknownSession) {
			break
		}
	}

	if opCtx.Err() != nil {
		resErr = opCtx.Err()
		return resErr
	}
	if lastErr == nil {
		lastErr = ErrSessionClosed
	}
	resErr = lastErr
	// Session dead on server or unreachable -> notify ClientManager when not caller-canceled.
	if !s.closed.Load() && ctx.Err() == nil && s.onDead != nil {
		s.onDead()
	}
	return resErr
}

// SendUDP sends a UDP/DNS datagram over the Quanta control stream.
func (s *ClientSession) SendUDP(flowID uint32, host string, port uint16, payload []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	buf := make([]byte, 4, 4+32+len(payload))
	binary.BigEndian.PutUint32(buf[0:4], flowID)
	var err error
	buf, err = encodeAddress(buf, Address{Host: host, Port: port})
	if err != nil {
		return err
	}
	buf = append(buf, payload...)
	if len(buf) > MaxCtrlPayload {
		return errors.New("quanta: udp packet too large")
	}
	s.txBytes.Add(uint64(len(payload)))
	highPrio := port == 53 || (port != 443 && len(payload) <= 600)
	return s.enqueueCtrlPrio(CtrlUDP, buf, true, highPrio)
}

// SendConfigSync sends a JSON ConfigSync message over the Quanta control stream.
func (s *ClientSession) SendConfigSync(payload []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	cp := append([]byte(nil), payload...)
	return s.enqueueCtrl(CtrlSync, cp, false)
}

// SetHandlers attaches callbacks for inbound UDP packets and ConfigSync messages.
func (s *ClientSession) SetHandlers(onUDP func(uint32, Address, []byte), onSync func([]byte)) {
	s.onUDP = onUDP
	s.onSync = onSync
}

// TriggerRoaming resumes control on the new interface after ClientManager.TriggerRoaming() evicts stale pools.
func (s *ClientSession) TriggerRoaming() {
	if s.closed.Load() {
		return
	}
	go func() {
		_ = s.TriggerRoamingSync(s.ctx)
	}()
}

// TriggerRoamingSync synchronously completes (or joins) authenticated control resumption on the new
// network interface and returns nil ONLY after a verified replacement control channel is installed.
func (s *ClientSession) TriggerRoamingSync(ctx context.Context) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	newGen := s.netGen.Add(1)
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
	s.dataOpensH3.Store(0)
	s.dataOpensH2.Store(0)
	s.dataFallbacksToH2.Store(0)
	if s.hybridBrain != nil {
		s.hybridBrain.ResetForGeneration(newGen)
	}
	s.lastH3WarmNs.Store(0)
	s.lastH2WarmNs.Store(0)
	if err := s.reconnectControlSync(ctx, false); err != nil {
		return err
	}
	if !s.closed.Load() && !s.splitDomain {
		_ = s.sendPingNow()
		time.AfterFunc(120*time.Millisecond, func() {
			if !s.closed.Load() {
				_ = s.sendPingNow()
			}
		})
		ep := s.currentEndpoint()
		plan := s.effectivePolicy()
		if s.useH3.Load() && plan.AllowH3 {
			go carrier.PrewarmSharedH3Lane(ep, s.host, s.port, s.dialTimeout, MaxStreamsPerSharedConn, 1)
		}
		if plan.AllowH2 && s.acquireH2LaneFn == nil {
			carrier.PrewarmSharedH2Lane(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 0)
			carrier.PrewarmSharedH2Lane(ep, s.host, s.port, s.isCleartext, s.dialTimeout, MaxStreamsPerSharedConn, 1)
		}
	}
	return nil
}

// SplitLegsConfirmed reports whether split-domain upload and download legs have been confirmed
// since the last session dial or roam.
func (s *ClientSession) SplitLegsConfirmed() (ul, dl bool) {
	if !s.splitDomain {
		return false, false
	}
	return s.splitUploadConfirmed.Load(), s.splitDownloadConfirmed.Load()
}

// NewRoamTestSession builds a minimal Quanta ClientSession with a custom control dial hook for unit tests.
func NewRoamTestSession(dialHook func(ctx context.Context) error) (*ClientSession, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &ClientSession{
		ctx:         ctx,
		cancel:      cancel,
		dialTimeout: 5 * time.Second,
	}
	s.dialControlFn = func(c context.Context, _ bool, _ byte) (*ctrlPipe, [32]byte, bool, bool, error) {
		if err := dialHook(c); err != nil {
			return nil, [32]byte{}, false, false, err
		}
		ulPr, ulPw := io.Pipe()
		dlPr, dlPw := io.Pipe()
		go func() { _, _ = io.Copy(io.Discard, ulPr) }()
		sc, serr := NewStreamCipher([32]byte{}, make([]byte, 12), acrypto.CipherXChaCha20, false, "ctrl")
		if serr != nil {
			return nil, [32]byte{}, false, false, serr
		}
		cp := &ctrlPipe{
			pr:     ulPr,
			pw:     ulPw,
			dlBody: dlPr,
			sc:     sc,
			cancel: func() {
				_ = ulPw.Close()
				_ = ulPr.Close()
				_ = dlPw.Close()
				_ = dlPr.Close()
			},
		}
		return cp, [32]byte{}, false, false, nil
	}
	return s, func() {
		s.closed.Store(true)
		cancel()
		s.ctrlMu.Lock()
		cp := s.ctrl
		s.ctrl = nil
		s.ctrlMu.Unlock()
		if cp != nil {
			cp.close()
		}
	}
}

// TriggerRekey forces an immediate forward-secret epoch ratchet (used by tests & manual rekey).
// If a rekey for curEpoch+1 is already pending (unacknowledged), it retries the exact same salt.
func (s *ClientSession) TriggerRekey() error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	s.epochMu.Lock()
	nextEpoch := s.curEpoch + 1
	var salt [32]byte
	if s.pendingEpoch == nextEpoch {
		salt = s.pendingSalt
	} else {
		if _, err := rand.Read(salt[:]); err != nil {
			s.epochMu.Unlock()
			return err
		}
		s.pendingEpoch = nextEpoch
		s.pendingSalt = salt
		s.pendingKey = DeriveEpochKey(s.epochs[s.curEpoch], nextEpoch, salt)
	}
	s.epochMu.Unlock()

	var buf [36]byte
	binary.BigEndian.PutUint32(buf[0:4], nextEpoch)
	copy(buf[4:36], salt[:])
	return s.enqueueCtrl(CtrlRekey, buf[:], false)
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
	}
	s.knobMu.Unlock()
}

func (s *ClientSession) SetRekeyIntervalMin(min int) {
	s.knobMu.Lock()
	if min < 0 {
		min = 0
	}
	s.rekeyIntervalMin = min
	s.knobMu.Unlock()
}

func (s *ClientSession) currentShaper() PaddingShaper {
	s.knobMu.RLock()
	ps := PaddingShaper{PaddingMode: s.paddingMode, MorphMode: s.morphMode}
	s.knobMu.RUnlock()
	return ps
}

func (s *ClientSession) ID() [16]byte { return s.sid }

func (s *ClientSession) ActiveTransport() string {
	if v, ok := s.activeTransport.Load().(string); ok && v != "" {
		return v
	}
	return "quanta-h3"
}

func (s *ClientSession) ECHInfo() (bool, string) {
	acc, pub, _ := carrier.ActiveECHInfo(carrier.EffectiveSNI(s.currentEndpoint(), s.host))
	return acc, pub
}

func (s *ClientSession) CurrentEpoch() uint32 {
	s.epochMu.RLock()
	ep := s.curEpoch
	s.epochMu.RUnlock()
	return ep
}

func (s *ClientSession) Stats(failovers uint64) EngineStats {
	s.knobMu.RLock()
	wp := s.windowProfile
	s.knobMu.RUnlock()
	var activeH3, activeH2 int
	for i := 0; i < 3; i++ {
		if n := s.laneStreams[i].Load(); n > 0 {
			activeH3 += int(n)
		}
	}
	for i := 0; i < 4; i++ {
		if n := s.h2LaneStreams[i].Load(); n > 0 {
			activeH2 += int(n)
		}
	}
	var dataTr string
	switch {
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
	plan := s.effectivePolicy()
	return EngineStats{
		Endpoint:                s.currentEndpoint().Name,
		Transport:               s.ActiveTransport(),
		Cipher:                  CipherName(s.cipherID),
		PQActive:                s.pqActive,
		PQLevel:                 s.pqLevel,
		RatchetEpoch:            s.CurrentEpoch(),
		HandshakeMs:             s.handshakeMs,
		ActiveStreams:           int(s.activeStreams.Load()),
		RTTMs:                   s.rttMs.Load(),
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
		DataOpensH3:             s.dataOpensH3.Load(),
		DataOpensH2:             s.dataOpensH2.Load(),
		DataFallbacksToH2:       s.dataFallbacksToH2.Load(),
		H3FallbackReason:        fbReason,
		ResolvedOuterPolicy:     plan.OuterPolicy,
		NetworkGeneration:       s.netGen.Load(),
		SplitUploadTransport:    splitULTr,
		SplitDownloadTransport:  splitDLTr,
		ShadowProbesStartedH3:   s.shadowProbesStartedH3.Load(),
		ShadowProbesStartedH2:   s.shadowProbesStartedH2.Load(),
		ShadowProbesSucceeded:   s.shadowProbesSucceeded.Load(),
		ShadowProbesTimedOut:    s.shadowProbesTimedOut.Load(),
		ShadowProbesUnsupported: s.shadowProbesUnsupported.Load(),
		ShadowProbeBytesRx:      s.shadowProbeBytesRx.Load(),
	}
}

func (s *ClientSession) RecentConns() []ConnRecord {
	s.recMu.Lock()
	out := make([]ConnRecord, 0, len(s.records))
	for i := len(s.records) - 1; i >= 0; i-- {
		r := s.records[i]
		st := "open"
		if r.status.Load() != 0 {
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

// IsAlive reports whether the Quanta session is still open and has an active (or reconnecting) control channel.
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

func (s *ClientSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.cancelShadowProbe()
		if s.cancel != nil {
			s.cancel()
		}
		s.ctrlMu.Lock()
		cp := s.ctrl
		s.ctrl = nil
		s.ctrlMu.Unlock()
		if cp != nil {
			cp.close()
		}
	})
	return nil
}
