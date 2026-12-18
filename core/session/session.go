package session

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"os"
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
)

const (
	StreamChunkSize              = 60 * 1024 // 60 KB bulk chunks (minimizes framing & TLS record overhead)
	DefaultMaxPad                = 24
	InitialStreamWindow          = 16 << 20  // 16 MB per-stream flow control window (saturates high-BDP Wi-Fi/5G links)
	WindowUpdateThreshold        = 512 << 10 // Send WINDOW_UPDATE every 512 KB drained (pinned)
	StripedWindowUpdateThreshold = 256 << 10 // Clean 256 KB credit return on striped streams
	StripedInitialWindow         = 2 << 20   // 2 MB window for striped streams (saturates 16-100+ Mbps at high RTT!)
	MaxStreamBuffer              = 24 << 20  // 24 MB hard cap per stream ring buffer
	MaxConcurrentStreams         = 512       // Hard cap on active streams per session (prevents resource exhaustion)
	ReorderStallTimeout          = 15 * time.Second
	CarrierDeadTimeout           = 25 * time.Second // Max time without any RX after Ping before declaring carrier zombie

	// Smart/Striped multi-carrier scheduling thresholds:
	// - Small streams (<= 512 KB: TLS handshakes, API JSON, web/manhua images) stay 100% pinned.
	// - Bulk transfers use contiguous bursts (240-480 KB) across RTT-matched, non-degraded carriers
	//   so a slow/jittery carrier can never HoL-block fast carriers down to 3-5 Mbps.
	SmartStripeThreshold = 512 * 1024 // 512 KB real byte threshold before smart mode evaluates migration
	SmartBurstFrames     = 16         // 960 KB sticky burst on the hot carrier in smart mode
	StripedBurstFrames   = 8          // 8-frame bursts prevent excessive cross-carrier reordering on Wi-Fi/CDN links

	stripeModePinned  int32 = 0
	stripeModeStriped int32 = 1
	stripeModeSmart   int32 = 2
)

// CopyBufPool provides reusable 64 KB buffers for io.CopyBuffer across server, desktop, & mobile.
var CopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

var (
	ErrSessionClosed = errors.New("aether/session: session closed")
	ErrNoCarriers    = errors.New("aether/session: no active carriers")
	ErrStreamReset   = errors.New("aether/session: stream reset by peer")
)

// ConnRecord captures a live or recently closed tunneled connection for the Connection Inspector.
type ConnRecord struct {
	ID                uint32 `json:"id"`
	Host              string `json:"host"`
	Port              uint16 `json:"port"`
	Transport         string `json:"transport"`
	ControlTransport  string `json:"control_transport,omitempty"`
	UploadTransport   string `json:"upload_transport,omitempty"`
	DownloadTransport string `json:"download_transport,omitempty"`
	Status            string `json:"status"` // "OPEN" | "CLOSED" | "BLOCKED"
	TxBytes           uint64 `json:"tx_bytes"`
	RxBytes           uint64 `json:"rx_bytes"`
	StartedAt         int64  `json:"started_at"`
}

// CarrierStat captures live per-carrier RTT, jitter, congestion, role, bandit score, and byte telemetry.
type CarrierStat struct {
	ID        uint64  `json:"id"`
	Transport string  `json:"transport"`
	Endpoint  string  `json:"endpoint"`
	RTTMs     int64   `json:"rtt_ms"`
	JitterMs  int64   `json:"jitter_ms"`
	QueueLen  int     `json:"queue_len"`
	Degraded  bool    `json:"degraded"`
	TxBytes   uint64  `json:"tx_bytes"`
	RxBytes   uint64  `json:"rx_bytes"`
	Role      string  `json:"role,omitempty"`
	PathScore float64 `json:"path_score,omitempty"`
}

// Stats holds live session telemetry.
type Stats struct {
	SessionID       string        `json:"session_id"`
	ActiveCarriers  int           `json:"active_carriers"`
	ActiveStreams   int           `json:"active_streams"`
	TxBytes         uint64        `json:"tx_bytes"`
	RxBytes         uint64        `json:"rx_bytes"`
	RTTMs           int64         `json:"rtt_ms"`
	JitterMs        int64         `json:"jitter_ms"`
	Replays         uint64        `json:"replays"`
	Failovers       uint64        `json:"failovers"`
	Endpoint        string        `json:"endpoint"`
	RouteID         string        `json:"route_id,omitempty"`
	Cipher          string        `json:"cipher"`
	ActiveTransport string        `json:"active_transport"`
	UDPMode         string        `json:"udp_mode,omitempty"`
	ZeroCopyActive  bool          `json:"zero_copy_active,omitempty"`
	RealityActive   bool          `json:"reality_active,omitempty"`
	PQActive        bool          `json:"pq_active"`
	PQLevel         string        `json:"pq_level,omitempty"`
	TranscriptBound bool          `json:"transcript_bound"`
	ECHAccepted     bool          `json:"ech_accepted"`
	ECHOuterSNI     string        `json:"ech_outer_sni,omitempty"`
	HandshakeMs     int64         `json:"handshake_ms"`
	ProtocolVersion byte          `json:"protocol_version"`
	RatchetEpoch    uint64        `json:"ratchet_epoch"`
	ZeroRTTUsed     bool          `json:"zero_rtt_used"`
	FECRecovered    uint64        `json:"fec_recovered"`
	FECActiveK      int           `json:"fec_active_k"`
	WindowProfile   string        `json:"window_profile,omitempty"`
	WindowBDPBytes  int64         `json:"window_bdp_bytes,omitempty"`
	SACKRetransmits uint64        `json:"sack_retransmits"`
	WFQActive       bool          `json:"wfq_active"`
	Carriers        []CarrierStat `json:"carriers,omitempty"`
	// Additive truthful live transport telemetry fields (all omitempty, 100% backwards-compatible).
	ControlTransport        string `json:"control_transport,omitempty"`
	DataTransport           string `json:"data_transport,omitempty"`
	LastDataTransport       string `json:"last_data_transport,omitempty"`
	LastDataAtMs            int64  `json:"last_data_at_ms,omitempty"`
	ActiveH3Streams         int    `json:"active_h3_streams,omitempty"`
	ActiveH2Streams         int    `json:"active_h2_streams,omitempty"`
	DataOpensH3             uint64 `json:"data_opens_h3,omitempty"`
	DataOpensH2             uint64 `json:"data_opens_h2,omitempty"`
	DataFallbacksToH2       uint64 `json:"data_fallbacks_to_h2,omitempty"`
	H3FallbackReason        string `json:"h3_fallback_reason,omitempty"`
	ResolvedOuterPolicy     string `json:"resolved_outer_policy,omitempty"`
	SessionGeneration       uint64 `json:"session_generation,omitempty"`
	NetworkGeneration       uint64 `json:"network_generation,omitempty"`
	SplitUploadTransport    string `json:"split_upload_transport,omitempty"`
	SplitDownloadTransport  string `json:"split_download_transport,omitempty"`
	StatsAtMs               int64  `json:"stats_at_ms,omitempty"`
	ShadowProbesStartedH3   uint64 `json:"shadow_probes_started_h3,omitempty"`
	ShadowProbesStartedH2   uint64 `json:"shadow_probes_started_h2,omitempty"`
	ShadowProbesSucceeded   uint64 `json:"shadow_probes_succeeded,omitempty"`
	ShadowProbesTimedOut    uint64 `json:"shadow_probes_timed_out,omitempty"`
	ShadowProbesUnsupported uint64 `json:"shadow_probes_unsupported,omitempty"`
	ShadowProbeBytesRx      uint64 `json:"shadow_probe_bytes_rx,omitempty"`
}

// ConfigSyncHandler is invoked when a peer pushes a live encrypted JSON config update.
type ConfigSyncHandler func(payload []byte)

// StreamOpenHandler is invoked on the server when a client opens a new TCP stream.
type StreamOpenHandler func(ctx context.Context, s *Stream, addr proto.Address) error

// UDPHandler is invoked when a UDP datagram arrives.
type UDPHandler func(flowID uint32, addr proto.Address, payload []byte)

// ringBuffer is a compact, non-leaking circular byte buffer that avoids thrashing on active streams.
type ringBuffer struct {
	buf  []byte
	head int
	tail int
	size int
}

func (r *ringBuffer) len() int { return r.size }

func (r *ringBuffer) write(p []byte) {
	if len(p) == 0 {
		return
	}
	need := r.size + len(p)
	if need > len(r.buf) {
		newCap := len(r.buf) * 2
		if newCap < 64*1024 {
			newCap = 64 * 1024
		}
		for newCap < need {
			newCap *= 2
		}
		nb := make([]byte, newCap)
		if r.size > 0 {
			if r.head < r.tail {
				copy(nb, r.buf[r.head:r.tail])
			} else {
				n := copy(nb, r.buf[r.head:])
				copy(nb[n:], r.buf[:r.tail])
			}
		}
		r.buf = nb
		r.head = 0
		r.tail = r.size
	}
	n := copy(r.buf[r.tail:], p)
	if n < len(p) {
		copy(r.buf, p[n:])
		r.tail = len(p) - n
	} else {
		r.tail = (r.tail + n) % len(r.buf)
	}
	r.size += len(p)
}

func (r *ringBuffer) read(p []byte) int {
	if r.size == 0 || len(p) == 0 {
		return 0
	}
	toRead := len(p)
	if toRead > r.size {
		toRead = r.size
	}
	first := len(r.buf) - r.head
	if first >= toRead {
		copy(p, r.buf[r.head:r.head+toRead])
		r.head = (r.head + toRead) % len(r.buf)
	} else {
		copy(p, r.buf[r.head:])
		copy(p[first:], r.buf[:toRead-first])
		r.head = toRead - first
	}
	r.size -= toRead
	if r.size == 0 {
		r.head = 0
		r.tail = 0
		// Only shrink huge spike buffers (>1 MB); keep <=1 MB warm to eliminate reallocation thrashing!
		if len(r.buf) > 1<<20 {
			r.buf = nil
		}
	}
	return toRead
}

func (r *ringBuffer) reset() {
	r.buf = nil
	r.head = 0
	r.tail = 0
	r.size = 0
}

type carrierAttachmentState uint8

const (
	carrierStateActive carrierAttachmentState = iota
	carrierStateDraining
	carrierStateFinalized
)

type carrierAttachment struct {
	token   uint64
	cid     uint64
	conn    carrier.Conn
	state   carrierAttachmentState
	retired bool
}

// Session is an Aether v3 multiplexed encrypted tunnel spanning 1..N carriers with
// true per-stream ordered multi-carrier striping and zero-copy AEAD framing.
type Session struct {
	ID       [16]byte
	IsServer bool
	Cipher   *acrypto.SessionCipher
	MaxPad   int

	onStreamOpen  StreamOpenHandler
	onUDP         UDPHandler
	onConfigSync  atomic.Value // ConfigSyncHandler
	maxPad        atomic.Int32
	chunkSize     atomic.Int32
	initWindow    atomic.Int64
	windowProfile atomic.Value // "auto" (default) | "gaming" | "balanced" | "max"
	adaptiveChunk atomic.Bool  // true when window_profile == "auto" (BDP/RTT/jitter-adaptive chunking)
	stripedMode   atomic.Value // "smart" (default) | "pinned" | "striped"
	morphMode     atomic.Value // "off" (default) | "https" | "video" | "phantom"
	redundantCtrl atomic.Bool  // P10: mirror tiny critical control/DNS frames across 2 fast carriers
	strataMode    atomic.Bool  // True when operating as Aether-Strata session-level Multi-ALPN Swarm

	// Carrier pool
	carrierMu            sync.RWMutex
	carriers             []carrier.Conn
	drainingCount        int
	openingCount         atomic.Int32
	drainDoneCh          chan struct{}
	nextAttachToken      uint64
	carrierByConn        map[carrier.Conn]*carrierAttachment // Active, draining, or detaching attachments keyed by Conn identity
	carrierOwner         map[uint64]uint64                   // cid -> token of the active/latest attachment owning per-ID maps
	retiredCarriers      map[uint64]int                      // Refcount of intentionally retired attachments not yet detached
	rotatingCarriers     map[uint64]time.Time                // 15s dedup window for CarriersNeedingRotation
	carrierPlane         map[uint64]string                   // Strata plane tag: "express" | "media" | "bulk"
	carrierLastRx        map[uint64]int64                    // UnixNano of last received packet per carrier (throttled)
	carrierLastRxAt      map[uint64]*atomic.Int64            // Unthrottled lock-free UnixNano of last received packet per carrier
	carrierPingSent      map[uint64]int64                    // UnixNano of unacknowledged Ping per carrier
	carrierRTTNs         map[uint64]int64                    // Per-carrier EWMA RTT in nanoseconds
	carrierBaseRTTNs     map[uint64]int64                    // Per-carrier windowed-min propagation RTT (immune to self-induced queue bloat)
	carrierBaseRTTAt     map[uint64]int64                    // UnixNano when baseRTT min window was last refreshed
	carrierJitterNs      map[uint64]int64                    // Per-carrier EWMA jitter in nanoseconds
	carrierTxBytes       map[uint64]*atomic.Uint64
	carrierRxBytes       map[uint64]*atomic.Uint64
	carrierRateBps       map[uint64]*atomic.Int64      // Per-carrier live EWMA write-drain throughput (bytes/sec)
	carrierRateAt        map[uint64]*atomic.Int64      // UnixNano of last carrierRateBps sample
	carrierRxRateBps     map[uint64]*atomic.Int64      // Per-carrier live EWMA RX throughput (bytes/sec)
	carrierPacer         map[uint64]*carrierPacer      // Per-carrier BBR-inspired delivery-rate pacer (Pillar 4B)
	carrierPongWait      map[uint64]chan time.Duration // Make-Before-Break PingCarrier probe waiters
	carrierOutlierStreak map[uint64]int                // Consecutive outlier detections before Shadow-Heal retires socket
	serverProbeOnce      sync.Once
	pickIdx              atomic.Uint64
	carrierWait          chan struct{} // closed & replaced on attach to broadcast to all waiters

	// PHANTOM v5 engines (SACK retransmit, adaptive XOR-FEC, Markov shaper, coalescer, PathBrain, PQ Double-Ratchet)
	retransRing          *retransmitRing
	retransInFlight      atomic.Bool
	rxReliable           *reliableRxState
	nextRelSeq           atomic.Uint64
	fecEnc               *fecEncoder
	fecDec               *fecDecoder
	shaper               *markovShaper
	coalescer            *bundleCoalescer
	pathBrain            *PathBrain
	zeroRTTUsed          atomic.Bool
	asymmetricSwarm      atomic.Bool
	onTicket             atomic.Value // func([]byte)
	pqRatchetMu          sync.Mutex
	pqRatchetInFlight    atomic.Bool
	pqRatchetStartedAt   atomic.Int64
	serverMaxStagedPQGen uint32
	pendingRatchet       map[uint32]pendingPQRatchet
	nextRatchetID        atomic.Uint32
	lastAsymRatchetBytes atomic.Uint64
	lastAsymRatchetAt    atomic.Int64

	// Redundant UDP deduplication ring (P10)
	udpDedupMu    sync.Mutex
	udpDedupSet   map[uint64]struct{}
	udpDedupRing  [256]uint64
	udpDedupPos   int
	nextUDPDedSeq atomic.Uint64

	// Key rotation serialization & V5 PQ Double-Ratchet timer interval
	rekeyMu          sync.RWMutex
	lastAutoRekey    atomic.Int64
	rekeyIntervalMin atomic.Int64 // 0=default 10m, -1=off, >0=minutes

	// Streams
	streamMu             sync.RWMutex
	streams              map[uint32]*Stream
	streamsIdleCh        chan struct{} // Signaled (non-blocking) when activeStreams drops to 0
	activeStreams        atomic.Int32
	closedStreamSet      map[uint32]struct{}
	expiredEarlyStreams  map[uint32]struct{}
	earlyTombstoneClosed bool
	pendingEarlyStreams  map[uint32]*pendingEarlyStream
	pendingEarlyTTL      time.Duration // 0 => default 5s
	closedStreamRing     [256]uint32
	closedStreamPos      int
	nextStreamID         atomic.Uint32
	lastUnknownRstMu     sync.Mutex
	lastUnknownRst       map[uint32]int64

	// Telemetry
	txBytes         atomic.Uint64
	rxBytes         atomic.Uint64
	queueMetrics    *carrier.QueueTelemetry
	rttMs           atomic.Int64
	jitterMs        atomic.Int64
	replays         atomic.Uint64
	failovers       atomic.Uint64
	handshakeMs     atomic.Int64
	echAccepted     atomic.Bool
	echOuterSNI     atomic.Value // string
	endpoint        atomic.Value // string
	activeTransport atomic.Value // string

	// Live Connection Inspector ring buffer (last 80 streams, zero unbounded growth)
	connLogMu sync.Mutex
	connLog   []*ConnRecord
	connByID  map[uint32]*ConnRecord

	ctx    context.Context
	cancel context.CancelFunc
	closed atomic.Bool
}

// NewSessionID generates a random 16-byte session identifier.
func NewSessionID() [16]byte {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return id
}

// New creates a new Aether v3 logical Session.
func New(id [16]byte, cipher *acrypto.SessionCipher, isServer bool, onOpen StreamOpenHandler, onUDP UDPHandler) *Session {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		ID:               id,
		IsServer:         isServer,
		Cipher:           cipher,
		MaxPad:           DefaultMaxPad,
		onStreamOpen:     onOpen,
		onUDP:            onUDP,
		carrierByConn:    make(map[carrier.Conn]*carrierAttachment),
		drainDoneCh:      make(chan struct{}, 1),
		carrierOwner:     make(map[uint64]uint64),
		retiredCarriers:  make(map[uint64]int),
		rotatingCarriers: make(map[uint64]time.Time),
		carrierPlane:     make(map[uint64]string),
		carrierLastRx:    make(map[uint64]int64),
		carrierLastRxAt:  make(map[uint64]*atomic.Int64),
		carrierPingSent:  make(map[uint64]int64),
		carrierRTTNs:     make(map[uint64]int64),
		carrierBaseRTTNs: make(map[uint64]int64),
		carrierBaseRTTAt: make(map[uint64]int64),
		carrierJitterNs:  make(map[uint64]int64),
		carrierTxBytes:   make(map[uint64]*atomic.Uint64),
		carrierRxBytes:   make(map[uint64]*atomic.Uint64),
		carrierRateBps:   make(map[uint64]*atomic.Int64),
		carrierRateAt:    make(map[uint64]*atomic.Int64),
		carrierRxRateBps: make(map[uint64]*atomic.Int64),
		carrierPacer:     make(map[uint64]*carrierPacer),
		carrierPongWait:  make(map[uint64]chan time.Duration),
		retransRing:      newRetransmitRing(),
		rxReliable:       newReliableRxState(),
		fecEnc:           newFECEncoder("auto"),
		fecDec:           newFECDecoder(),
		shaper:           newMarkovShaper(),
		pathBrain:        newPathBrain(),
		pendingRatchet:   make(map[uint32]pendingPQRatchet, 2),
		udpDedupSet:      make(map[uint64]struct{}, 256),
		carrierWait:      make(chan struct{}),
		streams:          make(map[uint32]*Stream),
		streamsIdleCh:    make(chan struct{}, 1),
		closedStreamSet:  make(map[uint32]struct{}, 256),
		connByID:         make(map[uint32]*ConnRecord, 80),
		queueMetrics:     carrier.NewQueueTelemetry(),
		ctx:              ctx,
		cancel:           cancel,
	}
	if isServer {
		s.queueMetrics.MarkStageAvailable(carrier.StageCancelToRelease)
	} else {
		s.queueMetrics.MarkStageAvailable(carrier.StageClientAdmission | carrier.StageFirstUsefulReply | carrier.StageCancelToRelease)
	}
	s.coalescer = newBundleCoalescer(s.flushCoalescedBundle)
	s.lastAsymRatchetAt.Store(time.Now().UnixNano())
	s.endpoint.Store("")
	s.activeTransport.Store("")
	if s.useV5Wire() {
		go s.v5MaintenanceLoop()
	}
	s.echOuterSNI.Store("")
	s.maxPad.Store(DefaultMaxPad)
	s.chunkSize.Store(32 * 1024)
	s.initWindow.Store(512 << 10) // Crisp 512 KB initial BDP window until live rate/RTT measures higher!
	s.windowProfile.Store("auto")
	s.adaptiveChunk.Store(true)
	s.stripedMode.Store("smart")
	s.morphMode.Store("off")
	s.rekeyIntervalMin.Store(10)
	return s
}

// SetHandshakeMs records initial handshake latency in milliseconds for live telemetry.
func (s *Session) SetHandshakeMs(ms int64) {
	if ms >= 0 {
		s.handshakeMs.Store(ms)
	}
}

func (s *Session) recordConnOpen(id uint32, host string, port uint16, transport string) {
	if host == "" {
		return
	}
	rec := &ConnRecord{
		ID:        id,
		Host:      host,
		Port:      port,
		Transport: transport,
		Status:    "OPEN",
		StartedAt: time.Now().UnixMilli(),
	}
	s.connLogMu.Lock()
	if len(s.connLog) >= 80 {
		evicted := s.connLog[0]
		copy(s.connLog, s.connLog[1:])
		s.connLog[len(s.connLog)-1] = rec
		if evicted != nil && s.connByID[evicted.ID] == evicted {
			delete(s.connByID, evicted.ID)
		}
	} else {
		s.connLog = append(s.connLog, rec)
	}
	s.connByID[id] = rec
	s.connLogMu.Unlock()
}

func (s *Session) recordConnClose(id uint32, tx, rx uint64) {
	s.connLogMu.Lock()
	if rec, ok := s.connByID[id]; ok {
		rec.Status = "CLOSED"
		rec.TxBytes = tx
		rec.RxBytes = rx
	}
	s.connLogMu.Unlock()
}

// RecordBlockedConn records a domain blocked by SNI Adblock into the Connection Inspector feed.
func (s *Session) RecordBlockedConn(host string, port uint16) {
	if host == "" {
		return
	}
	rec := &ConnRecord{
		ID:        0,
		Host:      host,
		Port:      port,
		Transport: "adblock",
		Status:    "BLOCKED",
		StartedAt: time.Now().UnixMilli(),
	}
	s.connLogMu.Lock()
	if len(s.connLog) >= 80 {
		evicted := s.connLog[0]
		copy(s.connLog, s.connLog[1:])
		s.connLog[len(s.connLog)-1] = rec
		if evicted != nil && evicted.ID != 0 && s.connByID[evicted.ID] == evicted {
			delete(s.connByID, evicted.ID)
		}
	} else {
		s.connLog = append(s.connLog, rec)
	}
	s.connLogMu.Unlock()
}

// RecentConns returns a snapshot of the most recent active & closed connections (newest first).
func (s *Session) RecentConns() []ConnRecord {
	s.connLogMu.Lock()
	n := len(s.connLog)
	out := make([]ConnRecord, 0, n)
	for i := n - 1; i >= 0; i-- {
		if rec := s.connLog[i]; rec != nil {
			cp := *rec
			out = append(out, cp)
		}
	}
	s.connLogMu.Unlock()
	// Overlay live stream byte counters for OPEN streams
	s.streamMu.RLock()
	for i := range out {
		if out[i].Status == "OPEN" && out[i].ID != 0 {
			if st, ok := s.streams[out[i].ID]; ok {
				out[i].TxBytes = st.txBytes.Load()
				out[i].RxBytes = st.rxBytes.Load()
			}
		}
	}
	s.streamMu.RUnlock()
	return out
}

// SetStripedMode controls single-stream multi-carrier striping live:
//   - "pinned":  each stream stays pinned to 1 carrier (lowest latency for manhua/web)
//   - "smart":   small requests/images (<= 512 KB) stay pinned; bulk streams stay on their hot carrier
//     and spill contiguous 480 KB bursts onto RTT-matched sibling carriers only when queuing
//   - "striped": every stream bonds RTT-matched, non-degraded parallel carriers in 240 KB bursts
func (s *Session) SetStripedMode(mode string) {
	var code int32
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "smart", "auto":
		s.stripedMode.Store("smart")
		code = stripeModeSmart
	case "striped", "always", "on":
		s.stripedMode.Store("striped")
		code = stripeModeStriped
	default:
		s.stripedMode.Store("pinned")
		code = stripeModePinned
	}
	s.streamMu.RLock()
	for _, st := range s.streams {
		st.mode.Store(code)
		if code == stripeModeStriped {
			st.capStripedWindow()
		}
	}
	s.streamMu.RUnlock()
}

func (s *Session) getStripedMode() string {
	if v, ok := s.stripedMode.Load().(string); ok && v != "" {
		return v
	}
	return "pinned"
}

// SetMorphMode configures statistical traffic-analysis resistance ("off" | "https" | "video" | "phantom") live.
func (s *Session) SetMorphMode(mode string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "phantom", "markov":
		s.morphMode.Store("phantom")
	case "https", "web":
		s.morphMode.Store("https")
	case "video", "hls", "stream":
		s.morphMode.Store("video")
	default:
		s.morphMode.Store("off")
	}
}

func (s *Session) getMorphMode() string {
	if v, ok := s.morphMode.Load().(string); ok && v != "" {
		return v
	}
	return "off"
}

// SetRedundantCtrl toggles P10 redundant express-lane mirroring of tiny control/DNS frames across 2 fast carriers.
func (s *Session) SetRedundantCtrl(enabled bool) {
	s.redundantCtrl.Store(enabled)
}

// SetWindowProfile adjusts chunk size, BDP window bounds, and Copa bloat target live:
//   - "auto":     True BDP-adaptive window clamp(3*BDP, 256 KB, 12 MB) & 16-60 KB chunks (target bloat 35ms)
//   - "gaming":   256 KB window / 16 KB chunks (strict zero-bloat target 15ms)
//   - "balanced": 1 MB window / 32 KB chunks (target bloat 50ms)
//   - "max":      16 MB window / 60 KB chunks (peak high-BDP fiber, target bloat 120ms)
func (s *Session) SetWindowProfile(profile string) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "auto", "adaptive":
		s.windowProfile.Store("auto")
		s.adaptiveChunk.Store(true)
		s.chunkSize.Store(StreamChunkSize)
		s.initWindow.Store(512 << 10)
	case "gaming", "low_latency":
		s.windowProfile.Store("gaming")
		s.adaptiveChunk.Store(false)
		s.chunkSize.Store(16 * 1024)
		s.initWindow.Store(256 << 10)
	case "balanced":
		s.windowProfile.Store("balanced")
		s.adaptiveChunk.Store(false)
		s.chunkSize.Store(32 * 1024)
		s.initWindow.Store(1 << 20)
	default:
		s.windowProfile.Store("max")
		s.adaptiveChunk.Store(false)
		s.chunkSize.Store(StreamChunkSize)
		s.initWindow.Store(InitialStreamWindow)
	}
}

func (s *Session) getWindowProfile() string {
	if v, ok := s.windowProfile.Load().(string); ok && v != "" {
		return v
	}
	return "auto"
}

// targetBloatMs returns the Copa delay-gradient queueing budget for the active window profile.
func (s *Session) targetBloatMs() int64 {
	switch s.getWindowProfile() {
	case "gaming":
		return 20
	case "balanced":
		return 85
	case "max":
		return 200 // Bypasses pacing completely for maximum raw line speed
	default:
		// Multi-carrier sessions isolate Express on its own socket, so keep 75 ms bloat headroom
		// on bulk carriers for >= 98% utilization; single-carrier sessions enforce 20 ms in sendOnCarrierV5.
		return 75
	}
}

// ApplyRuntimeTuning applies authenticated per-session ClientHello tuning knobs atomically on connect.
func (s *Session) ApplyRuntimeTuning(rt carrier.RuntimeTuning) {
	if !rt.Present {
		return
	}
	if rt.WindowProfile != "" {
		s.SetWindowProfile(rt.WindowProfile)
	}
	if rt.StripedMode != "" {
		s.SetStripedMode(rt.StripedMode)
	}
	if rt.PaddingMode != "" {
		s.SetMaxPad(paddingBytesForMode(rt.PaddingMode, DefaultMaxPad))
	}
	if rt.MorphMode != "" {
		s.SetMorphMode(rt.MorphMode)
	}
	if rt.FECMode != "" {
		s.SetFECMode(rt.FECMode)
	}
	s.SetRedundantCtrl(rt.RedundantCtrl)
	s.SetAsymmetricSwarm(rt.AsymmetricSwarm)
	if rt.StrataMode {
		s.SetStrataMode(true)
	}
}

// SetStrataMode enables Aether-Strata session-level Multi-ALPN plane affinity (Express/Media/Bulk).
func (s *Session) SetStrataMode(enabled bool) {
	s.strataMode.Store(enabled)
}

// SetCarrierPlane tags carrierID with its Strata plane ("express" | "media" | "bulk").
func (s *Session) SetCarrierPlane(carrierID uint64, plane string) {
	s.carrierMu.Lock()
	s.carrierPlane[carrierID] = plane
	s.carrierMu.Unlock()
}

// measureSessionBDP estimates aggregate session Bandwidth-Delay Product in bytes from live carrier rates & min RTT.
func (s *Session) measureSessionBDP() (bdpBytes int64, totalBps int64, minRTTMs int64) {
	s.carrierMu.RLock()
	for _, c := range s.carriers {
		if c.IsClosed() {
			continue
		}
		cid := c.CarrierID()
		if rt := s.carrierRateBps[cid]; rt != nil {
			if bps := rt.Load(); bps > 0 {
				totalBps += bps
			}
		}
		br := s.carrierBaseRTTNs[cid]
		if br <= 0 {
			br = s.carrierRTTNs[cid]
		}
		if br > 0 {
			ms := br / int64(time.Millisecond)
			if ms > 0 && (minRTTMs == 0 || ms < minRTTMs) {
				minRTTMs = ms
			}
		}
	}
	s.carrierMu.RUnlock()
	if s.retransRing != nil {
		if pr := int64(s.retransRing.peerRxBps.Load()); pr > totalBps {
			totalBps = pr
		}
	}
	if minRTTMs <= 0 {
		minRTTMs = s.rttMs.Load()
	}
	if minRTTMs <= 0 && s.retransRing != nil {
		minRTTMs = s.retransRing.SRTTMs()
	}
	if totalBps > 0 && minRTTMs > 0 {
		bdpBytes = (totalBps * minRTTMs) / 1000
	}
	return bdpBytes, totalBps, minRTTMs
}

// SetRekeyIntervalMin updates V5 PQ Double-Ratchet age cadence live (-1=off, 0=default 10m, >0=minutes).
func (s *Session) SetRekeyIntervalMin(min int) {
	if min < 0 {
		s.rekeyIntervalMin.Store(-1)
		return
	}
	if min == 0 {
		s.rekeyIntervalMin.Store(10)
		return
	}
	s.rekeyIntervalMin.Store(int64(min))
}

func (s *Session) getChunkSize() int {
	return s.getAdaptiveChunkSize(SmartStripeThreshold)
}

// getAdaptiveChunkSize implements BDP + stream-phase + concurrency + loss/jitter-aware Auto-Adaptive Chunking:
//   - Interactive / small-burst / Manhua-image phase (<128 KB): 12-16 KB chunks for zero-HoL progressive loading.
//   - Ramp phase (128-512 KB): 24-32 KB chunks.
//   - Sustained bulk phase (>=512 KB): dynamically expands 32-60 KB proportional to live BDP on clean links,
//     and tightens back to 16-24 KB immediately on loss (>1.5%), jitter (>=35ms), or queue bloat (>=80ms)!
func (s *Session) getAdaptiveChunkSize(streamTxBytes uint64) int {
	base := int(s.chunkSize.Load())
	if base <= 0 {
		base = StreamChunkSize
	}
	if s.adaptiveChunk.Load() {
		rtt := s.rttMs.Load()
		jit := s.jitterMs.Load()
		loss := 0.0
		if s.retransRing != nil {
			loss = s.retransRing.LossRate()
		}
		var totalBps int64
		var minBloatMs int64 = -1
		s.carrierMu.RLock()
		for _, c := range s.carriers {
			if c.IsClosed() {
				continue
			}
			cid := c.CarrierID()
			if rt := s.carrierRateBps[cid]; rt != nil {
				if bps := rt.Load(); bps > 0 {
					totalBps += bps
				}
			}
			if cr, br := s.carrierRTTNs[cid], s.carrierBaseRTTNs[cid]; cr > 0 && br > 0 {
				bl := (cr - br) / int64(time.Millisecond)
				if bl < 0 {
					bl = 0
				}
				if minBloatMs < 0 || bl < minBloatMs {
					minBloatMs = bl
				}
			}
		}
		s.carrierMu.RUnlock()
		if minBloatMs < 0 {
			minBloatMs = 0
		}

		activeStreams := int(s.activeStreams.Load())

		// 1. Congestion / loss / high-jitter protection takes top priority
		switch {
		case loss >= 0.015 || jit >= 38 || minBloatMs >= 60 || rtt >= 180:
			base = 16 * 1024
		case loss >= 0.005 || jit >= 22 || minBloatMs >= 35 || rtt >= 120:
			base = 24 * 1024
		default:
			// Clean link: smoothly scale chunks with link capacity!
			// <= 30 Mbps (3.75 MB/s, e.g. 16 Mbps Wi-Fi): 32 KB chunks keep queue latency tiny while hitting full line rate.
			// > 40 Mbps (5 MB/s) fiber: expand up to 60 KB for peak gigabit efficiency!
			switch {
			case totalBps >= 5*1024*1024:
				base = StreamChunkSize // 60 KB fiber line rate
			case totalBps >= 3*1024*1024:
				base = 44 * 1024
			case totalBps > 0:
				base = 32 * 1024
			default:
				base = 32 * 1024
			}
		}

		// 2. Stream lifecycle & concurrency shaping (keeps Manhua/web bursts instantaneous!)
		if streamTxBytes < 64*1024 {
			lim := 16 * 1024
			if activeStreams >= 6 {
				lim = 12 * 1024
			}
			if base > lim {
				base = lim
			}
		} else if streamTxBytes < 256*1024 {
			if base > 32*1024 {
				base = 32 * 1024
			}
		} else if activeStreams >= 10 && base > 32*1024 {
			base = 32 * 1024
		}
	}
	switch s.getMorphMode() {
	case "https":
		// Vary opening chunk sizes across realistic HTTPS/H2 frames (12..32 KB), then open up for sustained bulk
		if streamTxBytes < 32*1024 {
			lim := 12*1024 + mathrand.IntN(20*1024)
			if lim < base {
				return lim
			}
		} else {
			lim := 32*1024 + mathrand.IntN(24*1024)
			if lim < base {
				return lim
			}
		}
	case "video":
		// Smooth HLS/DASH video segment chunk sizes (32 KB .. 56 KB)
		lim := 32*1024 + mathrand.IntN(24*1024)
		if lim < base {
			return lim
		}
	}
	return base
}

// morphPadBytes returns statistical padding length for traffic-morphing modes (bounded by proto.MaxPaddingSize).
// Honors explicit Stealth padding floor even when morph_mode is active!
func (s *Session) morphPadBytes(payloadLen int) int {
	maxPad := s.getMaxPad()
	var pad int
	switch s.getMorphMode() {
	case "phantom":
		if s.shaper != nil {
			pad = s.shaper.TargetPadBytes(payloadLen)
		} else {
			pad = mathrand.IntN(32)
		}
	case "https":
		if payloadLen >= 1400 {
			pad = mathrand.IntN(32)
		} else {
			buckets := [...]int{128, 256, 512, 1024, 1400}
			matched := false
			for _, target := range buckets {
				if payloadLen < target {
					pad = target - payloadLen + mathrand.IntN(24)
					matched = true
					break
				}
			}
			if !matched {
				pad = mathrand.IntN(32)
			}
		}
	case "video":
		if payloadLen < 512 {
			pad = 64 + mathrand.IntN(160)
		} else {
			pad = mathrand.IntN(24)
		}
	default:
		// Unified padding semantics matching PHANTOM:
		//   - off (maxPad==0): strictly 0B
		//   - balanced (maxPad~24): 0..24B on <1KB, tiny 0..15B jitter on bulk (<0.05% cost)
		//   - stealth (maxPad>=64): 48..144B on <1KB, 32..112B on 1..8KB, 16..96B on bulk
		if maxPad <= 0 {
			return 0
		}
		if maxPad >= 64 {
			if payloadLen >= 8192 {
				return 16 + mathrand.IntN(81)
			}
			if payloadLen >= 1024 {
				return 32 + mathrand.IntN(81)
			}
			return 48 + mathrand.IntN(97)
		}
		if payloadLen >= 4096 {
			return mathrand.IntN(16)
		}
		if payloadLen >= 1024 {
			return mathrand.IntN(maxPad + 1)
		}
		return maxPad
	}
	// If user explicitly enabled high Stealth padding (>=64B), keep a minimum jitter floor on small frames
	if maxPad >= 64 && payloadLen < 1024 && pad < maxPad/2 {
		pad = maxPad/2 + mathrand.IntN(maxPad/2+1)
	}
	if pad > proto.MaxPaddingSize {
		return proto.MaxPaddingSize
	}
	return pad
}

func (s *Session) getInitialWindow() int64 {
	if s.adaptiveChunk.Load() {
		bdp, _, _ := s.measureSessionBDP()
		if bdp > 0 {
			win := bdp * 4
			if win < 768<<10 {
				win = 768 << 10 // 768 KB floor: >34 Mbps even at 180ms CF Tunnel RTT while keeping loaded ping crisp!
			} else if win > 16<<20 {
				win = 16 << 20
			}
			return win
		}
		return 768 << 10
	}
	v := s.initWindow.Load()
	if v <= 0 {
		return InitialStreamWindow
	}
	return v
}

// IsCarrierRetired reports whether the given carrier ID has an intentionally retired attachment
// (e.g. via ScaleDownCarriers, DrainOldCarriers, ReplaceOldCarriers, CloseCarrier, or RetireCarrier).
func (s *Session) IsCarrierRetired(id uint64) bool {
	s.carrierMu.RLock()
	retired := s.retiredCarriers[id] > 0
	s.carrierMu.RUnlock()
	return retired
}

// IsCarrierConnRetired reports whether this specific carrier attachment was intentionally retired.
func (s *Session) IsCarrierConnRetired(c carrier.Conn) bool {
	if c == nil {
		return false
	}
	s.carrierMu.RLock()
	att := s.carrierByConn[c]
	retired := att != nil && att.retired
	s.carrierMu.RUnlock()
	return retired
}

func (s *Session) isConnRetiredLocked(c carrier.Conn) bool {
	att := s.carrierByConn[c]
	return att == nil || att.retired || att.state != carrierStateActive
}

func (s *Session) carrierToken(c carrier.Conn) uint64 {
	if c == nil {
		return 0
	}
	s.carrierMu.RLock()
	var tok uint64
	if att := s.carrierByConn[c]; att != nil {
		tok = att.token
	}
	s.carrierMu.RUnlock()
	return tok
}

func (s *Session) markDrainingLocked(c carrier.Conn) {
	if att, ok := s.carrierByConn[c]; ok && att.state == carrierStateActive {
		att.state = carrierStateDraining
		att.retired = true
		s.drainingCount++
		s.retiredCarriers[att.cid]++
	}
}

// CarrierAttachmentCounts returns the current (active, draining, opening) carrier attachment counts.
func (s *Session) CarrierAttachmentCounts() (active, draining, opening int) {
	s.carrierMu.RLock()
	active = len(s.carriers)
	draining = s.drainingCount
	s.carrierMu.RUnlock()
	opening = int(s.openingCount.Load())
	return active, draining, opening
}

// DrainingCarriers returns the number of retired carriers currently waiting to finish draining.
func (s *Session) DrainingCarriers() int {
	s.carrierMu.RLock()
	n := s.drainingCount
	s.carrierMu.RUnlock()
	return n
}

// HasActiveCarrier reports whether carrier cid is currently attached in the active scheduling pool.
func (s *Session) HasActiveCarrier(cid uint64) bool {
	s.carrierMu.RLock()
	defer s.carrierMu.RUnlock()
	for _, c := range s.carriers {
		if c.CarrierID() == cid {
			return true
		}
	}
	return false
}

// DrainDoneCh returns a notification channel signaled whenever the draining carrier count reaches 0.
func (s *Session) DrainDoneCh() <-chan struct{} {
	return s.drainDoneCh
}

// ReserveOpeningSlot increments the in-flight opening attachment count and returns an idempotent release callback.
func (s *Session) ReserveOpeningSlot() func() {
	s.openingCount.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			s.openingCount.Add(-1)
		})
	}
}

// repinStreams moves streams pinned to any carrier in stale onto a healthy kept carrier.
func (s *Session) repinStreams(stale, kept []carrier.Conn) {
	if len(stale) == 0 || len(kept) == 0 {
		return
	}
	staleSet := make(map[carrier.Conn]struct{}, len(stale))
	for _, c := range stale {
		staleSet[c] = struct{}{}
	}
	s.streamMu.RLock()
	idx := 0
	for _, st := range s.streams {
		st.pinMu.Lock()
		if st.pinned != nil {
			if _, isStale := staleSet[st.pinned]; isStale {
				st.pinned = kept[idx%len(kept)]
				idx++
				if s.queueMetrics != nil {
					s.queueMetrics.RecordPathChange(s.NetworkGeneration())
				}
			}
		}
		st.pinMu.Unlock()
	}
	s.streamMu.RUnlock()
}

// CarriersNeedingRotation returns IDs of active carriers requesting proactive Make-Before-Break rollover
// (e.g. Cloudflare Free 64 MB POST body rollover on Vortex stream-one-h3 / stream-one),
// deduplicated for 15s per carrier so the 2s watchdog never spawns duplicate dials.
func (s *Session) CarriersNeedingRotation() []uint64 {
	now := time.Now()
	s.carrierMu.Lock()
	defer s.carrierMu.Unlock()
	var out []uint64
	for _, c := range s.carriers {
		if c.IsClosed() {
			continue
		}
		cid := c.CarrierID()
		if s.isConnRetiredLocked(c) {
			continue
		}
		if prev, ok := s.rotatingCarriers[cid]; ok && now.Sub(prev) < 15*time.Second {
			continue
		}
		if rn, ok := c.(carrier.RotationNotifier); ok && rn.NeedsRotation() {
			s.rotatingCarriers[cid] = now
			out = append(out, cid)
		}
	}
	return out
}

// CloseCarrier retires and closes a single carrier by ID (e.g., when a Make-Before-Break probe fails).
func (s *Session) CloseCarrier(carrierID uint64) {
	var target carrier.Conn
	s.carrierMu.Lock()
	for i, c := range s.carriers {
		if c.CarrierID() == carrierID {
			target = c
			s.carriers = append(s.carriers[:i], s.carriers[i+1:]...)
			s.markDrainingLocked(c)
			break
		}
	}
	kept := append([]carrier.Conn(nil), s.carriers...)
	s.carrierMu.Unlock()
	if target != nil {
		s.repinStreams([]carrier.Conn{target}, kept)
		_ = target.Close()
	}
}

// ScaleDownCarriers gracefully drains and closes excess carriers down to keepN (used by Idle Power Mode).
func (s *Session) ScaleDownCarriers(keepN int) {
	if keepN < 1 {
		keepN = 1
	}
	s.carrierMu.Lock()
	if len(s.carriers) <= keepN {
		s.carrierMu.Unlock()
		return
	}
	kept := append([]carrier.Conn(nil), s.carriers[:keepN]...)
	excess := append([]carrier.Conn(nil), s.carriers[keepN:]...)
	s.carriers = s.carriers[:keepN]
	for _, c := range excess {
		s.markDrainingLocked(c)
	}
	s.carrierMu.Unlock()
	s.repinStreams(excess, kept)
	go s.waitDrainAndClose(excess, 1500*time.Millisecond)
}

// waitDrainAndClose waits minDrain before closing draining carriers.
// On v5 sessions, retransmitRing recovers any in-flight tail frame immediately at detach, so
// carriers close promptly at minDrain. On v3 sessions (no retransmitRing and no peer drain-ack),
// closing a carrier while v3 streams remain open drops frames the remote peer already queued on
// that carrier; therefore graceful drain postpones physical close until active v3 streams finish
// (or the session closes) and inbound traffic on the draining carriers settles.
func (s *Session) waitDrainAndClose(toClose []carrier.Conn, minDrain time.Duration) {
	if minDrain > 0 {
		timer := time.NewTimer(minDrain)
		select {
		case <-timer.C:
		case <-s.ctx.Done():
			timer.Stop()
			for _, c := range toClose {
				_ = c.Close()
			}
			return
		}
		timer.Stop()
	}
	if !s.useV5Wire() && minDrain > 0 {
		// Wait until active v3 streams complete (or session closes) so the remote v3 peer cannot
		// lose return-path frames written onto these draining carriers.
		if s.activeStreams.Load() > 0 {
			poll := time.NewTicker(50 * time.Millisecond)
			for s.activeStreams.Load() > 0 {
				select {
				case <-s.streamsIdleCh:
				case <-poll.C:
				case <-s.ctx.Done():
					poll.Stop()
					for _, c := range toClose {
						_ = c.Close()
					}
					return
				}
			}
			poll.Stop()
		}
		// Allow any trailing control/FIN frames already in flight on toClose to finish arriving.
		quietDeadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(quietDeadline) {
			activeRx := false
			nowNs := time.Now().UnixNano()
			s.carrierMu.RLock()
			for _, c := range toClose {
				if c.IsClosed() {
					continue
				}
				if ctr := s.carrierLastRxAt[c.CarrierID()]; ctr != nil {
					if lastRx := ctr.Load(); lastRx > 0 && nowNs-lastRx < int64(150*time.Millisecond) {
						activeRx = true
						break
					}
				}
			}
			s.carrierMu.RUnlock()
			if !activeRx {
				break
			}
			t := time.NewTimer(50 * time.Millisecond)
			select {
			case <-t.C:
			case <-s.ctx.Done():
				t.Stop()
				for _, c := range toClose {
					_ = c.Close()
				}
				return
			}
			t.Stop()
		}
	}
	for _, c := range toClose {
		_ = c.Close()
	}
}

// SetConfigSyncHandler registers a callback invoked on incoming FrameConfigSync frames.
func (s *Session) SetConfigSyncHandler(fn ConfigSyncHandler) {
	if fn != nil {
		s.onConfigSync.Store(fn)
	}
}

// SetMaxPad updates anti-DPI padding bytes at runtime (0 = off, 24 = balanced, 96 = stealth).
func (s *Session) SetMaxPad(n int) {
	if n < 0 {
		n = 0
	}
	if n > proto.MaxPaddingSize {
		n = proto.MaxPaddingSize
	}
	s.maxPad.Store(int32(n))
}

func (s *Session) getMaxPad() int {
	return int(s.maxPad.Load())
}

// SendConfigSync sends an encrypted JSON config payload to the peer on the high-priority lane.
func (s *Session) SendConfigSync(payload []byte) error {
	c := s.pickHealthyCarrier()
	if c == nil {
		return ErrNoCarriers
	}
	return s.sendOnCarrier(c, &proto.Frame{
		Type:    proto.FrameConfigSync,
		Payload: payload,
	}, 0, true)
}

// AttachCarrier binds a WebSocket or HTTP/2 carrier to this session and starts its read loop.
func (s *Session) AttachCarrier(c carrier.Conn, onDetach func(carrier.Conn, error)) {
	if qtConn, ok := c.(interface{ SetQueueTelemetry(*carrier.QueueTelemetry) }); ok && s.queueMetrics != nil {
		qtConn.SetQueueTelemetry(s.queueMetrics)
	}
	ep := c.GetEndpoint()
	if tr := strings.TrimSpace(ep.Transport); tr != "" {
		s.activeTransport.Store(tr)
	}
	if !s.IsServer {
		host := ep.SNIHost
		if host == "" {
			raw := ep.URL
			if idx := strings.Index(raw, "://"); idx >= 0 {
				raw = raw[idx+3:]
			}
			if slash := strings.IndexByte(raw, '/'); slash >= 0 {
				raw = raw[:slash]
			}
			if colon := strings.IndexByte(raw, ':'); colon >= 0 {
				raw = raw[:colon]
			}
			host = raw
		}
		if acc, pubName, _ := carrier.ActiveECHInfo(host); acc {
			s.echAccepted.Store(true)
			if pubName != "" {
				s.echOuterSNI.Store(pubName)
			}
		}
	}
	txCtr := &atomic.Uint64{}
	rxCtr := &atomic.Uint64{}
	rxAtCtr := &atomic.Int64{}
	rxAtCtr.Store(time.Now().UnixNano())
	rateCtr := &atomic.Int64{}
	rateAtCtr := &atomic.Int64{}
	rxRateCtr := &atomic.Int64{}
	var winBytes atomic.Uint64
	var winStartNs atomic.Int64
	winStartNs.Store(time.Now().UnixNano())
	// Count txBytes & live EWMA write-drain goodput AFTER actual socket write (zero lock contention!)
	c.SetOnWritten(func(n int) {
		if n > 0 {
			s.txBytes.Add(uint64(n))
			txCtr.Add(uint64(n))
			// Only feed bulk frames (>= 4 KB) into carrierRateBps so reverse-direction SACK /
			// WindowUpdate / Echo control streams during a download never poison upload pacing!
			if n >= 4096 {
				winBytes.Add(uint64(n))
			}
			now := time.Now().UnixNano()
			prevStart := winStartNs.Load()
			elapsed := now - prevStart
			if elapsed >= int64(300*time.Millisecond) && winStartNs.CompareAndSwap(prevStart, now) {
				wb := winBytes.Swap(0)
				// Only update throughput estimate on active non-idle bulk bursts (prevents idle/control gaps poisoning pacer!)
				if elapsed <= int64(1500*time.Millisecond) && wb >= 64*1024 {
					instBps := int64(float64(wb) * 1e9 / float64(elapsed))
					if prev := rateCtr.Load(); prev <= 0 {
						rateCtr.Store(instBps)
					} else {
						rateCtr.Store((prev*2 + instBps) / 3)
					}
					rateAtCtr.Store(now)
				}
			}
		}
	})
	s.rekeyMu.Lock()
	s.carrierMu.Lock()
	if s.closed.Load() {
		s.carrierMu.Unlock()
		s.rekeyMu.Unlock()
		_ = c.Close()
		if onDetach != nil {
			onDetach(c, ErrSessionClosed)
		}
		return
	}
	cid := c.CarrierID()
	s.nextAttachToken++
	att := &carrierAttachment{
		token: s.nextAttachToken,
		cid:   cid,
		conn:  c,
		state: carrierStateActive,
	}
	s.carrierByConn[c] = att
	s.carrierOwner[cid] = att.token
	s.carriers = append(s.carriers, c)
	carrierCount := len(s.carriers)
	s.carrierLastRx[cid] = time.Now().UnixNano()
	s.carrierLastRxAt[cid] = rxAtCtr
	s.carrierTxBytes[cid] = txCtr
	s.carrierRxBytes[cid] = rxCtr
	s.carrierRateBps[cid] = rateCtr
	s.carrierRateAt[cid] = rateAtCtr
	s.carrierRxRateBps[cid] = rxRateCtr
	s.carrierPacer[cid] = newCarrierPacer()
	if ep.Name != "" {
		s.endpoint.Store(ep.Name)
	} else if ep.URL != "" {
		s.endpoint.Store(ep.URL)
	}
	waitCh := s.carrierWait
	s.carrierWait = make(chan struct{})
	s.carrierMu.Unlock()
	s.rekeyMu.Unlock()
	close(waitCh)

	go s.readLoop(c, att, onDetach)
	if s.IsServer && carrierCount >= 1 {
		s.serverProbeOnce.Do(func() {
			go s.serverCarrierProbeLoop()
		})
	}
}

// DrainOldCarriers immediately stops scheduling new writes on carriers with ID < minKeepID,
// repins streams onto kept carriers, then closes stale carriers after drainWait so in-flight
// HTTP/2 / SSE frames finish cleanly without dropping active downloads.
func (s *Session) DrainOldCarriers(minKeepID uint64, drainWait time.Duration) {
	s.carrierMu.Lock()
	var kept []carrier.Conn
	var stale []carrier.Conn
	for _, c := range s.carriers {
		if c.CarrierID() >= minKeepID {
			kept = append(kept, c)
		} else {
			stale = append(stale, c)
		}
	}
	if len(kept) > 0 && len(stale) > 0 {
		s.carriers = kept
		for _, c := range stale {
			s.markDrainingLocked(c)
		}
	}
	s.carrierMu.Unlock()
	if len(kept) == 0 || len(stale) == 0 {
		return
	}
	s.repinStreams(stale, kept)
	if drainWait <= 0 {
		for _, c := range stale {
			_ = c.Close()
		}
		return
	}
	go s.waitDrainAndClose(stale, drainWait)
}

// ReplaceOldCarriers closes any carriers with ID < minKeepID (used on Wi-Fi <-> 5G roaming).
func (s *Session) ReplaceOldCarriers(minKeepID uint64) {
	s.carrierMu.Lock()
	var kept []carrier.Conn
	var stale []carrier.Conn
	for _, c := range s.carriers {
		if c.CarrierID() >= minKeepID {
			kept = append(kept, c)
		} else {
			stale = append(stale, c)
		}
	}
	if len(kept) > 0 && len(stale) > 0 {
		s.carriers = kept
		for _, c := range stale {
			s.markDrainingLocked(c)
		}
	}
	s.carrierMu.Unlock()
	if len(kept) > 0 && len(stale) > 0 {
		s.repinStreams(stale, kept)
		for _, c := range stale {
			_ = c.Close()
		}
	}
}

// ActiveCarriers returns the number of currently attached live carriers.
func (s *Session) ActiveCarriers() int {
	s.carrierMu.RLock()
	defer s.carrierMu.RUnlock()
	return len(s.carriers)
}

func (s *Session) removeCarrier(c carrier.Conn) {
	if c == nil {
		return
	}
	cid := c.CarrierID()
	s.carrierMu.Lock()
	att := s.carrierByConn[c]
	if att == nil || att.state == carrierStateFinalized {
		// Once-only finalizer: only the first caller (active or draining) for this exact
		// attachment runs map teardown, failover replay, or stream resets.
		s.carrierMu.Unlock()
		_ = c.Close()
		return
	}
	wasDraining := att.state == carrierStateDraining
	att.state = carrierStateFinalized
	retired := att.retired
	tok := att.token
	if wasDraining {
		if s.drainingCount > 0 {
			s.drainingCount--
		}
		if s.drainingCount == 0 && s.drainDoneCh != nil {
			select {
			case s.drainDoneCh <- struct{}{}:
			default:
			}
		}
	}
	for i, existing := range s.carriers {
		if existing == c {
			s.carriers = append(s.carriers[:i], s.carriers[i+1:]...)
			break
		}
	}
	ownsCID := s.carrierOwner[cid] == tok
	if ownsCID {
		delete(s.carrierOwner, cid)
		delete(s.rotatingCarriers, cid)
		delete(s.carrierLastRx, cid)
		delete(s.carrierLastRxAt, cid)
		delete(s.carrierPlane, cid)
		delete(s.carrierPingSent, cid)
		delete(s.carrierRTTNs, cid)
		delete(s.carrierBaseRTTNs, cid)
		delete(s.carrierBaseRTTAt, cid)
		delete(s.carrierJitterNs, cid)
		delete(s.carrierTxBytes, cid)
		delete(s.carrierRxBytes, cid)
		delete(s.carrierRateBps, cid)
		delete(s.carrierRateAt, cid)
		delete(s.carrierRxRateBps, cid)
		delete(s.carrierPacer, cid)
		delete(s.carrierOutlierStreak, cid)
		if ch, ok := s.carrierPongWait[cid]; ok {
			delete(s.carrierPongWait, cid)
			close(ch)
		}
	}
	var fallback carrier.Conn
	if len(s.carriers) > 0 {
		fallback = s.carriers[0]
	}
	s.carrierMu.Unlock()
	if ownsCID && s.pathBrain != nil {
		s.pathBrain.RemoveCarrier(cid)
	}
	_ = c.Close()

	// PHANTOM v5 zero-drop carrier failover: immediately fast-replay any unacked reliable frames
	// that were in flight on the dead/retired attachment onto a surviving carrier in <1ms!
	if s.useV5Wire() && fallback != nil {
		s.replayDeadCarrierFrames(cid, tok, ownsCID, retired)
	}

	// If carrier was intentionally retired (scale-down / rotation / roaming), active streams
	// were already repinned to surviving carriers — do not reset them!
	if retired {
		return
	}

	// If surviving carriers remain attached, repin all streams that were on the closed carrier
	// onto a healthy fallback carrier so peer-initiated rotation/scale-down preserves long-lived streams.
	// Only reset pinned streams when NO fallback carrier remains.
	s.streamMu.RLock()
	var dead []*Stream
	for _, st := range s.streams {
		st.pinMu.Lock()
		isPinned := st.pinned == c
		if isPinned {
			if fallback != nil {
				st.pinned = fallback
			} else if st.mode.Load() == stripeModePinned {
				dead = append(dead, st)
			}
		}
		st.pinMu.Unlock()
	}
	s.streamMu.RUnlock()
	for _, st := range dead {
		st.deliverReset()
	}
}

func (s *Session) recordCarrierRTT(cid uint64, rttNs int64) {
	if rttNs <= 0 || rttNs >= int64(60*time.Second) {
		return
	}
	nowNs := time.Now().UnixNano()
	s.carrierMu.Lock()
	if _, exists := s.carrierLastRx[cid]; exists {
		prev := s.carrierRTTNs[cid]
		if prev <= 0 {
			s.carrierRTTNs[cid] = rttNs
		} else {
			diff := rttNs - prev
			if diff < 0 {
				diff = -diff
			}
			prevJit := s.carrierJitterNs[cid]
			s.carrierJitterNs[cid] = (prevJit*3 + diff) / 4
			// Smooth EWMA (alpha = 0.25) resists single jitter spikes while reacting quickly to path shifts.
			s.carrierRTTNs[cid] = (prev*3 + rttNs) / 4
		}
		// 60-second windowed-min baseRTT: immune to upward bufferbloat drift, yet refreshes cleanly on route changes!
		base := s.carrierBaseRTTNs[cid]
		baseAt := s.carrierBaseRTTAt[cid]
		if base <= 0 || rttNs < base || nowNs-baseAt >= int64(60*time.Second) {
			s.carrierBaseRTTNs[cid] = rttNs
			s.carrierBaseRTTAt[cid] = nowNs
		}
		// Aggregate session RTT & jitter as minimum across healthy non-degraded carriers (never poisoned by one outlier!)
		var bestRTT, bestJit int64
		for _, c := range s.carriers {
			if c.IsClosed() || c.Degraded() {
				continue
			}
			id := c.CarrierID()
			if r := s.carrierRTTNs[id]; r > 0 && (bestRTT == 0 || r < bestRTT) {
				bestRTT = r
				bestJit = s.carrierJitterNs[id]
			}
		}
		if bestRTT > 0 {
			s.rttMs.Store(bestRTT / int64(time.Millisecond))
			s.jitterMs.Store(bestJit / int64(time.Millisecond))
		} else {
			s.rttMs.Store(rttNs / int64(time.Millisecond))
		}
		if ch, ok := s.carrierPongWait[cid]; ok {
			delete(s.carrierPongWait, cid)
			select {
			case ch <- time.Duration(rttNs):
			default:
			}
		}
	}
	s.carrierMu.Unlock()
}

// PingCarrier verifies end-to-end encrypted data-plane liveness and measures RTT on a specific carrier
// (used by Make-Before-Break seamless migration before draining/retiring old carriers).
func (s *Session) PingCarrier(cid uint64, timeout time.Duration) (time.Duration, error) {
	if s.closed.Load() {
		return 0, ErrSessionClosed
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	s.carrierMu.Lock()
	var target carrier.Conn
	for _, c := range s.carriers {
		if c.CarrierID() == cid && !c.IsClosed() {
			target = c
			break
		}
	}
	if target == nil {
		s.carrierMu.Unlock()
		return 0, ErrNoCarriers
	}
	ch := make(chan time.Duration, 1)
	s.carrierPongWait[cid] = ch
	s.carrierMu.Unlock()

	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(time.Now().UnixNano()))
	if err := s.sendOnCarrier(target, &proto.Frame{Type: proto.FramePing, Payload: buf[:]}, 0, true); err != nil {
		s.carrierMu.Lock()
		if s.carrierPongWait[cid] == ch {
			delete(s.carrierPongWait, cid)
		}
		s.carrierMu.Unlock()
		return 0, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rtt, ok := <-ch:
		if !ok {
			return 0, net.ErrClosed
		}
		return rtt, nil
	case <-timer.C:
		s.carrierMu.Lock()
		if s.carrierPongWait[cid] == ch {
			delete(s.carrierPongWait, cid)
		}
		s.carrierMu.Unlock()
		return 0, context.DeadlineExceeded
	case <-s.ctx.Done():
		return 0, ErrSessionClosed
	}
}

// pickBackupCarrier returns a second healthy, non-degraded carrier different from primary (for P10 redundant control).
func (s *Session) pickBackupCarrier(primaryID uint64) carrier.Conn {
	s.carrierMu.RLock()
	defer s.carrierMu.RUnlock()
	if len(s.carriers) < 2 {
		return nil
	}
	var best carrier.Conn
	bestScore := int64(1 << 60)
	for _, c := range s.carriers {
		if c.CarrierID() == primaryID || c.IsClosed() || c.Degraded() {
			continue
		}
		score := int64(c.QueueLen())*100 + (s.carrierRTTNs[c.CarrierID()]/int64(time.Millisecond))/10
		if score < bestScore {
			bestScore = score
			best = c
		}
	}
	return best
}

func (s *Session) isDuplicateUDP(seq uint64) bool {
	if seq == 0 {
		return false
	}
	s.udpDedupMu.Lock()
	defer s.udpDedupMu.Unlock()
	if _, dup := s.udpDedupSet[seq]; dup {
		return true
	}
	if old := s.udpDedupRing[s.udpDedupPos]; old != 0 {
		delete(s.udpDedupSet, old)
	}
	s.udpDedupRing[s.udpDedupPos] = seq
	s.udpDedupPos = (s.udpDedupPos + 1) % len(s.udpDedupRing)
	s.udpDedupSet[seq] = struct{}{}
	return false
}

// serverCarrierProbeLoop measures per-carrier RTT & jitter from the server side whenever >= 2 carriers are attached.
// Uses a 2s active cadence while smart/striped streams are transferring data (catching bufferbloat/jitter immediately)
// and relaxes to 15s when idle or pinned so idle overhead stays near zero.
func (s *Session) serverCarrierProbeLoop() {
	initTimer := time.NewTimer(200 * time.Millisecond)
	select {
	case <-initTimer.C:
	case <-s.ctx.Done():
		initTimer.Stop()
		return
	}
	s.probeCarriersRTT()
	lastProbe := time.Now()

	ticker := time.NewTicker(750 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			s.streamMu.RLock()
			hasStreams := len(s.streams) > 0
			s.streamMu.RUnlock()
			if hasStreams || now.Sub(lastProbe) >= 15*time.Second {
				s.probeCarriersRTT()
				lastProbe = now
			}
		}
	}
}

func (s *Session) hasActiveStripedStreams() bool {
	s.streamMu.RLock()
	defer s.streamMu.RUnlock()
	for _, st := range s.streams {
		if st.mode.Load() != stripeModePinned {
			return true
		}
	}
	return false
}

func (s *Session) probeCarriersRTT() {
	if s.closed.Load() {
		return
	}
	nowNs := time.Now().UnixNano()
	var zombies []carrier.Conn
	var targets []carrier.Conn
	s.carrierMu.Lock()
	if len(s.carriers) == 0 {
		s.carrierMu.Unlock()
		return
	}
	for _, c := range s.carriers {
		if c.IsClosed() {
			continue
		}
		cid := c.CarrierID()
		sentAt := s.carrierPingSent[cid]
		lastRx := s.carrierLastRx[cid]
		if sentAt > 0 && lastRx < sentAt && nowNs-sentAt >= int64(CarrierDeadTimeout) {
			zombies = append(zombies, c)
			continue
		}
		if sentAt == 0 {
			s.carrierPingSent[cid] = nowNs
		}
		targets = append(targets, c)
	}
	s.carrierMu.Unlock()

	for _, z := range zombies {
		_ = z.Close()
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(nowNs))
	f := &proto.Frame{Type: proto.FramePing, Payload: buf[:]}
	for _, c := range targets {
		if !c.IsClosed() {
			_ = s.sendOnCarrier(c, f, 0, true)
		}
	}
}

// pickHealthyCarrier (Stratum Express Lane): selects the lowest (RTT + 2*Jitter + Queue) healthy carrier
// for P0 control, DNS/UDP, Ping, and ConfigSync so real-time latency stays flat under heavy load.
func (s *Session) pickHealthyCarrier() carrier.Conn {
	s.carrierMu.RLock()
	defer s.carrierMu.RUnlock()
	n := len(s.carriers)
	if n == 0 {
		return nil
	}
	start := s.pickIdx.Add(1) % uint64(n)
	var best carrier.Conn
	bestScore := int64(1 << 60)
	for offset := 0; offset < n; offset++ {
		c := s.carriers[(start+uint64(offset))%uint64(n)]
		if c.IsClosed() {
			continue
		}
		cid := c.CarrierID()
		score := int64(c.QueueLen()) * 15 // 15ms equivalent per queued bulk frame
		if rttNs := s.carrierRTTNs[cid]; rttNs > 0 {
			score += rttNs / int64(time.Millisecond)
		}
		if jitNs := s.carrierJitterNs[cid]; jitNs > 0 {
			score += (jitNs / int64(time.Millisecond)) * 2
		}
		tr := strings.ToLower(c.GetEndpoint().Transport)
		if tr == "xhttp" || tr == "range" || tr == "pulse" || tr == "doh" {
			score += 25
		}
		// Aether-Strata: strongly prefer Plane 0 ("express") for control, DNS, Ping, SACK, WindowUpdate!
		if s.strataMode.Load() {
			switch s.carrierPlane[cid] {
			case "express":
				score -= 60
			case "bulk":
				score += 45
			}
		}
		if c.Degraded() {
			score += 100000
		}
		if score < bestScore {
			bestScore = score
			best = c
		}
	}
	if best != nil {
		return best
	}
	return s.carriers[start]
}

// selectExpressCarrierIDLocked deterministically chooses the session's Express carrier ID
// (must be called with s.carrierMu held).
// Prefers an explicitly tagged Strata "express" carrier, else the first healthy non-degraded carrier
// within 15ms of the best RTT (so client and server agree on carriers[0] without RTT-noise flip-flopping).
func (s *Session) selectExpressCarrierIDLocked() uint64 {
	var bestEff int64 = 1 << 60
	for _, c := range s.carriers {
		if c.IsClosed() || c.Degraded() || s.isConnRetiredLocked(c) {
			continue
		}
		cid := c.CarrierID()
		if s.carrierPlane[cid] == "express" {
			return cid
		}
		eff := s.carrierRTTNs[cid] + s.carrierJitterNs[cid]*2
		if eff > 0 && eff < bestEff {
			bestEff = eff
		}
	}
	const rttSlackNs = int64(15 * time.Millisecond)
	var fallback uint64
	for _, c := range s.carriers {
		if c.IsClosed() || c.Degraded() || s.isConnRetiredLocked(c) {
			continue
		}
		cid := c.CarrierID()
		if fallback == 0 {
			fallback = cid
		}
		eff := s.carrierRTTNs[cid] + s.carrierJitterNs[cid]*2
		if bestEff == (1<<60) || eff <= 0 || eff <= bestEff+rttSlackNs {
			return cid
		}
	}
	return fallback
}

// pickDataCarrier (Stratum Data Swarm): places newly opened streams (initially interactive:
// TLS handshakes, API RPCs, pings, page opens) onto the clean Express carrier while uncongested
// and avoids carriers carrying active bulk transfers; once a stream graduates to bulk (>= 64 KB),
// selectCarrierForWrite evacuates it off the Express carrier onto dedicated bulk carriers!
func (s *Session) pickDataCarrier() carrier.Conn {
	return s.pickDataCarrierForMode(s.getStripedMode() != "pinned")
}

func (s *Session) pickDataCarrierForMode(allowExpress bool) carrier.Conn {
	s.carrierMu.RLock()
	n := len(s.carriers)
	if n == 0 {
		s.carrierMu.RUnlock()
		return nil
	}
	if n == 1 {
		c := s.carriers[0]
		s.carrierMu.RUnlock()
		return c
	}
	cands := append([]carrier.Conn(nil), s.carriers...)
	rtts := make(map[uint64]int64, n)
	jits := make(map[uint64]int64, n)
	planes := make(map[uint64]string, n)
	expressID := s.selectExpressCarrierIDLocked()
	for _, c := range cands {
		cid := c.CarrierID()
		rtts[cid] = s.carrierRTTNs[cid]
		jits[cid] = s.carrierJitterNs[cid]
		planes[cid] = s.carrierPlane[cid]
	}
	s.carrierMu.RUnlock()

	// Count active pinned streams and active bulk streams per carrier so new interactive streams
	// never land on a carrier currently saturated by a bulk download!
	streamLoads := make(map[uint64]int, n)
	bulkLoads := make(map[uint64]int, n)
	s.streamMu.RLock()
	for _, st := range s.streams {
		if st.closed.Load() {
			continue
		}
		isBulk := st.sentBulk.Load() || st.txBytes.Load() >= 64*1024 || st.rxBytes.Load() >= 64*1024
		st.pinMu.RLock()
		pinned := st.pinned
		st.pinMu.RUnlock()
		var activeCID uint64
		if ac := st.activeCarrierPtr.Load(); ac != nil && *ac != nil {
			activeCID = (*ac).CarrierID()
		}
		if activeCID != 0 {
			streamLoads[activeCID]++
			if isBulk {
				bulkLoads[activeCID]++
			}
		} else if pinned != nil {
			cid := pinned.CarrierID()
			streamLoads[cid]++
			if isBulk {
				bulkLoads[cid]++
			}
		}
	}
	s.streamMu.RUnlock()

	healthyCount := 0
	for _, c := range cands {
		if !c.IsClosed() && !c.Degraded() {
			healthyCount++
		}
	}

	start := s.pickIdx.Add(1) % uint64(len(cands))
	var best carrier.Conn
	bestScore := int64(1 << 60)
	for offset := 0; offset < len(cands); offset++ {
		c := cands[(start+uint64(offset))%uint64(len(cands))]
		if c.IsClosed() {
			continue
		}
		cid := c.CarrierID()
		score := int64(streamLoads[cid])*18 + int64(bulkLoads[cid])*250 + int64(c.QueueLen())*15
		if rttNs := rtts[cid]; rttNs > 0 {
			score += rttNs / int64(time.Millisecond)
		}
		if jitNs := jits[cid]; jitNs > 0 {
			score += (jitNs / int64(time.Millisecond)) * 2
		}
		// In evacuating modes (smart / striped), place newly opened interactive streams on the clean Express
		// carrier while it has zero bulk traffic and < 8 active streams; bulk streams evacuate off Express
		// after 32 KB. In pinned mode (where streams never evacuate), steer data streams away from Express
		// so control traffic stays isolated and parallel streams load-balance across sibling carriers!
		if healthyCount >= 2 && cid == expressID {
			if allowExpress && bulkLoads[cid] == 0 && streamLoads[cid] < 8 && c.QueueLen() <= 1 {
				score -= 90
			} else if !allowExpress {
				if s.strataMode.Load() && planes[cid] == "express" {
					score += 150
				} else {
					score += 80
				}
			}
		} else if s.strataMode.Load() && healthyCount >= 2 && planes[cid] == "media" && bulkLoads[cid] == 0 && len(streamLoads) >= 2 {
			score -= 12
		}
		// Asymmetric UL/DL role bias when enabled across >= 2 carriers (auto-enabled in Split 2-Domain mode)
		if s.asymmetricSwarm.Load() && s.pathBrain != nil && healthyCount >= 2 && cid != expressID {
			if !s.IsServer && s.pathBrain.Role(cid) == RoleUL {
				score -= 40
			} else if s.IsServer && s.pathBrain.IsPreferredDL(cid) {
				score -= 40
			}
		}
		if c.Degraded() {
			score += 100000
		}
		if score < bestScore {
			bestScore = score
			best = c
		}
	}
	if best != nil {
		return best
	}
	return cands[start]
}

// FindOutlierCarrier detects a persistently sick/stalled carrier when >= 2 exist
// so Shadow-Heal can proactively dial a fresh replacement carrier before retiring the slow socket.
// Requires 3 consecutive outlier checks (>=60-90s of sustained degradation) so normal bulk downloads
// or transient packet loss never trigger self-inflicted carrier churn!
func (s *Session) FindOutlierCarrier() (uint64, bool) {
	s.carrierMu.Lock()
	defer s.carrierMu.Unlock()
	if len(s.carriers) < 2 {
		return 0, false
	}
	if s.carrierOutlierStreak == nil {
		s.carrierOutlierStreak = make(map[uint64]int, len(s.carriers))
	}
	var bestRTT int64
	for _, c := range s.carriers {
		if c.IsClosed() || c.Degraded() {
			continue
		}
		if r := s.carrierRTTNs[c.CarrierID()]; r > 0 && (bestRTT == 0 || r < bestRTT) {
			bestRTT = r
		}
	}
	threshold := int64(850 * time.Millisecond)
	if bestRTT > 0 {
		if dyn := bestRTT*4 + int64(300*time.Millisecond); dyn > threshold {
			threshold = dyn
		}
	}
	var worstID uint64
	var worstEff int64
	for _, c := range s.carriers {
		if c.IsClosed() {
			continue
		}
		cid := c.CarrierID()
		eff := s.carrierRTTNs[cid] + s.carrierJitterNs[cid]*2
		isOutlier := (eff > threshold && bestRTT > 0) || (c.Degraded() && eff > threshold)
		if isOutlier {
			s.carrierOutlierStreak[cid]++
			if s.carrierOutlierStreak[cid] >= 3 {
				if worstID == 0 || eff > worstEff {
					worstID = cid
					worstEff = eff
				}
			}
		} else {
			delete(s.carrierOutlierStreak, cid)
		}
	}
	return worstID, worstID != 0
}

// RetireCarrier gracefully stops scheduling on a single sluggish carrier, repins its streams, and closes it after drain.
func (s *Session) RetireCarrier(cid uint64) {
	s.carrierMu.Lock()
	if len(s.carriers) <= 1 {
		s.carrierMu.Unlock()
		return
	}
	var stale []carrier.Conn
	var kept []carrier.Conn
	for _, c := range s.carriers {
		if c.CarrierID() == cid {
			stale = append(stale, c)
		} else {
			kept = append(kept, c)
		}
	}
	if len(stale) == 0 || len(kept) == 0 {
		s.carrierMu.Unlock()
		return
	}
	s.carriers = kept
	for _, c := range stale {
		s.markDrainingLocked(c)
	}
	s.carrierMu.Unlock()
	s.repinStreams(stale, kept)
	go s.waitDrainAndClose(stale, 1500*time.Millisecond)
}

// pickStripedCarrier implements an MPTCP MinRTT / BLEST arrival-time scheduler with strict
// RTT, jitter, and live goodput gating so a congested or slow carrier can NEVER HoL-block a stream:
//   - Strict eligibility gate: excludes any carrier with Degraded()==true, RTT > bestRTT + max(bestRTT/4, 20ms),
//     jitter > max(bestRTT/3, 25ms), or measured drain rate < 45% of the fastest carrier (when >= 256 KB/s).
//   - Smart mode: stays 100% glued to the single fastest eligible carrier while QueueLen < 12 (zero needless
//     reordering or CWND fragmentation), spilling onto an idle eligible sibling (QueueLen <= 2) ONLY under
//     genuine sustained per-flow saturation, and instantly migrating off cur if cur degrades/spikes.
//   - Striped mode: routes across strictly eligible RTT/jitter/goodput-matched carriers by minimum estimated
//     delivery time (ETA = RTT + 2*jitter + (QueueLen+1)*frameServiceMs), keeping warm bursts on low-queue carriers.
//
// carrierTransportFamily classifies a carrier as "quic" or "tcp" so single-flow striping
// (e.g. Strata's mixed H3 + Vortex + WS pool) never splits one TCP stream across mismatched
// QUIC/TCP congestion & loss-recovery domains (eliminating cross-transport reordering stalls).
func carrierTransportFamily(c carrier.Conn) string {
	if c == nil {
		return ""
	}
	if _, ok := c.(*carrier.H3Carrier); ok {
		return "quic"
	}
	if vc, ok := c.(*carrier.VortexCarrier); ok {
		if strings.HasSuffix(vc.ActiveMode(), "-h3") {
			return "quic"
		}
		return "tcp"
	}
	tr := strings.ToLower(strings.TrimSpace(c.GetEndpoint().Transport))
	if tr == "h3" || tr == "quic" {
		return "quic"
	}
	return "tcp"
}

func (s *Session) pickStripedCarrier(cur carrier.Conn, smart bool) carrier.Conn {
	return s.pickStripedCarrierExcluding(cur, smart, 0)
}

func (s *Session) pickStripedCarrierExcluding(cur carrier.Conn, smart bool, excludeStreamID uint32) carrier.Conn {
	// CRITICAL: Compute chunkBytes, activeStreams, and interactive stream loads BEFORE acquiring s.carrierMu.RLock()!
	// Calling s.getChunkSize() or acquiring streamMu inside carrierMu.RLock() could violate lock order!
	chunkBytes := int64(s.getChunkSize())
	activeStreams := int(s.activeStreams.Load())
	nowNs := time.Now().UnixNano()

	interactiveLoads := make(map[uint64]int, 4)
	s.streamMu.RLock()
	for _, st := range s.streams {
		if st.ID == excludeStreamID || st.closed.Load() {
			continue
		}
		if !st.sentBulk.Load() && st.txBytes.Load() < 128*1024 && st.rxBytes.Load() < 128*1024 {
			st.pinMu.RLock()
			pinned := st.pinned
			st.pinMu.RUnlock()
			if pinned != nil {
				interactiveLoads[pinned.CarrierID()]++
			}
		}
	}
	s.streamMu.RUnlock()

	s.carrierMu.RLock()
	defer s.carrierMu.RUnlock()
	n := len(s.carriers)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return s.carriers[0]
	}

	expressCID := s.selectExpressCarrierIDLocked()

	freshRateBps := func(cid uint64) int64 {
		rt := s.carrierRateBps[cid]
		if rt == nil {
			return 0
		}
		if rat := s.carrierRateAt[cid]; rat != nil {
			if ts := rat.Load(); ts > 0 && nowNs-ts > int64(5*time.Second) {
				return 0 // Expire stale throughput measurement after 5s idle
			}
		}
		return rt.Load()
	}

	var bestBaseRTT int64
	var bestRate int64
	for _, c := range s.carriers {
		if c.IsClosed() || c.Degraded() {
			continue
		}
		cid := c.CarrierID()
		if s.isConnRetiredLocked(c) {
			continue
		}
		br := s.carrierBaseRTTNs[cid]
		if br <= 0 {
			br = s.carrierRTTNs[cid]
		}
		if br > 0 && (bestBaseRTT == 0 || br < bestBaseRTT) {
			bestBaseRTT = br
		}
		if bps := freshRateBps(cid); bps > bestRate {
			bestRate = bps
		}
	}

	baseRTTLimit := int64(0)
	if bestBaseRTT > 0 {
		slack := bestBaseRTT / 3
		if slack < int64(25*time.Millisecond) {
			slack = int64(25 * time.Millisecond)
		}
		baseRTTLimit = bestBaseRTT + slack
	}
	rateFloor := int64(0)
	if bestRate >= 512*1024 {
		rateFloor = bestRate * 40 / 100
	}

	evacuatingExpress := cur != nil && cur.CarrierID() == expressCID && s.getWindowProfile() != "max"
	curFamily := carrierTransportFamily(cur)
	rawEligible := func(c carrier.Conn) bool {
		if c == nil || c.IsClosed() || c.Degraded() {
			return false
		}
		// Enforce homogeneous QUIC/TCP striping once on bulk carriers, but never trap bulk on a QUIC Express carrier!
		if smart && !evacuatingExpress && curFamily != "" && cur != nil && !cur.IsClosed() && !cur.Degraded() {
			if carrierTransportFamily(c) != curFamily {
				return false
			}
		}
		if s.isConnRetiredLocked(c) {
			return false
		}
		cid := c.CarrierID()
		// Always exclude genuinely broken high-jitter/laggard or low-goodput carriers even under fallback!
		if s.carrierJitterNs[cid] >= int64(80*time.Millisecond) {
			return false
		}
		if rateFloor > 0 {
			if bps := freshRateBps(cid); bps > 0 && bps < rateFloor {
				return false
			}
		}
		if bestBaseRTT > 0 {
			br := s.carrierBaseRTTNs[cid]
			if br <= 0 {
				br = s.carrierRTTNs[cid]
			}
			// Allow up to +500ms loaded RTT bloat on a healthy bulk carrier (e.g. 768 KB window at 16 Mbps
			// is ~384ms when the first ping fires after bulk starts), while still excluding genuinely
			// broken high-RTT laggards (e.g. 690ms CF edge stalls).
			if br > bestBaseRTT+int64(500*time.Millisecond) {
				return false
			}
		}
		return true
	}
	softEligible := func(c carrier.Conn) bool {
		if !rawEligible(c) {
			return false
		}
		cid := c.CarrierID()
		if baseRTTLimit > 0 {
			br := s.carrierBaseRTTNs[cid]
			if br <= 0 {
				br = s.carrierRTTNs[cid]
			}
			if br > baseRTTLimit {
				return false
			}
		}
		return true
	}
	// Never let the tight +25ms baseRTTLimit disqualify ALL healthy non-Express bulk carriers (e.g. on a
	// 2-carrier session where the sole bulk carrier's initial probe measured 150ms loaded RTT) and
	// bounce bulk downloads back onto the Express carrier!
	softNonExpress := 0
	for _, c := range s.carriers {
		if c.CarrierID() != expressCID && softEligible(c) {
			softNonExpress++
		}
	}
	isEligible := softEligible
	if softNonExpress == 0 {
		isEligible = rawEligible
	}

	eligibleCount := 0
	hasNonExpressEligible := false
	hasNonInteractiveBulk := false
	hasNonExpressCleanBulk := false
	minNonExpressInteractive := 1 << 30
	for _, c := range s.carriers {
		if !isEligible(c) {
			continue
		}
		eligibleCount++
		cid := c.CarrierID()
		if cid != expressCID {
			hasNonExpressEligible = true
			if il := interactiveLoads[cid]; il < minNonExpressInteractive {
				minNonExpressInteractive = il
			}
		}
		if interactiveLoads[cid] == 0 {
			if cid != expressCID {
				hasNonInteractiveBulk = true
				hasNonExpressCleanBulk = true
			}
		}
	}

	canProtectExpress := eligibleCount >= 2 && hasNonExpressEligible && s.getWindowProfile() != "max" &&
		(hasNonExpressCleanBulk || interactiveLoads[expressCID] >= minNonExpressInteractive)
	curOnInteractive := cur != nil && s.getWindowProfile() != "max" &&
		((hasNonInteractiveBulk && interactiveLoads[cur.CarrierID()] > 0) ||
			(canProtectExpress && cur.CarrierID() == expressCID && (smart || eligibleCount >= 3 || interactiveLoads[expressCID] > 0)))
	if smart && isEligible(cur) && !curOnInteractive {
		curCid := cur.CarrierID()
		curBaseRTT := s.carrierBaseRTTNs[curCid]
		if curBaseRTT <= 0 {
			curBaseRTT = s.carrierRTTNs[curCid]
		}
		curIsCompetitive := bestBaseRTT <= 0 || curBaseRTT <= 0 || curBaseRTT <= bestBaseRTT+int64(25*time.Millisecond)
		lossyOrHighRTT := s.jitterMs.Load() >= 4 || curBaseRTT >= int64(35*time.Millisecond)
		spillQueue := 4
		if activeStreams >= 4 {
			spillQueue = 6
		}
		if !lossyOrHighRTT && cur.QueueLen() < spillQueue && curIsCompetitive {
			return cur
		}
		if !lossyOrHighRTT {
			estFrameMs := func(cid uint64) int64 {
				if bps := freshRateBps(cid); bps >= 64*1024 {
					fm := (chunkBytes * 1000) / bps
					if fm < 2 {
						return 2
					}
					if fm > 100 {
						return 100
					}
					return fm
				}
				return 10
			}
			var bestIdle carrier.Conn
			bestIdleETA := int64(1 << 60)
			for _, c := range s.carriers {
				if c.CarrierID() == curCid || !isEligible(c) || c.QueueLen() > 2 {
					continue
				}
				cid := c.CarrierID()
				if eligibleCount >= 2 && cid == expressCID && s.getWindowProfile() != "max" {
					continue
				}
				if hasNonInteractiveBulk && interactiveLoads[cid] > 0 && s.getWindowProfile() != "max" {
					continue
				}
				eta := s.carrierRTTNs[cid] / int64(time.Millisecond)
				if eta <= 0 {
					eta = s.carrierBaseRTTNs[cid] / int64(time.Millisecond)
				}
				eta += (s.carrierJitterNs[cid] / int64(time.Millisecond)) * 2
				eta += int64(c.QueueLen()+1) * estFrameMs(cid)
				tr := strings.ToLower(c.GetEndpoint().Transport)
				if tr == "xhttp" || tr == "range" || tr == "pulse" || tr == "doh" {
					eta += 30
				}
				if eta < bestIdleETA {
					bestIdleETA = eta
					bestIdle = c
				}
			}
			if bestIdle != nil {
				curETA := s.carrierRTTNs[curCid]/int64(time.Millisecond) + (s.carrierJitterNs[curCid]/int64(time.Millisecond))*2 + int64(cur.QueueLen()+1)*estFrameMs(curCid)
				if !curIsCompetitive || (cur.QueueLen() >= spillQueue && bestIdleETA <= curETA+15) {
					return bestIdle
				}
			}
			return cur
		}
	}

	bestRTTMs := bestBaseRTT / int64(time.Millisecond)
	if bestRTTMs <= 0 {
		bestRTTMs = 50
	}

	start := s.pickIdx.Add(1) % uint64(n)
	var best carrier.Conn
	bestScore := int64(1 << 60)
	for offset := 0; offset < n; offset++ {
		c := s.carriers[(start+uint64(offset))%uint64(n)]
		if c.IsClosed() {
			continue
		}
		cid := c.CarrierID()
		eligible := isEligible(c)

		brMs := s.carrierBaseRTTNs[cid] / int64(time.Millisecond)
		rttMs := s.carrierRTTNs[cid] / int64(time.Millisecond)
		if brMs <= 0 {
			brMs = bestRTTMs
		}
		if rttMs <= 0 {
			rttMs = brMs
		}
		bloatMs := rttMs - brMs
		if bloatMs < 0 {
			bloatMs = 0
		}
		jitMs := s.carrierJitterNs[cid] / int64(time.Millisecond)

		frameMs := int64(10)
		if bps := freshRateBps(cid); bps >= 64*1024 {
			frameMs = (chunkBytes * 1000) / bps
			if frameMs < 2 {
				frameMs = 2
			} else if frameMs > 120 {
				frameMs = 120
			}
		}

		// BLEST estimated delivery time in ms (includes 2*jitter penalty)
		qLen := int64(c.QueueLen())
		score := brMs + bloatMs/2 + jitMs*2 + (qLen+1)*frameMs
		if qLen >= 8 {
			score += 200
		}
		// Protect the deterministic Express carrier AND carriers hosting interactive streams
		// whenever >= 2 eligible carriers exist and a clean non-Express bulk carrier is available
		// (never forces bulk onto a broken/degraded laggard or chases an interactive stream!).
		protectExpress := canProtectExpress && cid == expressCID &&
			(smart || eligibleCount >= 3 || interactiveLoads[cid] > 0)
		if protectExpress {
			score += 100000
		}
		if hasNonInteractiveBulk && interactiveLoads[cid] > 0 && s.getWindowProfile() != "max" {
			score += 50000 + int64(interactiveLoads[cid])*1000
		}
		if !eligible {
			score += 500000
		}
		if c.Degraded() {
			score += 1000000
		}
		if s.isConnRetiredLocked(c) {
			score += 2000000
		}
		// After completing a contiguous burst on cur, rotate smoothly across equally fast sibling bulk carriers.
		if cur != nil && cid == cur.CarrierID() {
			score += 10
		}
		if score < bestScore {
			bestScore = score
			best = c
		}
	}
	if best != nil {
		return best
	}
	return s.carriers[start]
}

// pickCarrierForFlow deterministically picks a healthy, non-degraded carrier for a UDP flowID with zero heap allocs.
// When skipExpress is true (bulk UDP/443 under Strata), avoids the Express plane when other healthy carriers exist.
func (s *Session) pickCarrierForFlow(flowID uint32, skipExpress bool) carrier.Conn {
	s.carrierMu.RLock()
	defer s.carrierMu.RUnlock()
	n := len(s.carriers)
	if n == 0 {
		return nil
	}
	var stackBuf [8]carrier.Conn
	healthy := stackBuf[:0]
	var expressFallback carrier.Conn
	var fallback carrier.Conn
	for _, c := range s.carriers {
		if c.IsClosed() {
			continue
		}
		if fallback == nil {
			fallback = c
		}
		if !c.Degraded() {
			if skipExpress && s.carrierPlane[c.CarrierID()] == "express" {
				if expressFallback == nil {
					expressFallback = c
				}
				continue
			}
			healthy = append(healthy, c)
		}
	}
	if len(healthy) > 0 {
		return healthy[uint64(flowID)%uint64(len(healthy))]
	}
	if expressFallback != nil {
		return expressFallback
	}
	return fallback
}

// sendOnCarrier performs zero-alloc pooled Frame encode + in-place AEAD seal.
// On PHANTOM v5 sessions, delegates to sendOnCarrierV5 (encrypted headers, SACK ring, XOR-FEC, BDP pacing).
func (s *Session) sendOnCarrier(c carrier.Conn, f *proto.Frame, pad int, highPriority bool) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	if s.useV5Wire() {
		return s.sendOnCarrierV5(c, f, pad, highPriority)
	}
	return s.sendOnCarrierV3(c, f, pad, highPriority, true)
}

func (s *Session) sendOnCarrierV3(c carrier.Conn, f *proto.Frame, pad int, highPriority, lockRekey bool) error {
	if pad < 0 {
		pad = 0
	}
	if pad > proto.MaxPaddingSize {
		pad = proto.MaxPaddingSize
	}
	for attempt := 0; attempt < 2; attempt++ {
		if lockRekey {
			s.rekeyMu.RLock()
		}
		target := c
		if lockRekey && (target == nil || target.IsClosed() || s.IsCarrierConnRetired(target)) {
			target = s.pickHealthyCarrier()
		}
		if target == nil || target.IsClosed() {
			if lockRekey {
				s.rekeyMu.RUnlock()
			}
			return ErrNoCarriers
		}

		maxPlain := proto.HeaderSize + len(f.Payload) + pad
		need := 8 + maxPlain + acrypto.TagSize
		raw := carrier.AcquireFrameBuf(need)
		buf := raw[:8+maxPlain]
		exactPad := pad > 0 && (s.getMorphMode() != "off" || s.getMaxPad() >= 64)
		var plainLen int
		var err error
		if exactPad {
			plainLen, err = f.EncodeIntoExactPad(buf[8:], pad)
		} else {
			plainLen, err = f.EncodeInto(buf[8:], pad)
		}
		if err != nil {
			carrier.ReleaseFrameBuf(raw)
			if lockRekey {
				s.rekeyMu.RUnlock()
			}
			return err
		}
		wire := s.Cipher.SealInPlace(buf[:8+plainLen], plainLen)
		// Fast path: send small UDP datagrams over RFC 9221 QUIC unreliable datagrams when supported!
		if f.Type == proto.FrameUDPPacket && len(wire) <= 1150 {
			if dg, ok := target.(carrier.DatagramConn); ok {
				if dg.SupportsDatagrams() {
					if err := dg.WriteDatagram(wire); err == nil {
						if lockRekey {
							s.rekeyMu.RUnlock()
						}
						return nil
					}
					if rec, ok := target.(carrier.DatagramFallbackRecorder); ok {
						rec.RecordDatagramFallbackSendError()
					}
					// Fall back to reliable high-priority lane if datagram send fails (e.g. PMTU)
					raw = carrier.AcquireFrameBuf(need)
					buf = raw[:8+maxPlain]
					if exactPad {
						plainLen, err = f.EncodeIntoExactPad(buf[8:], pad)
					} else {
						plainLen, err = f.EncodeInto(buf[8:], pad)
					}
					if err != nil {
						carrier.ReleaseFrameBuf(raw)
						if lockRekey {
							s.rekeyMu.RUnlock()
						}
						return err
					}
					wire = s.Cipher.SealInPlace(buf[:8+plainLen], plainLen)
				} else if rec, ok := target.(carrier.DatagramFallbackRecorder); ok {
					rec.RecordDatagramFallbackUnavailable()
				}
			}
		}
		werr := target.WritePacketPriority(wire, highPriority)
		if lockRekey {
			s.rekeyMu.RUnlock()
		}
		if werr == nil {
			return nil
		}
		carrier.ReleaseFrameBuf(wire)
		s.removeCarrier(target)
		if !lockRekey {
			return werr
		}
		c = nil // retry once on a surviving healthy carrier if available
	}
	return ErrNoCarriers
}

func (s *Session) readLoop(c carrier.Conn, att *carrierAttachment, onDetach func(carrier.Conn, error)) {
	var exitErr error
	cid := c.CarrierID()
	defer func() {
		s.removeCarrier(c)
		if onDetach != nil {
			onDetach(c, exitErr)
		}
		s.carrierMu.Lock()
		if cur, ok := s.carrierByConn[c]; ok && cur == att {
			delete(s.carrierByConn, c)
		}
		if att.retired {
			if n := s.retiredCarriers[cid]; n <= 1 {
				delete(s.retiredCarriers, cid)
			} else {
				s.retiredCarriers[cid] = n - 1
			}
		}
		s.carrierMu.Unlock()
	}()

	s.carrierMu.RLock()
	rxCtr := s.carrierRxBytes[cid]
	rxAtCtr := s.carrierLastRxAt[cid]
	rxRateCtr := s.carrierRxRateBps[cid]
	s.carrierMu.RUnlock()
	var rxWinBytes uint64
	rxWinStartNs := time.Now().UnixNano()

	for {
		wire, err := c.ReadPacket()
		if err != nil {
			exitErr = err
			return
		}
		s.rxBytes.Add(uint64(len(wire)))
		if rxCtr != nil {
			rxCtr.Add(uint64(len(wire)))
		}
		if rxAtCtr != nil {
			rxAtCtr.Store(time.Now().UnixNano())
		}
		if rxRateCtr != nil {
			rxWinBytes += uint64(len(wire))
			now := time.Now().UnixNano()
			if elapsed := now - rxWinStartNs; elapsed >= int64(300*time.Millisecond) {
				if elapsed <= int64(1500*time.Millisecond) && rxWinBytes >= 16*1024 {
					inst := int64(float64(rxWinBytes) * 1e9 / float64(elapsed))
					if prev := rxRateCtr.Load(); prev <= 0 {
						rxRateCtr.Store(inst)
					} else {
						rxRateCtr.Store((prev*2 + inst) / 3)
					}
				}
				rxWinBytes = 0
				rxWinStartNs = now
			}
		}

		// Zero-allocation in-place decryption + zero-copy frame decode!
		if s.useV5Wire() {
			flags, plain, oerr := s.Cipher.OpenV5InPlace(wire)
			if oerr != nil {
				if errors.Is(oerr, acrypto.ErrReplayDetected) {
					s.replays.Add(1)
					continue // Drop replayed packet cleanly instead of letting 1 injected replay kill the carrier!
				}
				exitErr = oerr
				return
			}
			s.markCarrierRx(cid)
			if herr := s.handleV5Payload(c, flags, plain, len(wire)); herr != nil {
				exitErr = herr
				return
			}
			continue
		}

		plain, err := s.Cipher.OpenInPlace(wire)
		if err != nil {
			if errors.Is(err, acrypto.ErrReplayDetected) {
				s.replays.Add(1)
			}
			exitErr = err
			return
		}
		frame, err := proto.DecodeFrameZeroCopy(plain)
		if err != nil {
			exitErr = err
			return
		}
		// Record liveness for zombie-carrier detection (fast lockless check avoided via occasional stamp).
		s.markCarrierRx(cid)
		s.handleFrame(c, &frame)
	}
}

func (s *Session) markCarrierRx(cid uint64) {
	now := time.Now().UnixNano()
	s.carrierMu.RLock()
	prev := s.carrierLastRx[cid]
	hasPing := s.carrierPingSent[cid] != 0
	s.carrierMu.RUnlock()
	if hasPing || now-prev > int64(time.Second) {
		s.carrierMu.Lock()
		if _, exists := s.carrierLastRx[cid]; exists {
			s.carrierLastRx[cid] = now
			delete(s.carrierPingSent, cid)
		}
		s.carrierMu.Unlock()
	}
}

func (s *Session) handleFrame(src carrier.Conn, f *proto.Frame) bool {
	switch f.Type {
	case proto.FrameUDPPacket:
		if s.onUDP != nil && !s.isDuplicateUDP(f.Seq) {
			addr, payload, err := proto.DecodeUDPPacket(f.Payload)
			if err == nil {
				s.onUDP(f.StreamID, addr, payload)
			}
		}

	case proto.FramePing:
		// Always reply Pong on the EXACT same carrier that received Ping (refreshes its read deadline!)
		_ = s.sendOnCarrier(src, &proto.Frame{Type: proto.FramePong, Payload: f.Payload}, 0, true)

	case proto.FramePong:
		if len(f.Payload) == 8 {
			sentNs := int64(binary.BigEndian.Uint64(f.Payload))
			rttDur := time.Since(time.Unix(0, sentNs))
			if rttDur >= 0 && rttDur < 60*time.Second {
				s.rttMs.Store(rttDur.Milliseconds())
				if src != nil {
					s.recordCarrierRTT(src.CarrierID(), rttDur.Nanoseconds())
				}
			}
		}

	case proto.FrameWindowUpdate:
		if len(f.Payload) == 4 {
			delta := int64(binary.BigEndian.Uint32(f.Payload))
			if st := s.getStream(f.StreamID); st != nil {
				st.applyWindowUpdate(f.Seq, delta)
			}
		}

	case proto.FrameStreamOpen:
		if !s.IsServer || s.onStreamOpen == nil {
			return true
		}
		addr, _, err := proto.DecodeAddress(f.Payload)
		if err != nil {
			sid := f.StreamID
			go func() { _ = s.sendOnCarrier(src, &proto.Frame{Type: proto.FrameStreamRst, StreamID: sid}, 0, true) }()
			return true
		}
		// Pin newly opened server streams via pickDataCarrierForMode(f.Seq != 0) (preferring clean Express
		// for evacuating smart/striped streams, and avoiding Express for non-evacuating pinned streams)
		// instead of whichever carrier won the P10 redundantCtrl FrameStreamOpen epoll race!
		pinCarrier := src
		if picked := s.pickDataCarrierForMode(f.Seq != 0); picked != nil {
			pinCarrier = picked
		}
		st, created, rejected := s.registerStreamChecked(f.StreamID, pinCarrier, f.Seq == 1)
		if rejected {
			sid := f.StreamID
			go func() { _ = s.sendOnCarrier(src, &proto.Frame{Type: proto.FrameStreamRst, StreamID: sid}, 0, true) }()
			return true
		}
		if !created {
			return true // Benign duplicate FrameStreamOpen from P10 redundant express lane
		}
		switch f.Seq {
		case 1:
			st.mode.Store(stripeModeStriped)
			st.capStripedWindow()
		case 2:
			st.smartStriped = true
			st.mode.Store(stripeModeSmart)
		default:
			st.mode.Store(stripeModePinned)
		}
		s.recordConnOpen(f.StreamID, addr.Host, addr.Port, src.GetEndpoint().Transport)
		go func() {
			if err := s.onStreamOpen(s.ctx, st, addr); err != nil {
				_ = s.sendOnCarrier(st.getPinnedOrHealthy(), &proto.Frame{Type: proto.FrameStreamRst, StreamID: f.StreamID}, 0, true)
				_ = st.Close()
			}
		}()

	case proto.FrameStreamOpenAck:
		if len(f.Payload) > 0 && f.Payload[0] != 0 {
			if st := s.getStream(f.StreamID); st != nil {
				st.deliverReset()
			}
		}

	case proto.FrameStreamData:
		if st := s.getStream(f.StreamID); st != nil {
			st.deliverData(f.Seq, f.Payload)
		} else if f.StreamID != 0 {
			if s.IsServer {
				// Apply one unified bounded pre-OPEN admission policy for all stream sequences.
				// Never send FrameStreamRst for an unopened stream; only reset streams known-closed
				// or tombstoned by pending-buffer expiry.
				accepted, knownClosed := s.bufferEarlyStreamFrame(src, f.StreamID, f.Seq, f.Payload, false)
				if !knownClosed {
					return accepted
				}
			}
			// Stream was already closed locally (or tombstoned on expiry):
			// immediately send a rate-limited Express FrameStreamRst asynchronously off readLoop!
			s.sendRateLimitedUnknownRst(src, f.StreamID)
		}

	case proto.FrameStreamFin:
		if st := s.getStream(f.StreamID); st != nil {
			st.deliverEOF(f.Seq)
		} else if f.StreamID != 0 && s.IsServer {
			accepted, knownClosed := s.bufferEarlyStreamFrame(src, f.StreamID, f.Seq, nil, true)
			if !knownClosed {
				return accepted
			}
			s.sendRateLimitedUnknownRst(src, f.StreamID)
		}

	case proto.FrameStreamRst:
		if st := s.getStream(f.StreamID); st != nil {
			st.deliverReset()
		}

	case proto.FrameConfigSync:
		if fn, ok := s.onConfigSync.Load().(ConfigSyncHandler); ok && fn != nil {
			cp := append([]byte(nil), f.Payload...)
			go fn(cp)
		}

	case proto.FrameRekey:
		if len(f.Payload) >= 16 {
			if err := s.Cipher.RotateRecvKey(f.Payload); err == nil && s.IsServer {
				// Bidirectional forward-secret rekey: when the client initiates a rekey,
				// also rotate the server->client download key (rate-limited across redundant carrier copies).
				now := time.Now().UnixNano()
				prev := s.lastAutoRekey.Load()
				if now-prev >= int64(5*time.Second) && s.lastAutoRekey.CompareAndSwap(prev, now) {
					go func() { _ = s.RotateKeys() }()
				}
			}
		}

	case proto.FrameChaff:
		// Anti-DPI traffic shaping decoy frame: authenticate & discard silently!

	case proto.FrameSessionAck:
		if s.retransRing != nil {
			if cumAck, sackLo, sackHi, rxBps, ok := decodeSACKPayload(f.Payload); ok {
				if fastRetrans := s.retransRing.ProcessSACK(cumAck, sackLo, sackHi, rxBps); len(fastRetrans) > 0 {
					go s.retransmitEntriesReserved(fastRetrans, true)
				}
			}
		}

	case proto.FrameFECParity:
		if s.fecDec != nil {
			if recFlags, recPayload, ok := s.fecDec.RecordParity(f.Payload); ok {
				_ = s.dispatchV5Inner(src, recFlags, recPayload, len(recPayload))
			}
		}

	case proto.FrameTicket:
		if !s.IsServer && len(f.Payload) > 0 {
			if fn, ok := s.onTicket.Load().(func([]byte)); ok && fn != nil {
				cp := append([]byte(nil), f.Payload...)
				go fn(cp)
			}
		}

	case proto.FrameRatchetInit:
		cp := append([]byte(nil), f.Payload...)
		go s.handleRatchetInit(src, cp)

	case proto.FrameRatchetAck:
		cp := append([]byte(nil), f.Payload...)
		go s.handleRatchetAck(cp)

	case proto.FrameRatchetCommit:
		cp := append([]byte(nil), f.Payload...)
		go s.handleRatchetCommit(cp)

	case proto.FramePathHint:
		if s.IsServer && s.pathBrain != nil && len(f.Payload) >= 8 && len(f.Payload)%8 == 0 {
			ids := make([]uint64, len(f.Payload)/8)
			for i := range ids {
				ids[i] = binary.BigEndian.Uint64(f.Payload[i*8 : (i+1)*8])
			}
			s.pathBrain.SetPreferredDLCarriers(ids)
		}
	}
	return true
}

// SendChaff sends a randomized-size encrypted decoy frame to flatten packet-timing/size histograms.
func (s *Session) SendChaff(minBytes, maxBytes int) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	if minBytes < 16 {
		minBytes = 16
	}
	if maxBytes < minBytes {
		maxBytes = minBytes
	}
	if maxBytes > 1400 {
		maxBytes = 1400
	}
	var rb [2]byte
	_, _ = rand.Read(rb[:])
	sz := minBytes + (int(rb[0])<<8|int(rb[1]))%(maxBytes-minBytes+1)
	buf := make([]byte, sz)
	_, _ = rand.Read(buf)
	c := s.pickHealthyCarrier()
	if c == nil {
		return ErrNoCarriers
	}
	return s.sendOnCarrier(c, &proto.Frame{
		Type:    proto.FrameChaff,
		Payload: buf,
	}, 0, false)
}

// RotateKeys performs a zero-drop forward-secret AEAD key rotation on the send direction.
// Sends FrameRekey(salt) on EVERY active carrier (the peer deduplicates identical salts) so
// every carrier delivers the rekey marker before any subsequent new-key packet, then switches sendAEAD.
func (s *Session) RotateKeys() error {
	if s.closed.Load() || s.Cipher == nil || s.Cipher.CipherID == acrypto.CipherNone {
		return nil
	}
	s.rekeyMu.Lock()
	defer s.rekeyMu.Unlock()

	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return err
	}
	s.carrierMu.RLock()
	carriers := make([]carrier.Conn, 0, len(s.carrierByConn))
	for conn, att := range s.carrierByConn {
		if att.state != carrierStateFinalized && !conn.IsClosed() {
			carriers = append(carriers, conn)
		}
	}
	s.carrierMu.RUnlock()
	if len(carriers) == 0 {
		return ErrNoCarriers
	}
	frame := &proto.Frame{
		Type:    proto.FrameRekey,
		Payload: salt[:],
	}
	sent := 0
	var lastErr error
	for _, c := range carriers {
		var err error
		if s.useV5Wire() {
			err = s.sendOnCarrierV5(c, frame, 0, true)
		} else {
			err = s.sendOnCarrierV3(c, frame, 0, true, false)
		}
		if err == nil {
			sent++
		} else {
			lastErr = err
		}
	}
	if sent == 0 {
		if lastErr != nil {
			return lastErr
		}
		return ErrNoCarriers
	}
	return s.Cipher.RotateSendKey(salt[:])
}

func (s *Session) sendWindowUpdate(st *Stream, delta uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], delta)
	seq := st.nextWinUpdSeq.Add(1)
	primary := st.getPinnedOrHealthy()
	frame := &proto.Frame{
		Type:     proto.FrameWindowUpdate,
		StreamID: st.ID,
		Seq:      seq,
		Payload:  buf[:],
	}
	_ = s.sendOnCarrier(primary, frame, 0, true)
	if s.redundantCtrl.Load() && primary != nil {
		if backup := s.pickBackupCarrier(primary.CarrierID()); backup != nil {
			_ = s.sendOnCarrier(backup, frame, 0, true)
		}
	}
}

// Ping sends an encrypted in-band RTT keepalive probe on EVERY active carrier and
// proactively closes zombie carriers that failed to reply to a previous Ping within CarrierDeadTimeout.
// In stealth padding mode (maxPad >= 64), adds random chaff padding so idle heartbeats vary in size.
func (s *Session) Ping() error {
	now := time.Now()
	nowNs := now.UnixNano()
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(nowNs))
	f := &proto.Frame{Type: proto.FramePing, Payload: buf[:]}
	pad := 0
	if s.getMaxPad() >= 64 {
		pad = s.getMaxPad()
	}

	var zombies []carrier.Conn
	var alive []carrier.Conn
	s.carrierMu.Lock()
	for _, c := range s.carriers {
		cid := c.CarrierID()
		sentAt := s.carrierPingSent[cid]
		lastRx := s.carrierLastRx[cid]
		if sentAt > 0 && lastRx < sentAt && nowNs-sentAt >= int64(CarrierDeadTimeout) {
			zombies = append(zombies, c)
			continue
		}
		if sentAt == 0 {
			s.carrierPingSent[cid] = nowNs
		}
		alive = append(alive, c)
	}
	s.carrierMu.Unlock()

	for _, z := range zombies {
		_ = z.Close()
	}
	for _, c := range alive {
		_ = s.sendOnCarrier(c, f, pad, true)
	}
	return nil
}

// SendUDP sends a full-cone UDP datagram through the tunnel on the appropriate priority/Strata plane.
func (s *Session) SendUDP(flowID uint32, host string, port uint16, payload []byte) error {
	// Only DNS (port 53) and small interactive/gaming/VoIP UDP (non-443, <= 600B) ride the
	// Express highPrio lane; bulk UDP/443 QUIC video (YouTube/Instagram) rides bulk so it never
	// starves DNS, web loading, or image opens!
	highPrio := port == 53 || (port != 443 && len(payload) <= 600)
	var c carrier.Conn
	if highPrio && s.strataMode.Load() {
		c = s.pickHealthyCarrier()
	} else {
		c = s.pickCarrierForFlow(flowID, !highPrio && s.strataMode.Load())
	}
	if c == nil {
		return ErrNoCarriers
	}
	var dedupSeq uint64
	redundant := s.redundantCtrl.Load() && port == 53 && len(payload) <= 512
	if redundant {
		dedupSeq = s.nextUDPDedSeq.Add(1)
	}
	frame := &proto.Frame{
		Type:     proto.FrameUDPPacket,
		StreamID: flowID,
		Seq:      dedupSeq,
		Payload:  proto.EncodeUDPPacket(host, port, payload),
	}
	err := s.sendOnCarrier(c, frame, 0, highPrio)
	if err == nil && redundant {
		if backup := s.pickBackupCarrier(c.CarrierID()); backup != nil {
			_ = s.sendOnCarrier(backup, frame, 0, true)
		}
	}
	return err
}

// OpenStream opens a 0-RTT multiplexed TCP stream with multi-carrier ordered striping.
func (s *Session) OpenStream(ctx context.Context, host string, port uint16) (*Stream, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	admitStartNs := carrier.MonotonicNowNs()
	admitGen := s.NetworkGeneration()

	var c carrier.Conn
	for attempt := 0; attempt < 3; attempt++ {
		s.carrierMu.RLock()
		waitCh := s.carrierWait
		s.carrierMu.RUnlock()
		c = s.pickDataCarrier()
		if c != nil {
			break
		}
		timer := time.NewTimer(1500 * time.Millisecond)
		select {
		case <-waitCh:
			timer.Stop()
		case <-timer.C:
			return nil, ErrNoCarriers
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-s.ctx.Done():
			timer.Stop()
			return nil, ErrSessionClosed
		}
	}
	if c == nil {
		return nil, ErrNoCarriers
	}

	id := s.nextStreamID.Add(1)
	if id == 0 {
		id = s.nextStreamID.Add(1)
	}
	mode := s.getStripedMode()
	var openSeq uint64
	striped := false
	smart := false
	switch mode {
	case "striped":
		striped = true
		openSeq = 1
	case "smart":
		smart = true
		openSeq = 2
	}
	st := s.registerStream(id, c, striped)
	st.smartStriped = smart
	st.mode.Store(int32(openSeq))
	s.recordConnOpen(id, host, port, c.GetEndpoint().Transport)

	openFrame := &proto.Frame{
		Type:     proto.FrameStreamOpen,
		StreamID: id,
		Seq:      openSeq,
		Payload:  proto.EncodeAddress(host, port),
	}
	err := s.sendOnCarrier(c, openFrame, s.getMaxPad(), true) // High-priority express lane: strictly precedes seq=1 data on highCh & never stalls behind bulk downloads!
	if err != nil {
		s.removeStream(id)
		return nil, err
	}
	if !s.IsServer && s.queueMetrics != nil {
		dur := time.Duration(carrier.MonotonicNowNs() - admitStartNs)
		if dur < 0 {
			dur = 0
		}
		s.queueMetrics.RecordClientAdmission(admitGen, dur)
	}
	if s.redundantCtrl.Load() {
		if backup := s.pickBackupCarrier(c.CarrierID()); backup != nil {
			_ = s.sendOnCarrier(backup, openFrame, s.getMaxPad(), true)
		}
	}
	return st, nil
}

// OpenStreamWithEarlyData opens a 0-RTT multiplexed TCP stream and immediately flushes
// initial app payload (e.g. TLS ClientHello / HTTP GET) via Tier-1 express priority
// right behind FrameStreamOpen (preserving AnyTLS splitting & V5 reliable retransmission).
func (s *Session) OpenStreamWithEarlyData(ctx context.Context, host string, port uint16, earlyData []byte) (*Stream, error) {
	st, err := s.OpenStream(ctx, host, port)
	if err != nil || len(earlyData) == 0 {
		return st, err
	}
	if _, werr := st.Write(earlyData); werr != nil {
		_ = st.Close()
		return nil, werr
	}
	return st, nil
}

// ConfirmStreamOpen is a no-op in Aether 0-RTT mode.
func (s *Session) ConfirmStreamOpen(st *Stream) {}

type pendingEarlyFrame struct {
	seq     uint64
	payload []byte
	isFin   bool
}

type pendingEarlyStream struct {
	createdAt  time.Time
	totalBytes int
	frames     []pendingEarlyFrame
}

func (s *Session) sendRateLimitedUnknownRst(src carrier.Conn, streamID uint32) {
	now := time.Now().UnixNano()
	shouldRst := false
	s.lastUnknownRstMu.Lock()
	if s.lastUnknownRst == nil {
		s.lastUnknownRst = make(map[uint32]int64, 32)
	}
	if len(s.lastUnknownRst) > 256 {
		clear(s.lastUnknownRst)
	}
	if prev := s.lastUnknownRst[streamID]; now-prev >= int64(250*time.Millisecond) {
		s.lastUnknownRst[streamID] = now
		shouldRst = true
	}
	s.lastUnknownRstMu.Unlock()
	if shouldRst {
		go func() {
			target := src
			if target == nil || target.IsClosed() {
				target = s.pickHealthyCarrier()
			}
			if target != nil {
				_ = s.sendOnCarrier(target, &proto.Frame{
					Type:     proto.FrameStreamRst,
					StreamID: streamID,
				}, 0, true)
			}
		}()
	}
}

const maxExpiredEarlyTombstones = 4096

func (s *Session) markStreamClosedLocked(id uint32, fromPendingExpiry bool) (overflowClose bool) {
	if id == 0 {
		return false
	}
	if s.closedStreamSet == nil {
		s.closedStreamSet = make(map[uint32]struct{}, len(s.closedStreamRing))
	}
	if _, exists := s.closedStreamSet[id]; !exists {
		old := s.closedStreamRing[s.closedStreamPos]
		if old != 0 {
			delete(s.closedStreamSet, old)
			// NEVER evict expiredEarlyStreams here: expired pre-OPEN tombstones stay
			// independent of ordinary close churn so a delayed OPEN can never reopen an
			// expired stream without its already-acknowledged bytes (R04b).
		}
		s.closedStreamRing[s.closedStreamPos] = id
		s.closedStreamPos = (s.closedStreamPos + 1) % len(s.closedStreamRing)
		s.closedStreamSet[id] = struct{}{}
	}
	if fromPendingExpiry {
		if s.expiredEarlyStreams == nil {
			s.expiredEarlyStreams = make(map[uint32]struct{}, 16)
		}
		if _, exists := s.expiredEarlyStreams[id]; !exists {
			if len(s.expiredEarlyStreams) >= maxExpiredEarlyTombstones {
				s.earlyTombstoneClosed = true
				return true
			}
			s.expiredEarlyStreams[id] = struct{}{}
		}
	}
	return false
}

func (s *Session) effectivePendingEarlyTTL() time.Duration {
	if s.pendingEarlyTTL > 0 {
		return s.pendingEarlyTTL
	}
	return 5 * time.Second
}

// pruneExpiredPendingLocked expires any pending pre-OPEN streams older than the TTL,
// tombstoning them in expiredEarlyStreams (independent of closedStreamRing).
// Must be called with s.streamMu held.
func (s *Session) pruneExpiredPendingLocked(now time.Time) (expiredIDs []uint32, overflowClose bool) {
	if len(s.pendingEarlyStreams) == 0 {
		return nil, false
	}
	ttl := s.effectivePendingEarlyTTL()
	for k, pe := range s.pendingEarlyStreams {
		if now.Sub(pe.createdAt) >= ttl {
			delete(s.pendingEarlyStreams, k)
			if s.markStreamClosedLocked(k, true) {
				overflowClose = true
			}
			expiredIDs = append(expiredIDs, k)
		}
	}
	return expiredIDs, overflowClose
}

func (s *Session) bufferEarlyStreamFrame(src carrier.Conn, id uint32, seq uint64, payload []byte, isFin bool) (accepted bool, knownClosed bool) {
	const (
		maxPendingStreams = 64
		maxFramesPerSt    = 64
		maxBytesPerSt     = 512 * 1024
	)
	now := time.Now()

	s.streamMu.Lock()
	// Re-check under streamMu in case stream was registered concurrently!
	if st, exists := s.streams[id]; exists {
		s.streamMu.Unlock()
		if isFin {
			st.deliverEOF(seq)
		} else {
			st.deliverData(seq, payload)
		}
		return true, false
	}
	// Shared expiry pruning: explicitly tombstone + reset expired pending streams (R04b).
	expiredIDs, overflowClose := s.pruneExpiredPendingLocked(now)
	if overflowClose || s.earlyTombstoneClosed {
		s.streamMu.Unlock()
		for _, k := range expiredIDs {
			s.sendRateLimitedUnknownRst(src, k)
		}
		go func() { _ = s.Close() }()
		return false, true
	}
	_, closed := s.closedStreamSet[id]
	_, expired := s.expiredEarlyStreams[id]
	if closed || expired {
		s.streamMu.Unlock()
		for _, k := range expiredIDs {
			s.sendRateLimitedUnknownRst(src, k)
		}
		return true, true
	}
	if s.pendingEarlyStreams == nil {
		s.pendingEarlyStreams = make(map[uint32]*pendingEarlyStream, 8)
	}
	pe, ok := s.pendingEarlyStreams[id]
	if !ok {
		if len(s.pendingEarlyStreams) >= maxPendingStreams {
			s.streamMu.Unlock()
			for _, k := range expiredIDs {
				s.sendRateLimitedUnknownRst(src, k)
			}
			if overflowClose {
				go func() { _ = s.Close() }()
			}
			return false, false
		}
		pe = &pendingEarlyStream{createdAt: now}
		s.pendingEarlyStreams[id] = pe
	}
	for _, existing := range pe.frames {
		if existing.seq == seq && existing.isFin == isFin {
			s.streamMu.Unlock()
			for _, k := range expiredIDs {
				s.sendRateLimitedUnknownRst(src, k)
			}
			if overflowClose {
				go func() { _ = s.Close() }()
			}
			return true, false
		}
	}
	if len(pe.frames) >= maxFramesPerSt || pe.totalBytes+len(payload) > maxBytesPerSt {
		s.streamMu.Unlock()
		for _, k := range expiredIDs {
			s.sendRateLimitedUnknownRst(src, k)
		}
		if overflowClose {
			go func() { _ = s.Close() }()
		}
		return false, false
	}
	var cp []byte
	if len(payload) > 0 {
		cp = make([]byte, len(payload))
		copy(cp, payload)
		pe.totalBytes += len(cp)
	}
	pe.frames = append(pe.frames, pendingEarlyFrame{seq: seq, payload: cp, isFin: isFin})
	s.streamMu.Unlock()

	for _, k := range expiredIDs {
		s.sendRateLimitedUnknownRst(src, k)
	}
	if overflowClose {
		go func() { _ = s.Close() }()
	}
	return true, false
}

func drainPendingEarlyFrames(st *Stream, pe *pendingEarlyStream) {
	if st == nil || pe == nil {
		return
	}
	for _, fr := range pe.frames {
		if fr.isFin {
			st.deliverEOF(fr.seq)
		} else {
			st.deliverData(fr.seq, fr.payload)
		}
	}
}

func (s *Session) registerStream(id uint32, pinned carrier.Conn, striped bool) *Stream {
	st := newStream(s, id, pinned, striped)
	s.streamMu.Lock()
	s.streams[id] = st
	s.activeStreams.Store(int32(len(s.streams)))
	pe := s.pendingEarlyStreams[id]
	if pe != nil {
		delete(s.pendingEarlyStreams, id)
	}
	s.streamMu.Unlock()
	drainPendingEarlyFrames(st, pe)
	return st
}

// registerStreamChecked enforces MaxConcurrentStreams and distinguishes benign redundant
// duplicate FrameStreamOpen frames (including late duplicates of recently-closed streams)
// from capacity or pending-expiry rejections.
func (s *Session) registerStreamChecked(id uint32, pinned carrier.Conn, striped bool) (st *Stream, created bool, rejected bool) {
	if id == 0 {
		return nil, false, true
	}
	now := time.Now()
	s.streamMu.Lock()
	if existing, exists := s.streams[id]; exists {
		s.streamMu.Unlock()
		return existing, false, false
	}
	// Shared expiry check: enforce pending TTL even when OPEN is the very next event (R04b).
	expiredIDs, overflowClose := s.pruneExpiredPendingLocked(now)
	if overflowClose || s.earlyTombstoneClosed {
		s.streamMu.Unlock()
		for _, k := range expiredIDs {
			if k != id {
				s.sendRateLimitedUnknownRst(pinned, k)
			}
		}
		go func() { _ = s.Close() }()
		return nil, false, true
	}
	if _, expired := s.expiredEarlyStreams[id]; expired {
		s.streamMu.Unlock()
		for _, k := range expiredIDs {
			if k != id {
				s.sendRateLimitedUnknownRst(pinned, k)
			}
		}
		return nil, false, true
	}
	if _, recentlyClosed := s.closedStreamSet[id]; recentlyClosed {
		s.streamMu.Unlock()
		for _, k := range expiredIDs {
			s.sendRateLimitedUnknownRst(pinned, k)
		}
		if overflowClose {
			go func() { _ = s.Close() }()
		}
		return nil, false, false
	}
	if len(s.streams) >= MaxConcurrentStreams {
		s.streamMu.Unlock()
		for _, k := range expiredIDs {
			s.sendRateLimitedUnknownRst(pinned, k)
		}
		if overflowClose {
			go func() { _ = s.Close() }()
		}
		return nil, false, true
	}
	st = newStream(s, id, pinned, striped)
	s.streams[id] = st
	s.activeStreams.Store(int32(len(s.streams)))
	pe := s.pendingEarlyStreams[id]
	if pe != nil {
		delete(s.pendingEarlyStreams, id)
	}
	s.streamMu.Unlock()
	for _, k := range expiredIDs {
		s.sendRateLimitedUnknownRst(pinned, k)
	}
	if overflowClose {
		go func() { _ = s.Close() }()
	}
	drainPendingEarlyFrames(st, pe)
	return st, true, false
}

func (s *Session) getStream(id uint32) *Stream {
	s.streamMu.RLock()
	st := s.streams[id]
	s.streamMu.RUnlock()
	return st
}

func (s *Session) removeStream(id uint32) {
	s.streamMu.Lock()
	st := s.streams[id]
	delete(s.streams, id)
	remaining := len(s.streams)
	s.activeStreams.Store(int32(remaining))
	s.markStreamClosedLocked(id, false)
	s.streamMu.Unlock()
	if remaining == 0 && s.streamsIdleCh != nil {
		select {
		case s.streamsIdleCh <- struct{}{}:
		default:
		}
	}
	if st != nil {
		s.recordConnClose(id, st.txBytes.Load(), st.rxBytes.Load())
	}
}

// RecordFailover increments the failover counter.
func (s *Session) RecordFailover() {
	s.failovers.Add(1)
}

// Stats returns a snapshot of live session telemetry.
func (s *Session) Stats() Stats {
	s.streamMu.RLock()
	activeStreams := len(s.streams)
	s.streamMu.RUnlock()
	ep, _ := s.endpoint.Load().(string)
	activeTr, _ := s.activeTransport.Load().(string)
	if s.strataMode.Load() {
		activeTr = "strata"
	}
	echOuter, _ := s.echOuterSNI.Load().(string)
	cipherName := ""
	pqActive := false
	pqLevel := ""
	transcriptBound := false
	protoVer := byte(1)
	var ratchetEpoch uint64
	if s.Cipher != nil {
		cipherName = acrypto.CipherName(s.Cipher.CipherID)
		pqActive = s.Cipher.PQActive
		pqLevel = s.Cipher.PQLevel
		transcriptBound = s.Cipher.TranscriptBound
		if s.Cipher.IsV5() {
			protoVer = acrypto.ProtocolVersionV5
			ratchetEpoch = s.Cipher.RatchetCount()
		}
	}
	s.carrierMu.RLock()
	carrierStats := make([]CarrierStat, 0, len(s.carriers))
	var hasH3, hasH2, hasH1 bool
	var resolvedPolicy string
	for _, c := range s.carriers {
		cid := c.CarrierID()
		cep := c.GetEndpoint()
		if resolvedPolicy == "" && cep.OuterPolicy != "" {
			resolvedPolicy = cep.OuterPolicy
		}
		if vc, ok := c.(*carrier.VortexCarrier); ok {
			mode := vc.ActiveMode()
			switch {
			case strings.Contains(mode, "h3"):
				hasH3 = true
			case strings.Contains(mode, "h1"):
				hasH1 = true
			default:
				hasH2 = true
			}
		} else {
			switch strings.ToLower(strings.TrimSpace(cep.Transport)) {
			case "h3":
				hasH3 = true
			case "vortex":
				hasH2 = true
			default:
				hasH1 = true
			}
		}
		var cTx, cRx uint64
		if ctr := s.carrierTxBytes[cid]; ctr != nil {
			cTx = ctr.Load()
		}
		if ctr := s.carrierRxBytes[cid]; ctr != nil {
			cRx = ctr.Load()
		}
		role := RoleBoth
		score := 1.0
		if s.pathBrain != nil {
			role = s.pathBrain.Role(cid)
			score = s.pathBrain.CarrierScore(cid)
		}
		carrierStats = append(carrierStats, CarrierStat{
			ID:        cid,
			Transport: cep.Transport,
			Endpoint:  cep.Name,
			RTTMs:     s.carrierRTTNs[cid] / int64(time.Millisecond),
			JitterMs:  s.carrierJitterNs[cid] / int64(time.Millisecond),
			QueueLen:  c.QueueLen(),
			Degraded:  c.Degraded(),
			TxBytes:   cTx,
			RxBytes:   cRx,
			Role:      role,
			PathScore: score,
		})
	}
	s.carrierMu.RUnlock()

	liveOuter := ""
	switch {
	case hasH3 && hasH2:
		liveOuter = "h3+h2"
	case hasH3:
		liveOuter = "h3"
	case hasH2:
		liveOuter = "h2"
	case hasH1:
		liveOuter = "http/1.1"
	}
	dataTr := "idle"
	if activeStreams > 0 && liveOuter != "" {
		dataTr = liveOuter
	}

	var fecRec, sackRet uint64
	if s.fecDec != nil {
		fecRec = s.fecDec.RecoveredCount()
	}
	if s.retransRing != nil {
		sackRet = s.retransRing.retransmits.Load()
	}

	return Stats{
		SessionID:           fmt.Sprintf("%x", s.ID[:6]),
		ActiveCarriers:      len(carrierStats),
		ActiveStreams:       activeStreams,
		TxBytes:             s.txBytes.Load(),
		RxBytes:             s.rxBytes.Load(),
		RTTMs:               s.rttMs.Load(),
		JitterMs:            s.jitterMs.Load(),
		Replays:             s.replays.Load(),
		Failovers:           s.failovers.Load(),
		Endpoint:            ep,
		Cipher:              cipherName,
		ActiveTransport:     activeTr,
		ControlTransport:    liveOuter,
		DataTransport:       dataTr,
		LastDataTransport:   liveOuter,
		ResolvedOuterPolicy: resolvedPolicy,
		PQActive:            pqActive,
		PQLevel:             pqLevel,
		TranscriptBound:     transcriptBound,
		ECHAccepted:         s.echAccepted.Load(),
		ECHOuterSNI:         echOuter,
		HandshakeMs:         s.handshakeMs.Load(),
		ProtocolVersion:     protoVer,
		RatchetEpoch:        ratchetEpoch,
		ZeroRTTUsed:         s.zeroRTTUsed.Load(),
		FECRecovered:        fecRec,
		FECActiveK:          s.ActiveFECK(),
		WindowProfile:       s.getWindowProfile(),
		WindowBDPBytes:      s.getInitialWindow(),
		SACKRetransmits:     sackRet,
		WFQActive:           protoVer == acrypto.ProtocolVersionV5,
		Carriers:            carrierStats,
	}
}

// Close tears down the session, all streams, and all carriers.
func (s *Session) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	s.cancel()
	if s.coalescer != nil {
		s.coalescer.Close()
	}
	if s.retransRing != nil {
		s.retransRing.Close()
	}

	s.carrierMu.Lock()
	carriers := make([]carrier.Conn, 0, len(s.carrierByConn))
	for conn := range s.carrierByConn {
		carriers = append(carriers, conn)
	}
	s.carriers = nil
	s.carrierMu.Unlock()
	for _, c := range carriers {
		_ = c.Close()
	}

	s.streamMu.Lock()
	streams := make([]*Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.streams = make(map[uint32]*Stream)
	s.activeStreams.Store(0)
	s.streamMu.Unlock()
	for _, st := range streams {
		st.deliverReset()
	}
	if s.Cipher != nil {
		s.Cipher.Zeroize()
	}
	return nil
}

// Stream implements net.Conn with ordered multi-carrier striping and zero-thrash ringBuffer,
// or transparently wraps a standalone PHANTOM stream when connected via core/phantom.
type Stream struct {
	ID           uint32
	sess         *Session
	phantomSt    *phantom.Stream
	quantaSt     *quanta.Stream
	spectraSt    *spectra.Stream
	striped      bool
	smartStriped bool
	mode         atomic.Int32 // stripeModePinned | stripeModeStriped | stripeModeSmart

	pinMu  sync.RWMutex
	pinned carrier.Conn

	// TX serialization, burst affinity, & monotonic per-stream sequence numbers for ordered striping
	writeMu          sync.Mutex
	nextSendSeq      uint64
	sentBulk         atomic.Bool
	spilled          bool
	activeCarrier    carrier.Conn
	activeCarrierPtr atomic.Pointer[carrier.Conn]
	burstFrames      int

	// RX ordered reassembly + ringBuffer
	readMu           sync.Mutex
	readCond         *sync.Cond
	rb               ringBuffer
	nextRecvSeq      uint64
	finSeq           uint64
	reorderBuf       map[uint64][]byte
	reorderBytes     int
	reorderTimer     *time.Timer
	reorderWaitSeq   uint64
	reorderGen       uint64
	readDrained      int
	rxRateWinStartNs int64
	rxRateWinBytes   int64
	readEOF          bool
	readReset        atomic.Bool
	readDeadline     time.Time
	readTimer        *time.Timer

	winMu         sync.Mutex
	winCond       *sync.Cond
	sendWindow    int64
	recvWindow    int64 // Tracks per-stream window so WindowUpdate thresholds scale down cleanly on 256 KB gaming/BDP windows!
	winUpdMaxSeq  uint64
	winUpdMask    uint64 // 64-slot sliding bitmap so OOO WindowUpdates never leak sendWindow
	nextWinUpdSeq atomic.Uint64
	writeDeadline time.Time
	writeTimer    *time.Timer

	txBytes            atomic.Uint64
	rxBytes            atomic.Uint64
	openMonoNs         int64
	streamNetGen       uint64
	firstReplyRecorded atomic.Bool
	writeClosed        atomic.Bool
	closed             atomic.Bool
}

func newStream(sess *Session, id uint32, pinned carrier.Conn, striped bool) *Stream {
	initWin := sess.getInitialWindow()
	st := &Stream{
		ID:           id,
		sess:         sess,
		striped:      striped,
		pinned:       pinned,
		nextRecvSeq:  1,
		sendWindow:   initWin,
		recvWindow:   initWin,
		openMonoNs:   carrier.MonotonicNowNs(),
		streamNetGen: sess.NetworkGeneration(),
	}
	if striped {
		st.mode.Store(stripeModeStriped)
		if st.sendWindow > StripedInitialWindow {
			st.sendWindow = StripedInitialWindow
		}
	}
	st.readCond = sync.NewCond(&st.readMu)
	st.winCond = sync.NewCond(&st.winMu)
	return st
}

func (st *Stream) getPinnedOrHealthy() carrier.Conn {
	st.pinMu.RLock()
	c := st.pinned
	st.pinMu.RUnlock()
	if c != nil && !c.IsClosed() {
		return c
	}
	return st.sess.pickHealthyCarrier()
}

// smartStripeParams computes bottleneck-aware graduation thresholds:
//   - On clean single-link Wi-Fi (e.g. 16 Mbps), keeps streams pinned until genuine per-carrier queue buildup
//     (spillQueue = 8, threshold = 256 KB..512 KB) to prevent pointless cross-carrier reordering!
//   - In Strata Multi-ALPN mode, keeps streams strictly pinned to their assigned ALPN plane (never cross-ALPN split!).
func (s *Session) smartStripeParams() (threshold uint64, burstFrames int, spillQueue int) {
	activeStreams := int(s.activeStreams.Load())

	jit := s.jitterMs.Load()
	if activeStreams <= 2 {
		// Evacuate bulk downloads off the Express carrier quickly (after 64 KB) while keeping
		// interactive RPCs, TLS handshakes, and small page/image opens 100% pinned!
		threshold = 64 * 1024
		spillQueue = 4
		if jit < 20 {
			burstFrames = 6
		} else {
			burstFrames = 8
		}
		return
	}
	threshold = 128 * 1024
	spillQueue = 6
	burstFrames = 8
	return
}

func (s *Session) isExpressCarrier(c carrier.Conn) bool {
	if c == nil {
		return false
	}
	s.carrierMu.RLock()
	healthyCount := 0
	for _, cc := range s.carriers {
		if !cc.IsClosed() && !cc.Degraded() && !s.isConnRetiredLocked(cc) {
			healthyCount++
		}
	}
	expressCID := s.selectExpressCarrierIDLocked()
	s.carrierMu.RUnlock()
	return healthyCount >= 2 && c.CarrierID() == expressCID
}

// selectCarrierForWrite must be called with st.writeMu held.
func (st *Stream) selectCarrierForWrite(seq uint64) carrier.Conn {
	mode := st.mode.Load()
	// Keep early AnyTLS opening splits (seq <= 4 or < FastStartByteBudget) pinned to the OpenStream carrier
	// so seq=2 never arrives on Carrier B ahead of FrameStreamOpen on Carrier A!
	// In Strata Multi-ALPN Swarm, pickStripedCarrier's homogeneous family check keeps Express H3 strictly
	// isolated while letting Bulk TCP streams bond across homogeneous sibling TCP carriers!
	if mode == stripeModePinned || (!st.sess.IsServer && (seq <= 4 || st.txBytes.Load() < FastStartByteBudget)) {
		return st.getPinnedOrHealthy()
	}
	setActive := func(c carrier.Conn) {
		st.activeCarrier = c
		if c != nil {
			cp := c
			st.activeCarrierPtr.Store(&cp)
		} else {
			st.activeCarrierPtr.Store(nil)
		}
	}
	if mode == stripeModeSmart {
		thresh, burstLimit, spillQ := st.sess.smartStripeParams()
		curTx := st.txBytes.Load()
		pinned := st.getPinnedOrHealthy()
		if curTx >= 32*1024 && st.sess.isExpressCarrier(pinned) && st.sess.getWindowProfile() != "max" {
			thresh = 32 * 1024
		}
		if curTx < thresh {
			setActive(pinned)
			st.burstFrames = 0
			return pinned
		}
		cur := st.activeCarrier
		if cur == nil || cur.IsClosed() || st.sess.IsCarrierConnRetired(cur) {
			cur = pinned
			setActive(cur)
			st.burstFrames = 0
		}
		if st.burstFrames == 0 || st.burstFrames >= burstLimit || cur.Degraded() || cur.QueueLen() >= spillQ || (st.sess.isExpressCarrier(cur) && st.sess.getWindowProfile() != "max") {
			next := st.sess.pickStripedCarrierExcluding(cur, true, st.ID)
			if next != nil {
				if cur == nil || next.CarrierID() != cur.CarrierID() {
					if cur != nil && !st.spilled {
						st.spilled = true
						st.capAdaptiveSmartWindow()
					}
					setActive(next)
					st.burstFrames = 0
				}
				cur = next
			}
		}
		st.burstFrames++
		return cur
	}

	cur := st.activeCarrier
	if cur == nil || cur.IsClosed() || st.sess.IsCarrierConnRetired(cur) {
		cur = st.getPinnedOrHealthy()
		setActive(cur)
		st.burstFrames = 0
	}

	// Full striped mode (BDP-bounded BLEST/MinRTT): fine-grained 120 KB bursts under a 1 MB in-flight cap
	// so no carrier accumulates multi-second kernel SO_SNDBUF bufferbloat.
	if st.burstFrames == 0 || st.burstFrames >= StripedBurstFrames || cur.Degraded() || cur.QueueLen() >= 8 {
		next := st.sess.pickStripedCarrierExcluding(cur, false, st.ID)
		if next != nil {
			if cur == nil || next.CarrierID() != cur.CarrierID() {
				setActive(next)
				st.burstFrames = 0
			}
			cur = next
		}
	}
	st.burstFrames++
	return cur
}

func (st *Stream) capAdaptiveSmartWindow() {
	// Never slash below 1 MB (2x WindowUpdateThreshold) — prevents both the WindowProfile="max" deadlock
	// and mid-burst speedtest collapse on high-RTT CDN tunnels while keeping loaded ping tight!
	minFloor := int64(1 << 20)
	if wf := int64(WindowUpdateThreshold * 2); wf > minFloor {
		minFloor = wf
	}
	if st.sess.getWindowProfile() == "max" {
		return
	}
	capWin := minFloor
	bdp, _, _ := st.sess.measureSessionBDP()
	if bdp > 0 {
		bdp3 := bdp * 3
		if bdp3 > capWin {
			capWin = bdp3
		}
		if capWin > 8<<20 {
			capWin = 8 << 20
		}
	}
	st.winMu.Lock()
	if st.sendWindow > capWin {
		st.sendWindow = capWin
	}
	st.winMu.Unlock()
}

func (st *Stream) repinIfMatch(deadID uint64, replacement carrier.Conn) {
	st.pinMu.Lock()
	if st.pinned != nil && st.pinned.CarrierID() == deadID {
		st.pinned = replacement
	}
	st.pinMu.Unlock()
}

func (st *Stream) capStripedWindow() {
	st.winMu.Lock()
	if st.sendWindow > StripedInitialWindow {
		st.sendWindow = StripedInitialWindow
	}
	st.winMu.Unlock()
}

func (st *Stream) addSendWindow(delta int64) {
	st.winMu.Lock()
	st.sendWindow += delta
	st.winCond.Broadcast()
	st.winMu.Unlock()
}

func (st *Stream) applyWindowUpdate(seq uint64, delta int64) {
	st.winMu.Lock()
	if seq > 0 {
		if seq > st.winUpdMaxSeq {
			shift := seq - st.winUpdMaxSeq
			if shift >= 64 {
				st.winUpdMask = 1
			} else {
				st.winUpdMask = (st.winUpdMask << shift) | 1
			}
			st.winUpdMaxSeq = seq
		} else {
			diff := st.winUpdMaxSeq - seq
			if diff >= 64 || (st.winUpdMask&(1<<diff)) != 0 {
				st.winMu.Unlock()
				return // Deduplicate mirrored P10 WindowUpdate without dropping genuine OOO updates!
			}
			st.winUpdMask |= (1 << diff)
		}
	}
	st.sendWindow += delta
	if st.mode.Load() == stripeModeStriped && st.sendWindow > StripedInitialWindow {
		st.sendWindow = StripedInitialWindow
	}
	st.winCond.Broadcast()
	st.winMu.Unlock()
}

func (st *Stream) armReorderTimerLocked() {
	if st.reorderTimer != nil {
		return
	}
	st.reorderGen++
	gen := st.reorderGen
	waitSeq := st.nextRecvSeq
	st.reorderWaitSeq = waitSeq
	st.reorderTimer = time.AfterFunc(ReorderStallTimeout, func() {
		st.checkReorderStall(gen, waitSeq)
	})
}

func (st *Stream) stopReorderTimerLocked() {
	st.reorderGen++
	if st.reorderTimer != nil {
		st.reorderTimer.Stop()
		st.reorderTimer = nil
	}
}

func (st *Stream) checkReorderStall(gen, expectedSeq uint64) {
	st.readMu.Lock()
	if gen != st.reorderGen {
		st.readMu.Unlock()
		return
	}
	st.reorderTimer = nil
	if st.readEOF || st.readReset.Load() {
		st.readMu.Unlock()
		return
	}
	hasGap := len(st.reorderBuf) > 0 || (st.finSeq > 0 && st.nextRecvSeq < st.finSeq)
	if hasGap && st.nextRecvSeq == expectedSeq {
		// Missing frame was lost on a detached carrier — fail fast cleanly instead of hanging!
		st.readReset.Store(true)
		st.rb.reset()
		st.reorderBuf = nil
		st.reorderBytes = 0
		st.readCond.Broadcast()
		st.readMu.Unlock()
		st.winMu.Lock()
		st.winCond.Broadcast()
		st.winMu.Unlock()
		return
	}
	if hasGap {
		st.armReorderTimerLocked()
	}
	st.readMu.Unlock()
}

func (st *Stream) deliverData(seq uint64, data []byte) {
	overflow := false
	st.readMu.Lock()
	if st.readEOF || st.readReset.Load() {
		st.readMu.Unlock()
		return
	}

	// Legacy unsequenced peer (seq == 0): direct FIFO write
	if seq == 0 {
		if st.rb.len()+len(data) > MaxStreamBuffer {
			overflow = true
		} else {
			st.rb.write(data)
			st.readCond.Signal()
		}
		st.readMu.Unlock()
		if overflow {
			st.failClosedOverflow()
		}
		return
	}

	if seq < st.nextRecvSeq {
		st.readMu.Unlock()
		return
	}

	if seq == st.nextRecvSeq {
		if st.rb.len()+len(data) > MaxStreamBuffer {
			overflow = true
		} else {
			st.rb.write(data)
			st.nextRecvSeq++
			for len(st.reorderBuf) > 0 {
				next, ok := st.reorderBuf[st.nextRecvSeq]
				if !ok {
					break
				}
				delete(st.reorderBuf, st.nextRecvSeq)
				st.reorderBytes -= len(next)
				if st.rb.len()+len(next) > MaxStreamBuffer {
					overflow = true
					break
				}
				st.rb.write(next)
				st.nextRecvSeq++
			}
			if !overflow {
				if len(st.reorderBuf) == 0 && (st.finSeq == 0 || st.nextRecvSeq >= st.finSeq) {
					st.stopReorderTimerLocked()
				}
				if st.finSeq > 0 && st.nextRecvSeq >= st.finSeq {
					st.readEOF = true
					st.readCond.Broadcast()
				} else {
					st.readCond.Signal()
				}
			}
		}
		st.readMu.Unlock()
		if overflow {
			st.failClosedOverflow()
		}
		return
	}

	// Out-of-order striped frame (seq > nextRecvSeq): copy & buffer until missing seq arrives.
	if st.rb.len()+st.reorderBytes+len(data) > MaxStreamBuffer {
		overflow = true
	} else {
		if st.reorderBuf == nil {
			st.reorderBuf = make(map[uint64][]byte, 8)
		}
		if _, exists := st.reorderBuf[seq]; !exists {
			cp := make([]byte, len(data))
			copy(cp, data)
			st.reorderBuf[seq] = cp
			st.reorderBytes += len(cp)
		}
		st.armReorderTimerLocked()
	}
	st.readMu.Unlock()
	if overflow {
		st.failClosedOverflow()
	}
}

func (st *Stream) failClosedOverflow() {
	st.deliverReset()
	st.sess.removeStream(st.ID)
	go func() {
		_ = st.sess.sendOnCarrier(st.getPinnedOrHealthy(), &proto.Frame{
			Type:     proto.FrameStreamRst,
			StreamID: st.ID,
		}, 0, true)
	}()
}

func (st *Stream) deliverEOF(seq uint64) {
	st.readMu.Lock()
	if st.readReset.Load() {
		st.readMu.Unlock()
		return
	}
	if seq == 0 || seq <= st.nextRecvSeq {
		st.readEOF = true
		st.stopReorderTimerLocked()
		st.readCond.Broadcast()
	} else {
		st.finSeq = seq
		st.armReorderTimerLocked()
	}
	st.readMu.Unlock()
}

func (st *Stream) deliverReset() {
	st.readMu.Lock()
	st.readReset.Store(true)
	st.stopReorderTimerLocked()
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
	st.rb.reset()
	st.reorderBuf = nil
	st.reorderBytes = 0
	st.readCond.Broadcast()
	st.readMu.Unlock()
	st.winMu.Lock()
	if st.writeTimer != nil {
		st.writeTimer.Stop()
		st.writeTimer = nil
	}
	st.winCond.Broadcast()
	st.winMu.Unlock()
}

// WrapPhantomStream wraps a standalone core/phantom Stream into a *session.Stream
// with zero extra buffering so all callers (mobile, client, desktop) work transparently.
func WrapPhantomStream(ps *phantom.Stream) *Stream {
	return &Stream{phantomSt: ps}
}

// WrapQuantaStream wraps a 1:1 Zero-Mux core/quanta Stream into a *session.Stream
// with zero extra buffering so all callers (mobile, client, desktop) work transparently.
func WrapQuantaStream(qs *quanta.Stream) *Stream {
	return &Stream{quantaSt: qs}
}

// WrapSpectraStream wraps a 1:1 Dual-Mode core/spectra Stream into a *session.Stream.
func WrapSpectraStream(ss *spectra.Stream) *Stream {
	return &Stream{spectraSt: ss}
}

func (st *Stream) Read(p []byte) (int, error) {
	if st.phantomSt != nil {
		return st.phantomSt.Read(p)
	}
	if st.quantaSt != nil {
		return st.quantaSt.Read(p)
	}
	if st.spectraSt != nil {
		return st.spectraSt.Read(p)
	}
	st.readMu.Lock()
	for st.rb.len() == 0 && !st.readEOF && !st.readReset.Load() {
		if !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
			st.readMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		st.readCond.Wait()
	}
	if st.rb.len() > 0 {
		n := st.rb.read(p)
		if n > 0 && st.openMonoNs > 0 && st.sess != nil && !st.sess.IsServer && st.sess.queueMetrics != nil && st.firstReplyRecorded.CompareAndSwap(false, true) {
			dur := time.Duration(carrier.MonotonicNowNs() - st.openMonoNs)
			if dur < 0 {
				dur = 0
			}
			st.sess.queueMetrics.RecordFirstUsefulReply(st.streamNetGen, dur)
		}
		st.readDrained += n
		var credit uint32
		// Dynamic receiver-side BDP window auto-tuning (100% wire-compatible via FrameWindowUpdate):
		// conservatively grows recvWindow up to 1.05*BDP (capped at 4 MB) on fast/high-RTT links
		// (e.g. 100 Mbps / 60 ms) so senders never stall waiting for WindowUpdate credits while slow links keep shallow windows!
		var growthDelta int64
		if st.sess.adaptiveChunk.Load() {
			nowNs := carrier.MonotonicNowNs()
			if st.rxRateWinStartNs == 0 {
				st.rxRateWinStartNs = nowNs
			}
			st.rxRateWinBytes += int64(n)
			if elapsed := nowNs - st.rxRateWinStartNs; elapsed >= int64(200*time.Millisecond) {
				if elapsed <= int64(2*time.Second) && st.rxRateWinBytes >= 64*1024 {
					rxBps := (st.rxRateWinBytes * int64(time.Second)) / elapsed
					rttMs := st.sess.rttMs.Load()
					if rttMs < 40 {
						rttMs = 40
					}
					targetWin := (rxBps * rttMs / 1000) * 105 / 100
					if targetWin > 4<<20 {
						targetWin = 4 << 20
					}
					if targetWin > st.recvWindow+64<<10 {
						step := targetWin - st.recvWindow
						if step > 512<<10 {
							step = 512 << 10
						}
						st.recvWindow += step
						growthDelta = step
					}
				}
				st.rxRateWinBytes = 0
				st.rxRateWinStartNs = nowNs
			}
		}
		// Scale WindowUpdate threshold dynamically with stream/session recvWindow (clamp [32 KB, 96 KB]
		// so credits return promptly at 100+ Mbps without requiring excess standing router queue!).
		effWin := st.recvWindow
		if curInit := st.sess.initWindow.Load(); curInit > 0 && curInit < effWin && !st.sess.adaptiveChunk.Load() {
			effWin = curInit
		}
		thresh := int(effWin / 12)
		if thresh <= 0 {
			thresh = 96 << 10
		}
		if thresh < 32<<10 {
			thresh = 32 << 10
		} else if thresh > 96<<10 {
			thresh = 96 << 10
		}
		if st.readDrained >= thresh || growthDelta > 0 {
			credit = uint32(int64(st.readDrained) + growthDelta)
			st.readDrained = 0
		}
		st.readMu.Unlock()
		if credit > 0 {
			st.sess.sendWindowUpdate(st, credit)
		}
		st.rxBytes.Add(uint64(n))
		return n, nil
	}
	reset := st.readReset.Load()
	st.readMu.Unlock()
	if reset {
		return 0, ErrStreamReset
	}
	return 0, io.EOF
}

func (st *Stream) Write(p []byte) (int, error) {
	if st.phantomSt != nil {
		return st.phantomSt.Write(p)
	}
	if st.quantaSt != nil {
		return st.quantaSt.Write(p)
	}
	if st.spectraSt != nil {
		return st.spectraSt.Write(p)
	}
	if st.closed.Load() || st.writeClosed.Load() {
		return 0, net.ErrClosed
	}
	st.writeMu.Lock()
	defer st.writeMu.Unlock()

	total := 0
	isPhantomMorph := st.sess.getMorphMode() == "phantom"
	isV5 := st.sess.Cipher != nil && st.sess.Cipher.IsV5()
	for len(p) > 0 {
		curTx := st.txBytes.Load()
		chunkLimit := st.sess.getAdaptiveChunkSize(curTx)
		if isPhantomMorph && st.sess.shaper != nil {
			chunkLimit = st.sess.shaper.TargetChunkSize(curTx, chunkLimit)
		}
		// When adaptive XOR-FEC is active (lossy link), cap payload at FECMaxPayloadSize - 384 so
		// proto.HeaderSize(16) + pad(<=255) + relSeq(8) always fits inside FECMaxPayloadSize!
		if isV5 && st.sess.fecEnc != nil && st.sess.retransRing != nil {
			const fecSafePayload = FECMaxPayloadSize - 384
			if st.sess.fecEnc.ActiveK(st.sess.retransRing.LossRate(), st.sess.jitterMs.Load()) >= 2 && chunkLimit > fecSafePayload {
				chunkLimit = fecSafePayload
			}
		}
		chunk := p
		if len(chunk) > chunkLimit {
			chunk = p[:chunkLimit]
		}
		// Universal AnyTLS opening-packet TLS-in-TLS anti-DPI splitting across ALL protocols (WS/H3/XHTTP/Media/Range)
		// whenever padding or morphing is active — breaks ClientHello length fingerprints with 0% bulk slowdown!
		if st.nextSendSeq < 4 && (st.sess.maxPad.Load() > 0 || st.sess.getMorphMode() != "off") {
			if st.nextSendSeq == 0 {
				if splitAt, ok := DetectInnerTLSClientHelloSplit(1, chunk); ok && splitAt < len(chunk) {
					chunk = chunk[:splitAt]
				} else if len(chunk) > 260 && len(chunk) <= 4096 {
					split := 140 + mathrand.IntN(120)
					if split < len(chunk) {
						chunk = chunk[:split]
					}
				}
			} else if len(chunk) > 320 && len(chunk) <= 2048 {
				split := 160 + mathrand.IntN(160)
				if split < len(chunk) {
					chunk = chunk[:split]
				}
			}
		}

		st.winMu.Lock()
		for st.sendWindow <= 0 && !st.closed.Load() && !st.writeClosed.Load() && !st.readReset.Load() {
			if !st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline) {
				st.winMu.Unlock()
				return total, os.ErrDeadlineExceeded
			}
			st.winCond.Wait()
		}
		if st.closed.Load() || st.writeClosed.Load() || st.readReset.Load() {
			st.winMu.Unlock()
			return total, net.ErrClosed
		}
		if !st.writeDeadline.IsZero() && !time.Now().Before(st.writeDeadline) {
			st.winMu.Unlock()
			return total, os.ErrDeadlineExceeded
		}
		st.sendWindow -= int64(len(chunk))
		st.winMu.Unlock()

		st.nextSendSeq++
		seq := st.nextSendSeq

		// Select carrier based on live stream mode + asymmetric split-path role hint
		c := st.selectCarrierForWrite(seq)

		pad := st.sess.morphPadBytes(len(chunk))
		// 4-Tier WFQ Express Lane: first 64 KB (uplink) / 256 KB (downlink YouTube seek keyframe & web bundles)
		// rides Tier 1 highPriority so concurrent downloads NEVER lag interactive browsing or seeks!
		expressBudget := uint64(FastStartByteBudget)
		if st.sess.IsServer {
			expressBudget = uint64(SeekExpressByteBudget)
		}
		highPrio := !st.sentBulk.Load() && (curTx < expressBudget || (seq <= 4 && len(chunk) <= 8192))
		if !highPrio {
			st.sentBulk.Store(true)
		}
		err := st.sess.sendOnCarrier(c, &proto.Frame{
			Type:     proto.FrameStreamData,
			StreamID: st.ID,
			Seq:      seq,
			Payload:  chunk,
		}, pad, highPrio)
		if err != nil {
			return total, err
		}
		total += len(chunk)
		st.txBytes.Add(uint64(len(chunk)))
		p = p[len(chunk):]
	}
	return total, nil
}

func (st *Stream) getActiveOrPinnedCarrier() carrier.Conn {
	if ac := st.activeCarrierPtr.Load(); ac != nil && *ac != nil {
		c := *ac
		if !c.IsClosed() && !st.sess.IsCarrierConnRetired(c) {
			return c
		}
	}
	return st.getPinnedOrHealthy()
}

func (st *Stream) CloseWrite() error {
	if st.phantomSt != nil {
		return st.phantomSt.CloseWrite()
	}
	if st.quantaSt != nil {
		return st.quantaSt.CloseWrite()
	}
	if st.spectraSt != nil {
		return st.spectraSt.CloseWrite()
	}
	if st.writeClosed.Swap(true) {
		return nil
	}
	st.winMu.Lock()
	st.winCond.Broadcast()
	st.winMu.Unlock()

	st.writeMu.Lock()
	st.nextSendSeq++
	finSeq := st.nextSendSeq
	st.writeMu.Unlock()

	highFin := st.txBytes.Load() < FastStartByteBudget
	finCarrier := st.getPinnedOrHealthy()
	if !highFin {
		finCarrier = st.getActiveOrPinnedCarrier()
	}
	return st.sess.sendOnCarrier(finCarrier, &proto.Frame{
		Type:     proto.FrameStreamFin,
		StreamID: st.ID,
		Seq:      finSeq,
	}, 0, highFin)
}

func (st *Stream) Close() error {
	if st.phantomSt != nil {
		return st.phantomSt.Close()
	}
	if st.quantaSt != nil {
		return st.quantaSt.Close()
	}
	if st.spectraSt != nil {
		return st.spectraSt.Close()
	}
	if st.closed.Swap(true) {
		return nil
	}
	closeStartMonoNs := carrier.MonotonicNowNs()
	st.sess.removeStream(st.ID)
	// CRITICAL: Wake any Write() blocked on sendWindow <= 0 BEFORE acquiring writeMu.Lock()!
	// Otherwise Write() holds writeMu while waiting on winCond, deadlocking Close() forever.
	st.winMu.Lock()
	if st.writeTimer != nil {
		st.writeTimer.Stop()
		st.writeTimer = nil
	}
	st.winCond.Broadcast()
	st.winMu.Unlock()

	wasWriteClosed := st.writeClosed.Swap(true)
	st.readMu.Lock()
	wasReadEOF := st.readEOF
	wasPeerReset := st.readReset.Load()
	st.readEOF = true
	st.stopReorderTimerLocked()
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
	st.rb.reset()
	st.reorderBuf = nil
	st.reorderBytes = 0
	st.readCond.Broadcast()
	st.readMu.Unlock()

	// CRITICAL ZOMBIE-STREAM KILL: If we closed locally BEFORE the peer finished sending (!wasReadEOF)
	// and the peer didn't already reset us (!wasPeerReset), ALWAYS send Express FrameStreamRst
	// (even if CloseWrite() already sent FrameStreamFin!) so the server immediately kills any
	// ongoing speedtest/YouTube/browser download instead of saturating Wi-Fi until completion!
	if !wasPeerReset && !wasReadEOF {
		_ = st.sess.sendOnCarrier(st.getPinnedOrHealthy(), &proto.Frame{
			Type:     proto.FrameStreamRst,
			StreamID: st.ID,
		}, 0, true)
		if st.sess != nil && st.sess.queueMetrics != nil {
			dur := time.Duration(carrier.MonotonicNowNs() - closeStartMonoNs)
			if dur < 0 {
				dur = 0
			}
			st.sess.queueMetrics.RecordCancelToRelease(st.streamNetGen, dur)
		}
	} else if !wasWriteClosed {
		st.writeMu.Lock()
		st.nextSendSeq++
		finSeq := st.nextSendSeq
		st.writeMu.Unlock()
		highFin := st.txBytes.Load() < FastStartByteBudget
		finCarrier := st.getPinnedOrHealthy()
		if !highFin {
			finCarrier = st.getActiveOrPinnedCarrier()
		}
		_ = st.sess.sendOnCarrier(finCarrier, &proto.Frame{
			Type:     proto.FrameStreamFin,
			StreamID: st.ID,
			Seq:      finSeq,
		}, 0, highFin)
	}
	return nil
}

func (st *Stream) LocalAddr() net.Addr {
	if st.phantomSt != nil {
		return st.phantomSt.LocalAddr()
	}
	if st.quantaSt != nil {
		return st.quantaSt.LocalAddr()
	}
	if st.spectraSt != nil {
		return st.spectraSt.LocalAddr()
	}
	return dummyAddr("aether-local")
}

func (st *Stream) RemoteAddr() net.Addr {
	if st.phantomSt != nil {
		return st.phantomSt.RemoteAddr()
	}
	if st.quantaSt != nil {
		return st.quantaSt.RemoteAddr()
	}
	if st.spectraSt != nil {
		return st.spectraSt.RemoteAddr()
	}
	return dummyAddr("aether-remote")
}

func (st *Stream) SetDeadline(t time.Time) error {
	if st.phantomSt != nil {
		return st.phantomSt.SetDeadline(t)
	}
	if st.quantaSt != nil {
		return st.quantaSt.SetDeadline(t)
	}
	if st.spectraSt != nil {
		return st.spectraSt.SetDeadline(t)
	}
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	if st.phantomSt != nil {
		return st.phantomSt.SetReadDeadline(t)
	}
	if st.quantaSt != nil {
		return st.quantaSt.SetReadDeadline(t)
	}
	if st.spectraSt != nil {
		return st.spectraSt.SetReadDeadline(t)
	}
	st.readMu.Lock()
	st.readDeadline = t
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
	if !t.IsZero() && !st.readEOF && !st.readReset.Load() {
		d := time.Until(t)
		if d <= 0 {
			st.readCond.Broadcast()
		} else {
			st.readTimer = time.AfterFunc(d, func() {
				st.readMu.Lock()
				st.readCond.Broadcast()
				st.readMu.Unlock()
			})
		}
	}
	st.readMu.Unlock()
	return nil
}

func (st *Stream) SetWriteDeadline(t time.Time) error {
	if st.phantomSt != nil {
		return st.phantomSt.SetWriteDeadline(t)
	}
	if st.quantaSt != nil {
		return st.quantaSt.SetWriteDeadline(t)
	}
	if st.spectraSt != nil {
		return st.spectraSt.SetWriteDeadline(t)
	}
	st.winMu.Lock()
	st.writeDeadline = t
	if st.writeTimer != nil {
		st.writeTimer.Stop()
		st.writeTimer = nil
	}
	if !t.IsZero() && !st.closed.Load() && !st.writeClosed.Load() {
		d := time.Until(t)
		if d <= 0 {
			st.winCond.Broadcast()
		} else {
			st.writeTimer = time.AfterFunc(d, func() {
				st.winMu.Lock()
				st.winCond.Broadcast()
				st.winMu.Unlock()
			})
		}
	}
	st.winMu.Unlock()
	return nil
}

// NetworkGeneration returns the single authoritative network generation for this session.
func (s *Session) NetworkGeneration() uint64 {
	if s == nil || s.queueMetrics == nil {
		return 0
	}
	return s.queueMetrics.Generation()
}

// MarkServerUpstreamTelemetryAvailable marks server-side connect and upstream-reply stages as instrumented.
func (s *Session) MarkServerUpstreamTelemetryAvailable() {
	if s == nil || !s.IsServer || s.queueMetrics == nil {
		return
	}
	s.queueMetrics.MarkStageAvailable(carrier.StageServerConnect | carrier.StageUpstreamReply)
}

// RecordServerConnect records a server-side monotonic upstream TCP connect duration.
func (s *Session) RecordServerConnect(d time.Duration) {
	if s == nil || !s.IsServer || s.queueMetrics == nil {
		return
	}
	s.queueMetrics.RecordServerConnect(s.NetworkGeneration(), d)
}

// RecordUpstreamReply records a server-side monotonic first-byte upstream reply duration.
func (s *Session) RecordUpstreamReply(d time.Duration) {
	if s == nil || !s.IsServer || s.queueMetrics == nil {
		return
	}
	s.queueMetrics.RecordUpstreamReply(s.NetworkGeneration(), d)
}

// QueueMetricsSnapshot returns a privacy-safe, generation-scoped snapshot of passive queue-age and path telemetry.
func (s *Session) QueueMetricsSnapshot() carrier.QueueTelemetrySnapshot {
	if s == nil || s.queueMetrics == nil {
		return carrier.QueueTelemetrySnapshot{}
	}
	return s.queueMetrics.Snapshot()
}

// BumpNetworkGeneration atomically advances the session network generation (e.g. on roaming) and
// publishes a fresh rolling queue-age telemetry window for the new network.
func (s *Session) BumpNetworkGeneration() uint64 {
	if s == nil || s.queueMetrics == nil {
		return 0
	}
	return s.queueMetrics.AdvanceGeneration()
}

type dummyAddr string

func (d dummyAddr) Network() string { return "aether" }
func (d dummyAddr) String() string  { return string(d) }
