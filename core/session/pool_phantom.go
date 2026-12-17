package session

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/phantom"
	"github.com/aether-vpn/aether/core/proto"
)

func (m *ClientManager) wantsStandalonePhantom(ep carrier.Endpoint) bool {
	norm := carrier.NormalizeTransport(ep.Transport)
	return norm == "phantom"
}

func (m *ClientManager) phantomEndpointForLane(ep carrier.Endpoint, laneID uint32) carrier.Endpoint {
	if ep.IsSplitDomain() {
		// PHANTOM server biases even laneIDs (0, 2, ...) for Download and client biases odd laneIDs (1, 3, ...) for Upload!
		if laneID%2 == 1 {
			ep = ep.EndpointForUpload()
		} else {
			ep = ep.EndpointForDownload()
		}
	}
	if m.cfg.TOTPPaths {
		slot := int(m.pathSeq.Add(1)-1) % carrier.TOTPSlotCount
		ep.CustomPath = carrier.TOTPPathForSlot(m.psk, time.Now(), slot)
		ep.TOTPEnabled = true
		ep.TOTPSlot = slot
	} else if m.cfg.RotatePaths {
		idx := int(m.pathSeq.Add(1)-1) % len(rotatePathsList)
		ep.CustomPath = rotatePathsList[idx]
		ep.TOTPEnabled = false
	} else {
		ep.TOTPEnabled = false
	}
	if ep.PSK == "" {
		ep.PSK = m.cfg.PSK
	}
	return ep
}

func (m *ClientManager) effectivePhantomPQLevel() string {
	if m.cfg.PQEnabled != nil && !*m.cfg.PQEnabled {
		return "off"
	}
	lvl := strings.ToLower(strings.TrimSpace(m.cfg.PQLevel))
	if lvl == "" {
		return "1024"
	}
	return lvl
}

func (m *ClientManager) applyPhantomRuntimeKnobs(ps *phantom.Session) {
	if ps == nil {
		return
	}
	m.mu.RLock()
	pm := strings.TrimSpace(m.cfg.PaddingMode)
	mm := strings.TrimSpace(m.cfg.MorphMode)
	wp := strings.TrimSpace(m.cfg.WindowProfile)
	sm := strings.TrimSpace(m.cfg.StripedMode)
	redCtrl := m.cfg.RedundantCtrl
	asym := m.cfg.Carriers >= 4
	if m.cfg.AsymmetricSwarm != nil && *m.cfg.AsymmetricSwarm {
		asym = true
	}
	for _, ep := range m.cfg.Endpoints {
		if ep.IsSplitDomain() {
			asym = true
			break
		}
	}
	fm := strings.TrimSpace(m.cfg.FECMode)
	m.mu.RUnlock()
	if pm == "" {
		pm = "balanced"
	}
	ps.SetPaddingMode(pm)
	if mm == "" {
		mm = "phantom"
	}
	ps.SetMorphMode(mm)
	if wp == "" {
		wp = "auto"
	}
	ps.SetWindowProfile(wp)
	if sm == "" {
		sm = "smart"
	}
	ps.SetStripedMode(sm)
	ps.SetRedundantCtrl(redCtrl)
	ps.SetAsymmetricSwarm(asym)
	if fm == "" {
		fm = "auto"
	}
	ps.SetFECMode(fm)
}

func (m *ClientManager) dialNewPhantomSession(ctx context.Context, ep carrier.Endpoint) (*phantom.Session, error) {
	dialEp := m.phantomEndpointForLane(ep, 0)
	m.ticketMu.Lock()
	var ticket []byte
	var root [32]byte
	if (m.cfg.ZeroRTT == nil || *m.cfg.ZeroRTT) && len(m.phantomTicket) > 0 {
		ticket = m.phantomTicket
		root = m.phantomRoot
		// Consume single-use 0-RTT ticket immediately so a retry never replays it!
		m.phantomTicket = nil
		clear(m.phantomRoot[:])
	}
	m.ticketMu.Unlock()

	hsCfg := phantom.HandshakeConfig{
		PSK:      m.psk,
		CipherID: phantom.ParseCipherID(m.cfg.Cipher),
		PQLevel:  m.effectivePhantomPQLevel(),
		Tuning:   m.runtimeTuningFor(ep),
	}

	// Honor explicit ALPN=h3 on Lane 0 when endpoint supports UDP/443 (with instant TCP /p fallback inside DialSession);
	// otherwise use uTLS full-duplex binary (/p) for instant 1-RTT connect and flat ping!
	lowURL := strings.ToLower(dialEp.URL)
	isTCPOnly := strings.Contains(lowURL, "railway.app") || strings.Contains(lowURL, "onrender.com") ||
		strings.HasPrefix(lowURL, "ws://") || strings.HasPrefix(lowURL, "http://")
	alpn := strings.ToLower(strings.TrimSpace(dialEp.ALPNMode))
	useH3Lane0 := !isTCPOnly && (alpn == "h3" || alpn == "http/3" || alpn == "http3" || alpn == "quic")
	var psRef atomic.Pointer[phantom.Session]
	ps, err := phantom.DialSession(ctx, dialEp, hsCfg, useH3Lane0, m.cfg.DialTimeout, ticket, root, func() {
		m.onPhantomLaneClosedFor(psRef.Load())
	})
	if err != nil {
		return nil, err
	}
	psRef.Store(ps)

	m.applyPhantomRuntimeKnobs(ps)
	ps.SetOnTicket(func(t []byte, r [32]byte) {
		m.ticketMu.Lock()
		m.phantomTicket = append([]byte(nil), t...)
		m.phantomRoot = r
		m.ticketMu.Unlock()
	})
	ps.SetHandlers(
		nil,
		func(flowID uint32, addr phantom.Address, payload []byte) {
			if m.onUDP != nil {
				m.onUDP(flowID, proto.Address{Host: addr.Host, Port: addr.Port}, payload)
			}
		},
		func(payload []byte) {
			if m.cfg.OnConfigSync != nil {
				m.cfg.OnConfigSync(payload)
			}
		},
	)
	m.phantomLaneSeq.Store(0)
	return ps, nil
}

func (m *ClientManager) attachExtraPhantomLane(ps *phantom.Session, ep carrier.Endpoint, laneIdx int) {
	_, _ = m.attachExtraPhantomLaneWithID(ps, ep, laneIdx)
}

func (m *ClientManager) attachExtraPhantomLaneWithID(ps *phantom.Session, ep carrier.Endpoint, laneIdx int) (uint32, error) {
	if m.closed.Load() || ps == nil {
		return 0, ErrSessionClosed
	}
	if m.inFlightDials.Add(1) > 4 {
		m.inFlightDials.Add(-1)
		return 0, ErrNoCarriers
	}
	defer m.inFlightDials.Add(-1)

	laneID := m.phantomLaneSeq.Add(1)
	dialEp := m.phantomEndpointForLane(ep, laneID)
	lowURL := strings.ToLower(dialEp.URL)
	isTCPOnly := strings.Contains(lowURL, "railway.app") || strings.Contains(lowURL, "onrender.com") ||
		strings.HasPrefix(lowURL, "ws://") || strings.HasPrefix(lowURL, "http://")
	alpn := strings.ToLower(strings.TrimSpace(dialEp.ALPNMode))
	// Stratum v13: Keep default PHANTOM lanes homogeneous full-duplex uTLS binary (/p) so ping stays
	// rock-solid flat with zero mixed-transport jitter; use pipelined UDP-443 HTTP/3 QUIC when ALPN=h3.
	useH3 := !isTCPOnly && (alpn == "h3" || alpn == "http/3" || alpn == "http3" || alpn == "quic")

	dctx, cancel := context.WithTimeout(m.ctx, m.cfg.DialTimeout)
	defer cancel()
	if err := phantom.AttachLane(dctx, ps, dialEp, m.psk, laneID, useH3, m.cfg.DialTimeout, func() {
		m.onPhantomLaneClosedFor(ps)
	}); err != nil {
		return 0, err
	}
	return laneID, nil
}

func (m *ClientManager) onPhantomLaneClosedFor(closedPS *phantom.Session) {
	if m.closed.Load() {
		return
	}
	m.mu.RLock()
	ps := m.phantomSess
	epIdx := m.epIndex
	target := m.cfg.Carriers
	var ep carrier.Endpoint
	hasEp := epIdx < len(m.cfg.Endpoints)
	if hasEp {
		ep = m.cfg.Endpoints[epIdx]
	}
	m.mu.RUnlock()
	if ps == nil || (closedPS != nil && ps != closedPS) {
		return
	}
	if ps.LaneCount() == 0 {
		go func(dead *phantom.Session) {
			ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
			defer cancel()
			_ = m.failoverFor(ctx, false, nil, dead, nil, nil)
		}(ps)
		return
	}
	if !m.idleMode.Load() && ps.LaneCount() < target && hasEp {
		go m.attachExtraPhantomLane(ps, ep, ps.LaneCount())
	}
}

func (m *ClientManager) phantomStatsSnapshot(ps *phantom.Session) Stats {
	es := ps.Stats(m.phantomFailovers.Load())
	cList := make([]CarrierStat, 0, len(es.Lanes))
	var maxJitter int64
	var hasH3, hasH2, hasWS bool
	for _, l := range es.Lanes {
		if l.JitterMs > maxJitter {
			maxJitter = l.JitterMs
		}
		lk := strings.ToLower(strings.TrimSpace(l.Kind))
		switch {
		case strings.Contains(lk, "h3"):
			hasH3 = true
		case strings.Contains(lk, "h2"):
			hasH2 = true
		default:
			hasWS = true
		}
		cList = append(cList, CarrierStat{
			ID:        l.ID,
			Transport: l.Kind,
			Endpoint:  es.Endpoint,
			RTTMs:     l.RTTMs,
			JitterMs:  l.JitterMs,
			QueueLen:  l.QueueLen,
			Degraded:  l.Degraded,
			TxBytes:   l.TxBytes,
			RxBytes:   l.RxBytes,
		})
	}
	liveOuter := ""
	switch {
	case hasH3 && hasH2:
		liveOuter = "h3+h2"
	case hasH3:
		liveOuter = "h3"
	case hasH2:
		liveOuter = "h2"
	case hasWS:
		liveOuter = "http/1.1"
	}
	dataTr := "idle"
	if es.ActiveStreams > 0 && liveOuter != "" {
		dataTr = liveOuter
	}
	echAcc, echOuter := ps.ECHInfo()
	sid := ps.ID()
	pqLvl := es.PQLevel
	if es.PQActive {
		if pqLvl == "1024" {
			pqLvl = "mlkem1024"
		} else if pqLvl == "768" {
			pqLvl = "mlkem768"
		}
	}
	return Stats{
		SessionID:         fmt.Sprintf("%x", sid[:6]),
		ActiveCarriers:    es.ActiveLanes,
		ActiveStreams:     es.ActiveStreams,
		TxBytes:           es.TxBytes,
		RxBytes:           es.RxBytes,
		RTTMs:             es.RTTMs,
		JitterMs:          maxJitter,
		Failovers:         es.Failovers,
		Endpoint:          es.Endpoint,
		Cipher:            es.Cipher,
		ActiveTransport:   "phantom",
		ControlTransport:  liveOuter,
		DataTransport:     dataTr,
		LastDataTransport: liveOuter,
		PQActive:          es.PQActive,
		PQLevel:           pqLvl,
		TranscriptBound:   true,
		ECHAccepted:       echAcc,
		ECHOuterSNI:       echOuter,
		HandshakeMs:       es.HandshakeMs,
		ProtocolVersion:   phantom.ProtocolVersion,
		RatchetEpoch:      uint64(es.RatchetEpoch),
		ZeroRTTUsed:       es.ZeroRTTUsed,
		FECRecovered:      es.FECRecovered,
		FECActiveK:        es.FECActiveK,
		WindowProfile:     es.WindowProfile,
		WindowBDPBytes:    es.WindowBDPBytes,
		WFQActive:         true,
		Carriers:          cList,
	}
}

func (m *ClientManager) phantomRecentConnsSnapshot(ps *phantom.Session) []ConnRecord {
	recs := ps.RecentConns()
	out := make([]ConnRecord, 0, len(recs))
	for _, r := range recs {
		st := "OPEN"
		if r.Status == "closed" {
			st = "CLOSED"
		}
		out = append(out, ConnRecord{
			ID:        r.ID,
			Host:      r.Host,
			Port:      r.Port,
			Transport: r.Transport,
			Status:    st,
			TxBytes:   r.TxBytes,
			RxBytes:   r.RxBytes,
			StartedAt: r.StartedAt,
		})
	}
	return out
}
