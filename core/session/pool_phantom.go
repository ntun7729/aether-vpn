package session

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/phantom"
	"github.com/aether-vpn/aether/core/proto"
)

func (m *ClientManager) wantsStandalonePhantom(ep carrier.Endpoint) bool {
	norm := carrier.NormalizeTransport(ep.Transport)
	return norm == "phantom"
}

func (m *ClientManager) phantomEndpointForLane(ep carrier.Endpoint) carrier.Endpoint {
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
	pm := strings.TrimSpace(m.cfg.PaddingMode)
	if pm == "" {
		pm = "balanced"
	}
	ps.SetPaddingMode(pm)
	mm := strings.TrimSpace(m.cfg.MorphMode)
	if mm == "" {
		mm = "phantom"
	}
	ps.SetMorphMode(mm)
	wp := strings.TrimSpace(m.cfg.WindowProfile)
	if wp == "" {
		wp = "auto"
	}
	ps.SetWindowProfile(wp)
	sm := strings.TrimSpace(m.cfg.StripedMode)
	if sm == "" {
		sm = "smart"
	}
	ps.SetStripedMode(sm)
	ps.SetRedundantCtrl(m.cfg.RedundantCtrl)
	asym := m.cfg.AsymmetricSwarm == nil || *m.cfg.AsymmetricSwarm
	ps.SetAsymmetricSwarm(asym)
	fm := strings.TrimSpace(m.cfg.FECMode)
	if fm == "" {
		fm = "auto"
	}
	ps.SetFECMode(fm)
}

func (m *ClientManager) dialNewPhantomSession(ctx context.Context, ep carrier.Endpoint) (*phantom.Session, error) {
	dialEp := m.phantomEndpointForLane(ep)
	m.ticketMu.Lock()
	var ticket []byte
	var root [32]byte
	if m.cfg.ZeroRTT == nil || *m.cfg.ZeroRTT {
		ticket = append([]byte(nil), m.phantomTicket...)
		root = m.phantomRoot
	}
	m.ticketMu.Unlock()

	hsCfg := phantom.HandshakeConfig{
		PSK:      m.psk,
		CipherID: phantom.ParseCipherID(m.cfg.Cipher),
		PQLevel:  m.effectivePhantomPQLevel(),
		Tuning:   m.runtimeTuning(),
	}

	// Honor explicit ALPN=h3 on Lane 0 when endpoint supports UDP/443 (with instant TCP /p fallback inside DialSession);
	// otherwise use uTLS full-duplex binary (/p) for instant 1-RTT connect and flat ping!
	lowURL := strings.ToLower(dialEp.URL)
	isTCPOnly := strings.Contains(lowURL, "railway.app") || strings.Contains(lowURL, "onrender.com") ||
		strings.HasPrefix(lowURL, "ws://") || strings.HasPrefix(lowURL, "http://")
	alpn := strings.ToLower(strings.TrimSpace(dialEp.ALPNMode))
	useH3Lane0 := !isTCPOnly && (alpn == "h3" || alpn == "http/3" || alpn == "http3" || alpn == "quic")
	ps, err := phantom.DialSession(ctx, dialEp, hsCfg, useH3Lane0, m.cfg.DialTimeout, ticket, root, func() {
		m.onPhantomLaneClosed()
	})
	if err != nil {
		return nil, err
	}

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

	dialEp := m.phantomEndpointForLane(ep)
	lowURL := strings.ToLower(dialEp.URL)
	isTCPOnly := strings.Contains(lowURL, "railway.app") || strings.Contains(lowURL, "onrender.com") ||
		strings.HasPrefix(lowURL, "ws://") || strings.HasPrefix(lowURL, "http://")
	alpn := strings.ToLower(strings.TrimSpace(dialEp.ALPNMode))
	// Stratum v13: Keep default PHANTOM lanes homogeneous full-duplex uTLS binary (/p) so ping stays
	// rock-solid flat with zero mixed-transport jitter; use pipelined UDP-443 HTTP/3 QUIC when ALPN=h3.
	useH3 := !isTCPOnly && (alpn == "h3" || alpn == "http/3" || alpn == "http3" || alpn == "quic")
	laneID := m.phantomLaneSeq.Add(1)

	dctx, cancel := context.WithTimeout(m.ctx, m.cfg.DialTimeout)
	defer cancel()
	if err := phantom.AttachLane(dctx, ps, dialEp, m.psk, laneID, useH3, m.cfg.DialTimeout, func() {
		m.onPhantomLaneClosed()
	}); err != nil {
		return 0, err
	}
	return laneID, nil
}

func (m *ClientManager) onPhantomLaneClosed() {
	if m.closed.Load() {
		return
	}
	m.mu.RLock()
	ps := m.phantomSess
	epIdx := m.epIndex
	target := m.cfg.Carriers
	m.mu.RUnlock()
	if ps == nil {
		return
	}
	if ps.LaneCount() == 0 {
		go func() {
			ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
			defer cancel()
			_ = m.failover(ctx, false)
		}()
		return
	}
	if !m.idleMode.Load() && ps.LaneCount() < target && epIdx < len(m.cfg.Endpoints) {
		ep := m.cfg.Endpoints[epIdx]
		go m.attachExtraPhantomLane(ps, ep, ps.LaneCount())
	}
}

func (m *ClientManager) phantomStatsSnapshot(ps *phantom.Session) Stats {
	es := ps.Stats(m.phantomFailovers.Load())
	cList := make([]CarrierStat, 0, len(es.Lanes))
	var maxJitter int64
	for _, l := range es.Lanes {
		if l.JitterMs > maxJitter {
			maxJitter = l.JitterMs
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
		SessionID:       fmt.Sprintf("%x", sid[:6]),
		ActiveCarriers:  es.ActiveLanes,
		ActiveStreams:   es.ActiveStreams,
		TxBytes:         es.TxBytes,
		RxBytes:         es.RxBytes,
		RTTMs:           es.RTTMs,
		JitterMs:        maxJitter,
		Failovers:       es.Failovers,
		Endpoint:        es.Endpoint,
		Cipher:          es.Cipher,
		ActiveTransport: "phantom",
		PQActive:        es.PQActive,
		PQLevel:         pqLvl,
		TranscriptBound: true,
		ECHAccepted:     echAcc,
		ECHOuterSNI:     echOuter,
		HandshakeMs:     es.HandshakeMs,
		ProtocolVersion: phantom.ProtocolVersion,
		RatchetEpoch:    uint64(es.RatchetEpoch),
		ZeroRTTUsed:     es.ZeroRTTUsed,
		FECRecovered:    es.FECRecovered,
		FECActiveK:      es.FECActiveK,
		WindowProfile:   es.WindowProfile,
		WindowBDPBytes:  es.WindowBDPBytes,
		WFQActive:       true,
		Carriers:        cList,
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
