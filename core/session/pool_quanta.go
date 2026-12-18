package session

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/quanta"
)

func (m *ClientManager) quantaEndpoint(ep carrier.Endpoint) carrier.Endpoint {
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

func applyQuantaRuntimeKnobsValues(qs *quanta.ClientSession, pm, mm, wp string, gm bool, rekeyMin int, spMode, cwndMode int32) {
	if qs == nil {
		return
	}
	if pm == "" {
		pm = "balanced"
	}
	qs.SetPaddingMode(pm)
	if mm == "" {
		mm = "off"
	}
	qs.SetMorphMode(mm)
	if gm {
		wp = "gaming"
	} else if wp == "" {
		wp = "auto"
	}
	qs.SetWindowProfile(wp)
	if rekeyMin < 0 {
		rekeyMin = 0
	}
	qs.SetRekeyIntervalMin(rekeyMin)
	qs.SetShadowProbeOverride(decodeFlagMode(spMode))
	qs.SetH2CWNDReuseOverride(decodeFlagMode(cwndMode))
}

func (m *ClientManager) applyQuantaRuntimeKnobs(qs *quanta.ClientSession) {
	if qs == nil {
		return
	}
	m.mu.RLock()
	pm := strings.TrimSpace(m.cfg.PaddingMode)
	mm := strings.TrimSpace(m.cfg.MorphMode)
	wp := strings.TrimSpace(m.cfg.WindowProfile)
	gm := m.cfg.GamingMode
	rekeyMin := int(m.rekeyIntervalMin.Load())
	spMode := m.shadowProbeMode.Load()
	cwndMode := m.h2CWNDReuseMode.Load()
	m.mu.RUnlock()
	applyQuantaRuntimeKnobsValues(qs, pm, mm, wp, gm, rekeyMin, spMode, cwndMode)
}

// applyQuantaRuntimeKnobsLocked applies the latest manager overrides to qs while m.mu is held.
// Caller MUST hold m.mu (write lock); this helper never reacquires m.mu.
func (m *ClientManager) applyQuantaRuntimeKnobsLocked(qs *quanta.ClientSession) {
	if qs == nil {
		return
	}
	applyQuantaRuntimeKnobsValues(
		qs,
		strings.TrimSpace(m.cfg.PaddingMode),
		strings.TrimSpace(m.cfg.MorphMode),
		strings.TrimSpace(m.cfg.WindowProfile),
		m.cfg.GamingMode,
		int(m.rekeyIntervalMin.Load()),
		m.shadowProbeMode.Load(),
		m.h2CWNDReuseMode.Load(),
	)
}

func (m *ClientManager) dialNewQuantaSession(ctx context.Context, ep carrier.Endpoint) (*quanta.ClientSession, error) {
	dialEp := m.quantaEndpoint(ep)
	hsCfg := quanta.HandshakeConfig{
		PSK:      m.psk,
		CipherID: quanta.ParseCipherID(m.cfg.Cipher),
		PQLevel:  m.effectivePhantomPQLevel(),
		Tuning:   m.runtimeTuningFor(ep),
	}

	var qsRef atomic.Pointer[quanta.ClientSession]
	qs, err := quanta.DialSession(ctx, dialEp, hsCfg, m.cfg.DialTimeout, func() {
		m.onQuantaSessionDeadFor(qsRef.Load())
	})
	if err != nil {
		return nil, err
	}
	qsRef.Store(qs)

	m.applyQuantaRuntimeKnobs(qs)
	qs.SetHandlers(
		func(flowID uint32, addr quanta.Address, payload []byte) {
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
	return qs, nil
}

func (m *ClientManager) onQuantaSessionDeadFor(deadQS *quanta.ClientSession) {
	if m.closed.Load() || deadQS == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
		defer cancel()
		_ = m.failoverFor(ctx, true, nil, nil, deadQS, nil)
	}()
}

func (m *ClientManager) quantaStatsSnapshot(qs *quanta.ClientSession) Stats {
	es := qs.Stats(m.quantaFailovers.Load())
	echAcc, echOuter := qs.ECHInfo()
	sid := qs.ID()
	pqLvl := es.PQLevel
	if es.PQActive {
		if pqLvl == "1024" {
			pqLvl = "mlkem1024"
		} else if pqLvl == "768" {
			pqLvl = "mlkem768"
		}
	}
	return Stats{
		SessionID:               fmt.Sprintf("%x", sid[:6]),
		ActiveCarriers:          1, // 1 shared QUIC/H2 connection hosting up to 64 independent 1:1 native streams
		ActiveStreams:           es.ActiveStreams,
		TxBytes:                 es.TxBytes,
		RxBytes:                 es.RxBytes,
		RTTMs:                   es.RTTMs,
		JitterMs:                es.JitterMs,
		Failovers:               es.Failovers,
		Endpoint:                es.Endpoint,
		Cipher:                  es.Cipher,
		ActiveTransport:         es.Transport,
		PQActive:                es.PQActive,
		PQLevel:                 pqLvl,
		TranscriptBound:         true,
		ECHAccepted:             echAcc,
		ECHOuterSNI:             echOuter,
		HandshakeMs:             es.HandshakeMs,
		ProtocolVersion:         quanta.ProtocolVersion,
		RatchetEpoch:            uint64(es.RatchetEpoch),
		ZeroRTTUsed:             true, // Every 1:1 data stream opens in 0-RTT!
		WindowProfile:           es.WindowProfile,
		WFQActive:               false, // Native QUIC/H2 per-stream flow control (zero inner mux!)
		ControlTransport:        es.Transport,
		DataTransport:           es.DataTransport,
		LastDataTransport:       es.LastDataTransport,
		LastDataAtMs:            es.LastDataAtMs,
		ActiveH3Streams:         es.ActiveH3Streams,
		ActiveH2Streams:         es.ActiveH2Streams,
		DataOpensH3:             es.DataOpensH3,
		DataOpensH2:             es.DataOpensH2,
		DataFallbacksToH2:       es.DataFallbacksToH2,
		H3FallbackReason:        es.H3FallbackReason,
		ResolvedOuterPolicy:     es.ResolvedOuterPolicy,
		NetworkGeneration:       es.NetworkGeneration,
		SplitUploadTransport:    es.SplitUploadTransport,
		SplitDownloadTransport:  es.SplitDownloadTransport,
		ShadowProbesStartedH3:   es.ShadowProbesStartedH3,
		ShadowProbesStartedH2:   es.ShadowProbesStartedH2,
		ShadowProbesSucceeded:   es.ShadowProbesSucceeded,
		ShadowProbesTimedOut:    es.ShadowProbesTimedOut,
		ShadowProbesUnsupported: es.ShadowProbesUnsupported,
		ShadowProbeBytesRx:      es.ShadowProbeBytesRx,
		Carriers: []CarrierStat{
			{
				ID:        1,
				Transport: es.Transport,
				Endpoint:  es.Endpoint,
				RTTMs:     es.RTTMs,
				JitterMs:  es.JitterMs,
				TxBytes:   es.TxBytes,
				RxBytes:   es.RxBytes,
			},
		},
	}
}

func (m *ClientManager) quantaRecentConnsSnapshot(qs *quanta.ClientSession) []ConnRecord {
	recs := qs.RecentConns()
	out := make([]ConnRecord, 0, len(recs))
	for _, r := range recs {
		st := "OPEN"
		if r.Status == "closed" {
			st = "CLOSED"
		}
		out = append(out, ConnRecord{
			ID:                r.ID,
			Host:              r.Host,
			Port:              r.Port,
			Transport:         r.Transport,
			ControlTransport:  r.ControlTransport,
			UploadTransport:   r.UploadTransport,
			DownloadTransport: r.DownloadTransport,
			Status:            st,
			TxBytes:           r.TxBytes,
			RxBytes:           r.RxBytes,
			StartedAt:         r.StartedAt,
		})
	}
	return out
}
