package session

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/spectra"
)

func (m *ClientManager) spectraEndpoint(ep carrier.Endpoint) carrier.Endpoint {
	if m.cfg.TOTPPaths {
		slot := int(m.pathSeq.Add(1)-1) % carrier.TOTPSlotCount
		ep.CustomPath = carrier.TOTPPathForSlot(m.psk, time.Now(), slot)
		ep.TOTPEnabled = true
		ep.TOTPSlot = slot
	} else {
		ep.TOTPEnabled = false
	}
	if ep.PSK == "" {
		ep.PSK = m.cfg.PSK
	}
	return ep
}

func applySpectraRuntimeKnobsValues(ss *spectra.ClientSession, pm, mm, wp string, gm bool, rekeyMin int, spMode, cwndMode int32) {
	if ss == nil {
		return
	}
	if pm == "" {
		pm = "balanced"
	}
	ss.SetPaddingMode(pm)
	if mm == "" {
		mm = "off"
	}
	ss.SetMorphMode(mm)
	if gm {
		wp = "gaming"
	} else if wp == "" {
		wp = "auto"
	}
	ss.SetWindowProfile(wp)
	ss.SetGamingMode(gm)
	if rekeyMin < 0 {
		rekeyMin = 0
	}
	ss.SetRekeyIntervalMin(rekeyMin)
	ss.SetShadowProbeOverride(decodeFlagMode(spMode))
	ss.SetH2CWNDReuseOverride(decodeFlagMode(cwndMode))
}

func (m *ClientManager) applySpectraRuntimeKnobs(ss *spectra.ClientSession) {
	if ss == nil {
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
	applySpectraRuntimeKnobsValues(ss, pm, mm, wp, gm, rekeyMin, spMode, cwndMode)
}

// applySpectraRuntimeKnobsLocked applies the latest manager overrides to ss while m.mu is held.
// Caller MUST hold m.mu (write lock); this helper never reacquires m.mu.
func (m *ClientManager) applySpectraRuntimeKnobsLocked(ss *spectra.ClientSession) {
	if ss == nil {
		return
	}
	applySpectraRuntimeKnobsValues(
		ss,
		strings.TrimSpace(m.cfg.PaddingMode),
		strings.TrimSpace(m.cfg.MorphMode),
		strings.TrimSpace(m.cfg.WindowProfile),
		m.cfg.GamingMode,
		int(m.rekeyIntervalMin.Load()),
		m.shadowProbeMode.Load(),
		m.h2CWNDReuseMode.Load(),
	)
}

func (m *ClientManager) dialNewSpectraSession(ctx context.Context, ep carrier.Endpoint) (*spectra.ClientSession, error) {
	dialEp := m.spectraEndpoint(ep)
	hsCfg := spectra.HandshakeConfig{
		PSK:            m.psk,
		CipherID:       spectra.ParseCipherID(m.cfg.Cipher),
		PQLevel:        m.effectivePhantomPQLevel(),
		DirectZeroCopy: dialEp.DirectZeroCopy,
		DatagramCap:    true,
		Tuning:         m.runtimeTuningFor(ep),
	}

	var ssRef atomic.Pointer[spectra.ClientSession]
	ss, err := spectra.DialSession(ctx, dialEp, hsCfg, m.cfg.DialTimeout, func() {
		m.onSpectraSessionDeadFor(ssRef.Load())
	})
	if err != nil {
		return nil, err
	}
	ssRef.Store(ss)

	m.applySpectraRuntimeKnobs(ss)
	ss.SetHandlers(
		func(flowID uint32, addr spectra.Address, payload []byte) {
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
	return ss, nil
}

func (m *ClientManager) onSpectraSessionDeadFor(deadSS *spectra.ClientSession) {
	if m.closed.Load() || deadSS == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(m.ctx, 15*time.Second)
		defer cancel()
		_ = m.failoverFor(ctx, true, nil, nil, nil, deadSS)
	}()
}

func (m *ClientManager) spectraStatsSnapshot(ss *spectra.ClientSession) Stats {
	es := ss.Stats(m.spectraFailovers.Load())
	echAcc, echOuter := ss.ECHInfo()
	sid := ss.ID()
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
		ActiveCarriers:          1,
		ActiveStreams:           es.ActiveStreams,
		TxBytes:                 es.TxBytes,
		RxBytes:                 es.RxBytes,
		RTTMs:                   es.RTTMs,
		JitterMs:                es.JitterMs,
		Failovers:               es.Failovers,
		Endpoint:                es.Endpoint,
		Cipher:                  es.Cipher,
		ActiveTransport:         es.Transport,
		UDPMode:                 es.UDPMode,
		ZeroCopyActive:          es.ZeroCopyActive,
		RealityActive:           es.RealityActive,
		PQActive:                es.PQActive,
		PQLevel:                 pqLvl,
		TranscriptBound:         true,
		ECHAccepted:             echAcc,
		ECHOuterSNI:             echOuter,
		HandshakeMs:             es.HandshakeMs,
		ProtocolVersion:         spectra.ProtocolVersion,
		RatchetEpoch:            uint64(es.RatchetEpoch),
		ZeroRTTUsed:             true,
		WindowProfile:           es.WindowProfile,
		WFQActive:               false,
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

func (m *ClientManager) spectraRecentConnsSnapshot(ss *spectra.ClientSession) []ConnRecord {
	recs := ss.RecentConns()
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
