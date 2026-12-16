package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"runtime/metrics"
	"sort"
	"strings"
	"time"

	"github.com/aether-vpn/aether/core/session"
)

const serverVersion = "18.3.3"

// readMemUsageMB reads heap live bytes & total runtime memory lock-free via runtime/metrics (zero STW pause!).
func readMemUsageMB() (allocMB, sysMB float64) {
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 {
		allocMB = float64(samples[0].Value.Uint64()) / (1024 * 1024)
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		sysMB = float64(samples[1].Value.Uint64()) / (1024 * 1024)
	}
	return allocMB, sysMB
}

func (s *Server) isAdminKeyValid(candidate string) bool {
	if len(s.adminKey) == 0 || candidate == "" {
		return false
	}
	gotHash := sha256.Sum256([]byte(candidate))
	expHash := sha256.Sum256(s.adminKey)
	return subtle.ConstantTimeCompare(gotHash[:], expHash[:]) == 1
}

func (s *Server) adminCookieValue() string {
	mac := hmac.New(sha256.New, s.adminKey)
	mac.Write([]byte("aether-admin-cookie-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) hasValidAdminCookie(r *http.Request) bool {
	if len(s.adminKey) == 0 {
		return false
	}
	c, err := r.Cookie("aether_admin")
	if err != nil || c.Value == "" {
		return false
	}
	expected := s.adminCookieValue()
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1
}

// handleAdminRoute authenticates admin requests via /{ADMIN_KEY}/..., X-Admin-Key header,
// or HttpOnly SameSite=Strict session cookie in constant time.
// Returns true if the request was handled as an authenticated admin route; false falls through to decoy HTML.
func (s *Server) handleAdminRoute(w http.ResponseWriter, r *http.Request) bool {
	if len(s.adminKey) == 0 {
		return false
	}
	var subPath string
	viaPathKey := false

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	if trimmed != "" {
		var keyPart, rest string
		if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
			keyPart = trimmed[:idx]
			rest = trimmed[idx:]
		} else {
			keyPart = trimmed
			rest = "/"
		}
		if s.isAdminKeyValid(keyPart) {
			subPath = rest
			viaPathKey = true
		}
	}
	if !viaPathKey {
		hdrKey := strings.TrimSpace(r.Header.Get("X-Admin-Key"))
		if (hdrKey != "" && s.isAdminKeyValid(hdrKey)) || s.hasValidAdminCookie(r) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				subPath = r.URL.Path
			} else {
				return false
			}
		} else {
			return false
		}
	}

	// CSRF protection on state-mutating admin POST endpoints.
	if r.Method == http.MethodPost {
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
			http.Error(w, "forbidden cross-site request", http.StatusForbidden)
			return true
		}
	}

	if viaPathKey && (subPath == "/" || subPath == "") {
		isHTTPS := r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
		http.SetCookie(w, &http.Cookie{
			Name:     "aether_admin",
			Value:    s.adminCookieValue(),
			Path:     "/",
			HttpOnly: true,
			Secure:   isHTTPS,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   12 * 3600,
		})
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")

	switch {
	case subPath == "/" || subPath == "":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(dashboardHTML))
		return true

	case subPath == "/api/stats" && r.Method == http.MethodGet:
		s.handleAPIStats(w, r)
		return true

	case subPath == "/api/provision" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"psk": string(s.psk),
		})
		return true

	case subPath == "/api/sync" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, s.getSyncConfig())
		return true

	case (subPath == "/api/config" || subPath == "/api/sync") && r.Method == http.MethodPost:
		s.handleAPIConfig(w, r)
		return true

	case subPath == "/api/kick" && r.Method == http.MethodPost:
		s.handleAPIKick(w, r)
		return true

	case subPath == "/api/dns/flush" && r.Method == http.MethodPost:
		s.dnsCache.Flush()
		s.udpDNSCache.Flush()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return true

	case subPath == "/api/adblock/refresh" && r.Method == http.MethodPost:
		if s.adblockMgr != nil {
			// Signal Start()'s background worker (detached server-scoped context; never r.Context()!).
			s.adblockMgr.TriggerRefresh()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "adblock_stats": s.adblockMgr.Stats()})
		return true

	case subPath == "/api/tunnel" && r.Method == http.MethodGet:
		var st CloudflaredStatus
		if s.cfMgr != nil {
			st = s.cfMgr.Status()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cf_tunnel": st})
		return true

	case subPath == "/api/tunnel" && r.Method == http.MethodPost:
		s.handleAPITunnel(w, r)
		return true
	}

	http.NotFound(w, r)
	return true
}

func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	allocMB, sysMB := readMemUsageMB()

	type sessInfo struct {
		ID              string                `json:"id"`
		Cipher          string                `json:"cipher"`
		PQActive        bool                  `json:"pq_active"`
		PQLevel         string                `json:"pq_level,omitempty"`
		TranscriptBound bool                  `json:"transcript_bound"`
		Transport       string                `json:"transport"`
		Carriers        int                   `json:"carriers"`
		CarrierDetails  []session.CarrierStat `json:"carrier_details,omitempty"`
		Streams         int                   `json:"streams"`
		UDPFlows        int                   `json:"udp_flows"`
		TxBytes         uint64                `json:"tx_bytes"`
		RxBytes         uint64                `json:"rx_bytes"`
		RTTMs           int64                 `json:"rtt_ms"`
		JitterMs        int64                 `json:"jitter_ms"`
		ProtocolVersion byte                  `json:"protocol_version"`
		RatchetEpoch    uint64                `json:"ratchet_epoch"`
		ZeroRTTUsed     bool                  `json:"zero_rtt_used"`
		FECRecovered    uint64                `json:"fec_recovered"`
		SACKRetransmits uint64                `json:"sack_retransmits"`
		AgeSec          int64                 `json:"age_sec"`
		createdAt       time.Time
	}

	now := time.Now()
	s.mu.Lock()
	sessions := make([]sessInfo, 0, len(s.sessions))
	var recentConns []session.ConnRecord
	var totalCarriers, totalStreams, totalUDP int
	var liveTx, liveRx uint64
	for id, ss := range s.sessions {
		st := ss.sess.Stats()
		if len(recentConns) < 60 {
			rc := ss.sess.RecentConns()
			if len(rc) > 30 {
				rc = rc[:30]
			}
			recentConns = append(recentConns, rc...)
		}
		ss.udpMu.Lock()
		uCount := len(ss.udpFlows)
		ss.udpMu.Unlock()
		totalCarriers += st.ActiveCarriers
		totalStreams += st.ActiveStreams
		totalUDP += uCount
		liveTx += st.TxBytes
		liveRx += st.RxBytes
		sessions = append(sessions, sessInfo{
			ID:              fmt.Sprintf("%x", id[:6]),
			Cipher:          st.Cipher,
			PQActive:        st.PQActive,
			PQLevel:         st.PQLevel,
			TranscriptBound: st.TranscriptBound,
			Transport:       st.ActiveTransport,
			Carriers:        st.ActiveCarriers,
			CarrierDetails:  st.Carriers,
			Streams:         st.ActiveStreams,
			UDPFlows:        uCount,
			TxBytes:         st.TxBytes,
			RxBytes:         st.RxBytes,
			RTTMs:           st.RTTMs,
			JitterMs:        st.JitterMs,
			ProtocolVersion: st.ProtocolVersion,
			RatchetEpoch:    st.RatchetEpoch,
			ZeroRTTUsed:     st.ZeroRTTUsed,
			FECRecovered:    st.FECRecovered,
			SACKRetransmits: st.SACKRetransmits,
			AgeSec:          int64(now.Sub(ss.createdAt).Seconds()),
			createdAt:       ss.createdAt,
		})
	}
	s.mu.Unlock()

	var pArchTx, pArchRx uint64
	if s.phantomSrv != nil {
		pArchTx, pArchRx = s.phantomSrv.ArchivedBytes()
		for _, ps := range s.phantomSrv.SessionSnapshots() {
			st := ps.Stats
			pUDP := s.activePhantomUDPFlowsFor(ps.ID)
			totalCarriers += st.ActiveLanes
			totalStreams += st.ActiveStreams
			totalUDP += pUDP
			liveTx += st.TxBytes
			liveRx += st.RxBytes
			lanes := make([]session.CarrierStat, 0, len(st.Lanes))
			var jitterMs int64
			for _, ln := range st.Lanes {
				if ln.JitterMs > jitterMs {
					jitterMs = ln.JitterMs
				}
				lanes = append(lanes, session.CarrierStat{
					ID:        uint64(ln.ID),
					Transport: ln.Kind,
					RTTMs:     ln.RTTMs,
					JitterMs:  ln.JitterMs,
					QueueLen:  ln.QueueLen,
					Degraded:  ln.Degraded,
					TxBytes:   ln.TxBytes,
					RxBytes:   ln.RxBytes,
				})
			}
			if len(recentConns) < 60 {
				for _, rc := range ps.Recent {
					if len(recentConns) >= 60 {
						break
					}
					recentConns = append(recentConns, session.ConnRecord{
						ID:        rc.ID,
						Host:      rc.Host,
						Port:      rc.Port,
						Transport: rc.Transport,
						Status:    rc.Status,
						TxBytes:   rc.TxBytes,
						RxBytes:   rc.RxBytes,
						StartedAt: rc.StartedAt,
					})
				}
			}
			pqLvl := st.PQLevel
			if st.PQActive {
				if pqLvl == "1024" {
					pqLvl = "mlkem1024"
				} else if pqLvl == "768" {
					pqLvl = "mlkem768"
				}
			}
			sessions = append(sessions, sessInfo{
				ID:              fmt.Sprintf("%x", ps.ID[:6]),
				Cipher:          st.Cipher,
				PQActive:        st.PQActive,
				PQLevel:         pqLvl,
				TranscriptBound: true,
				Transport:       "phantom",
				Carriers:        st.ActiveLanes,
				CarrierDetails:  lanes,
				Streams:         st.ActiveStreams,
				UDPFlows:        pUDP,
				TxBytes:         st.TxBytes,
				RxBytes:         st.RxBytes,
				RTTMs:           st.RTTMs,
				JitterMs:        jitterMs,
				ProtocolVersion: 2,
				RatchetEpoch:    uint64(st.RatchetEpoch),
				ZeroRTTUsed:     st.ZeroRTTUsed,
				AgeSec:          int64(now.Sub(ps.CreatedAt).Seconds()),
				createdAt:       ps.CreatedAt,
			})
		}
	}

	var qArchTx, qArchRx uint64
	if s.quantaSrv != nil {
		qArchTx, qArchRx = s.quantaSrv.ArchivedBytes()
		for _, qs := range s.quantaSrv.SessionSnapshots() {
			st := qs.Stats
			qUDP := s.activeQuantaUDPFlowsFor(qs.ID)
			totalCarriers += 1
			totalStreams += st.ActiveStreams
			totalUDP += qUDP
			liveTx += st.TxBytes
			liveRx += st.RxBytes
			if len(recentConns) < 60 {
				for _, rc := range qs.Recent {
					if len(recentConns) >= 60 {
						break
					}
					recentConns = append(recentConns, session.ConnRecord{
						ID:        rc.ID,
						Host:      rc.Host,
						Port:      rc.Port,
						Transport: rc.Transport,
						Status:    rc.Status,
						TxBytes:   rc.TxBytes,
						RxBytes:   rc.RxBytes,
						StartedAt: rc.StartedAt,
					})
				}
			}
			pqLvl := st.PQLevel
			if st.PQActive {
				if pqLvl == "1024" {
					pqLvl = "mlkem1024"
				} else if pqLvl == "768" {
					pqLvl = "mlkem768"
				}
			}
			sessions = append(sessions, sessInfo{
				ID:              fmt.Sprintf("%x", qs.ID[:6]),
				Cipher:          st.Cipher,
				PQActive:        st.PQActive,
				PQLevel:         pqLvl,
				TranscriptBound: true,
				Transport:       st.Transport,
				Carriers:        1,
				CarrierDetails: []session.CarrierStat{
					{
						ID:        1,
						Transport: st.Transport,
						RTTMs:     st.RTTMs,
						JitterMs:  st.JitterMs,
						TxBytes:   st.TxBytes,
						RxBytes:   st.RxBytes,
					},
				},
				Streams:         st.ActiveStreams,
				UDPFlows:        qUDP,
				TxBytes:         st.TxBytes,
				RxBytes:         st.RxBytes,
				RTTMs:           st.RTTMs,
				JitterMs:        st.JitterMs,
				ProtocolVersion: 1,
				RatchetEpoch:    uint64(st.RatchetEpoch),
				ZeroRTTUsed:     true,
				AgeSec:          int64(now.Sub(qs.CreatedAt).Seconds()),
				createdAt:       qs.CreatedAt,
			})
		}
	}

	var sArchTx, sArchRx uint64
	if s.spectraSrv != nil {
		sArchTx, sArchRx = s.spectraSrv.ArchivedBytes()
		for _, sp := range s.spectraSrv.Snapshots() {
			st := sp.Stats
			spUDP := s.activeSpectraUDPFlowsFor(sp.ID)
			totalCarriers += 1
			totalStreams += st.ActiveStreams
			totalUDP += spUDP
			liveTx += st.TxBytes
			liveRx += st.RxBytes
			if len(recentConns) < 60 {
				for _, rc := range sp.Recent {
					if len(recentConns) >= 60 {
						break
					}
					recentConns = append(recentConns, session.ConnRecord{
						ID:        rc.ID,
						Host:      rc.Host,
						Port:      rc.Port,
						Transport: rc.Transport,
						Status:    rc.Status,
						TxBytes:   rc.TxBytes,
						RxBytes:   rc.RxBytes,
						StartedAt: rc.StartedAt,
					})
				}
			}
			pqLvl := st.PQLevel
			if st.PQActive {
				if pqLvl == "1024" {
					pqLvl = "mlkem1024"
				} else if pqLvl == "768" {
					pqLvl = "mlkem768"
				}
			}
			sessions = append(sessions, sessInfo{
				ID:              fmt.Sprintf("%x", sp.ID[:6]),
				Cipher:          st.Cipher,
				PQActive:        st.PQActive,
				PQLevel:         pqLvl,
				TranscriptBound: true,
				Transport:       st.Transport,
				Carriers:        1,
				CarrierDetails: []session.CarrierStat{
					{
						ID:        1,
						Transport: st.Transport,
						RTTMs:     st.RTTMs,
						JitterMs:  st.JitterMs,
						TxBytes:   st.TxBytes,
						RxBytes:   st.RxBytes,
					},
				},
				Streams:         st.ActiveStreams,
				UDPFlows:        spUDP,
				TxBytes:         st.TxBytes,
				RxBytes:         st.RxBytes,
				RTTMs:           st.RTTMs,
				JitterMs:        st.JitterMs,
				ProtocolVersion: 1,
				RatchetEpoch:    uint64(st.RatchetEpoch),
				ZeroRTTUsed:     true,
				AgeSec:          int64(now.Sub(sp.CreatedAt).Seconds()),
				createdAt:       sp.CreatedAt,
			})
		}
	}

	sort.Slice(sessions, func(i, j int) bool {
		if !sessions[i].createdAt.Equal(sessions[j].createdAt) {
			return sessions[i].createdAt.After(sessions[j].createdAt)
		}
		return sessions[i].ID < sessions[j].ID
	})

	totalTx := s.archivedTx.Load() + pArchTx + qArchTx + sArchTx + liveTx
	totalRx := s.archivedRx.Load() + pArchRx + qArchRx + sArchRx + liveRx

	s.rateMu.RLock()
	downBps := s.liveDownBps
	upBps := s.liveUpBps
	s.rateMu.RUnlock()

	sc := s.getSyncConfig()

	dnsQ := s.dnsQueries.Load()
	dnsHits := s.dnsCacheHits.Load()
	dnsAAAA := s.dnsAAAAFiltered.Load()
	var hitPct float64
	if dnsQ > 0 {
		hitPct = float64(dnsHits) * 100.0 / float64(dnsQ)
	}

	scheme := "wss"
	xfp := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
	if xfp == "http" || (xfp == "" && r.TLS == nil && (strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost") || strings.HasPrefix(r.Host, "[::1]"))) {
		scheme = "ws"
	}
	activeTunnelPath := sc.CustomPath
	if activeTunnelPath == "" {
		activeTunnelPath = s.path
	}
	wsURL := fmt.Sprintf("%s://%s%s", scheme, r.Host, activeTunnelPath)

	writeJSON(w, http.StatusOK, map[string]any{
		"version":           serverVersion,
		"server_time_ms":    now.UnixMilli(),
		"uptime_sec":        int64(now.Sub(s.startedAt).Seconds()),
		"goroutines":        runtime.NumGoroutine(),
		"mem_alloc_mb":      allocMB,
		"mem_sys_mb":        sysMB,
		"active_sessions":   len(sessions),
		"active_carriers":   totalCarriers,
		"active_streams":    totalStreams,
		"active_udp_flows":  totalUDP,
		"total_tx_bytes":    totalTx,
		"total_rx_bytes":    totalRx,
		"live_down_bps":     downBps,
		"live_up_bps":       upBps,
		"live_down_mbps":    (downBps * 8.0) / 1e6,
		"live_up_mbps":      (upBps * 8.0) / 1e6,
		"dns_queries":       dnsQ,
		"dns_cache_hits":    dnsHits,
		"dns_aaaa_filtered": dnsAAAA,
		"dns_cache_size":    s.udpDNSCache.Size(),
		"dns_cache_hit_pct": hitPct,
		"adblock_stats":     s.adblockMgr.Stats(),
		"tcp_notsent_lowat": GetTCPLowatStatus(),
		"first_chunk_iw10": func() bool {
			v := strings.ToLower(strings.TrimSpace(os.Getenv("AETHER_FIRST_CHUNK_IW10")))
			return v == "1" || v == "true" || v == "yes" || v == "on"
		}(),
		"cf_tunnel": func() CloudflaredStatus {
			if s.cfMgr != nil {
				return s.cfMgr.Status()
			}
			return CloudflaredStatus{}
		}(),
		"ws_url":            wsURL,
		"fallback_default":  sc.FallbackURL,
		"psk_set":           len(s.psk) > 0,
		"recent_conns":      recentConns,
		"sync_config":       sc,
		"config": map[string]any{
			"tunnel_path":         s.path,
			"protocol_profile":    sc.ProtocolProfile,
			"upstream_dns":        sc.UpstreamDNS,
			"block_dot":           sc.BlockDoT,
			"adblock_sni":         sc.AdblockSNI,
			"adblock_preset":      sc.AdblockPreset,
			"adblock_custom_urls": sc.AdblockCustomURLs,
			"adblock_block":       sc.AdblockBlock,
			"adblock_allow":       sc.AdblockAllow,
			"gaming_mode":         sc.GamingMode,
			"filter_aaaa":         sc.FilterAAAA,
			"cipher":              sc.Cipher,
			"transport":           sc.Transport,
			"ech_enabled":         sc.ECHEnabled,
			"ech_domain":          sc.ECHDomain,
			"pq_enabled":          sc.PQEnabled,
			"pq_level":            sc.PQLevel,
			"fake_ip":             sc.FakeIP,
			"fingerprint":         sc.Fingerprint,
			"padding_mode":        sc.PaddingMode,
			"fragment_mode":       sc.FragmentMode,
			"frag_delay_ms":       sc.FragDelayMs,
			"record_split":        sc.RecordSplit,
			"wire_mask":           sc.WireMask,
			"morph_mode":          sc.MorphMode,
			"redundant_ctrl":      sc.RedundantCtrl,
			"fec_mode":            sc.FECMode,
			"totp_paths":          sc.TOTPPaths,
			"zero_rtt":            sc.ZeroRTT,
			"asymmetric_swarm":    sc.AsymmetricSwarm,
			"direct_zero_copy":    sc.DirectZeroCopy,
			"ua_profile":          sc.UAProfile,
			"custom_referer":      sc.CustomReferer,
			"alpn_mode":           sc.ALPNMode,
			"quic_mode":           sc.QUICMode,
			"window_profile":      sc.WindowProfile,
			"striped_mode":        sc.StripedMode,
			"custom_path":         sc.CustomPath,
			"sni_host":            sc.SNIHost,
			"host_header":         sc.HostHeader,
			"rotate_paths":        sc.RotatePaths,
			"chaff_mode":          sc.ChaffMode,
			"conn_rotate_sec":     sc.ConnRotateSec,
			"ping_interval_sec":   sc.PingIntervalSec,
			"rekey_interval_min":  sc.RekeyIntervalMin,
			"dial_timeout_sec":    sc.DialTimeoutSec,
			"auto_return_primary": sc.AutoReturnPrimary,
			"auto_heal_ip":        sc.AutoHealIP,
			"domain_mode":         sc.DomainMode,
			"main_domain":         sc.MainDomain,
			"upload_domain":       sc.UploadDomain,
			"download_domain":     sc.DownloadDomain,
			"domain_pool":         sc.DomainPool,
			"session_ttl_sec":     sc.SessionTTLSec,
			"decoy_url":           sc.DecoyURL,
			"idle_power":          sc.IdlePower,
			"carriers":            sc.Carriers,
			"dns_preset":          sc.DNSPreset,
			"custom_dns":          sc.CustomDNS,
			"fallback_url":        sc.FallbackURL,
			"updated_at":          sc.UpdatedAt,
		},
		"sessions":        sessions,
		"storage_backend": s.store.Backend(),
		"config_persist":  s.configPersistStatus(),
	})
}

func (s *Server) handleAPIConfig(w http.ResponseWriter, r *http.Request) {
	var body SyncPatch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}

	updated, err := s.applySyncPatch(body, [16]byte{}, false, true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	persistStatus := s.configPersistStatus()
	persistenceState := "none"
	if s.store != nil && s.store.Persisted() {
		if persistStatus.SavedUpdatedAt >= updated.UpdatedAt {
			persistenceState = "persisted"
		} else if persistStatus.LastFailedUpdatedAt >= updated.UpdatedAt && persistStatus.LastError != "" {
			persistenceState = "failed"
		} else {
			persistenceState = "pending"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"applied":            true,
		"applied_updated_at": updated.UpdatedAt,
		"persistence":        persistenceState,
		"config_persist":     persistStatus,
		"sync_config":        updated,
		"upstream_dns":       updated.UpstreamDNS,
		"block_dot":          updated.BlockDoT,
		"adblock_sni":        updated.AdblockSNI,
	})
}

func (s *Server) handleAPITunnel(w http.ResponseWriter, r *http.Request) {
	if s.cfMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "tunnel manager unavailable"})
		return
	}
	var body struct {
		Action   string `json:"action"` // save | restart | stop | clear
		Token    string `json:"token"`
		Protocol string `json:"protocol"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	var st CloudflaredStatus
	var persistErr error
	switch strings.ToLower(strings.TrimSpace(body.Action)) {
	case "restart":
		st = s.cfMgr.Restart()
	case "stop":
		st = s.cfMgr.Stop()
	case "clear":
		st, persistErr = s.cfMgr.Apply("", "", true)
	default:
		st, persistErr = s.cfMgr.Apply(body.Token, body.Protocol, false)
	}
	if persistErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":        false,
			"applied":   true,
			"persisted": false,
			"error":     persistErr.Error(),
			"cf_tunnel": st,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "applied": true, "persisted": st.Persisted, "cf_tunnel": st})
}

func (s *Server) handleAPIKick(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}

	var kicked *serverSession
	s.mu.Lock()
	for id, ss := range s.sessions {
		if fmt.Sprintf("%x", id[:6]) == body.SessionID {
			kicked = ss
			delete(s.sessions, id)
			break
		}
	}
	s.mu.Unlock()

	if kicked == nil {
		if s.phantomSrv != nil && s.phantomSrv.KickSession(body.SessionID) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "kicked": body.SessionID})
			return
		}
		if s.quantaSrv != nil && s.quantaSrv.KickSession(body.SessionID) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "kicked": body.SessionID})
			return
		}
		if s.spectraSrv != nil && s.spectraSrv.KickSession(body.SessionID) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "kicked": body.SessionID})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session not found"})
		return
	}

	s.closeServerSession(kicked)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "kicked": body.SessionID})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

const dashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>AetherVPN · Control Plane</title>
<style>
  :root {
    color-scheme: dark;
    accent-color: #10b981;
    scrollbar-color: #71717a #09090b;
    scrollbar-width: auto;

    --bg: #09090b;
    --surface: #111114;
    --surface-hover: #16161a;
    --well: #0c0c0f;
    --border: rgba(255, 255, 255, 0.08);
    --border-strong: rgba(255, 255, 255, 0.14);
    --specular: inset 0 1px 0 rgba(255, 255, 255, 0.04);

    --text: #fafafa;
    --text-2: #a1a1aa;
    --text-3: #85858f;

    --emerald: #10b981;
    --emerald-hi: #34d399;
    --emerald-tint: rgba(16, 185, 129, 0.12);
    --emerald-border: rgba(16, 185, 129, 0.34);
    --emerald-ink: #04150e;

    --silver: #e4e4e7;
    --amber: #f59e0b;
    --amber-tint: rgba(245, 158, 11, 0.12);
    --amber-border: rgba(245, 158, 11, 0.32);
    --rose: #f43f5e;
    --rose-hi: #fda4af;
    --rose-tint: rgba(244, 63, 94, 0.12);
    --rose-border: rgba(244, 63, 94, 0.34);

    --radius-lg: 12px;
    --radius-md: 8px;
    --radius-sm: 6px;
    --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }

  *, *::before, *::after {
    box-sizing: border-box;
  }

  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--font-sans);
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
  }

  ::selection {
    background: rgba(16, 185, 129, 0.32);
    color: #fafafa;
  }

  :focus-visible {
    outline: 2px solid var(--emerald);
    outline-offset: 2px;
  }

  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }

  .mono, .tabular {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
  }

  .num {
    font-variant-numeric: tabular-nums;
  }

  /* ── Top Sticky Header ─────────────────────────────────────────────────── */
  .topbar {
    position: sticky;
    top: 0;
    z-index: 40;
    background: rgba(9, 9, 11, 0.84);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border-bottom: 1px solid var(--border);
  }

  .topbar-inner {
    max-width: 1280px;
    margin: 0 auto;
    min-height: 64px;
    padding: 10px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }

  .brand-cluster {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
    flex-wrap: wrap;
  }

  .brand-mark {
    width: 28px;
    height: 28px;
    flex-shrink: 0;
    display: grid;
    place-items: center;
    border-radius: 7px;
    background: var(--surface);
    border: 1px solid var(--border-strong);
    box-shadow: var(--specular);
  }

  .brand-name {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: var(--text);
  }

  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 500;
    line-height: 1.4;
    background: rgba(255, 255, 255, 0.04);
    border: 1px solid var(--border);
    color: var(--text-2);
    white-space: nowrap;
  }

  .pill-mono {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
  }

  .status-pill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 3px 10px;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.05em;
    background: var(--emerald-tint);
    border: 1px solid var(--emerald-border);
    color: var(--emerald-hi);
  }

  .status-pill[data-state="degraded"] {
    background: var(--amber-tint);
    border-color: var(--amber-border);
    color: #fcd34d;
  }

  .status-pill[data-state="offline"] {
    background: var(--rose-tint);
    border-color: var(--rose-border);
    color: var(--rose-hi);
  }

  .status-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--emerald);
    position: relative;
    flex-shrink: 0;
  }

  .status-pill[data-state="degraded"] .status-dot {
    background: var(--amber);
  }

  .status-pill[data-state="offline"] .status-dot {
    background: var(--rose);
  }

  @media (prefers-reduced-motion: no-preference) {
    .status-pill[data-state="ok"] .status-dot::after {
      content: "";
      position: absolute;
      inset: -3px;
      border-radius: 50%;
      border: 1.5px solid var(--emerald);
      opacity: 0;
      animation: statusPulse 2.2s cubic-bezier(0.2, 0.7, 0.3, 1) infinite;
    }

    @keyframes statusPulse {
      0% { transform: scale(0.8); opacity: 0.85; }
      75%, 100% { transform: scale(2.1); opacity: 0; }
    }
  }

  .header-right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-shrink: 0;
  }

  .runtime-cluster {
    display: inline-flex;
    align-items: center;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    box-shadow: var(--specular);
    overflow: hidden;
  }

  .runtime-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 10px;
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 11.5px;
    color: var(--text);
  }

  .runtime-chip + .runtime-chip {
    border-left: 1px solid var(--border);
  }

  .runtime-chip .k {
    color: var(--text-3);
    font-size: 10.5px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  /* ── Buttons ───────────────────────────────────────────────────────────── */
  button {
    font-family: inherit;
    cursor: pointer;
  }

  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 32px;
    padding: 0 12px;
    border-radius: var(--radius-md);
    font-size: 12.5px;
    font-weight: 500;
    border: 1px solid var(--border-strong);
    background: var(--surface);
    color: var(--text);
    box-shadow: var(--specular);
    transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 80ms ease;
    white-space: nowrap;
  }

  .btn:hover:not(:disabled) {
    background: #1b1b20;
    border-color: rgba(255, 255, 255, 0.22);
  }

  .btn:active:not(:disabled) {
    transform: translateY(0.5px);
  }

  .btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .btn-primary {
    background: var(--emerald);
    border-color: var(--emerald);
    color: var(--emerald-ink);
    font-weight: 600;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.24);
  }

  .btn-primary:hover:not(:disabled) {
    background: var(--emerald-hi);
    border-color: var(--emerald-hi);
    color: var(--emerald-ink);
  }

  .btn-ghost {
    background: rgba(255, 255, 255, 0.03);
    border-color: var(--border);
    color: var(--text-2);
  }

  .btn-ghost:hover:not(:disabled) {
    background: rgba(255, 255, 255, 0.07);
    border-color: var(--border-strong);
    color: var(--text);
  }

  .btn-danger {
    height: 28px;
    padding: 0 10px;
    font-size: 12px;
    background: var(--rose-tint);
    border-color: var(--rose-border);
    color: var(--rose-hi);
  }

  .btn-danger:hover:not(:disabled) {
    background: rgba(244, 63, 94, 0.22);
    border-color: rgba(244, 63, 94, 0.55);
    color: #fff1f2;
  }

  .btn svg {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
  }

  @media (prefers-reduced-motion: no-preference) {
    .btn.is-spinning svg {
      animation: spin360 650ms linear infinite;
    }
    @keyframes spin360 {
      to { transform: rotate(360deg); }
    }
  }

  /* ── Main Container & Layout Grids ─────────────────────────────────────── */
  .shell {
    max-width: 1280px;
    margin: 0 auto;
    padding: 20px 24px 48px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .hero-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.75fr) minmax(0, 1fr);
    gap: 16px;
    align-items: stretch;
  }

  .ops-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    align-items: stretch;
  }

  .panel-span-2 {
    grid-column: 1 / -1;
  }

  .sync-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 10px;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.03em;
    background: var(--emerald-tint);
    border: 1px solid var(--emerald-border);
    color: var(--emerald-hi);
    white-space: nowrap;
  }

  .sync-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--emerald);
    flex-shrink: 0;
  }

  .sync-grid {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 14px 16px;
    align-items: start;
  }

  .sync-col-6 {
    grid-column: span 6;
  }

  .sync-col-3 {
    grid-column: span 3;
  }

  .sync-col-2 {
    grid-column: span 2;
  }

  .path-presets {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 8px;
  }

  .btn-xs {
    height: 26px;
    padding: 0 9px;
    font-size: 11.5px;
    border-radius: var(--radius-sm);
  }

  .btn-xs.is-active {
    background: var(--emerald-tint);
    border-color: var(--emerald-border);
    color: var(--emerald-hi);
  }

  .seg-group.seg-wrap {
    display: flex;
    flex-wrap: wrap;
    width: 100%;
  }

  .seg-group.seg-wrap .seg-pill {
    flex: 1 0 auto;
    white-space: nowrap;
  }

  .prov-profile-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    padding: 8px 11px;
    border-radius: var(--radius-md);
    background: var(--well);
    border: 1px solid var(--border);
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--text-2);
  }

  .prov-profile-bar .k {
    color: var(--text-3);
    text-transform: uppercase;
    font-size: 10.5px;
    letter-spacing: 0.05em;
  }

  .prov-profile-bar .v {
    color: var(--emerald-hi);
  }

  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: var(--specular);
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 18px;
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
  }

  .panel-title-group {
    display: flex;
    align-items: baseline;
    gap: 10px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .panel-title {
    margin: 0;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--text);
  }

  .panel-sub {
    font-size: 11.5px;
    color: var(--text-3);
  }

  .panel-body {
    padding: 16px 18px 18px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    flex: 1;
    min-width: 0;
  }

  /* ── Hero Chart Panel ──────────────────────────────────────────────────── */
  .chart-legend {
    display: inline-flex;
    align-items: center;
    gap: 14px;
    font-size: 11.5px;
    color: var(--text-2);
  }

  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .legend-swatch {
    width: 12px;
    height: 2px;
    border-radius: 2px;
  }

  .legend-swatch.down {
    background: var(--emerald);
  }

  .legend-swatch.up {
    background: repeating-linear-gradient(90deg, var(--silver) 0 4px, transparent 4px 7px);
  }

  .chart-metrics {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    padding: 14px 18px 0;
  }

  .chart-stat {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .chart-stat-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-3);
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .swatch-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }

  .swatch-dot.down { background: var(--emerald); }
  .swatch-dot.up { background: var(--silver); }
  .swatch-dot.peak { background: var(--text-3); }

  .chart-stat-value {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 22px;
    font-weight: 600;
    letter-spacing: -0.03em;
    line-height: 1.2;
    color: var(--text);
  }

  .chart-stat-value .unit {
    font-size: 12px;
    font-weight: 500;
    color: var(--text-2);
    margin-left: 3px;
  }

  .chart-stat-sub {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 11px;
    color: var(--text-3);
  }

  .chart-stage {
    position: relative;
    padding: 10px 18px 16px;
    flex: 1;
    min-height: 210px;
    display: flex;
  }

  .chart-canvas {
    width: 100%;
    height: 210px;
    display: block;
    cursor: crosshair;
  }

  .chart-tooltip {
    position: absolute;
    pointer-events: none;
    z-index: 10;
    background: rgba(9, 9, 11, 0.94);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-md);
    padding: 7px 10px;
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 11px;
    color: var(--text);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.5);
    white-space: nowrap;
  }

  .chart-tooltip-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }

  .chart-tooltip-time {
    color: var(--text-3);
    margin-bottom: 3px;
    font-size: 10.5px;
  }

  /* ── 2x2 Hairline KPI Matrix ───────────────────────────────────────────── */
  .kpi-matrix {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    grid-template-rows: repeat(2, minmax(0, 1fr));
    gap: 1px;
    background: var(--border);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
    box-shadow: var(--specular);
  }

  .kpi-cell {
    background: var(--surface);
    padding: 18px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 10px;
    min-width: 0;
  }

  .kpi-label {
    font-size: 11px;
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-2);
  }

  .kpi-value {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 28px;
    font-weight: 600;
    letter-spacing: -0.03em;
    line-height: 1.1;
    color: var(--text);
  }

  .kpi-value.emerald {
    color: var(--emerald-hi);
  }

  .kpi-sub {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 11.5px;
    color: var(--text-3);
    line-height: 1.4;
  }

  .progress-track {
    width: 100%;
    height: 4px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.08);
    overflow: hidden;
    margin-top: 2px;
  }

  .progress-fill {
    height: 100%;
    width: 0%;
    border-radius: 999px;
    background: var(--emerald);
    transition: width 320ms cubic-bezier(0.22, 1, 0.36, 1);
  }

  @media (prefers-reduced-motion: reduce) {
    .progress-fill { transition: none; }
  }

  /* ── Forms, Radio Cards & Native Switches ──────────────────────────────── */
  fieldset {
    border: 0;
    margin: 0;
    padding: 0;
    min-width: 0;
  }

  .field-label {
    display: block;
    font-size: 11px;
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-2);
    margin-bottom: 8px;
  }

  .radio-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }

  .radio-card {
    position: relative;
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--well);
    border: 1px solid var(--border);
    cursor: pointer;
    transition: border-color 140ms ease, background-color 140ms ease;
  }

  .radio-card:hover {
    border-color: var(--border-strong);
    background: #141418;
  }

  .radio-card:has(:focus-visible) {
    outline: 2px solid var(--emerald);
    outline-offset: 2px;
  }

  .radio-card:has(:checked) {
    background: var(--emerald-tint);
    border-color: var(--emerald-border);
  }

  .radio-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }

  .radio-card-name {
    font-size: 13px;
    font-weight: 600;
    color: var(--text);
  }

  .radio-card-ip {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 11.5px;
    color: var(--text-2);
  }

  .radio-card-meta {
    font-size: 11px;
    color: var(--text-3);
  }

  .radio-card:has(:checked) .radio-card-ip {
    color: var(--emerald-hi);
  }

  .radio-card input[type="radio"] {
    appearance: none;
    -webkit-appearance: none;
    width: 14px;
    height: 14px;
    margin: 0;
    border-radius: 50%;
    border: 1.5px solid rgba(255, 255, 255, 0.28);
    background: transparent;
    display: grid;
    place-items: center;
    flex-shrink: 0;
    cursor: pointer;
    transition: border-color 140ms ease;
  }

  .radio-card input[type="radio"]::after {
    content: "";
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--emerald);
    transform: scale(0);
    transition: transform 140ms ease;
  }

  .radio-card input[type="radio"]:checked {
    border-color: var(--emerald);
  }

  .radio-card input[type="radio"]:checked::after {
    transform: scale(1);
  }

  .inline-form {
    display: flex;
    gap: 8px;
    align-items: stretch;
  }

  .text-input {
    width: 100%;
    min-width: 0;
    height: 34px;
    padding: 0 11px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border);
    background: var(--well);
    color: var(--text);
    font-family: var(--font-mono);
    font-size: 12.5px;
    transition: border-color 140ms ease, background-color 140ms ease;
  }

  .text-input::placeholder {
    color: var(--text-3);
    font-family: var(--font-sans);
  }

  .text-input:hover {
    border-color: var(--border-strong);
  }

  .text-input:focus {
    outline: none;
    border-color: var(--emerald);
    background: #0e0e12;
  }

  .text-input:not([type="range"]):user-invalid {
    border-color: var(--rose);
  }

  .text-input:not([type="range"]):not(:placeholder-shown):user-valid {
    border-color: var(--emerald-border);
  }

  /* Native accessible pill toggle switches */
  .switch-list {
    display: flex;
    flex-direction: column;
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: var(--well);
    overflow: hidden;
  }

  .switch-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding: 11px 13px;
    cursor: pointer;
    transition: background-color 140ms ease;
  }

  .switch-row + .switch-row {
    border-top: 1px solid var(--border);
  }

  .switch-row:hover {
    background: rgba(255, 255, 255, 0.025);
  }

  .switch-row:has(:checked) {
    background: rgba(16, 185, 129, 0.05);
  }

  .switch-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .switch-title {
    font-size: 13px;
    font-weight: 500;
    color: var(--text);
  }

  .switch-desc {
    font-size: 11.5px;
    color: var(--text-3);
  }

  .toggle-switch {
    appearance: none;
    -webkit-appearance: none;
    position: relative;
    width: 38px;
    height: 22px;
    margin: 0;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.14);
    border: 1px solid rgba(255, 255, 255, 0.14);
    flex-shrink: 0;
    cursor: pointer;
    transition: background-color 160ms ease, border-color 160ms ease;
  }

  .toggle-switch::before {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: #fafafa;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.45);
    transition: transform 160ms cubic-bezier(0.22, 1, 0.36, 1);
  }

  .toggle-switch:checked {
    background: var(--emerald);
    border-color: var(--emerald);
  }

  .toggle-switch:checked::before {
    transform: translateX(16px);
  }

  @media (prefers-reduced-motion: reduce) {
    .toggle-switch, .toggle-switch::before { transition: none; }
  }

  .policy-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-top: auto;
    padding-top: 4px;
    flex-wrap: wrap;
  }

  .policy-meta {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 11.5px;
    color: var(--text-3);
  }

  /* ── Client Provisioning ───────────────────────────────────────────────── */
  .prov-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 10px;
    align-items: end;
  }

  .seg-group {
    display: inline-flex;
    padding: 3px;
    border-radius: var(--radius-md);
    background: var(--well);
    border: 1px solid var(--border);
    gap: 2px;
  }

  .seg-pill {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 34px;
    height: 26px;
    padding: 0 10px;
    border-radius: 5px;
    font-size: 12px;
    font-weight: 500;
    color: var(--text-2);
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }

  .seg-pill:hover {
    color: var(--text);
  }

  .seg-pill input[type="radio"] {
    position: absolute;
    opacity: 0;
    inset: 0;
    margin: 0;
    cursor: pointer;
  }

  .seg-pill:has(:focus-visible) {
    outline: 2px solid var(--emerald);
    outline-offset: 1px;
  }

  .seg-pill:has(:checked) {
    background: var(--emerald-tint);
    color: var(--emerald-hi);
    box-shadow: inset 0 0 0 1px var(--emerald-border);
  }

  .prov-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .prov-actions {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }

  .code-well {
    margin: 0;
    padding: 13px 14px;
    border-radius: var(--radius-md);
    background: var(--well);
    border: 1px solid var(--border);
    font-family: var(--font-mono);
    font-size: 12px;
    line-height: 1.55;
    color: var(--emerald-hi);
    overflow-x: auto;
    word-break: break-all;
    white-space: pre-wrap;
    min-height: 82px;
    flex: 1;
  }

  .code-well[data-mode="cli"] {
    color: var(--silver);
  }

  /* ── Active Sessions Responsive Table ──────────────────────────────────── */
  .table-wrapper {
    overflow: auto;
    max-inline-size: 100%;
    max-block-size: min(500px, 75vh);
    container-type: inline-size;
    border-bottom-left-radius: var(--radius-lg);
    border-bottom-right-radius: var(--radius-lg);
  }

  .sessions-table {
    width: 100%;
    border-collapse: separate;
    border-spacing: 0;
    font-size: 13px;
    --label-1: "Session";
    --label-2: "Cipher";
    --label-3: "Carriers";
    --label-4: "TCP";
    --label-5: "UDP / QUIC";
    --label-6: "Down (TX)";
    --label-7: "Up (RX)";
    --label-8: "RTT";
    --label-9: "Age";
    --label-10: "Action";
  }

  .sessions-table thead {
    position: sticky;
    inset-block-start: 0;
    z-index: 2;
    background: #141418;
  }

  .sessions-table thead th {
    text-align: left;
    padding: 10px 14px;
    font-size: 11px;
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-3);
    background: #141418;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }

  .sessions-table thead th:first-child {
    position: sticky;
    inset-inline-start: 0;
    z-index: 3;
  }

  .sessions-table tbody th,
  .sessions-table tbody td {
    padding: 11px 14px;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
    white-space: nowrap;
  }

  .sessions-table tbody tr:last-child th,
  .sessions-table tbody tr:last-child td {
    border-bottom: 0;
  }

  .sessions-table tbody th {
    position: sticky;
    inset-inline-start: 0;
    z-index: 1;
    background: var(--surface);
    text-align: left;
    font-weight: 500;
  }

  .sessions-table tbody tr:hover th,
  .sessions-table tbody tr:hover td {
    background: var(--surface-hover);
  }

  .sess-id {
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--text);
    background: var(--well);
    border: 1px solid var(--border);
    padding: 3px 7px;
    border-radius: 5px;
    display: inline-block;
  }

  .cipher-pill {
    display: inline-flex;
    align-items: center;
    padding: 2px 7px;
    border-radius: 5px;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 500;
    background: var(--emerald-tint);
    border: 1px solid var(--emerald-border);
    color: var(--emerald-hi);
  }

  .cipher-pill.plain {
    background: var(--amber-tint);
    border-color: var(--amber-border);
    color: #fcd34d;
  }

  .carrier-dots {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .c-dots {
    display: inline-flex;
    align-items: center;
    gap: 3px;
  }

  .c-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: rgba(255, 255, 255, 0.12);
  }

  .c-dot.on {
    background: var(--emerald);
  }

  .c-count {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 12px;
    color: var(--text-2);
    margin-left: 3px;
  }

  .rtt-pill {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 11.5px;
    font-weight: 500;
    border: 1px solid var(--border);
    background: rgba(255, 255, 255, 0.04);
    color: var(--text-2);
  }

  .rtt-pill.good {
    background: var(--emerald-tint);
    border-color: var(--emerald-border);
    color: var(--emerald-hi);
  }

  .rtt-pill.warn {
    background: var(--amber-tint);
    border-color: var(--amber-border);
    color: #fcd34d;
  }

  .rtt-pill.bad {
    background: var(--rose-tint);
    border-color: var(--rose-border);
    color: var(--rose-hi);
  }

  .empty-cell {
    padding: 32px 18px;
    text-align: center;
    color: var(--text-3);
    font-size: 13px;
  }

  @container (width < 640px) {
    .sessions-table,
    .sessions-table thead,
    .sessions-table tbody,
    .sessions-table tr,
    .sessions-table th,
    .sessions-table td {
      display: block;
    }

    .sessions-table thead {
      display: none;
    }

    .sessions-table tbody {
      padding: 12px;
    }

    .sessions-table tbody tr {
      margin-block-end: 12px;
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      background: var(--well);
      overflow: hidden;
    }

    .sessions-table tbody tr:last-child {
      margin-block-end: 0;
    }

    .sessions-table tbody tr.empty-row {
      border: 0;
      background: transparent;
    }

    .sessions-table tbody th {
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: #16161a;
      border-bottom: 1px solid var(--border);
      padding: 10px 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .sessions-table tbody th::before {
      content: var(--label-1);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-3);
      font-weight: 500;
    }

    .sessions-table tbody td {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 8px 12px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.05);
      white-space: normal;
    }

    .sessions-table tbody td:last-child {
      border-bottom: 0;
    }

    .sessions-table tbody td::before {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-3);
      flex-shrink: 0;
    }

    .sessions-table tbody td:nth-child(2)::before { content: var(--label-2); }
    .sessions-table tbody td:nth-child(3)::before { content: var(--label-3); }
    .sessions-table tbody td:nth-child(4)::before { content: var(--label-4); }
    .sessions-table tbody td:nth-child(5)::before { content: var(--label-5); }
    .sessions-table tbody td:nth-child(6)::before { content: var(--label-6); }
    .sessions-table tbody td:nth-child(7)::before { content: var(--label-7); }
    .sessions-table tbody td:nth-child(8)::before { content: var(--label-8); }
    .sessions-table tbody td:nth-child(9)::before { content: var(--label-9); }
    .sessions-table tbody td:nth-child(10)::before { content: var(--label-10); }

    .sessions-table tbody tr.empty-row td {
      display: block;
      text-align: center;
    }

    .sessions-table tbody tr.empty-row td::before {
      content: none;
    }
  }

  /* ── Popover Toast Notifications ───────────────────────────────────────── */
  .toast-stack {
    position: fixed;
    inset-block-end: 0;
    inset-inline-end: 0;
    pointer-events: none;
    z-index: 60;
  }

  @supports not selector(:popover-open) {
    [popover]:not(.\:popover-open) {
      display: none;
    }
  }

  [popover].toast-card {
    position: fixed;
    inset: auto 20px 20px auto;
    margin: 0;
    padding: 10px 12px 10px 14px;
    max-inline-size: min(380px, calc(100vw - 24px));
    border-radius: var(--radius-md);
    background: #16161b;
    border: 1px solid var(--border-strong);
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55), var(--specular);
    color: var(--text);
    font-size: 13px;
    line-height: 1.4;
    overflow-wrap: anywhere;
    pointer-events: auto;
    align-items: center;
    gap: 10px;
    opacity: 0;
    transition: opacity 0.22s ease-out, transform 0.22s ease-out, display 0.22s ease-out, overlay 0.22s ease-out;
    transition-behavior: allow-discrete;
  }

  @media (prefers-reduced-motion: no-preference) {
    [popover].toast-card {
      transform: translateY(10px) scale(0.98);
    }
  }

  [popover].toast-card:is(:popover-open, .\:popover-open):where(:not([data-closing])) {
    display: flex;
    opacity: 1;
  }

  @starting-style {
    [popover].toast-card:is(:popover-open, .\:popover-open):where(:not([data-closing])) {
      opacity: 0;
    }
  }

  @media (prefers-reduced-motion: no-preference) {
    [popover].toast-card:is(:popover-open, .\:popover-open):where(:not([data-closing])) {
      transform: translateY(0) scale(1);
    }

    @starting-style {
      [popover].toast-card:is(:popover-open, .\:popover-open):where(:not([data-closing])) {
        transform: translateY(10px) scale(0.98);
      }
    }
  }

  @media (prefers-reduced-motion: reduce) {
    [popover].toast-card {
      transition: opacity 0.08s ease-out, display 0.08s ease-out, overlay 0.08s ease-out;
      transition-behavior: allow-discrete;
    }
  }

  .toast-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--emerald);
    flex-shrink: 0;
  }

  .toast-card[data-tone="warn"] .toast-dot {
    background: var(--amber);
  }

  .toast-card[data-tone="error"] .toast-dot {
    background: var(--rose);
  }

  .toast-msg {
    flex: 1;
    min-width: 0;
  }

  .toast-close {
    display: inline-grid;
    place-items: center;
    width: 26px;
    height: 26px;
    padding: 0;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-2);
    flex-shrink: 0;
    transition: background-color 120ms ease, color 120ms ease;
  }

  .toast-close:hover {
    background: rgba(255, 255, 255, 0.08);
    color: var(--text);
  }

  /* ── Responsive Breakpoints ────────────────────────────────────────────── */
  @media (max-width: 900px) {
    .hero-grid,
    .ops-grid,
    .sync-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .sync-col-6,
    .sync-col-3,
    .sync-col-2 {
      grid-column: auto;
    }

    .topbar-inner {
      padding: 10px 16px;
      flex-wrap: wrap;
    }

    .shell {
      padding: 16px 16px 40px;
    }
  }

  @media (max-width: 600px) {
    .radio-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .prov-row {
      grid-template-columns: minmax(0, 1fr);
    }

    .chart-metrics {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .kpi-matrix {
      grid-template-columns: minmax(0, 1fr);
      grid-template-rows: auto;
    }

    .runtime-cluster {
      display: none;
    }

    [popover].toast-card {
      inset: auto 12px 12px 12px;
      max-inline-size: none;
    }
  }
  /* ── v9.0.0 Quantum Aurora Mesh & Liquid-Glass Polish ─────────────────── */
  body {
    position: relative;
    overflow-x: hidden;
  }

  body::before {
    content: "";
    position: fixed;
    inset: -20%;
    z-index: -1;
    pointer-events: none;
    background:
      radial-gradient(46% 36% at 24% 12%, rgba(16, 185, 129, 0.14), transparent 68%),
      radial-gradient(40% 34% at 78% 18%, rgba(6, 182, 212, 0.10), transparent 65%),
      radial-gradient(38% 30% at 50% 82%, rgba(139, 92, 246, 0.07), transparent 70%);
    filter: blur(28px);
    transform: translate3d(0, 0, 0);
  }

  @media (prefers-reduced-motion: no-preference) {
    body::before {
      animation: auroraDrift 22s ease-in-out infinite alternate;
    }
    @keyframes auroraDrift {
      0%   { transform: translate3d(-2%, -1%, 0) scale(1); }
      50%  { transform: translate3d(2%, 1.5%, 0) scale(1.04); }
      100% { transform: translate3d(-1.5%, 2%, 0) scale(1.02); }
    }
    .orbit-spin-a { transform-origin: 44px 44px; animation: spin360 11s linear infinite; }
    .orbit-spin-b { transform-origin: 44px 44px; animation: spin360 16s linear infinite reverse; }
    .orbit-spin-c { transform-origin: 44px 44px; animation: spin360 22s linear infinite; }
  }

  .panel, .kpi-cell {
    background: linear-gradient(180deg, rgba(20, 20, 25, 0.84), rgba(13, 13, 17, 0.78));
    backdrop-filter: blur(18px);
    -webkit-backdrop-filter: blur(18px);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08), 0 10px 30px rgba(0, 0, 0, 0.34);
    transition: border-color 180ms ease, transform 200ms ease, box-shadow 200ms ease;
  }

  .panel:hover, .kpi-cell:hover {
    border-color: rgba(52, 211, 153, 0.28);
    box-shadow: inset 0 1px 0 rgba(52, 211, 153, 0.16), 0 14px 36px rgba(0, 0, 0, 0.42);
  }

  /* ── Cloudflare Tunnel & Edge Domains Panel ────────────────────────────── */
  .cf-panel-grid {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.08fr);
    gap: 20px;
    align-items: start;
  }

  .cf-col {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
  }

  .cf-col + .cf-col {
    padding-left: 20px;
    border-left: 1px solid var(--border);
  }

  .cf-section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .cf-section-title {
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--text-2);
  }

  .cf-status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 10px;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 500;
    border: 1px solid var(--border);
    background: var(--well);
    color: var(--text-2);
    white-space: nowrap;
  }

  .cf-status-pill::before {
    content: "";
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--text-3);
    flex-shrink: 0;
  }

  .cf-status-pill[data-state="live"] {
    color: var(--emerald-hi);
    border-color: var(--emerald-border);
    background: var(--emerald-tint);
  }

  .cf-status-pill[data-state="live"]::before {
    background: var(--emerald);
    box-shadow: 0 0 8px var(--emerald);
  }

  .cf-status-pill[data-state="stopped"] {
    color: var(--amber);
    border-color: rgba(245, 158, 11, 0.35);
    background: rgba(245, 158, 11, 0.08);
  }

  .cf-status-pill[data-state="stopped"]::before {
    background: var(--amber);
  }

  .cf-token-row {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .cf-action-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .cf-btn-group {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .cf-hosts-box {
    display: none;
    flex-direction: column;
    gap: 7px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    border: 1px solid rgba(16, 185, 129, 0.22);
    background: rgba(16, 185, 129, 0.05);
  }

  .cf-hosts-label {
    font-size: 11px;
    font-weight: 500;
    color: var(--text-2);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .cf-chip-row {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .cf-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--emerald-hi);
    background: rgba(16, 185, 129, 0.12);
    border: 1px solid rgba(16, 185, 129, 0.30);
    line-height: 1.2;
  }

  .cf-chip::before {
    content: "";
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--emerald);
  }

  .cf-pick-group {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .cf-pick-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 32px;
    padding: 0 12px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border);
    background: var(--well);
    color: var(--text-2);
    font-family: var(--font-mono);
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    transition: border-color 140ms ease, background-color 140ms ease, color 140ms ease;
  }

  .cf-pick-btn:hover {
    border-color: var(--border-strong);
    color: var(--text);
  }

  .cf-pick-btn.is-active {
    background: var(--emerald-tint);
    border-color: var(--emerald-border);
    color: var(--emerald-hi);
  }

  .cf-pick-btn.is-active::before {
    content: "";
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--emerald);
    box-shadow: 0 0 6px var(--emerald);
  }

  .cf-pick-btn.is-custom {
    font-family: var(--font-sans);
    color: var(--text-3);
    border-style: dashed;
  }

  .cf-pick-btn.is-custom:hover,
  .cf-pick-btn.is-custom.is-active {
    color: var(--emerald-hi);
    border-style: solid;
  }

  .cf-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }

  .cf-split-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .cf-custom-input {
    display: none;
    margin-top: 2px;
  }

  .cf-custom-input.is-open {
    display: block;
  }

  .cf-details {
    border-top: 1px solid var(--border);
    padding-top: 8px;
  }

  .cf-details summary {
    font-size: 11.5px;
    color: var(--text-3);
    cursor: pointer;
    list-style: none;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    user-select: none;
  }

  .cf-details summary::-webkit-details-marker {
    display: none;
  }

  .cf-details summary:hover {
    color: var(--text-2);
  }

  .cf-details[open] summary {
    margin-bottom: 8px;
    color: var(--text-2);
  }

  @media (max-width: 900px) {
    .cf-panel-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .cf-col + .cf-col {
      padding-left: 0;
      padding-top: 16px;
      border-left: 0;
      border-top: 1px solid var(--border);
    }
  }

  @media (max-width: 600px) {
    .cf-split-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  .quantum-ribbon {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 12px 18px;
    border-radius: var(--radius-lg, 14px);
    background: linear-gradient(135deg, rgba(16, 185, 129, 0.10), rgba(14, 15, 20, 0.82) 55%, rgba(6, 182, 212, 0.08));
    border: 1px solid rgba(52, 211, 153, 0.24);
    backdrop-filter: blur(18px);
    -webkit-backdrop-filter: blur(18px);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.10), 0 10px 28px rgba(0, 0, 0, 0.32);
    flex-wrap: wrap;
  }

  .quantum-ribbon-left {
    display: flex;
    align-items: center;
    gap: 14px;
  }

  .quantum-orbit-svg {
    width: 64px;
    height: 64px;
    flex-shrink: 0;
  }

  .quantum-ribbon-title {
    font-size: 13.5px;
    font-weight: 700;
    letter-spacing: -0.01em;
    color: var(--text);
  }

  .quantum-ribbon-sub {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--text-2);
    margin-top: 3px;
  }

  .quantum-chips {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .q-chip {
    font-family: var(--font-mono);
    font-size: 10.5px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    background: rgba(16, 185, 129, 0.12);
    border: 1px solid rgba(52, 211, 153, 0.30);
    color: var(--emerald-hi);
    letter-spacing: 0.04em;
  }

  .q-chip.muted {
    background: rgba(255, 255, 255, 0.04);
    border-color: var(--border);
    color: var(--text-2);
  }
</style>
</head>
<body>

<header class="topbar">
  <div class="topbar-inner">
    <div class="brand-cluster">
      <div class="brand-mark" aria-hidden="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 2L3 7v10l9 5 9-5V7l-9-5z" stroke="#fafafa" stroke-opacity="0.88"/>
          <path d="M12 7v10" stroke="#10b981"/>
          <circle cx="12" cy="12" r="2.2" fill="#10b981" stroke="none"/>
        </svg>
      </div>
      <h1 class="brand-name">AetherVPN</h1>
      <span class="pill pill-mono" id="verPill">v10.0.0</span>
      <span class="status-pill" id="statusPill" data-state="ok">
        <span class="status-dot" aria-hidden="true"></span>
        <span id="statusText">OPERATIONAL</span>
      </span>
    </div>

    <div class="header-right">
      <div class="runtime-cluster" aria-label="Server runtime summary">
        <span class="runtime-chip"><span class="k">UP</span><span id="uptimePill">--</span></span>
        <span class="runtime-chip"><span class="k">RAM</span><span id="ramPill">--</span></span>
        <span class="runtime-chip"><span class="k">GO</span><span id="goPill">--</span></span>
      </div>
      <button type="button" class="btn btn-ghost" id="btnRefresh" aria-label="Refresh telemetry">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M21 12a9 9 0 1 1-2.64-6.36"/>
          <polyline points="21 3 21 9 15 9"/>
        </svg>
        <span>Refresh</span>
      </button>
    </div>
  </div>
</header>

<main class="shell">
  <!-- v9.0.0 Live Quantum Orbital Telemetry Banner -->
  <section class="quantum-ribbon" aria-label="Quantum multi-path status">
    <div class="quantum-ribbon-left">
      <svg class="quantum-orbit-svg" viewBox="0 0 88 88" fill="none" aria-hidden="true">
        <circle cx="44" cy="44" r="38" stroke="rgba(52,211,153,0.16)" stroke-width="1"/>
        <g class="orbit-spin-a">
          <ellipse cx="44" cy="44" rx="34" ry="14" transform="rotate(-24 44 44)" stroke="rgba(52,211,153,0.52)" stroke-width="1.3"/>
          <circle cx="75" cy="30" r="2.8" fill="#34d399"/>
        </g>
        <g class="orbit-spin-b">
          <ellipse cx="44" cy="44" rx="34" ry="14" transform="rotate(34 44 44)" stroke="rgba(34,211,238,0.46)" stroke-width="1.3"/>
          <circle cx="16" cy="25" r="2.5" fill="#22d3ee"/>
        </g>
        <g class="orbit-spin-c">
          <ellipse cx="44" cy="44" rx="32" ry="13" transform="rotate(88 44 44)" stroke="rgba(167,139,250,0.42)" stroke-width="1.1"/>
          <circle cx="44" cy="12" r="2.2" fill="#a78bfa"/>
        </g>
        <circle cx="44" cy="44" r="7" fill="rgba(16,185,129,0.22)" stroke="#34d399" stroke-width="1.5"/>
        <circle cx="44" cy="44" r="3" fill="#fafafa"/>
      </svg>
      <div>
        <div class="quantum-ribbon-title">Quantum Multi-Path Edge Mesh</div>
        <div class="quantum-ribbon-sub" id="quantumMeshSub">Standby · Waiting for encrypted carriers</div>
      </div>
    </div>
    <div class="quantum-chips">
      <span class="q-chip" id="qChipPQ">ML-KEM READY</span>
      <span class="q-chip muted" id="qChipV4">HKDF-v4</span>
      <span class="q-chip muted" id="qChipCarriers">0 CARRIERS</span>
    </div>
  </section>

  <!-- Hero Telemetry Split -->
  <section class="hero-grid" aria-label="Live telemetry overview">
    <div class="panel">
      <div class="panel-head">
        <div class="panel-title-group">
          <h2 class="panel-title">Live Throughput</h2>
          <span class="panel-sub mono">90s rolling · 3s server window</span>
        </div>
        <div class="chart-legend" aria-hidden="true">
          <span class="legend-item"><span class="legend-swatch down"></span>Download</span>
          <span class="legend-item"><span class="legend-swatch up"></span>Upload</span>
        </div>
      </div>

      <div class="chart-metrics">
        <div class="chart-stat">
          <span class="chart-stat-label"><span class="swatch-dot down" aria-hidden="true"></span>Download (TX)</span>
          <div class="chart-stat-value"><span id="liveDownMbps">0.00</span><span class="unit">Mbps</span></div>
          <span class="chart-stat-sub" id="liveDownRate">0.0 KB/s</span>
        </div>
        <div class="chart-stat">
          <span class="chart-stat-label"><span class="swatch-dot up" aria-hidden="true"></span>Upload (RX)</span>
          <div class="chart-stat-value"><span id="liveUpMbps">0.00</span><span class="unit">Mbps</span></div>
          <span class="chart-stat-sub" id="liveUpRate">0.0 KB/s</span>
        </div>
        <div class="chart-stat">
          <span class="chart-stat-label"><span class="swatch-dot peak" aria-hidden="true"></span>90s Peak</span>
          <div class="chart-stat-value"><span id="livePeakMbps">0.00</span><span class="unit">Mbps</span></div>
          <span class="chart-stat-sub" id="liveTotalMbps">Combined: 0.00 Mbps</span>
        </div>
      </div>

      <div class="chart-stage" id="chartStage">
        <canvas id="throughputChart" class="chart-canvas" role="img" aria-label="Live download and upload throughput in Mbps over the last 90 seconds"></canvas>
        <div id="chartTooltip" class="chart-tooltip" hidden></div>
      </div>
    </div>

    <div class="kpi-matrix" aria-label="Key performance indicators">
      <div class="kpi-cell">
        <div class="kpi-label">Active Sessions</div>
        <div class="kpi-value" id="kSessions">0</div>
        <div class="kpi-sub" id="kCarriers">0 carriers · 0 TCP · 0 UDP</div>
      </div>

      <div class="kpi-cell">
        <div class="kpi-label">Total Transferred</div>
        <div class="kpi-value" id="kTotal">0 B</div>
        <div class="kpi-sub" id="kTotalSub">Down 0 B · Up 0 B</div>
      </div>

      <div class="kpi-cell">
        <div class="kpi-label">DNS Cache Hit Rate</div>
        <div>
          <div class="kpi-value emerald" id="kDnsHit">0%</div>
          <div class="progress-track" aria-hidden="true">
            <div class="progress-fill" id="kDnsBar"></div>
          </div>
        </div>
        <div class="kpi-sub" id="kDnsSub">0 queries · 0 cached · 0 AAAA</div>
      </div>

      <div class="kpi-cell">
        <div class="kpi-label">Server Runtime</div>
        <div class="kpi-value" id="kRuntime">0s</div>
        <div class="kpi-sub" id="kRuntimeSub">0.0 / 0.0 MB RAM · 0 goroutines</div>
      </div>
    </div>
  </section>

  <!-- Operations Split -->
  <section class="ops-grid" aria-label="Policy, synced profile, and client provisioning">
    <!-- Full-Width: Synced Tunnel Profile (Live Server ↔ Client Control) -->
    <div class="panel panel-span-2">
      <div class="panel-head">
        <div class="panel-title-group">
          <h2 class="panel-title">Synced Tunnel Profile</h2>
          <span class="panel-sub">Live Server ↔ Client Control</span>
        </div>
        <span class="sync-badge"><span class="sync-dot" aria-hidden="true"></span>Auto-Sync Active</span>
      </div>

      <div class="panel-body">
        <div class="sync-grid">
          <fieldset class="sync-col-6">
            <legend class="field-label">Aether Protocol Profile (1-Tap)</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Aether protocol profile">
              <label class="seg-pill"><input type="radio" name="protocol_profile" value="spectra" data-label="Aether-Spectra">Aether-Spectra</label>
              <label class="seg-pill"><input type="radio" name="protocol_profile" value="quanta" data-label="Aether-Quanta">Aether-Quanta</label>
              <label class="seg-pill"><input type="radio" name="protocol_profile" value="strata" data-label="Aether-Strata">Aether-Strata</label>
              <label class="seg-pill"><input type="radio" name="protocol_profile" value="phantom" data-label="PHANTOM">PHANTOM</label>
              <label class="seg-pill"><input type="radio" name="protocol_profile" value="mux" data-label="Aether-Mux" checked>Aether-Mux</label>
              <label class="seg-pill"><input type="radio" name="protocol_profile" value="fast" data-label="Aether-Fast">Aether-Fast</label>
              <label class="seg-pill"><input type="radio" name="protocol_profile" value="ghost" data-label="Aether-Ghost">Aether-Ghost</label>
              <label class="seg-pill"><input type="radio" name="protocol_profile" value="custom" data-label="Custom">Custom</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-3">
            <legend class="field-label">Encryption Cipher</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Encryption cipher">
              <label class="seg-pill"><input type="radio" name="cipher" value="xchacha20-poly1305" data-label="XChaCha20" checked>XChaCha20</label>
              <label class="seg-pill"><input type="radio" name="cipher" value="aes-256-gcm" data-label="AES-256-GCM">AES-256-GCM</label>
              <label class="seg-pill"><input type="radio" name="cipher" value="aes-128-gcm" data-label="AES-128-GCM">AES-128-GCM</label>
              <label class="seg-pill"><input type="radio" name="cipher" value="chacha20-poly1305" data-label="ChaCha20">ChaCha20</label>
              <label class="seg-pill"><input type="radio" name="cipher" value="none" data-label="TLS-Only">TLS-Only</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-3">
            <legend class="field-label">Transport Mode</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Transport mode">
              <label class="seg-pill"><input type="radio" name="transport" value="spectra" data-label="Aether-Spectra Dual-Mode">Spectra</label>
              <label class="seg-pill"><input type="radio" name="transport" value="quanta" data-label="Aether-Quanta 1:1 H3">Quanta</label>
              <label class="seg-pill"><input type="radio" name="transport" value="strata" data-label="Aether-Strata Swarm">Strata</label>
              <label class="seg-pill"><input type="radio" name="transport" value="phantom" data-label="PHANTOM Standalone">PHANTOM</label>
              <label class="seg-pill"><input type="radio" name="transport" value="auto" data-label="Auto" checked>Auto</label>
              <label class="seg-pill"><input type="radio" name="transport" value="vortex" data-label="Aether-Vortex H2/H3">Vortex</label>
              <label class="seg-pill"><input type="radio" name="transport" value="helix" data-label="Aether-Helix v2.1">Helix v2.1</label>
              <label class="seg-pill"><input type="radio" name="transport" value="ws" data-label="WebSocket">WebSocket</label>
              <label class="seg-pill"><input type="radio" name="transport" value="h3" data-label="HTTP/3 QUIC">H3 QUIC</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">Browser Persona (JA4+JA4H Lock)</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="uTLS fingerprint">
              <label class="seg-pill"><input type="radio" name="fingerprint" value="chrome" data-label="Chrome" checked>Chrome</label>
              <label class="seg-pill"><input type="radio" name="fingerprint" value="firefox" data-label="Firefox">Firefox</label>
              <label class="seg-pill"><input type="radio" name="fingerprint" value="safari" data-label="Safari">Safari</label>
              <label class="seg-pill"><input type="radio" name="fingerprint" value="ios" data-label="iOS">iOS</label>
              <label class="seg-pill"><input type="radio" name="fingerprint" value="randomized" data-label="Random Locked">Random</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">Anti-DPI Padding</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Anti-DPI padding">
              <label class="seg-pill"><input type="radio" name="padding_mode" value="balanced" data-label="Balanced" checked>Balanced</label>
              <label class="seg-pill"><input type="radio" name="padding_mode" value="stealth" data-label="Stealth">Stealth</label>
              <label class="seg-pill"><input type="radio" name="padding_mode" value="off" data-label="Off">Off</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">Parallel Carriers</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Parallel carriers">
              <label class="seg-pill mono"><input type="radio" name="carriers" value="1" data-label="1">1</label>
              <label class="seg-pill mono"><input type="radio" name="carriers" value="2" data-label="2">2</label>
              <label class="seg-pill mono"><input type="radio" name="carriers" value="3" data-label="3">3</label>
              <label class="seg-pill mono"><input type="radio" name="carriers" value="4" data-label="4" checked>4</label>
              <label class="seg-pill mono"><input type="radio" name="carriers" value="5" data-label="5">5</label>
              <label class="seg-pill mono"><input type="radio" name="carriers" value="6" data-label="6">6</label>
              <label class="seg-pill mono"><input type="radio" name="carriers" value="7" data-label="7">7</label>
              <label class="seg-pill mono"><input type="radio" name="carriers" value="8" data-label="8">8</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">TLS Handshake Shield &amp; Jitter</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="TLS fragmentation">
              <label class="seg-pill"><input type="radio" name="fragment_mode" value="off" data-label="Off" checked>Off</label>
              <label class="seg-pill"><input type="radio" name="fragment_mode" value="record" data-label="SNI Split">SNI Split</label>
              <label class="seg-pill"><input type="radio" name="fragment_mode" value="balanced" data-label="Balanced Split+40-80B">Balanced</label>
              <label class="seg-pill"><input type="radio" name="fragment_mode" value="strict" data-label="Strict Split+10-30B">Strict</label>
            </div>
            <div class="seg-group seg-wrap" style="margin-top:6px" role="radiogroup" aria-label="TLS fragment delay">
              <label class="seg-pill mono"><input type="radio" name="frag_delay_ms" value="0" data-label="0ms" checked>0ms</label>
              <label class="seg-pill mono"><input type="radio" name="frag_delay_ms" value="5" data-label="5ms">5ms</label>
              <label class="seg-pill mono"><input type="radio" name="frag_delay_ms" value="20" data-label="20ms">20ms</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">QUIC / UDP Mode</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="QUIC and UDP mode">
              <label class="seg-pill"><input type="radio" name="quic_mode" value="auto" data-label="Auto Smart" checked>Auto (Smart)</label>
              <label class="seg-pill"><input type="radio" name="quic_mode" value="full" data-label="Full QUIC">Full QUIC</label>
              <label class="seg-pill"><input type="radio" name="quic_mode" value="force_tcp" data-label="Force TCP">Force TCP</label>
              <label class="seg-pill"><input type="radio" name="quic_mode" value="dns_only" data-label="DNS Only">DNS Only</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">Chunk &amp; Stream Striping</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Chunk and window profile">
              <label class="seg-pill"><input type="radio" name="window_profile" value="auto" data-label="Adaptive Auto" checked>Auto</label>
              <label class="seg-pill"><input type="radio" name="window_profile" value="max" data-label="Max Speed">Max</label>
              <label class="seg-pill"><input type="radio" name="window_profile" value="balanced" data-label="Balanced">Balanced</label>
              <label class="seg-pill"><input type="radio" name="window_profile" value="gaming" data-label="Gaming">Gaming</label>
            </div>
            <div class="seg-group seg-wrap" style="margin-top:6px" role="radiogroup" aria-label="Stream striping mode">
              <label class="seg-pill"><input type="radio" name="striped_mode" value="smart" data-label="Smart Auto" checked>Smart</label>
              <label class="seg-pill"><input type="radio" name="striped_mode" value="pinned" data-label="Pinned">Pinned</label>
              <label class="seg-pill"><input type="radio" name="striped_mode" value="striped" data-label="Striped">Striped</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">PQ Level &amp; Traffic Morphing (v8)</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Post-Quantum ML-KEM level">
              <label class="seg-pill"><input type="radio" name="pq_level" value="768" data-label="ML-KEM-768" checked>ML-KEM-768</label>
              <label class="seg-pill"><input type="radio" name="pq_level" value="1024" data-label="ML-KEM-1024">ML-KEM-1024</label>
              <label class="seg-pill"><input type="radio" name="pq_level" value="off" data-label="Off">Off</label>
            </div>
            <div class="seg-group seg-wrap" style="margin-top:6px" role="radiogroup" aria-label="Traffic morphing profile">
              <label class="seg-pill"><input type="radio" name="morph_mode" value="off" data-label="Off" checked>Morph Off</label>
              <label class="seg-pill"><input type="radio" name="morph_mode" value="https" data-label="HTTPS">HTTPS</label>
              <label class="seg-pill"><input type="radio" name="morph_mode" value="video" data-label="Video">Video</label>
              <label class="seg-pill"><input type="radio" name="morph_mode" value="phantom" data-label="PHANTOM Markov">PHANTOM</label>
            </div>
            <div class="seg-group seg-wrap" style="margin-top:6px" role="radiogroup" aria-label="Adaptive XOR-FEC mode">
              <label class="seg-pill"><input type="radio" name="fec_mode" value="auto" data-label="FEC Auto" checked>FEC Auto</label>
              <label class="seg-pill"><input type="radio" name="fec_mode" value="always" data-label="FEC Always">FEC On</label>
              <label class="seg-pill"><input type="radio" name="fec_mode" value="off" data-label="FEC Off">FEC Off</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">Conn Auto-Rotate (All)</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Connection rotation interval">
              <label class="seg-pill"><input type="radio" name="conn_rotate_sec" value="0" data-label="Off" checked>Off</label>
              <label class="seg-pill mono"><input type="radio" name="conn_rotate_sec" value="75" data-label="75s">75s</label>
              <label class="seg-pill mono"><input type="radio" name="conn_rotate_sec" value="180" data-label="3m">3m</label>
              <label class="seg-pill mono"><input type="radio" name="conn_rotate_sec" value="300" data-label="5m">5m</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">Keepalive &amp; AEAD Rekey</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Ping interval">
              <label class="seg-pill mono"><input type="radio" name="ping_interval_sec" value="10" data-label="10s">10s</label>
              <label class="seg-pill mono"><input type="radio" name="ping_interval_sec" value="15" data-label="15s" checked>15s</label>
              <label class="seg-pill mono"><input type="radio" name="ping_interval_sec" value="30" data-label="30s">30s</label>
              <label class="seg-pill mono"><input type="radio" name="ping_interval_sec" value="60" data-label="60s">60s</label>
            </div>
            <div class="seg-group seg-wrap" style="margin-top:6px" role="radiogroup" aria-label="AEAD rekey interval">
              <label class="seg-pill"><input type="radio" name="rekey_interval_min" value="-1" data-label="Off">Off</label>
              <label class="seg-pill mono"><input type="radio" name="rekey_interval_min" value="2" data-label="2m">2m</label>
              <label class="seg-pill mono"><input type="radio" name="rekey_interval_min" value="5" data-label="5m">5m</label>
              <label class="seg-pill mono"><input type="radio" name="rekey_interval_min" value="10" data-label="10m" checked>10m</label>
              <label class="seg-pill mono"><input type="radio" name="rekey_interval_min" value="30" data-label="30m">30m</label>
            </div>
          </fieldset>

          <fieldset class="sync-col-2">
            <legend class="field-label">HTTP Persona &amp; ALPN</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="HTTP User-Agent persona">
              <label class="seg-pill"><input type="radio" name="ua_profile" value="auto" data-label="Auto" checked>Auto</label>
              <label class="seg-pill"><input type="radio" name="ua_profile" value="chrome" data-label="Chrome">Chrome</label>
              <label class="seg-pill"><input type="radio" name="ua_profile" value="firefox" data-label="Firefox">Firefox</label>
              <label class="seg-pill"><input type="radio" name="ua_profile" value="safari" data-label="Safari">Safari</label>
              <label class="seg-pill"><input type="radio" name="ua_profile" value="ios" data-label="iOS">iOS</label>
              <label class="seg-pill"><input type="radio" name="ua_profile" value="api_sdk" data-label="API SDK">SDK</label>
              <label class="seg-pill"><input type="radio" name="ua_profile" value="random" data-label="Random">Rand</label>
            </div>
            <div class="seg-group seg-wrap" style="margin-top:6px" role="radiogroup" aria-label="TLS ALPN mode">
              <label class="seg-pill"><input type="radio" name="alpn_mode" value="auto" data-label="ALPN Auto" checked>ALPN Auto</label>
              <label class="seg-pill mono"><input type="radio" name="alpn_mode" value="h2" data-label="h2">h2</label>
              <label class="seg-pill mono"><input type="radio" name="alpn_mode" value="http/1.1" data-label="http/1.1">http/1.1</label>
              <label class="seg-pill mono"><input type="radio" name="alpn_mode" value="h3" data-label="h3">h3</label>
            </div>
            <div class="switch-list" style="margin-top:8px" role="group" aria-label="Post-Quantum and ECH cryptography">
              <label class="switch-row" for="chkPqEnabled">
                <span class="switch-copy">
                  <span class="switch-title">Post-Quantum Hybrid (ML-KEM-768)</span>
                  <span class="switch-desc">X25519 + NIST ML-KEM-768 key exchange against HNDL</span>
                </span>
                <input type="checkbox" role="switch" id="chkPqEnabled" class="toggle-switch" checked>
              </label>
              <label class="switch-row" for="chkEchEnabled">
                <span class="switch-copy">
                  <span class="switch-title">TLS 1.3 ECH (Encrypted Client Hello)</span>
                  <span class="switch-desc">Encrypts SNI via third-party public ECH domains (CF Edge)</span>
                </span>
                <input type="checkbox" role="switch" id="chkEchEnabled" class="toggle-switch">
              </label>
            </div>
            <form id="echDomainForm" class="inline-form" style="margin-top:6px" novalidate>
              <input id="echDomainInput" class="text-input mono" type="text" placeholder="auto (cloudflare-ech.com, steamdb.info...)" value="auto">
              <button type="submit" class="btn">Set ECH</button>
            </form>
          </fieldset>

          <div class="sync-col-3">
            <label class="field-label" for="customPathInput">Custom Camouflage Path</label>
            <form id="customPathForm" class="inline-form" novalidate>
              <input
                type="text"
                id="customPathInput"
                class="text-input"
                value="/ws/sync"
                placeholder="/ws/sync"
                pattern="^/[a-zA-Z0-9._~/-]+$"
                autocomplete="off"
                spellcheck="false"
              >
              <button type="submit" class="btn" id="btnApplyPath">Apply Path</button>
            </form>
            <div class="path-presets" role="group" aria-label="Quick camouflage path presets">
              <button type="button" class="btn btn-ghost btn-xs mono is-active" data-path-preset="/ws/sync" aria-pressed="true">/ws/sync</button>
              <button type="button" class="btn btn-ghost btn-xs mono" data-path-preset="/api/v2/events" aria-pressed="false">/api/v2/events</button>
              <button type="button" class="btn btn-ghost btn-xs mono" data-path-preset="/cdn/assets/sync" aria-pressed="false">/cdn/assets/sync</button>
              <button type="button" class="btn btn-ghost btn-xs mono" data-path-preset="/v1/telemetry/batch" aria-pressed="false">/v1/telemetry/batch</button>
              <button type="button" class="btn btn-ghost btn-xs mono" data-path-preset="/v1/chat/stream" aria-pressed="false">/v1/chat/stream</button>
            </div>
          </div>

          <fieldset class="sync-col-3">
            <legend class="field-label">Traffic Shaping / Chaff Mode</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Traffic shaping chaff mode">
              <label class="seg-pill"><input type="radio" name="chaff_mode" value="off" data-label="Off" checked>Off</label>
              <label class="seg-pill"><input type="radio" name="chaff_mode" value="light" data-label="Light">Light</label>
              <label class="seg-pill"><input type="radio" name="chaff_mode" value="heavy" data-label="Heavy">Heavy</label>
            </div>
          </fieldset>

          <div class="sync-col-3">
            <span class="field-label">Power &amp; Path Rotation</span>
            <div class="switch-list" role="group" aria-label="Power scaling and rotating camouflage paths">
              <label class="switch-row" for="chkIdlePower">
                <span class="switch-copy">
                  <span class="switch-title">Idle Power Mode</span>
                  <span class="switch-desc">Scale carriers 4 → 1 when idle &gt; 60s</span>
                </span>
                <input type="checkbox" role="switch" id="chkIdlePower" class="toggle-switch">
              </label>
              <label class="switch-row" for="chkRotatePaths">
                <span class="switch-copy">
                  <span class="switch-title">Rotate Camouflage Paths</span>
                  <span class="switch-desc">Cycle 9 realistic HTTPS/GraphQL paths per carrier</span>
                </span>
                <input type="checkbox" role="switch" id="chkRotatePaths" class="toggle-switch">
              </label>
              <label class="switch-row" for="chkRecordSplit">
                <span class="switch-copy">
                  <span class="switch-title">SNI TLS Record Split</span>
                  <span class="switch-desc">Split ClientHello right through SNI across TLS records</span>
                </span>
                <input type="checkbox" role="switch" id="chkRecordSplit" class="toggle-switch">
              </label>
              <label class="switch-row" for="chkWireMask">
                <span class="switch-copy">
                  <span class="switch-title">PSK Wire Masking</span>
                  <span class="switch-desc">ChaCha20-mask outer frame headers on Turbo transports</span>
                </span>
                <input type="checkbox" role="switch" id="chkWireMask" class="toggle-switch">
              </label>
              <label class="switch-row" for="chkRedundantCtrl">
                <span class="switch-copy">
                  <span class="switch-title">Redundant Express Lane</span>
                  <span class="switch-desc">Mirror tiny control/DNS frames across 2 fast carriers</span>
                </span>
                <input type="checkbox" role="switch" id="chkRedundantCtrl" class="toggle-switch">
              </label>
              <label class="switch-row" for="chkTotpPaths">
                <span class="switch-copy">
                  <span class="switch-title">HMAC-TOTP Rotating Paths (5m)</span>
                  <span class="switch-desc">Rotate CDN/API tunnel URLs deterministically every 5 minutes</span>
                </span>
                <input type="checkbox" role="switch" id="chkTotpPaths" class="toggle-switch">
              </label>
              <label class="switch-row" for="chkZeroRtt">
                <span class="switch-copy">
                  <span class="switch-title">0-RTT Resumption Tickets</span>
                  <span class="switch-desc">Resume sessions on flight #1 with single-use encrypted tickets</span>
                </span>
                <input type="checkbox" role="switch" id="chkZeroRtt" class="toggle-switch" checked>
              </label>
              <label class="switch-row" for="chkGamingMode">
                <span class="switch-copy">
                  <span class="switch-title">Gaming Mode (Low-Latency QoS)</span>
                  <span class="switch-desc">Anti-bufferbloat pacing &amp; mirrored anti-loss UDP lanes</span>
                </span>
                <input type="checkbox" role="switch" id="chkGamingMode" class="toggle-switch">
              </label>
              <label class="switch-row" for="chkAutoHealIp">
                <span class="switch-copy">
                  <span class="switch-title">Silent Clean-IP Auto-Heal</span>
                  <span class="switch-desc">Auto-swap sluggish Cloudflare edge IPs on RTT spikes</span>
                </span>
                <input type="checkbox" role="switch" id="chkAutoHealIp" class="toggle-switch" checked>
              </label>
              <label class="switch-row" for="chkDirectZeroCopy">
                <span class="switch-copy">
                  <span class="switch-title">Direct VPS Vision Zero-Copy</span>
                  <span class="switch-desc">Opt-in splice for Spectra Direct VPS (Edge always enforces E2E AEAD)</span>
                </span>
                <input type="checkbox" role="switch" id="chkDirectZeroCopy" class="toggle-switch">
              </label>
            </div>
          </div>

          <div class="sync-col-3">
            <label class="field-label" for="sniHostInput">Custom SNI, Host &amp; Referer (Optional)</label>
            <form id="sniHostForm" class="inline-form" novalidate>
              <input
                type="text"
                id="sniHostInput"
                class="text-input"
                placeholder="Custom SNI"
                autocomplete="off"
                spellcheck="false"
              >
              <input
                type="text"
                id="hostHeaderInput"
                class="text-input"
                placeholder="HTTP Host"
                autocomplete="off"
                spellcheck="false"
              >
              <input
                type="text"
                id="refererInput"
                class="text-input"
                placeholder="Referer URL"
                autocomplete="off"
                spellcheck="false"
              >
              <button type="submit" class="btn" id="btnApplySniHost">Apply</button>
            </form>
          </div>
        </div>
      </div>
    </div>

    <!-- Left: DNS & Shield Policy -->
    <div class="panel">
      <div class="panel-head">
        <div class="panel-title-group">
          <h2 class="panel-title">DNS &amp; Shield Policy</h2>
        </div>
        <span class="pill pill-mono" id="curDnsPill">--</span>
      </div>

      <div class="panel-body">
        <fieldset>
          <legend class="field-label">Upstream Resolver</legend>
          <div class="radio-grid">
            <label class="radio-card">
              <span class="radio-card-top">
                <span class="radio-card-name">AdGuard</span>
                <input type="radio" name="dns_preset" value="adguard">
              </span>
              <span class="radio-card-ip">94.140.14.14</span>
              <span class="radio-card-meta">DNS AdBlock</span>
            </label>

            <label class="radio-card">
              <span class="radio-card-top">
                <span class="radio-card-name">Cloudflare</span>
                <input type="radio" name="dns_preset" value="cloudflare">
              </span>
              <span class="radio-card-ip">1.1.1.1</span>
              <span class="radio-card-meta">Low Latency</span>
            </label>

            <label class="radio-card">
              <span class="radio-card-top">
                <span class="radio-card-name">Google</span>
                <input type="radio" name="dns_preset" value="google">
              </span>
              <span class="radio-card-ip">8.8.8.8</span>
              <span class="radio-card-meta">Public DNS</span>
            </label>

            <label class="radio-card">
              <span class="radio-card-top">
                <span class="radio-card-name">AdGuard DoH</span>
                <input type="radio" name="dns_preset" value="adguard_doh">
              </span>
              <span class="radio-card-ip">HTTPS/2</span>
              <span class="radio-card-meta">Encrypted AdBlock</span>
            </label>

            <label class="radio-card">
              <span class="radio-card-top">
                <span class="radio-card-name">Cloudflare DoH</span>
                <input type="radio" name="dns_preset" value="cloudflare_doh">
              </span>
              <span class="radio-card-ip">1.1.1.1/doh</span>
              <span class="radio-card-meta">Encrypted Fast</span>
            </label>

            <label class="radio-card">
              <span class="radio-card-top">
                <span class="radio-card-name">Quad9 DoH</span>
                <input type="radio" name="dns_preset" value="quad9_doh">
              </span>
              <span class="radio-card-ip">dns.quad9.net</span>
              <span class="radio-card-meta">Malware Shield</span>
            </label>

            <label class="radio-card">
              <span class="radio-card-top">
                <span class="radio-card-name">AdGuard DoQ</span>
                <input type="radio" name="dns_preset" value="adguard_doq">
              </span>
              <span class="radio-card-ip">QUIC/853</span>
              <span class="radio-card-meta">Encrypted QUIC</span>
            </label>
          </div>
        </fieldset>

        <form id="customDnsForm" class="inline-form" novalidate>
          <label class="sr-only" for="customDnsInput">Custom upstream DNS servers</label>
          <input
            type="text"
            id="customDnsInput"
            class="text-input"
            placeholder="Custom UDP, DoH (https://dns.nextdns.io/id), or DoT (tls://1.1.1.1:853)"
            pattern="^[0-9a-zA-Z.:,/_\[\]?=&\s-]+$"
            autocomplete="off"
            spellcheck="false"
          >
          <button type="submit" class="btn" id="btnApplyCustomDns">Apply</button>
        </form>

        <fieldset style="margin-top:10px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
            <legend class="field-label" style="margin:0">Server-Side AdBlock Filter List</legend>
            <span class="pill pill-mono" id="adblockStatsPill">0 rules · 0 blocked</span>
          </div>
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px">
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="AdBlock preset">
              <label class="seg-pill"><input type="radio" name="adblock_preset" value="off">Off</label>
              <label class="seg-pill"><input type="radio" name="adblock_preset" value="hagezi_light" checked>HaGeZi Light</label>
              <label class="seg-pill"><input type="radio" name="adblock_preset" value="hagezi_pro">HaGeZi Pro</label>
              <label class="seg-pill"><input type="radio" name="adblock_preset" value="oisd_small">OISD Small</label>
              <label class="seg-pill"><input type="radio" name="adblock_preset" value="oisd_big">OISD Big</label>
            </div>
            <button type="button" class="btn btn-ghost" id="btnRefreshAdblock">Refresh Lists</button>
          </div>
        </fieldset>

        <form id="adblockListsForm" class="inline-form" style="margin-top:10px;flex-wrap:wrap;gap:8px" novalidate>
          <input
            type="text"
            id="adblockBlockInput"
            class="text-input"
            style="flex:1 1 200px"
            placeholder="Custom AdBlock Blocklist (e.g. ads.example.com, tracker.net)"
            autocomplete="off"
            spellcheck="false"
          >
          <input
            type="text"
            id="adblockAllowInput"
            class="text-input"
            style="flex:1 1 200px"
            placeholder="Custom AdBlock Allowlist (e.g. ok.example.com)"
            autocomplete="off"
            spellcheck="false"
          >
          <input
            type="text"
            id="adblockCustomUrlsInput"
            class="text-input"
            style="flex:1 1 260px"
            placeholder="Custom Filter List URLs (https://... comma-separated)"
            autocomplete="off"
            spellcheck="false"
          >
          <button type="submit" class="btn" id="btnApplyAdblockLists">Save Lists</button>
        </form>

        <div class="switch-list" role="group" aria-label="Traffic shield policies">
          <label class="switch-row" for="chkBlockDot">
            <span class="switch-copy">
              <span class="switch-title">Block DoT (Port 853)</span>
              <span class="switch-desc">Force client DNS through server resolver policy</span>
            </span>
            <input type="checkbox" role="switch" id="chkBlockDot" class="toggle-switch">
          </label>

          <label class="switch-row" for="chkAdblockSni">
            <span class="switch-copy">
              <span class="switch-title">SNI AdBlock</span>
              <span class="switch-desc">Drop TLS ClientHello handshakes to known ad hosts</span>
            </span>
            <input type="checkbox" role="switch" id="chkAdblockSni" class="toggle-switch">
          </label>

          <label class="switch-row" for="chkFilterAaaa">
            <span class="switch-copy">
              <span class="switch-title">Filter IPv6 (AAAA)</span>
              <span class="switch-desc">Return instant empty AAAA on IPv4-only Railway nodes</span>
            </span>
            <input type="checkbox" role="switch" id="chkFilterAaaa" class="toggle-switch" checked>
          </label>

          <label class="switch-row" for="chkFakeIp">
            <span class="switch-copy">
              <span class="switch-title">FakeIP Instant DNS</span>
              <span class="switch-desc">Resolve domains in &lt;0.1ms locally and tunnel SNI to exit</span>
            </span>
            <input type="checkbox" role="switch" id="chkFakeIp" class="toggle-switch" checked>
          </label>

          <label class="switch-row" for="chkAutoReturn">
            <span class="switch-copy">
              <span class="switch-title">Auto-Return to Primary</span>
              <span class="switch-desc">Switch clients back to Railway automatically when recovered</span>
            </span>
            <input type="checkbox" role="switch" id="chkAutoReturn" class="toggle-switch" checked>
          </label>
        </div>

        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:8px">
          <fieldset>
            <legend class="field-label">Dial Timeout</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Dial timeout">
              <label class="seg-pill mono"><input type="radio" name="dial_timeout_sec" value="5" data-label="5s">5s</label>
              <label class="seg-pill mono"><input type="radio" name="dial_timeout_sec" value="8" data-label="8s" checked>8s</label>
              <label class="seg-pill mono"><input type="radio" name="dial_timeout_sec" value="15" data-label="15s">15s</label>
            </div>
          </fieldset>
          <fieldset>
            <legend class="field-label">Session Idle TTL</legend>
            <div class="seg-group seg-wrap" role="radiogroup" aria-label="Session idle TTL">
              <label class="seg-pill mono"><input type="radio" name="session_ttl_sec" value="60" data-label="60s">60s</label>
              <label class="seg-pill mono"><input type="radio" name="session_ttl_sec" value="90" data-label="90s" checked>90s</label>
              <label class="seg-pill mono"><input type="radio" name="session_ttl_sec" value="180" data-label="180s">180s</label>
            </div>
          </fieldset>
        </div>

        <form id="decoyUrlForm" class="inline-form" style="margin-top:8px" novalidate>
          <label class="sr-only" for="decoyUrlInput">Live Decoy Reverse-Proxy URL</label>
          <input
            type="url"
            id="decoyUrlInput"
            class="text-input"
            placeholder="Live Decoy Website URL (e.g. https://example.com)"
            autocomplete="off"
            spellcheck="false"
          >
          <button type="submit" class="btn" id="btnApplyDecoy">Set Decoy</button>
        </form>

        <div class="policy-footer">
          <span class="policy-meta" id="cacheCountMeta">0 cached records</span>
          <button type="button" class="btn btn-ghost" id="btnFlushDns">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="3 6 5 6 21 6"/>
              <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
              <path d="M10 11v6"/>
              <path d="M14 11v6"/>
            </svg>
            <span>Flush DNS Cache</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Right: 1-Tap Client Provisioning -->
    <div class="panel">
      <div class="panel-head">
        <div class="panel-title-group">
          <h2 class="panel-title">1-Tap Client Provisioning</h2>
        </div>
        <span class="pill pill-mono" id="tunnelPathPill">/ws/sync</span>
      </div>

      <div class="panel-body">
        <div>
          <label class="field-label" for="fallbackInput">Fallback Tunnel URL</label>
          <form id="fallbackForm" class="inline-form" novalidate>
            <input
              type="url"
              id="fallbackInput"
              class="text-input"
              value=""
              placeholder="wss://your-edge.example/ws/sync"
              autocomplete="off"
              spellcheck="false"
            >
            <button type="submit" class="btn" id="btnSaveFallback">Save</button>
          </form>
        </div>

        <div>
          <label class="field-label" for="cleanIpInput">Cloudflare Clean IP (Optional)</label>
          <input
            type="text"
            id="cleanIpInput"
            class="text-input"
            placeholder="e.g. 162.159.192.1"
            pattern="^[0-9a-fA-F.:]*$"
            autocomplete="off"
            spellcheck="false"
          >
        </div>

        <div class="prov-profile-bar" aria-live="polite">
          <span class="k">Synced Profile</span>
          <span class="v" id="provProfileSummary">xchacha20-poly1305 · auto · chrome · balanced · 4c</span>
        </div>

        <div class="prov-toolbar">
          <div class="seg-group" role="radiogroup" aria-label="Provisioning format">
            <label class="seg-pill"><input type="radio" name="prov_mode" value="android" checked>Android aether://</label>
            <label class="seg-pill"><input type="radio" name="prov_mode" value="cli">Laptop CLI</label>
          </div>

          <div class="prov-actions">
            <button type="button" class="btn btn-ghost" id="btnToggleSecret" aria-pressed="false">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                <circle cx="12" cy="12" r="3"/>
              </svg>
              <span id="secretBtnLabel">Show Secret</span>
            </button>
            <button type="button" class="btn btn-primary" id="btnCopyProv">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>
                <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
              </svg>
              <span id="copyBtnLabel">Copy</span>
            </button>
          </div>
        </div>

        <pre class="code-well" id="provCodeWell" data-mode="android"><code id="provOutput">Waiting for server telemetry...</code></pre>
      </div>
    </div>
  </section>

  <!-- Cloudflare Tunnel & Edge Domain Routing -->
  <section class="panel" aria-label="Cloudflare Tunnel and Edge Domains">
    <div class="panel-head">
      <div class="panel-title-group">
        <h2 class="panel-title">Cloudflare Tunnel &amp; Edge Domains</h2>
      </div>
      <span class="cf-status-pill" id="cfTunnelStatusPill" data-state="idle">Not Configured</span>
    </div>

    <div class="panel-body">
      <div class="cf-panel-grid">
        <!-- Left Column: Connector Token & Auto-Discovered Hostnames -->
        <div class="cf-col">
          <div class="cf-section-head">
            <span class="cf-section-title">Tunnel Connector</span>
            <span class="policy-meta" id="cfTokenHint">Env or Encrypted Dashboard Override</span>
          </div>

          <form id="cfTunnelForm" class="cf-token-row" novalidate>
            <input
              type="password"
              id="cfTokenInput"
              class="text-input"
              placeholder="Paste Cloudflare Tunnel Token (eyJ...)"
              autocomplete="new-password"
              spellcheck="false"
            >
            <div class="cf-action-bar">
              <div class="seg-group" role="radiogroup" aria-label="Cloudflare Tunnel protocol">
                <label class="seg-pill"><input type="radio" name="cf_proto" value="quic" checked>QUIC</label>
                <label class="seg-pill"><input type="radio" name="cf_proto" value="http2">HTTP/2</label>
                <label class="seg-pill"><input type="radio" name="cf_proto" value="auto">Auto</label>
              </div>
              <div class="cf-btn-group">
                <button type="submit" class="btn btn-primary" id="btnSaveCfTunnel">Apply</button>
                <button type="button" class="btn btn-ghost" id="btnRestartCfTunnel">Restart</button>
                <button type="button" class="btn btn-ghost" id="btnClearCfTunnel" title="Clear dashboard override and revert to CF_TUNNEL_TOKEN env">Reset</button>
              </div>
            </div>
          </form>

          <div id="cfDiscoveredWrap" class="cf-hosts-box">
            <div class="cf-hosts-label">
              <span>Auto-Detected Tunnel Hostnames</span>
              <span class="policy-meta" id="cfDiscoveredCount">0 hosts</span>
            </div>
            <div id="cfDiscoveredList" class="cf-chip-row"></div>
          </div>
        </div>

        <!-- Right Column: Domain Routing Mode & Selectors -->
        <div class="cf-col">
          <div class="cf-section-head">
            <span class="cf-section-title">Domain Routing (All Protocols)</span>
            <div class="seg-group" role="radiogroup" aria-label="Domain routing mode">
              <label class="seg-pill"><input type="radio" name="domain_mode" value="main" checked>Main (1 Domain)</label>
              <label class="seg-pill"><input type="radio" name="domain_mode" value="split">Split (Up + Down)</label>
            </div>
          </div>

          <datalist id="domainPoolList"></datalist>
          <form id="domainRoutingForm" class="cf-col" novalidate>
            <div class="cf-field">
              <label class="field-label" for="mainDomainInput">Main Domain</label>
              <div id="mainDomainPicks" class="cf-pick-group" role="group" aria-label="Choose Main Domain"></div>
              <input
                type="text"
                id="mainDomainInput"
                list="domainPoolList"
                class="text-input cf-custom-input"
                placeholder="cdn.example.com"
                autocomplete="off"
                spellcheck="false"
              >
            </div>

            <div id="splitDomainsRow" class="cf-col" style="display:none;gap:12px">
              <div class="cf-field" id="splitUpWrap">
                <label class="field-label" for="uploadDomainInput">Upload Domain (TX)</label>
                <div id="uploadDomainPicks" class="cf-pick-group" role="group" aria-label="Choose Upload Domain"></div>
                <input
                  type="text"
                  id="uploadDomainInput"
                  list="domainPoolList"
                  class="text-input cf-custom-input"
                  placeholder="up.example.com"
                  autocomplete="off"
                  spellcheck="false"
                >
              </div>
              <div class="cf-field" id="splitDownWrap">
                <label class="field-label" for="downloadDomainInput">Download Domain (RX)</label>
                <div id="downloadDomainPicks" class="cf-pick-group" role="group" aria-label="Choose Download Domain"></div>
                <input
                  type="text"
                  id="downloadDomainInput"
                  list="domainPoolList"
                  class="text-input cf-custom-input"
                  placeholder="down.example.com"
                  autocomplete="off"
                  spellcheck="false"
                >
              </div>
            </div>

            <details class="cf-details">
              <summary>Manage extra custom domains</summary>
              <input
                type="text"
                id="domainPoolInput"
                class="text-input"
                placeholder="Comma-separated domains (e.g. cdn.example.com, up.example.com, down.example.com)"
                autocomplete="off"
                spellcheck="false"
              >
            </details>

            <div class="policy-footer">
              <span class="policy-meta" id="domainRoutingMeta">Single-domain mode active</span>
              <button type="submit" class="btn btn-primary" id="btnSaveDomains">Save Domains &amp; Sync</button>
            </div>
          </form>
        </div>
      </div>
    </div>
  </section>

  <!-- Active Sessions Table -->
  <section class="panel" aria-label="Active sessions">
    <div class="panel-head">
      <div class="panel-title-group">
        <h2 class="panel-title">Active Sessions</h2>
        <span class="panel-sub">Multiplexed carrier tunnels</span>
      </div>
      <span class="pill pill-mono" id="sessCountPill">0 active</span>
    </div>

    <div tabindex="0" role="region" aria-labelledby="sessions-caption" class="table-wrapper">
      <table class="sessions-table">
        <caption id="sessions-caption" class="sr-only">Active VPN Sessions</caption>
        <thead>
          <tr>
            <th scope="col">Session</th>
            <th scope="col">Cipher</th>
            <th scope="col">Transport</th>
            <th scope="col">PQ</th>
            <th scope="col">Carriers</th>
            <th scope="col">TCP</th>
            <th scope="col">UDP / QUIC</th>
            <th scope="col">Down (TX)</th>
            <th scope="col">Up (RX)</th>
            <th scope="col">RTT</th>
            <th scope="col">Age</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody id="sessBody">
          <tr class="empty-row"><td colspan="12" class="empty-cell">No active sessions</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  <!-- Recent Connections & Blocked SNI Inspector -->
  <section class="panel" aria-label="Recent connections and blocked SNI inspector">
    <div class="panel-head">
      <div class="panel-title-group">
        <h2 class="panel-title">Connection &amp; SNI Inspector</h2>
        <span class="panel-sub">Recent tunneled streams &amp; ad-blocked hosts</span>
      </div>
      <div class="seg-group" role="radiogroup" aria-label="Connection filter">
        <label class="seg-pill"><input type="radio" name="conn_filter" value="all" checked>All</label>
        <label class="seg-pill"><input type="radio" name="conn_filter" value="blocked">Blocked</label>
      </div>
    </div>

    <div tabindex="0" role="region" aria-labelledby="conns-caption" class="table-wrapper">
      <table class="sessions-table">
        <caption id="conns-caption" class="sr-only">Recent Tunneled Connections</caption>
        <thead>
          <tr>
            <th scope="col">Host / SNI</th>
            <th scope="col">Port</th>
            <th scope="col">Protocol</th>
            <th scope="col">Status</th>
            <th scope="col">When</th>
          </tr>
        </thead>
        <tbody id="recentConnsBody">
          <tr class="empty-row"><td colspan="5" class="empty-cell">No recent connections recorded</td></tr>
        </tbody>
      </table>
    </div>
  </section>
</main>

<!-- Popover Toast Notification Region -->
<div role="region" aria-label="Notifications" class="toast-stack">
  <div id="toastPopover" popover="manual" class="toast-card" data-tone="ok">
    <span class="toast-dot" aria-hidden="true"></span>
    <span class="toast-msg" id="toastMsg"></span>
    <button
      type="button"
      class="toast-close"
      id="toastCloseBtn"
      popovertarget="toastPopover"
      popovertargetaction="hide"
      aria-label="Close notification"
    >
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <line x1="18" y1="6" x2="6" y2="18"/>
        <line x1="6" y1="6" x2="18" y2="18"/>
      </svg>
    </button>
  </div>
</div>

<p class="sr-only">Screen reader announcements</p>
<div id="srAnnounce" class="sr-only" aria-live="assertive"></div>

<script>
(function () {
  'use strict';

  // Self-contained popover fallback guarded identically to @oddbird/popover-polyfill
  // (keeps the embedded control plane 100% zero-CDN and offline-capable).
  var hasNativePopover = Object.hasOwn(HTMLElement.prototype, "popover");
  if (!Object.hasOwn(HTMLElement.prototype, "popover")) {
    document.addEventListener('click', function (ev) {
      var btn = ev.target && ev.target.closest ? ev.target.closest('[popovertarget]') : null;
      if (!btn) return;
      var target = document.getElementById(btn.getAttribute('popovertarget'));
      if (!target) return;
      var action = btn.getAttribute('popovertargetaction') || 'toggle';
      if (action === 'hide') {
        target.classList.remove(':popover-open');
      } else if (action === 'show') {
        target.classList.add(':popover-open');
      } else {
        target.classList.toggle(':popover-open');
      }
    });
  }

  var base = location.pathname.replace(/\/$/, '');
  var POLL_MS = 1500;
  var MAX_SAMPLES = 60;

  var lastData = null;
  var lastSyncSig = '';
  var lastLocalMutationAt = 0;
  var inFlight = false;
  var pendingPoll = false;
  var failCount = 0;
  var secretVisible = false;
  var fallbackTouched = false;
  var rawAndroidUri = '';
  var rawCliCmd = '';
  var provisionedPsk = '';
  var provisionFetching = false;

  async function ensureProvisionPsk() {
    if (provisionedPsk || provisionFetching) return;
    provisionFetching = true;
    try {
      var r = await fetch(base + '/api/provision', { cache: 'no-store' });
      if (r.ok) {
        var j = await r.json();
        if (j && typeof j.psk === 'string' && j.psk) {
          provisionedPsk = j.psk;
          renderLinks();
        }
      }
    } catch (e) {}
    finally {
      provisionFetching = false;
    }
  }

  var downSeries = new Array(MAX_SAMPLES).fill(0);
  var upSeries = new Array(MAX_SAMPLES).fill(0);
  var hoverIndex = -1;

  // ── Formatting helpers ──────────────────────────────────────────────────
  function fmtBytes(b) {
    if (!Number.isFinite(b) || b <= 0) return '0 B';
    if (b >= 1e9) return (b / 1e9).toFixed(2) + ' GB';
    if (b >= 1e6) return (b / 1e6).toFixed(2) + ' MB';
    if (b >= 1e3) return (b / 1e3).toFixed(1) + ' KB';
    return Math.round(b) + ' B';
  }

  function fmtRate(bps) {
    if (!Number.isFinite(bps) || bps <= 0) return '0.0 KB/s';
    if (bps >= 1e6) return (bps / 1e6).toFixed(2) + ' MB/s';
    return (bps / 1024).toFixed(1) + ' KB/s';
  }

  function fmtUptime(s) {
    s = Math.max(0, Math.floor(s || 0));
    var d = Math.floor(s / 86400);
    var h = Math.floor((s % 86400) / 3600);
    var m = Math.floor((s % 3600) / 60);
    var sec = s % 60;
    if (d > 0) return d + 'd ' + h + 'h ' + m + 'm';
    if (h > 0) return h + 'h ' + m + 'm ' + sec + 's';
    if (m > 0) return m + 'm ' + sec + 's';
    return sec + 's';
  }

  function escHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function b64url(str) {
    return btoa(unescape(encodeURIComponent(str)))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
  }

  // ── Popover Toast + Top-Layer Exit Fallback + ariaNotify() ──────────────
  var toastEl = document.getElementById('toastPopover');
  var toastMsgEl = document.getElementById('toastMsg');
  var toastCloseBtn = document.getElementById('toastCloseBtn');
  var srAnnounceEl = document.getElementById('srAnnounce');
  var toastTimer = null;
  var priorFocusEl = null;
  var supportsDisplayTransition;

  function canTransitionDisplay() {
    if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
    if (!window.CSS || !window.CSS.supports || !window.CSS.supports('transition-behavior', 'allow-discrete') || !document.body) {
      return false;
    }
    var probe = document.createElement('div');
    probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block;';
    document.body.appendChild(probe);
    getComputedStyle(probe).display;
    probe.style.display = 'none';
    supportsDisplayTransition = getComputedStyle(probe).display === 'block';
    probe.remove();
    return supportsDisplayTransition;
  }

  function supportsTopLayerExit() {
    return Boolean(window.CSS && window.CSS.supports && window.CSS.supports('overlay', 'auto') && canTransitionDisplay());
  }

  function isToastOpen() {
    if (hasNativePopover) {
      try { return toastEl.matches(':popover-open'); } catch (e) {}
    }
    return toastEl.classList.contains(':popover-open');
  }

  function hideToastNow(restoreFocus) {
    var hadFocus = toastEl.contains(document.activeElement);
    clearTimeout(toastTimer);
    toastTimer = null;

    function finishHide() {
      if (hasNativePopover && typeof toastEl.hidePopover === 'function') {
        try {
          if (toastEl.matches(':popover-open')) toastEl.hidePopover();
        } catch (e) {}
      } else {
        toastEl.classList.remove(':popover-open');
      }
      if ((restoreFocus || hadFocus) && priorFocusEl && typeof priorFocusEl.focus === 'function' && document.contains(priorFocusEl)) {
        priorFocusEl.focus();
      }
    }

    if (!isToastOpen()) return;
    if (hasNativePopover && !supportsTopLayerExit()) {
      toastEl.setAttribute('data-closing', '');
      var anims = typeof toastEl.getAnimations === 'function' ? toastEl.getAnimations({ subtree: true }) : [];
      if (anims.length > 0) {
        Promise.race([
          Promise.allSettled(anims.map(function (a) { return a.finished; })),
          new Promise(function (r) { setTimeout(r, 400); })
        ]).then(function () {
          if (!toastEl.hasAttribute('data-closing')) return;
          toastEl.removeAttribute('data-closing');
          finishHide();
        });
        return;
      }
      toastEl.removeAttribute('data-closing');
    }
    finishHide();
  }

  function scheduleToastDismiss() {
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      if (toastEl.contains(document.activeElement)) return;
      hideToastNow(false);
    }, 3200);
  }

  function announceSR(msg) {
    if (typeof document.ariaNotify === 'function') {
      try {
        document.ariaNotify(msg);
        return;
      } catch (e) {}
    }
    srAnnounceEl.textContent = '';
    setTimeout(function () {
      srAnnounceEl.textContent = msg;
    }, 20);
  }

  function toast(msg, tone) {
    priorFocusEl = document.activeElement;
    toastEl.removeAttribute('data-closing');
    toastEl.setAttribute('data-tone', tone || 'ok');
    toastMsgEl.textContent = msg;

    if (hasNativePopover && typeof toastEl.showPopover === 'function') {
      try {
        if (!toastEl.matches(':popover-open')) toastEl.showPopover();
      } catch (e) {}
    } else {
      toastEl.classList.add(':popover-open');
    }

    announceSR(msg);
    scheduleToastDismiss();
  }

  toastEl.addEventListener('focusin', function () {
    clearTimeout(toastTimer);
  });

  toastEl.addEventListener('focusout', function () {
    setTimeout(function () {
      if (isToastOpen() && !toastEl.contains(document.activeElement)) {
        scheduleToastDismiss();
      }
    }, 0);
  });

  toastCloseBtn.addEventListener('click', function (ev) {
    if (hasNativePopover && !supportsTopLayerExit()) {
      ev.preventDefault();
      hideToastNow(true);
    } else {
      clearTimeout(toastTimer);
      setTimeout(function () {
        if (priorFocusEl && typeof priorFocusEl.focus === 'function' && document.contains(priorFocusEl)) {
          priorFocusEl.focus();
        }
      }, 0);
    }
  });

  // ── High-DPI Canvas Throughput Chart ────────────────────────────────────
  var canvas = document.getElementById('throughputChart');
  var chartStage = document.getElementById('chartStage');
  var chartTooltip = document.getElementById('chartTooltip');
  var ctx = canvas.getContext('2d');
  var chartW = 0;
  var chartH = 0;
  var pad = { top: 14, right: 12, bottom: 26, left: 48 };

  function niceCeiling(maxVal) {
    if (maxVal <= 0.8) return 1;
    var steps = [2, 5, 10, 20, 50, 100, 200, 500, 1000, 2500, 5000];
    for (var i = 0; i < steps.length; i++) {
      if (maxVal * 1.15 <= steps[i]) return steps[i];
    }
    return Math.ceil(maxVal * 1.2 / 1000) * 1000;
  }

  function resizeChart() {
    var rect = canvas.getBoundingClientRect();
    var dpr = Math.min(window.devicePixelRatio || 1, 3);
    chartW = Math.max(240, Math.floor(rect.width));
    chartH = Math.max(180, Math.floor(rect.height));
    canvas.width = Math.floor(chartW * dpr);
    canvas.height = Math.floor(chartH * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    drawChart();
  }

  function buildPoints(series, maxY, plotW, plotH) {
    var pts = [];
    var n = series.length;
    for (var i = 0; i < n; i++) {
      var x = pad.left + (i / (n - 1)) * plotW;
      var ratio = Math.min(1, Math.max(0, series[i] / maxY));
      var y = pad.top + plotH - ratio * plotH;
      pts.push({ x: x, y: y });
    }
    return pts;
  }

  function traceSmoothPath(pts) {
    if (pts.length === 0) return;
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (var i = 0; i < pts.length - 1; i++) {
      var p0 = pts[Math.max(0, i - 1)];
      var p1 = pts[i];
      var p2 = pts[i + 1];
      var p3 = pts[Math.min(pts.length - 1, i + 2)];
      var cp1x = p1.x + (p2.x - p0.x) / 6;
      var cp1y = p1.y + (p2.y - p0.y) / 6;
      var cp2x = p2.x - (p3.x - p1.x) / 6;
      var cp2y = p2.y - (p3.y - p1.y) / 6;
      var minY = Math.min(p1.y, p2.y);
      var maxY = Math.max(p1.y, p2.y);
      cp1y = Math.min(maxY, Math.max(minY, cp1y));
      cp2y = Math.min(maxY, Math.max(minY, cp2y));
      ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, p2.x, p2.y);
    }
  }

  function drawChart() {
    if (!ctx || chartW <= 0 || chartH <= 0) return;
    ctx.clearRect(0, 0, chartW, chartH);

    var plotW = chartW - pad.left - pad.right;
    var plotH = chartH - pad.top - pad.bottom;
    if (plotW <= 10 || plotH <= 10) return;

    var maxSample = 0;
    for (var i = 0; i < MAX_SAMPLES; i++) {
      if (downSeries[i] > maxSample) maxSample = downSeries[i];
      if (upSeries[i] > maxSample) maxSample = upSeries[i];
    }
    var yCeil = niceCeiling(maxSample);

    // Horizontal gridlines & Y-axis labels
    var gridRows = 4;
    ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';

    for (var r = 0; r <= gridRows; r++) {
      var frac = r / gridRows;
      var y = Math.round(pad.top + frac * plotH) + 0.5;
      var val = yCeil * (1 - frac);

      ctx.strokeStyle = r === gridRows ? 'rgba(255, 255, 255, 0.12)' : 'rgba(255, 255, 255, 0.055)';
      ctx.lineWidth = 1;
      ctx.setLineDash([]);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(pad.left + plotW, y);
      ctx.stroke();

      ctx.fillStyle = '#85858f';
      var lbl = yCeil >= 10 ? Math.round(val).toString() : val.toFixed(1);
      ctx.fillText(lbl + ' M', pad.left - 8, y);
    }

    // X-axis time markers
    var xMarks = [
      { idx: 0, label: '-90s', align: 'left' },
      { idx: 20, label: '-60s', align: 'center' },
      { idx: 40, label: '-30s', align: 'center' },
      { idx: MAX_SAMPLES - 1, label: 'now', align: 'right' }
    ];
    ctx.textBaseline = 'top';
    ctx.fillStyle = '#71717a';
    for (var m = 0; m < xMarks.length; m++) {
      var xm = xMarks[m];
      var xx = pad.left + (xm.idx / (MAX_SAMPLES - 1)) * plotW;
      ctx.textAlign = xm.align;
      ctx.fillText(xm.label, xx, pad.top + plotH + 8);
    }

    var downPts = buildPoints(downSeries, yCeil, plotW, plotH);
    var upPts = buildPoints(upSeries, yCeil, plotW, plotH);

    // Download gradient fill
    ctx.save();
    traceSmoothPath(downPts);
    ctx.lineTo(downPts[downPts.length - 1].x, pad.top + plotH);
    ctx.lineTo(downPts[0].x, pad.top + plotH);
    ctx.closePath();
    var grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
    grad.addColorStop(0, 'rgba(16, 185, 129, 0.24)');
    grad.addColorStop(0.75, 'rgba(16, 185, 129, 0.04)');
    grad.addColorStop(1, 'rgba(16, 185, 129, 0.0)');
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.restore();

    // Upload dashed silver curve
    ctx.save();
    traceSmoothPath(upPts);
    ctx.strokeStyle = 'rgba(228, 228, 231, 0.85)';
    ctx.lineWidth = 1.5;
    ctx.setLineDash([4, 3]);
    ctx.stroke();
    ctx.restore();

    // Download solid Signal Emerald curve
    ctx.save();
    traceSmoothPath(downPts);
    ctx.strokeStyle = '#10b981';
    ctx.lineWidth = 2;
    ctx.setLineDash([]);
    ctx.stroke();
    ctx.restore();

    // Live endpoint markers
    var lastDown = downPts[downPts.length - 1];
    var lastUp = upPts[upPts.length - 1];

    ctx.beginPath();
    ctx.arc(lastUp.x, lastUp.y, 2.5, 0, Math.PI * 2);
    ctx.fillStyle = '#e4e4e7';
    ctx.fill();

    ctx.beginPath();
    ctx.arc(lastDown.x, lastDown.y, 6, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(16, 185, 129, 0.24)';
    ctx.fill();

    ctx.beginPath();
    ctx.arc(lastDown.x, lastDown.y, 3, 0, Math.PI * 2);
    ctx.fillStyle = '#34d399';
    ctx.fill();

    // Hover crosshair & point highlight
    if (hoverIndex >= 0 && hoverIndex < MAX_SAMPLES) {
      var hd = downPts[hoverIndex];
      var hu = upPts[hoverIndex];

      ctx.save();
      ctx.strokeStyle = 'rgba(255, 255, 255, 0.22)';
      ctx.lineWidth = 1;
      ctx.setLineDash([2, 2]);
      ctx.beginPath();
      ctx.moveTo(hd.x + 0.5, pad.top);
      ctx.lineTo(hd.x + 0.5, pad.top + plotH);
      ctx.stroke();
      ctx.restore();

      ctx.beginPath();
      ctx.arc(hu.x, hu.y, 3.5, 0, Math.PI * 2);
      ctx.fillStyle = '#e4e4e7';
      ctx.fill();

      ctx.beginPath();
      ctx.arc(hd.x, hd.y, 4, 0, Math.PI * 2);
      ctx.fillStyle = '#34d399';
      ctx.strokeStyle = '#09090b';
      ctx.lineWidth = 1.5;
      ctx.fill();
      ctx.stroke();
    }
  }

  canvas.addEventListener('pointermove', function (ev) {
    var rect = canvas.getBoundingClientRect();
    var x = ev.clientX - rect.left;
    var plotW = chartW - pad.left - pad.right;
    if (x < pad.left || x > pad.left + plotW) {
      hoverIndex = -1;
      chartTooltip.hidden = true;
      drawChart();
      return;
    }
    var ratio = (x - pad.left) / plotW;
    var idx = Math.max(0, Math.min(MAX_SAMPLES - 1, Math.round(ratio * (MAX_SAMPLES - 1))));
    hoverIndex = idx;
    drawChart();

    var secAgo = Math.round((MAX_SAMPLES - 1 - idx) * (POLL_MS / 1000));
    var timeText = secAgo === 0 ? 'now' : ('-' + secAgo + 's');
    chartTooltip.innerHTML =
      '<div class="chart-tooltip-time">' + timeText + '</div>' +
      '<div class="chart-tooltip-row"><span style="color:#34d399">Down</span><span>' + downSeries[idx].toFixed(2) + ' Mbps</span></div>' +
      '<div class="chart-tooltip-row"><span style="color:#e4e4e7">Up</span><span>' + upSeries[idx].toFixed(2) + ' Mbps</span></div>';
    chartTooltip.hidden = false;

    var stageRect = chartStage.getBoundingClientRect();
    var tipW = chartTooltip.offsetWidth || 132;
    var px = ev.clientX - stageRect.left + 12;
    if (px + tipW > stageRect.width - 8) px = ev.clientX - stageRect.left - tipW - 12;
    var py = Math.max(8, ev.clientY - stageRect.top - 48);
    chartTooltip.style.left = Math.max(8, px) + 'px';
    chartTooltip.style.top = py + 'px';
  });

  canvas.addEventListener('pointerleave', function () {
    hoverIndex = -1;
    chartTooltip.hidden = true;
    drawChart();
  });

  if (typeof ResizeObserver === 'function') {
    new ResizeObserver(resizeChart).observe(canvas);
  } else {
    window.addEventListener('resize', resizeChart);
  }

  // ── Provisioning & Synced Profile Logic ─────────────────────────────────
  function getCheckedVal(name, fallback) {
    var checked = document.querySelector('input[name="' + name + '"]:checked');
    return checked ? checked.value : fallback;
  }

  function setRadioGroup(name, value) {
    if (value === undefined || value === null || value === '') return;
    var target = String(value);
    var radios = document.querySelectorAll('input[name="' + name + '"]');
    for (var i = 0; i < radios.length; i++) {
      radios[i].checked = (radios[i].value === target);
    }
  }

  function getSelectedCarriers() {
    var n = parseInt(getCheckedVal('carriers', '4'), 10);
    return Number.isFinite(n) && n > 0 ? n : 4;
  }

  function getProvisionMode() {
    return getCheckedVal('prov_mode', 'android');
  }

  function updatePathPresetHighlights(activePath) {
    var btns = document.querySelectorAll('[data-path-preset]');
    for (var i = 0; i < btns.length; i++) {
      var match = btns[i].getAttribute('data-path-preset') === activePath;
      btns[i].classList.toggle('is-active', match);
      btns[i].setAttribute('aria-pressed', match ? 'true' : 'false');
    }
  }

  function syncProfileControls(sc) {
    if (!sc) return;
    if (sc.protocol_profile) setRadioGroup('protocol_profile', sc.protocol_profile);
    if (sc.cipher) setRadioGroup('cipher', sc.cipher);
    if (sc.transport) setRadioGroup('transport', sc.transport);
    if (sc.fingerprint) setRadioGroup('fingerprint', sc.fingerprint);
    if (sc.padding_mode) setRadioGroup('padding_mode', sc.padding_mode);
    if (sc.fragment_mode) setRadioGroup('fragment_mode', sc.fragment_mode);
    if (typeof sc.frag_delay_ms === 'number') setRadioGroup('frag_delay_ms', sc.frag_delay_ms);
    if (sc.ua_profile) setRadioGroup('ua_profile', sc.ua_profile);
    if (sc.alpn_mode) setRadioGroup('alpn_mode', sc.alpn_mode);
    if (sc.quic_mode) setRadioGroup('quic_mode', sc.quic_mode);
    if (sc.window_profile) setRadioGroup('window_profile', sc.window_profile);
    if (sc.striped_mode) setRadioGroup('striped_mode', sc.striped_mode);
    if (sc.pq_level) setRadioGroup('pq_level', sc.pq_level);
    if (sc.morph_mode) setRadioGroup('morph_mode', sc.morph_mode);
    if (sc.fec_mode) setRadioGroup('fec_mode', sc.fec_mode);
    if (sc.chaff_mode) setRadioGroup('chaff_mode', sc.chaff_mode);
    if (typeof sc.conn_rotate_sec === 'number') setRadioGroup('conn_rotate_sec', sc.conn_rotate_sec <= 0 ? 0 : sc.conn_rotate_sec);
    if (typeof sc.ping_interval_sec === 'number') setRadioGroup('ping_interval_sec', sc.ping_interval_sec);
    if (typeof sc.rekey_interval_min === 'number') setRadioGroup('rekey_interval_min', sc.rekey_interval_min <= 0 ? -1 : sc.rekey_interval_min);
    if (typeof sc.dial_timeout_sec === 'number') setRadioGroup('dial_timeout_sec', sc.dial_timeout_sec);
    if (typeof sc.session_ttl_sec === 'number') setRadioGroup('session_ttl_sec', sc.session_ttl_sec);
    if (sc.carriers) setRadioGroup('carriers', sc.carriers);
    var idleChk = document.getElementById('chkIdlePower');
    if (idleChk && typeof sc.idle_power === 'boolean') {
      idleChk.checked = sc.idle_power;
    }
    var rotChk = document.getElementById('chkRotatePaths');
    if (rotChk && typeof sc.rotate_paths === 'boolean') {
      rotChk.checked = sc.rotate_paths;
    }
    var rsChk = document.getElementById('chkRecordSplit');
    if (rsChk && typeof sc.record_split === 'boolean') {
      rsChk.checked = sc.record_split;
    }
    var wmChk = document.getElementById('chkWireMask');
    if (wmChk && typeof sc.wire_mask === 'boolean') {
      wmChk.checked = sc.wire_mask;
    }
    var rcChk = document.getElementById('chkRedundantCtrl');
    if (rcChk && typeof sc.redundant_ctrl === 'boolean') {
      rcChk.checked = sc.redundant_ctrl;
    }
    var totpChk = document.getElementById('chkTotpPaths');
    if (totpChk && typeof sc.totp_paths === 'boolean') {
      totpChk.checked = sc.totp_paths;
    }
    var zrChk = document.getElementById('chkZeroRtt');
    if (zrChk && typeof sc.zero_rtt === 'boolean') {
      zrChk.checked = sc.zero_rtt;
    }
    var gmChk = document.getElementById('chkGamingMode');
    if (gmChk && typeof sc.gaming_mode === 'boolean') {
      gmChk.checked = sc.gaming_mode;
    }
    var ahChk = document.getElementById('chkAutoHealIp');
    if (ahChk && typeof sc.auto_heal_ip === 'boolean') {
      ahChk.checked = sc.auto_heal_ip;
    }
    var dzcChk = document.getElementById('chkDirectZeroCopy');
    if (dzcChk && typeof sc.direct_zero_copy === 'boolean') {
      dzcChk.checked = sc.direct_zero_copy;
    }
    if (sc.adblock_preset) {
      setRadioGroup('adblock_preset', sc.adblock_preset);
    }
    var domMode = sc.domain_mode === 'split' ? 'split' : 'main';
    setRadioGroup('domain_mode', domMode);
    var splitRow = document.getElementById('splitDomainsRow');
    if (splitRow) splitRow.style.display = domMode === 'split' ? 'flex' : 'none';
    var domMeta = document.getElementById('domainRoutingMeta');
    if (domMeta) {
      domMeta.textContent = domMode === 'split'
        ? 'Split mode · TX ' + (sc.upload_domain || '—') + ' / RX ' + (sc.download_domain || '—')
        : 'Single-domain · ' + (sc.main_domain || (window.location ? window.location.hostname : 'auto'));
    }
    var mainDomInp = document.getElementById('mainDomainInput');
    if (mainDomInp && document.activeElement !== mainDomInp) {
      mainDomInp.value = sc.main_domain || '';
    }
    var upDomInp = document.getElementById('uploadDomainInput');
    if (upDomInp && document.activeElement !== upDomInp) {
      upDomInp.value = sc.upload_domain || '';
    }
    var dnDomInp = document.getElementById('downloadDomainInput');
    if (dnDomInp && document.activeElement !== dnDomInp) {
      dnDomInp.value = sc.download_domain || '';
    }
    var poolInp = document.getElementById('domainPoolInput');
    var poolArr = Array.isArray(sc.domain_pool) ? sc.domain_pool.slice() : [];
    var discArr = (lastData && lastData.cf_tunnel && Array.isArray(lastData.cf_tunnel.discovered_hosts))
      ? lastData.cf_tunnel.discovered_hosts : [];
    discArr.forEach(function (h) {
      if (h && poolArr.indexOf(h) === -1) poolArr.push(h);
    });
    if (window.location && window.location.hostname && poolArr.indexOf(window.location.hostname) === -1) {
      poolArr.unshift(window.location.hostname);
    }
    if (poolInp && document.activeElement !== poolInp && Array.isArray(sc.domain_pool)) {
      poolInp.value = sc.domain_pool.join(', ');
    }
    var dlEl = document.getElementById('domainPoolList');
    if (dlEl) {
      dlEl.innerHTML = poolArr.map(function (d) {
        return '<option value="' + escHtml(d) + '"></option>';
      }).join('');
    }
    function syncDomainPicks(wrapId, inpId, curVal) {
      var wrap = document.getElementById(wrapId);
      var inp = document.getElementById(inpId);
      if (!wrap) return;
      var activeVal = (inp && inp.classList.contains('is-open')) ? inp.value.trim() : (curVal || '');
      var items = poolArr.slice();
      if (activeVal && !items.some(function (x) { return x.toLowerCase() === activeVal.toLowerCase(); })) {
        items.push(activeVal);
      }
      var isCustomOpen = Boolean(inp && inp.classList.contains('is-open'));
      var html = items.map(function (d) {
        var isAct = !isCustomOpen && activeVal && d.toLowerCase() === activeVal.toLowerCase();
        return '<button type="button" class="cf-pick-btn' + (isAct ? ' is-active' : '') + '" data-domain="' + escHtml(d) + '">' + escHtml(d) + '</button>';
      }).join('') + '<button type="button" class="cf-pick-btn is-custom' + (isCustomOpen ? ' is-active' : '') + '" data-domain="__custom__">+ Custom</button>';
      if (wrap.innerHTML !== html) wrap.innerHTML = html;
    }
    syncDomainPicks('mainDomainPicks', 'mainDomainInput', sc.main_domain || '');
    syncDomainPicks('uploadDomainPicks', 'uploadDomainInput', sc.upload_domain || '');
    syncDomainPicks('downloadDomainPicks', 'downloadDomainInput', sc.download_domain || '');
    var aaaaChk = document.getElementById('chkFilterAaaa');
    if (aaaaChk && typeof sc.filter_aaaa === 'boolean') {
      aaaaChk.checked = sc.filter_aaaa;
    }
    var fakeIpChk = document.getElementById('chkFakeIp');
    if (fakeIpChk && typeof sc.fake_ip === 'boolean') {
      fakeIpChk.checked = sc.fake_ip;
    }
    var retChk = document.getElementById('chkAutoReturn');
    if (retChk && typeof sc.auto_return_primary === 'boolean') {
      retChk.checked = sc.auto_return_primary;
    }
    var pqChk = document.getElementById('chkPqEnabled');
    if (pqChk && typeof sc.pq_enabled === 'boolean') {
      pqChk.checked = sc.pq_enabled;
    }
    var echChk = document.getElementById('chkEchEnabled');
    if (echChk && typeof sc.ech_enabled === 'boolean') {
      echChk.checked = sc.ech_enabled;
    }
    var echInp = document.getElementById('echDomainInput');
    if (echInp && typeof sc.ech_domain === 'string' && document.activeElement !== echInp) {
      echInp.value = sc.ech_domain || 'auto';
    }
    var pathInp = document.getElementById('customPathInput');
    if (pathInp && sc.custom_path && document.activeElement !== pathInp) {
      pathInp.value = sc.custom_path;
    }
    var sniInp = document.getElementById('sniHostInput');
    if (sniInp && typeof sc.sni_host === 'string' && document.activeElement !== sniInp) {
      sniInp.value = sc.sni_host;
    }
    var hostInp = document.getElementById('hostHeaderInput');
    if (hostInp && typeof sc.host_header === 'string' && document.activeElement !== hostInp) {
      hostInp.value = sc.host_header;
    }
    var refInp = document.getElementById('refererInput');
    if (refInp && typeof sc.custom_referer === 'string' && document.activeElement !== refInp) {
      refInp.value = sc.custom_referer;
    }
    var decoyInp = document.getElementById('decoyUrlInput');
    if (decoyInp && typeof sc.decoy_url === 'string' && document.activeElement !== decoyInp) {
      decoyInp.value = sc.decoy_url;
    }
    if (sc.custom_path) {
      updatePathPresetHighlights(sc.custom_path);
    }
  }

  function renderLinks() {
    if (!lastData) return;
    var sc = lastData.sync_config || lastData.config || {};
    var fb = document.getElementById('fallbackInput').value.trim();
    var cip = document.getElementById('cleanIpInput').value.trim();
    var protocolProfile = sc.protocol_profile || getCheckedVal('protocol_profile', 'mux');
    var cipher = sc.cipher || getCheckedVal('cipher', 'xchacha20-poly1305');
    var transport = sc.transport || getCheckedVal('transport', 'auto');
    var echChk = document.getElementById('chkEchEnabled');
    var echEnabled = typeof sc.ech_enabled === 'boolean' ? sc.ech_enabled : Boolean(echChk && echChk.checked);
    var echInp = document.getElementById('echDomainInput');
    var echDomain = (typeof sc.ech_domain === 'string' ? sc.ech_domain : (echInp ? echInp.value.trim() : '')).trim() || 'auto';
    var fingerprint = sc.fingerprint || getCheckedVal('fingerprint', 'chrome');
    var paddingMode = sc.padding_mode || getCheckedVal('padding_mode', 'balanced');
    var fragmentMode = sc.fragment_mode || getCheckedVal('fragment_mode', 'off');
    var fragDelayMs = typeof sc.frag_delay_ms === 'number' ? sc.frag_delay_ms : parseInt(getCheckedVal('frag_delay_ms', '0'), 10);
    var uaProfile = sc.ua_profile || getCheckedVal('ua_profile', 'auto');
    var alpnMode = sc.alpn_mode || getCheckedVal('alpn_mode', 'auto');
    var quicMode = sc.quic_mode || getCheckedVal('quic_mode', 'auto');
    var windowProfile = sc.window_profile || getCheckedVal('window_profile', 'auto');
    var stripedMode = sc.striped_mode || getCheckedVal('striped_mode', 'smart');
    var chaffMode = sc.chaff_mode || getCheckedVal('chaff_mode', 'off');
    var connRotateSec = typeof sc.conn_rotate_sec === 'number' ? sc.conn_rotate_sec : parseInt(getCheckedVal('conn_rotate_sec', '0'), 10);
    var pingIntervalSec = typeof sc.ping_interval_sec === 'number' ? sc.ping_interval_sec : parseInt(getCheckedVal('ping_interval_sec', '15'), 10);
    var rekeyIntervalMin = typeof sc.rekey_interval_min === 'number' ? sc.rekey_interval_min : parseInt(getCheckedVal('rekey_interval_min', '10'), 10);
    var dialTimeoutSec = typeof sc.dial_timeout_sec === 'number' ? sc.dial_timeout_sec : parseInt(getCheckedVal('dial_timeout_sec', '8'), 10);
    var defaultPath = (lastData.config && lastData.config.tunnel_path) || '/ws/sync';
    var pathInp = document.getElementById('customPathInput');
    var customPath = sc.custom_path || (pathInp ? pathInp.value.trim() : '') || defaultPath;
    var sniInp = document.getElementById('sniHostInput');
    var sniHost = (typeof sc.sni_host === 'string' ? sc.sni_host : (sniInp ? sniInp.value.trim() : '')).trim();
    var hostInp = document.getElementById('hostHeaderInput');
    var hostHeader = (typeof sc.host_header === 'string' ? sc.host_header : (hostInp ? hostInp.value.trim() : '')).trim();
    var refInp = document.getElementById('refererInput');
    var customReferer = (typeof sc.custom_referer === 'string' ? sc.custom_referer : (refInp ? refInp.value.trim() : '')).trim();
    var rotChk = document.getElementById('chkRotatePaths');
    var rotatePaths = typeof sc.rotate_paths === 'boolean' ? sc.rotate_paths : Boolean(rotChk && rotChk.checked);
    var idleChk = document.getElementById('chkIdlePower');
    var idlePower = typeof sc.idle_power === 'boolean' ? sc.idle_power : Boolean(idleChk && idleChk.checked);
    var carriers = (Number.isFinite(sc.carriers) && sc.carriers > 0) ? sc.carriers : getSelectedCarriers();
    var mode = getProvisionMode();

    var pqChk = document.getElementById('chkPqEnabled');
    var pqEnabled = typeof sc.pq_enabled === 'boolean' ? sc.pq_enabled : (pqChk ? Boolean(pqChk.checked) : true);
    var pqLevel = sc.pq_level || getCheckedVal('pq_level', pqEnabled ? '768' : 'off');
    var rsChk = document.getElementById('chkRecordSplit');
    var recordSplit = typeof sc.record_split === 'boolean' ? sc.record_split : Boolean(rsChk && rsChk.checked);
    var wmChk = document.getElementById('chkWireMask');
    var wireMask = typeof sc.wire_mask === 'boolean' ? sc.wire_mask : Boolean(wmChk && wmChk.checked);
    var morphMode = sc.morph_mode || getCheckedVal('morph_mode', 'off');
    var fecMode = sc.fec_mode || getCheckedVal('fec_mode', 'auto');
    var totpChkEl = document.getElementById('chkTotpPaths');
    var totpPaths = typeof sc.totp_paths === 'boolean' ? sc.totp_paths : Boolean(totpChkEl && totpChkEl.checked);
    var zrChkEl = document.getElementById('chkZeroRtt');
    var zeroRtt = typeof sc.zero_rtt === 'boolean' ? sc.zero_rtt : (zrChkEl ? Boolean(zrChkEl.checked) : true);
    var gmChkEl = document.getElementById('chkGamingMode');
    var gamingMode = typeof sc.gaming_mode === 'boolean' ? sc.gaming_mode : Boolean(gmChkEl && gmChkEl.checked);
    var ahChkEl = document.getElementById('chkAutoHealIp');
    var autoHealIp = typeof sc.auto_heal_ip === 'boolean' ? sc.auto_heal_ip : (ahChkEl ? Boolean(ahChkEl.checked) : true);
    var dzcChkEl = document.getElementById('chkDirectZeroCopy');
    var directZeroCopy = typeof sc.direct_zero_copy === 'boolean' ? sc.direct_zero_copy : Boolean(dzcChkEl && dzcChkEl.checked);
    var adblockPreset = sc.adblock_preset || getCheckedVal('adblock_preset', 'hagezi_light');
    var adblockCustomUrls = Array.isArray(sc.adblock_custom_urls) ? sc.adblock_custom_urls : [];
    var domainMode = sc.domain_mode || getCheckedVal('domain_mode', 'main');
    var mainDomain = (typeof sc.main_domain === 'string' ? sc.main_domain : ((document.getElementById('mainDomainInput') || {}).value || '')).trim();
    var uploadDomain = (typeof sc.upload_domain === 'string' ? sc.upload_domain : ((document.getElementById('uploadDomainInput') || {}).value || '')).trim();
    var downloadDomain = (typeof sc.download_domain === 'string' ? sc.download_domain : ((document.getElementById('downloadDomainInput') || {}).value || '')).trim();
    var asymmetricSwarm = domainMode === 'split';
    var rcChk = document.getElementById('chkRedundantCtrl');
    var redundantCtrl = typeof sc.redundant_ctrl === 'boolean' ? sc.redundant_ctrl : Boolean(rcChk && rcChk.checked);
    var fakeIpChk = document.getElementById('chkFakeIp');
    var fakeIp = typeof sc.fake_ip === 'boolean' ? sc.fake_ip : (fakeIpChk ? Boolean(fakeIpChk.checked) : true);
    var aaaaChk = document.getElementById('chkFilterAaaa');
    var filterAaaa = typeof sc.filter_aaaa === 'boolean' ? sc.filter_aaaa : (aaaaChk ? Boolean(aaaaChk.checked) : true);
    var blockDotChk = document.getElementById('chkBlockDot');
    var blockDot = typeof sc.block_dot === 'boolean' ? sc.block_dot : (blockDotChk ? Boolean(blockDotChk.checked) : true);
    var adblockChk = document.getElementById('chkAdblockSni');
    var adblockSni = typeof sc.adblock_sni === 'boolean' ? sc.adblock_sni : Boolean(adblockChk && adblockChk.checked);
    var adblockBlock = Array.isArray(sc.adblock_block) ? sc.adblock_block : [];
    var adblockAllow = Array.isArray(sc.adblock_allow) ? sc.adblock_allow : [];
    var retChk = document.getElementById('chkAutoReturn');
    var autoReturnPrimary = typeof sc.auto_return_primary === 'boolean' ? sc.auto_return_primary : (retChk ? Boolean(retChk.checked) : true);
    var dnsPreset = sc.dns_preset || getCheckedVal('dns_preset', 'adguard');
    var customDns = typeof sc.custom_dns === 'string' ? sc.custom_dns : '';

    var summaryParts = [
      protocolProfile,
      cipher,
      transport,
      fingerprint,
      'stripe:' + stripedMode,
      'pad:' + paddingMode,
      'frag:' + fragmentMode,
      carriers + 'c'
    ];
    if (pqEnabled) summaryParts.push(pqLevel === '1024' ? 'PQ-1024' : 'PQ-768');
    if (echEnabled) summaryParts.push('ECH');
    if (recordSplit) summaryParts.push('sni-split');
    if (wireMask) summaryParts.push('wire-mask');
    if (morphMode && morphMode !== 'off') summaryParts.push('morph:' + morphMode);
    if (redundantCtrl) summaryParts.push('fec-ctrl');
    if (chaffMode && chaffMode !== 'off') summaryParts.push('chaff:' + chaffMode);
    if (rotatePaths) summaryParts.push('rot-path');
    if (connRotateSec > 0) summaryParts.push('rot:' + connRotateSec + 's');
    if (idlePower) summaryParts.push('idle-pwr');

    var summaryEl = document.getElementById('provProfileSummary');
    if (summaryEl) {
      summaryEl.textContent = summaryParts.join(' · ');
    }

    function isDirectPaasUrl(u) {
      var low = String(u || '').toLowerCase();
      return low.indexOf('.railway.app') !== -1 || low.indexOf('.onrender.com') !== -1;
    }

    var effectivePrimaryUrl = lastData.ws_url || '';
    if (mainDomain) {
      var pPath = customPath || defaultPath || '/ws/sync';
      if (pPath.charAt(0) !== '/') pPath = '/' + pPath;
      effectivePrimaryUrl = 'wss://' + mainDomain.replace(/^https?:\/\/|^wss?:\/\//i, '').replace(/\/.*$/, '') + pPath;
    }

    var endpoints = [];
    if (effectivePrimaryUrl) {
      var primaryEp = { name: 'Primary', url: effectivePrimaryUrl, priority: 0 };
      if (cip && !isDirectPaasUrl(effectivePrimaryUrl)) primaryEp.resolve_ip = cip;
      if (sniHost) primaryEp.sni_host = sniHost;
      if (hostHeader) primaryEp.host_header = hostHeader;
      if (customPath) primaryEp.custom_path = customPath;
      if (domainMode === 'split') {
        primaryEp.domain_mode = 'split';
        if (uploadDomain) primaryEp.upload_url = uploadDomain;
        if (downloadDomain) primaryEp.download_url = downloadDomain;
      }
      endpoints.push(primaryEp);
    }
    if (fb) {
      var fbEp = { name: 'Fallback', url: fb, priority: 1 };
      if (cip && !isDirectPaasUrl(fb)) fbEp.resolve_ip = cip;
      if (sniHost) fbEp.sni_host = sniHost;
      if (hostHeader) fbEp.host_header = hostHeader;
      if (customPath) fbEp.custom_path = customPath;
      endpoints.push(fbEp);
    }

    var activePsk = provisionedPsk || lastData.psk || '';
    if (!activePsk && lastData.psk_set) {
      ensureProvisionPsk();
    }
    var obj = {
      psk: activePsk,
      primary_url: effectivePrimaryUrl,
      endpoints: endpoints,
      protocol_profile: protocolProfile,
      carriers: carriers,
      cipher: cipher,
      transport: transport,
      ech_enabled: echEnabled,
      ech_domain: echDomain,
      pq_enabled: pqEnabled,
      pq_level: pqLevel,
      fake_ip: fakeIp,
      filter_aaaa: filterAaaa,
      block_dot: blockDot,
      adblock_sni: adblockSni,
      adblock_preset: adblockPreset,
      adblock_custom_urls: adblockCustomUrls,
      adblock_block: adblockBlock,
      adblock_allow: adblockAllow,
      gaming_mode: gamingMode,
      auto_heal_ip: autoHealIp,
      domain_mode: domainMode,
      dns_preset: dnsPreset,
      auto_return_primary: autoReturnPrimary,
      fingerprint: fingerprint,
      padding_mode: paddingMode,
      fragment_mode: fragmentMode,
      frag_delay_ms: fragDelayMs,
      record_split: recordSplit,
      wire_mask: wireMask,
      morph_mode: morphMode,
      redundant_ctrl: redundantCtrl,
      fec_mode: fecMode,
      totp_paths: totpPaths,
      zero_rtt: zeroRtt,
      asymmetric_swarm: asymmetricSwarm,
      direct_zero_copy: directZeroCopy,
      ua_profile: uaProfile,
      alpn_mode: alpnMode,
      quic_mode: quicMode,
      window_profile: windowProfile,
      striped_mode: stripedMode,
      custom_path: customPath,
      chaff_mode: chaffMode,
      rotate_paths: rotatePaths,
      conn_rotate_sec: connRotateSec,
      ping_interval_sec: pingIntervalSec,
      rekey_interval_min: rekeyIntervalMin,
      dial_timeout_sec: dialTimeoutSec,
      idle_power: idlePower
    };
    if (mainDomain) obj.main_domain = mainDomain;
    if (uploadDomain) obj.upload_domain = uploadDomain;
    if (downloadDomain) obj.download_domain = downloadDomain;
    if (customDns) obj.custom_dns = customDns;
    if (sniHost) obj.sni_host = sniHost;
    if (hostHeader) obj.host_header = hostHeader;
    if (customReferer) obj.custom_referer = customReferer;
    if (fb) obj.fallback_url = fb;
    if (cip) obj.cf_clean_ip = cip;

    rawAndroidUri = 'aether://' + b64url(JSON.stringify(obj));

    function sq(v) { return "'" + String(v || '').replace(/'/g, "'\\''") + "'"; }
    var cliFlags = ' -carriers ' + carriers +
      ' -cipher ' + cipher +
      ' -transport ' + transport +
      ' -fingerprint ' + fingerprint +
      ' -padding ' + paddingMode;
    if (fragmentMode && fragmentMode !== 'off') cliFlags += ' -fragment ' + fragmentMode;
    if (fragDelayMs > 0) cliFlags += ' -frag-delay ' + fragDelayMs;
    if (recordSplit) cliFlags += ' -record-split';
    if (wireMask) cliFlags += ' -wire-mask';
    if (morphMode && morphMode !== 'off') cliFlags += ' -morph ' + morphMode;
    if (redundantCtrl) cliFlags += ' -redundant-ctrl';
    if (uaProfile && uaProfile !== 'auto') cliFlags += ' -ua ' + uaProfile;
    if (alpnMode && alpnMode !== 'auto') cliFlags += ' -alpn ' + alpnMode;
    if (echEnabled) cliFlags += ' -ech -ech-domain ' + sq(echDomain);
    if (!pqEnabled || pqLevel === 'off') cliFlags += ' -pq=false';
    else if (pqLevel === '1024') cliFlags += ' -pq-level 1024';
    if (!autoReturnPrimary) cliFlags += ' -auto-return=false';
    if (windowProfile && windowProfile !== 'auto') cliFlags += ' -window ' + windowProfile;
    if (stripedMode && stripedMode !== 'smart') cliFlags += ' -striped ' + stripedMode;
    if (customPath && customPath !== defaultPath) cliFlags += ' -path ' + sq(customPath);
    if (sniHost) cliFlags += ' -sni ' + sq(sniHost);
    if (hostHeader) cliFlags += ' -host ' + sq(hostHeader);
    if (customReferer) cliFlags += ' -referer ' + sq(customReferer);
    if (rotatePaths) cliFlags += ' -rotate-paths';
    if (chaffMode && chaffMode !== 'off') cliFlags += ' -chaff ' + chaffMode;
    if (connRotateSec !== 0) cliFlags += ' -conn-rotate ' + connRotateSec;
    if (pingIntervalSec !== 15) cliFlags += ' -ping-interval ' + pingIntervalSec;
    if (rekeyIntervalMin !== 10) cliFlags += ' -rekey-min ' + rekeyIntervalMin;
    if (dialTimeoutSec !== 8) cliFlags += ' -dial-timeout ' + dialTimeoutSec;
    if (idlePower) cliFlags += ' -idle-power';
    if (cip) cliFlags += ' -clean-ip ' + sq(cip);
    if (fb) cliFlags += ' -fallback ' + sq(fb);

    rawCliCmd = './aether-client -server ' + sq(lastData.ws_url) + ' -psk ' + sq(activePsk) + cliFlags;

    var outEl = document.getElementById('provOutput');
    var wellEl = document.getElementById('provCodeWell');
    wellEl.setAttribute('data-mode', mode);

    if (mode === 'android') {
      if (secretVisible) {
        outEl.textContent = rawAndroidUri;
      } else {
        outEl.textContent = 'aether://••••••••••••••••••••••••••••••••  (secret hidden · Copy uses real link)';
      }
    } else {
      if (secretVisible) {
        outEl.textContent = rawCliCmd;
      } else {
        outEl.textContent = './aether-client -server ' + lastData.ws_url + ' -psk "••••••••••••••••"' + cliFlags;
      }
    }
  }

  // ── API Actions ─────────────────────────────────────────────────────────
  var intSyncFields = {
    carriers: true,
    frag_delay_ms: true,
    conn_rotate_sec: true,
    ping_interval_sec: true,
    rekey_interval_min: true,
    dial_timeout_sec: true,
    session_ttl_sec: true
  };
  var boolSyncFields = {
    idle_power: true,
    rotate_paths: true,
    record_split: true,
    wire_mask: true,
    redundant_ctrl: true,
    totp_paths: true,
    zero_rtt: true,
    asymmetric_swarm: true,
    direct_zero_copy: true,
    filter_aaaa: true,
    auto_return_primary: true,
    ech_enabled: true,
    pq_enabled: true,
    fake_ip: true
  };

  async function setSyncField(field, rawVal, settingLabel) {
    lastLocalMutationAt = Date.now();
    var val = intSyncFields[field]
      ? parseInt(rawVal, 10)
      : (boolSyncFields[field] ? Boolean(rawVal) : rawVal);
    var payload = {};
    payload[field] = val;

    if (lastData) {
      if (!lastData.sync_config) lastData.sync_config = {};
      lastData.sync_config[field] = val;
      if (lastData.config) lastData.config[field] = val;
      if (field === 'custom_path' && val) {
        document.getElementById('tunnelPathPill').textContent = val;
      }
      renderLinks();
    }

    try {
      var r = await fetch(base + '/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (!r.ok) {
        toast('Failed to sync ' + settingLabel, 'error');
        poll(false);
        return;
      }
      var res = await r.json();
      if (lastData && res && res.sync_config) {
        lastData.sync_config = res.sync_config;
        if (res.sync_config.custom_path) {
          document.getElementById('tunnelPathPill').textContent = res.sync_config.custom_path;
        }
        syncProfileControls(res.sync_config);
        renderLinks();
      }
      toast('Synced ' + settingLabel + ' to server & connected clients', 'ok');
      poll(false);
    } catch (e) {
      toast('Network error syncing ' + settingLabel, 'error');
      poll(false);
    }
  }

  async function setDNS(preset, customVal) {
    lastLocalMutationAt = Date.now();
    var payload = { dns_preset: preset };
    if (preset === 'custom') payload.custom_dns = customVal;
    try {
      var r = await fetch(base + '/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (!r.ok) {
        toast('Failed to update DNS policy', 'error');
        poll(false);
        return;
      }
      var res = await r.json();
      if (lastData && res && res.sync_config) {
        lastData.sync_config = res.sync_config;
        var dnsStr = (res.sync_config.upstream_dns || []).join(', ');
        document.getElementById('curDnsPill').textContent = dnsStr || 'Direct';
        renderLinks();
      }
      if (preset === 'custom' && res && res.sync_config && res.sync_config.dns_preset !== 'custom') {
        toast('Rejected custom DNS: only public IPv4/IPv6 DNS servers are allowed', 'warn');
        poll(false);
        return;
      }
      toast(preset === 'custom' ? ('Applied custom DNS: ' + customVal) : ('Switched upstream DNS to ' + preset.toUpperCase()), 'ok');
      poll(false);
    } catch (e) {
      toast('Network error updating DNS', 'error');
      poll(false);
    }
  }

  async function setFlag(name, nextVal) {
    lastLocalMutationAt = Date.now();
    var payload = {};
    payload[name] = nextVal;
    if (lastData && lastData.sync_config) {
      lastData.sync_config[name] = nextVal;
      renderLinks();
    }
    try {
      var r = await fetch(base + '/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (!r.ok) {
        toast('Failed to update shield policy', 'error');
        poll(false);
        return;
      }
      var res = await r.json();
      if (lastData && res && res.sync_config) {
        lastData.sync_config = res.sync_config;
        renderLinks();
      }
      var label = name === 'block_dot' ? 'Block DoT (853)' : 'SNI AdBlock';
      toast(label + ' ' + (nextVal ? 'enabled' : 'disabled'), 'ok');
      poll(false);
    } catch (e) {
      toast('Network error updating shield policy', 'error');
      poll(false);
    }
  }

  async function flushDNS() {
    var btn = document.getElementById('btnFlushDns');
    btn.disabled = true;
    try {
      var r = await fetch(base + '/api/dns/flush', { method: 'POST' });
      if (r.ok) {
        toast('DNS cache flushed', 'ok');
        poll(false);
      } else {
        toast('Failed to flush DNS cache', 'error');
      }
    } catch (e) {
      toast('Network error flushing DNS cache', 'error');
    } finally {
      btn.disabled = false;
    }
  }

  async function kickSession(id, btnEl) {
    if (btnEl) btnEl.disabled = true;
    try {
      var r = await fetch(base + '/api/kick', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: id })
      });
      if (r.ok) {
        toast('Terminated session ' + id, 'warn');
        poll(false);
      } else {
        toast('Session ' + id + ' not found', 'error');
        if (btnEl) btnEl.disabled = false;
      }
    } catch (e) {
      toast('Network error kicking session', 'error');
      if (btnEl) btnEl.disabled = false;
    }
  }

  // ── Sessions Rendering ──────────────────────────────────────────────────
  function renderCipherPill(cipher) {
    var c = cipher || 'xchacha20-poly1305';
    var cls = c === 'none' ? 'cipher-pill plain' : 'cipher-pill';
    var label = c === 'none' ? 'tls-only' : c;
    return '<span class="' + cls + '">' + escHtml(label) + '</span>';
  }

  function renderCarrierDots(count) {
    var slots = count > 4 ? 8 : 4;
    var active = Math.min(slots, Math.max(0, count));
    var html = '<span class="carrier-dots"><span class="c-dots" aria-hidden="true">';
    for (var i = 0; i < slots; i++) {
      html += '<span class="c-dot' + (i < active ? ' on' : '') + '"></span>';
    }
    html += '</span><span class="c-count">' + count + '</span></span>';
    return html;
  }

  function renderRttPill(rtt) {
    if (!Number.isFinite(rtt) || rtt <= 0) {
      return '<span class="rtt-pill">--</span>';
    }
    var cls = rtt < 80 ? 'good' : (rtt <= 180 ? 'warn' : 'bad');
    return '<span class="rtt-pill ' + cls + '">' + rtt + ' ms</span>';
  }

  function renderSessions(sessions) {
    var tb = document.getElementById('sessBody');
    var count = sessions ? sessions.length : 0;
    document.getElementById('sessCountPill').textContent = count + (count === 1 ? ' session' : ' sessions');

    if (!sessions || sessions.length === 0) {
      tb.innerHTML = '<tr class="empty-row"><td colspan="12" class="empty-cell">No active sessions</td></tr>';
      return;
    }

    tb.innerHTML = sessions.map(function (s) {
      var sid = escHtml(s.id);
      var trLabel = escHtml(s.transport || 'ws');
      var verTag = (s.protocol_version >= 5)
        ? (' v5' + (s.zero_rtt_used ? ' 0RTT' : '') + (s.ratchet_epoch > 0 ? (' R#' + s.ratchet_epoch) : ''))
        : (s.transcript_bound ? ' v4' : '');
      var pqBadge = s.pq_active
        ? '<span class="rtt-pill good">' + escHtml((s.pq_level === 'mlkem1024' ? 'ML-KEM-1024' : 'ML-KEM-768') + verTag) + '</span>'
        : '<span class="rtt-pill">' + escHtml('X25519' + verTag) + '</span>';
      var carrierTitle = '';
      if (Array.isArray(s.carrier_details) && s.carrier_details.length > 0) {
        carrierTitle = s.carrier_details.map(function (c) {
          return '#' + c.id + ' ' + (c.transport || 'ws') + ' ' + c.rtt_ms + 'ms (±' + c.jitter_ms + 'ms) q=' + c.queue_len + (c.degraded ? ' [DEGRADED]' : '');
        }).join(' | ');
      }
      return '<tr>' +
        '<th scope="row"><span class="sess-id">' + sid + '</span></th>' +
        '<td>' + renderCipherPill(s.cipher) + '</td>' +
        '<td class="mono">' + trLabel + '</td>' +
        '<td>' + pqBadge + '</td>' +
        '<td title="' + escHtml(carrierTitle) + '">' + renderCarrierDots(s.carriers) + '</td>' +
        '<td class="mono">' + s.streams + '</td>' +
        '<td class="mono">' + s.udp_flows + '</td>' +
        '<td class="mono">' + fmtBytes(s.tx_bytes) + '</td>' +
        '<td class="mono">' + fmtBytes(s.rx_bytes) + '</td>' +
        '<td>' + renderRttPill(s.rtt_ms) + '</td>' +
        '<td class="mono">' + fmtUptime(s.age_sec) + '</td>' +
        '<td><button type="button" class="btn btn-danger" data-kick="' + sid + '">Kick</button></td>' +
        '</tr>';
    }).join('');
  }

  function renderRecentConns(conns) {
    var tb = document.getElementById('recentConnsBody');
    if (!tb) return;
    var filter = getCheckedVal('conn_filter', 'all');
    var list = Array.isArray(conns) ? conns.slice() : [];
    list.sort(function (a, b) { return (b.started_at || 0) - (a.started_at || 0); });
    if (filter === 'blocked') {
      list = list.filter(function (c) { return String(c.status || '').toUpperCase() === 'BLOCKED'; });
    }
    if (list.length === 0) {
      tb.innerHTML = '<tr class="empty-row"><td colspan="5" class="empty-cell">' +
        (filter === 'blocked' ? 'No blocked hosts yet' : 'No recent connections recorded') +
        '</td></tr>';
      return;
    }
    var nowMs = Date.now();
    tb.innerHTML = list.slice(0, 40).map(function (c) {
      var startedMs = c.started_at ? (c.started_at < 1e12 ? c.started_at * 1000 : c.started_at) : 0;
      var ageSec = startedMs ? Math.max(0, Math.floor((nowMs - startedMs) / 1000)) : 0;
      var st = String(c.status || 'OPEN').toUpperCase();
      var statusBadge = st === 'BLOCKED'
        ? '<span class="rtt-pill bad">Blocked</span>'
        : (st === 'OPEN' ? '<span class="rtt-pill good">Open</span>' : '<span class="rtt-pill">Closed</span>');
      return '<tr>' +
        '<th scope="row" class="mono">' + escHtml(c.host || '--') + '</th>' +
        '<td class="mono">' + (c.port || 0) + '</td>' +
        '<td class="mono">' + escHtml(c.transport || 'tcp') + '</td>' +
        '<td>' + statusBadge + '</td>' +
        '<td class="mono">' + (ageSec < 2 ? 'just now' : fmtUptime(ageSec) + ' ago') + '</td>' +
        '</tr>';
    }).join('');
  }

  // ── Status Indicator ────────────────────────────────────────────────────
  function setConnState(state, text) {
    var pill = document.getElementById('statusPill');
    var txt = document.getElementById('statusText');
    pill.setAttribute('data-state', state);
    txt.textContent = text;
  }

  // ── Telemetry Poll Loop ─────────────────────────────────────────────────
  async function poll(isManual) {
    if (inFlight) {
      pendingPoll = true;
      return;
    }
    inFlight = true;
    pendingPoll = false;
    var pollStartedAt = Date.now();
    var refreshBtn = document.getElementById('btnRefresh');
    if (isManual) refreshBtn.classList.add('is-spinning');

    try {
      var r = await fetch(base + '/api/stats', { cache: 'no-store' });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      var d = await r.json();
      failCount = 0;
      setConnState('ok', 'OPERATIONAL');

      var first = !lastData;
      var sc = d.sync_config || d.config || {};
      var staleConfig = lastLocalMutationAt > pollStartedAt;
      if (staleConfig && lastData && lastData.sync_config) {
        d.sync_config = lastData.sync_config;
        sc = d.sync_config;
      }
      lastData = d;

      var fbInp = document.getElementById('fallbackInput');
      if (!fallbackTouched && document.activeElement !== fbInp && typeof d.fallback_default === 'string') {
        fbInp.value = d.fallback_default;
      }

      document.getElementById('verPill').textContent = 'v' + d.version;
      var upStr = fmtUptime(d.uptime_sec);
      document.getElementById('uptimePill').textContent = upStr;
      document.getElementById('ramPill').textContent = d.mem_alloc_mb.toFixed(1) + ' MB';
      document.getElementById('goPill').textContent = String(d.goroutines);

      // KPI Matrix
      document.getElementById('kSessions').textContent = String(d.active_sessions);
      document.getElementById('kCarriers').textContent =
        d.active_carriers + ' carriers · ' + d.active_streams + ' TCP · ' + d.active_udp_flows + ' UDP';

      // v9.0.0 Quantum Orbital Telemetry Banner
      var qSub = document.getElementById('quantumMeshSub');
      var qPQ = document.getElementById('qChipPQ');
      var qV4 = document.getElementById('qChipV4');
      var qCar = document.getElementById('qChipCarriers');
      if (qSub && qPQ && qV4 && qCar) {
        var sessList = d.sessions || [];
        var has1024 = sessList.some(function(x) { return (x.pq_level || '').indexOf('1024') >= 0; });
        var hasPQ = sessList.some(function(x) { return !!x.pq_active; });
        var hasV5 = sessList.some(function(x) { return (x.protocol_version || 0) >= 5; });
        var hasV4 = sessList.some(function(x) { return !!x.transcript_bound; });
        qSub.textContent = d.active_sessions > 0
          ? (d.active_sessions + ' live session(s) · ' + d.active_carriers + ' orbital carriers · ' + (d.live_down_mbps || 0).toFixed(2) + '↓ / ' + (d.live_up_mbps || 0).toFixed(2) + '↑ Mbps')
          : ('Standby · Path ' + (sc.custom_path || '/ws/sync') + ' · Ready for PHANTOM v5 + ML-KEM-1024');
        qPQ.textContent = has1024 ? 'ML-KEM-1024 ✓' : (hasPQ ? 'ML-KEM-768 ✓' : ('PQ ' + (sc.pq_level || '768').toUpperCase()));
        qV4.textContent = hasV5 ? 'PHANTOM v5 ✓' : (hasV4 ? 'HKDF-v4 BOUND ✓' : 'PHANTOM v5 READY');
        qV4.className = (hasV5 || hasV4) ? 'q-chip' : 'q-chip muted';
        qCar.textContent = d.active_carriers + ' CARRIERS';
        qCar.className = d.active_carriers > 0 ? 'q-chip' : 'q-chip muted';
      }

      document.getElementById('kTotal').textContent = fmtBytes(d.total_tx_bytes + d.total_rx_bytes);
      document.getElementById('kTotalSub').textContent =
        'Down ' + fmtBytes(d.total_tx_bytes) + ' · Up ' + fmtBytes(d.total_rx_bytes);

      var hitPct = Math.max(0, Math.min(100, d.dns_cache_hit_pct || 0));
      document.getElementById('kDnsHit').textContent = hitPct.toFixed(1) + '%';
      document.getElementById('kDnsBar').style.width = hitPct.toFixed(1) + '%';
      document.getElementById('kDnsSub').textContent =
        d.dns_queries + ' queries · ' + d.dns_cache_size + ' cached · ' + d.dns_aaaa_filtered + ' AAAA';

      document.getElementById('kRuntime').textContent = upStr;
      document.getElementById('kRuntimeSub').textContent =
        d.mem_alloc_mb.toFixed(1) + ' / ' + d.mem_sys_mb.toFixed(1) + ' MB RAM · ' + d.goroutines + ' goroutines';

      document.getElementById('cacheCountMeta').textContent = d.dns_cache_size + ' cached records';
      var activePath = sc.custom_path || (d.config && (d.config.custom_path || d.config.tunnel_path));
      if (activePath) {
        document.getElementById('tunnelPathPill').textContent = activePath;
      }

      // Live throughput directly from server's smooth 3-second monotonic sliding window
      var txBps = Number.isFinite(d.live_down_bps) ? Math.max(0, d.live_down_bps) : 0;
      var rxBps = Number.isFinite(d.live_up_bps) ? Math.max(0, d.live_up_bps) : 0;
      var downMbps = Number.isFinite(d.live_down_mbps) ? Math.max(0, d.live_down_mbps) : ((txBps * 8) / 1e6);
      var upMbps = Number.isFinite(d.live_up_mbps) ? Math.max(0, d.live_up_mbps) : ((rxBps * 8) / 1e6);

      downSeries.push(downMbps);
      if (downSeries.length > MAX_SAMPLES) downSeries.shift();
      upSeries.push(upMbps);
      if (upSeries.length > MAX_SAMPLES) upSeries.shift();

      var peak = 0;
      for (var i = 0; i < MAX_SAMPLES; i++) {
        var combined = downSeries[i] + upSeries[i];
        if (combined > peak) peak = combined;
      }

      document.getElementById('liveDownMbps').textContent = downMbps.toFixed(2);
      document.getElementById('liveDownRate').textContent = fmtRate(txBps);
      document.getElementById('liveUpMbps').textContent = upMbps.toFixed(2);
      document.getElementById('liveUpRate').textContent = fmtRate(rxBps);
      document.getElementById('livePeakMbps').textContent = peak.toFixed(2);
      document.getElementById('liveTotalMbps').textContent = 'Combined: ' + (downMbps + upMbps).toFixed(2) + ' Mbps';
      drawChart();

      // Sync DNS, Shield & Tunnel Profile controls from server state
      if (!staleConfig) {
        var dnsList = sc.upstream_dns || (d.config && d.config.upstream_dns) || [];
        var dnsStr = dnsList.join(', ');
        document.getElementById('curDnsPill').textContent = dnsStr || 'Direct';

        var presetVal = sc.dns_preset || '';
        if (!presetVal) {
          if (dnsStr.indexOf('94.140.') !== -1) presetVal = 'adguard';
          else if (dnsStr.indexOf('1.1.1.1') !== -1) presetVal = 'cloudflare';
          else if (dnsStr.indexOf('8.8.8.8') !== -1) presetVal = 'google';
        }
        var radios = document.querySelectorAll('input[name="dns_preset"]');
        for (var rIdx = 0; rIdx < radios.length; rIdx++) {
          radios[rIdx].checked = (radios[rIdx].value === presetVal);
        }

        var customDnsInp = document.getElementById('customDnsInput');
        if (sc.custom_dns && document.activeElement !== customDnsInp) {
          customDnsInp.value = sc.custom_dns;
        }
        var adbBlkInp = document.getElementById('adblockBlockInput');
        if (adbBlkInp && document.activeElement !== adbBlkInp && Array.isArray(sc.adblock_block)) {
          adbBlkInp.value = sc.adblock_block.join(', ');
        }
        var adbAlwInp = document.getElementById('adblockAllowInput');
        if (adbAlwInp && document.activeElement !== adbAlwInp && Array.isArray(sc.adblock_allow)) {
          adbAlwInp.value = sc.adblock_allow.join(', ');
        }
        var adbUrlsInp = document.getElementById('adblockCustomUrlsInput');
        if (adbUrlsInp && document.activeElement !== adbUrlsInp && Array.isArray(sc.adblock_custom_urls)) {
          adbUrlsInp.value = sc.adblock_custom_urls.join(', ');
        }

        document.getElementById('chkBlockDot').checked = Boolean(sc.block_dot);
        document.getElementById('chkAdblockSni').checked = Boolean(sc.adblock_sni);

        if (d.adblock_stats) {
          var adbPill = document.getElementById('adblockStatsPill');
          if (adbPill) {
            var cnt = Number(d.adblock_stats.domain_count || 0).toLocaleString();
            var blk = Number(d.adblock_stats.blocked_total || 0).toLocaleString();
            adbPill.textContent = cnt + ' rules · ' + blk + ' blocked' + (d.adblock_stats.refreshing ? ' (updating...)' : '');
          }
        }
        if (d.cf_tunnel) {
          var cfPill = document.getElementById('cfTunnelStatusPill');
          if (cfPill) {
            if (d.cf_tunnel.running) {
              cfPill.dataset.state = 'live';
              cfPill.textContent = 'Connected · ' + (d.cf_tunnel.protocol || 'auto').toUpperCase() + ' · ' + (d.cf_tunnel.source || 'env');
            } else if (d.cf_tunnel.configured) {
              cfPill.dataset.state = 'stopped';
              cfPill.textContent = 'Stopped (' + (d.cf_tunnel.source || 'env') + ')';
            } else {
              cfPill.dataset.state = 'idle';
              cfPill.textContent = d.cf_tunnel.available ? 'Not Configured' : 'cloudflared N/A';
            }
          }
          if (d.cf_tunnel.protocol) {
            setRadioGroup('cf_proto', d.cf_tunnel.protocol);
          }
          var tokHint = document.getElementById('cfTokenHint');
          if (tokHint) {
            var storeLabel = d.cf_tunnel.storage_backend === 'cf_kv'
              ? 'CF KV (E2E Encrypted)'
              : (d.cf_tunnel.storage_backend === 'disk' ? 'Local Disk' : 'Env Only');
            tokHint.textContent = d.cf_tunnel.masked_preview
              ? 'Active (' + d.cf_tunnel.source + ') · ' + storeLabel
              : storeLabel;
          }
          var tokInp = document.getElementById('cfTokenInput');
          if (tokInp && d.cf_tunnel.masked_preview) {
            tokInp.placeholder = 'Paste new CF Tunnel Token to replace current';
          }
          var discWrap = document.getElementById('cfDiscoveredWrap');
          var discList = document.getElementById('cfDiscoveredList');
          var discCnt = document.getElementById('cfDiscoveredCount');
          if (discWrap && discList) {
            var dh = Array.isArray(d.cf_tunnel.discovered_hosts) ? d.cf_tunnel.discovered_hosts : [];
            if (dh.length > 0) {
              discWrap.style.display = 'flex';
              if (discCnt) discCnt.textContent = dh.length + (dh.length === 1 ? ' host' : ' hosts');
              discList.innerHTML = dh.map(function (h) {
                return '<span class="cf-chip">' + escHtml(h) + '</span>';
              }).join('');
            } else {
              discWrap.style.display = 'none';
            }
          }
        }

        syncProfileControls(sc);

        var nextSyncSig = [
          sc.protocol_profile || '',
          sc.cipher || '',
          sc.transport || '',
          sc.ech_enabled ? '1' : '0',
          sc.ech_domain || '',
          sc.pq_enabled ? '1' : '0',
          sc.pq_level || '',
          sc.fake_ip ? '1' : '0',
          sc.block_dot ? '1' : '0',
          sc.adblock_sni ? '1' : '0',
          sc.adblock_preset || '',
          sc.gaming_mode ? '1' : '0',
          sc.auto_heal_ip ? '1' : '0',
          sc.domain_mode || 'main',
          sc.main_domain || '',
          sc.upload_domain || '',
          sc.download_domain || '',
          Array.isArray(sc.adblock_custom_urls) ? sc.adblock_custom_urls.join(',') : '',
          Array.isArray(sc.adblock_block) ? sc.adblock_block.join(',') : '',
          Array.isArray(sc.adblock_allow) ? sc.adblock_allow.join(',') : '',
          sc.dns_preset || '',
          sc.custom_dns || '',
          sc.fingerprint || '',
          sc.padding_mode || '',
          sc.fragment_mode || '',
          sc.frag_delay_ms || 0,
          sc.record_split ? '1' : '0',
          sc.wire_mask ? '1' : '0',
          sc.morph_mode || '',
          sc.redundant_ctrl ? '1' : '0',
          sc.fec_mode || '',
          sc.totp_paths ? '1' : '0',
          sc.zero_rtt ? '1' : '0',
          sc.asymmetric_swarm ? '1' : '0',
          sc.direct_zero_copy ? '1' : '0',
          sc.ua_profile || '',
          sc.custom_referer || '',
          sc.alpn_mode || '',
          sc.quic_mode || '',
          sc.window_profile || '',
          sc.striped_mode || '',
          sc.custom_path || '',
          sc.sni_host || '',
          sc.host_header || '',
          sc.rotate_paths ? '1' : '0',
          sc.chaff_mode || '',
          sc.conn_rotate_sec || 0,
          sc.ping_interval_sec || 0,
          sc.rekey_interval_min || 0,
          sc.dial_timeout_sec || 0,
          sc.auto_return_primary ? '1' : '0',
          sc.filter_aaaa ? '1' : '0',
          sc.session_ttl_sec || 0,
          sc.decoy_url || '',
          sc.idle_power ? '1' : '0',
          sc.carriers || '',
          d.fallback_default || ''
        ].join('|');

        if (first || nextSyncSig !== lastSyncSig) {
          lastSyncSig = nextSyncSig;
          renderLinks();
        }
      } else if (first) {
        renderLinks();
      }

      renderSessions(d.sessions);
      renderRecentConns(d.recent_conns);
      if (isManual) toast('Telemetry refreshed', 'ok');
    } catch (e) {
      failCount++;
      if (failCount >= 3) {
        setConnState('offline', 'OFFLINE');
      } else {
        setConnState('degraded', 'RECONNECTING');
      }
      if (isManual) toast('Failed to fetch server stats', 'error');
    } finally {
      inFlight = false;
      if (isManual) {
        setTimeout(function () { refreshBtn.classList.remove('is-spinning'); }, 220);
      }
      if (pendingPoll) {
        pendingPoll = false;
        poll(false);
      }
    }
  }

  // ── Event Wiring ────────────────────────────────────────────────────────
  document.getElementById('btnRefresh').addEventListener('click', function () {
    poll(true);
  });

  var dnsRadios = document.querySelectorAll('input[name="dns_preset"]');
  for (var i = 0; i < dnsRadios.length; i++) {
    dnsRadios[i].addEventListener('change', function (ev) {
      if (ev.target.checked) setDNS(ev.target.value);
    });
  }

  document.getElementById('customDnsForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var inp = document.getElementById('customDnsInput');
    var val = inp.value.trim();
    if (!val || !inp.checkValidity()) {
      inp.focus();
      toast('Enter a valid DNS host:port (e.g. 9.9.9.9:53)', 'warn');
      return;
    }
    setDNS('custom', val);
  });

  document.getElementById('chkBlockDot').addEventListener('change', function (ev) {
    setFlag('block_dot', ev.target.checked);
  });

  document.getElementById('chkAdblockSni').addEventListener('change', function (ev) {
    setFlag('adblock_sni', ev.target.checked);
  });

  var adbListsForm = document.getElementById('adblockListsForm');
  if (adbListsForm) {
    adbListsForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var blkRaw = (document.getElementById('adblockBlockInput').value || '').trim();
      var alwRaw = (document.getElementById('adblockAllowInput').value || '').trim();
      var urlsRaw = ((document.getElementById('adblockCustomUrlsInput') || {}).value || '').trim();
      var parseList = function (s) {
        return s ? s.split(/[\s,;]+/).map(function (x) { return x.trim().toLowerCase(); }).filter(Boolean) : [];
      };
      var parseUrlList = function (s) {
        return s ? s.split(/[\s,;]+/).map(function (x) { return x.trim(); }).filter(Boolean) : [];
      };
      var payload = { adblock_block: parseList(blkRaw), adblock_allow: parseList(alwRaw), adblock_custom_urls: parseUrlList(urlsRaw) };
      fetch(base + '/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      }).then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      }).then(function (data) {
        if (lastData && data && data.sync_config) {
          lastData.sync_config = data.sync_config;
        }
        toast('Custom AdBlock lists saved & synced', 'ok');
        renderLinks();
        poll(false);
      }).catch(function () {
        toast('Failed to save custom AdBlock lists', 'error');
      });
    });
  }

  document.getElementById('btnFlushDns').addEventListener('click', flushDNS);

  document.getElementById('fallbackForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var val = (document.getElementById('fallbackInput').value || '').trim();
    fallbackTouched = false;
    setSyncField('fallback_url', val, val ? ('Fallback URL (' + val + ')') : 'Fallback URL (Cleared)');
  });

  document.getElementById('fallbackInput').addEventListener('input', function () {
    fallbackTouched = true;
    renderLinks();
  });

  var connFilterRadios = document.querySelectorAll('input[name="conn_filter"]');
  for (var cf = 0; cf < connFilterRadios.length; cf++) {
    connFilterRadios[cf].addEventListener('change', function () {
      if (lastData) renderRecentConns(lastData.recent_conns);
    });
  }

  document.getElementById('cleanIpInput').addEventListener('input', renderLinks);

  var syncGroups = [
    { name: 'protocol_profile', title: 'Protocol Profile' },
    { name: 'cipher', title: 'Cipher' },
    { name: 'transport', title: 'Transport' },
    { name: 'fingerprint', title: 'Fingerprint' },
    { name: 'padding_mode', title: 'Padding' },
    { name: 'fragment_mode', title: 'TLS Fragmentation' },
    { name: 'frag_delay_ms', title: 'Frag Delay' },
    { name: 'ua_profile', title: 'HTTP Persona' },
    { name: 'alpn_mode', title: 'ALPN Mode' },
    { name: 'quic_mode', title: 'QUIC / UDP' },
    { name: 'window_profile', title: 'Chunk & Window' },
    { name: 'striped_mode', title: 'Stream Striping' },
    { name: 'pq_level', title: 'Post-Quantum Level' },
    { name: 'morph_mode', title: 'Traffic Morphing' },
    { name: 'fec_mode', title: 'Adaptive XOR-FEC' },
    { name: 'chaff_mode', title: 'Chaff Mode' },
    { name: 'conn_rotate_sec', title: 'Conn Auto-Rotate' },
    { name: 'ping_interval_sec', title: 'Keepalive Ping' },
    { name: 'rekey_interval_min', title: 'AEAD Rekey' },
    { name: 'dial_timeout_sec', title: 'Dial Timeout' },
    { name: 'session_ttl_sec', title: 'Session Idle TTL' },
    { name: 'carriers', title: 'Carriers' }
  ];
  for (var sg = 0; sg < syncGroups.length; sg++) {
    (function (grp) {
      var inputs = document.querySelectorAll('input[name="' + grp.name + '"]');
      for (var k = 0; k < inputs.length; k++) {
        inputs[k].addEventListener('change', function (ev) {
          if (!ev.target.checked) return;
          var lbl = ev.target.getAttribute('data-label') || ev.target.value;
          setSyncField(grp.name, ev.target.value, grp.title + ' (' + lbl + ')');
        });
      }
    })(syncGroups[sg]);
  }

  document.getElementById('chkIdlePower').addEventListener('change', function (ev) {
    setSyncField('idle_power', ev.target.checked, 'Idle Power (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkRotatePaths').addEventListener('change', function (ev) {
    setSyncField('rotate_paths', ev.target.checked, 'Rotate Paths (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkRecordSplit').addEventListener('change', function (ev) {
    setSyncField('record_split', ev.target.checked, 'SNI Record Split (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkWireMask').addEventListener('change', function (ev) {
    setSyncField('wire_mask', ev.target.checked, 'PSK Wire Masking (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkRedundantCtrl').addEventListener('change', function (ev) {
    setSyncField('redundant_ctrl', ev.target.checked, 'Redundant Express Lane (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkTotpPaths').addEventListener('change', function (ev) {
    setSyncField('totp_paths', ev.target.checked, 'HMAC-TOTP Paths (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkZeroRtt').addEventListener('change', function (ev) {
    setSyncField('zero_rtt', ev.target.checked, '0-RTT Resumption Tickets (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkGamingMode').addEventListener('change', function (ev) {
    setSyncField('gaming_mode', ev.target.checked, 'Gaming Mode (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkAutoHealIp').addEventListener('change', function (ev) {
    setSyncField('auto_heal_ip', ev.target.checked, 'Silent Clean-IP Auto-Heal (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  var dzcEl = document.getElementById('chkDirectZeroCopy');
  if (dzcEl) {
    dzcEl.addEventListener('change', function (ev) {
      setSyncField('direct_zero_copy', ev.target.checked, 'Direct VPS Vision Zero-Copy (' + (ev.target.checked ? 'On' : 'Off') + ')');
    });
  }

  var adbPresetRadios = document.querySelectorAll('input[name="adblock_preset"]');
  for (var ap = 0; ap < adbPresetRadios.length; ap++) {
    adbPresetRadios[ap].addEventListener('change', function (ev) {
      if (ev.target.checked) {
        setSyncField('adblock_preset', ev.target.value, 'AdBlock Preset (' + ev.target.value + ')');
      }
    });
  }

  var btnRefAdb = document.getElementById('btnRefreshAdblock');
  if (btnRefAdb) {
    btnRefAdb.addEventListener('click', function () {
      fetch(base + '/api/adblock/refresh', { method: 'POST' })
        .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
        .then(function () { toast('Refreshing AdBlock filter lists...', 'ok'); setTimeout(function () { poll(false); }, 1500); })
        .catch(function () { toast('Failed to refresh AdBlock lists', 'error'); });
    });
  }

  var domModeRadios = document.querySelectorAll('input[name="domain_mode"]');
  for (var dm = 0; dm < domModeRadios.length; dm++) {
    domModeRadios[dm].addEventListener('change', function (ev) {
      if (ev.target.checked) {
        var v = ev.target.value;
        var splitRow = document.getElementById('splitDomainsRow');
        if (splitRow) splitRow.style.display = v === 'split' ? 'flex' : 'none';
        setSyncField('domain_mode', v, 'Domain Mode (' + (v === 'split' ? 'Split Up+Down' : 'Main 1-Domain') + ')');
      }
    });
  }

  function bindDomainPicks(wrapId, inpId) {
    var wrap = document.getElementById(wrapId);
    var inp = document.getElementById(inpId);
    if (!wrap || !inp) return;
    wrap.addEventListener('click', function (ev) {
      var btn = ev.target.closest('.cf-pick-btn');
      if (!btn) return;
      var val = btn.getAttribute('data-domain') || '';
      var btns = wrap.querySelectorAll('.cf-pick-btn');
      for (var i = 0; i < btns.length; i++) btns[i].classList.remove('is-active');
      btn.classList.add('is-active');
      if (val === '__custom__') {
        inp.classList.add('is-open');
        inp.focus();
      } else {
        inp.classList.remove('is-open');
        inp.value = val;
      }
    });
  }
  bindDomainPicks('mainDomainPicks', 'mainDomainInput');
  bindDomainPicks('uploadDomainPicks', 'uploadDomainInput');
  bindDomainPicks('downloadDomainPicks', 'downloadDomainInput');

  var domForm = document.getElementById('domainRoutingForm');
  if (domForm) {
    domForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      lastLocalMutationAt = Date.now();
      var mainInp = document.getElementById('mainDomainInput');
      var upInp = document.getElementById('uploadDomainInput');
      var dnInp = document.getElementById('downloadDomainInput');
      var mainD = (mainInp.value || '').trim();
      var upD = (upInp.value || '').trim();
      var dnD = (dnInp.value || '').trim();
      mainInp.classList.remove('is-open');
      upInp.classList.remove('is-open');
      dnInp.classList.remove('is-open');
      var poolRaw = (document.getElementById('domainPoolInput').value || '').trim();
      var poolArr = poolRaw ? poolRaw.split(/[\s,;]+/).map(function (x) { return x.trim().toLowerCase(); }).filter(Boolean) : [];
      var modeVal = getCheckedVal('domain_mode', 'main');
      fetch(base + '/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain_mode: modeVal,
          main_domain: mainD,
          upload_domain: upD,
          download_domain: dnD,
          domain_pool: poolArr
        })
      }).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
        .then(function (res) {
          if (lastData && res && res.sync_config) {
            lastData.sync_config = res.sync_config;
            syncProfileControls(res.sync_config);
            renderLinks();
          }
          toast('Domains saved & synced to clients', 'ok');
          poll(false);
        }).catch(function () { toast('Failed to save domains', 'error'); });
    });
  }

  function postTunnelAction(payload, okMsg) {
    fetch(base + '/api/tunnel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
      .then(function () {
        var inp = document.getElementById('cfTokenInput');
        if (inp) inp.value = '';
        toast(okMsg, 'ok');
        setTimeout(function () { poll(false); }, 800);
        setTimeout(function () { poll(false); }, 2500);
        setTimeout(function () { poll(false); }, 5000);
      }).catch(function () { toast('Failed to update Cloudflare Tunnel', 'error'); });
  }

  var cfForm = document.getElementById('cfTunnelForm');
  if (cfForm) {
    cfForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var tok = (document.getElementById('cfTokenInput').value || '').trim();
      var proto = getCheckedVal('cf_proto', 'quic');
      postTunnelAction({ action: 'save', token: tok, protocol: proto }, tok ? 'Cloudflare Tunnel token saved & started' : 'Cloudflare Tunnel protocol applied');
    });
  }
  var btnRestartCf = document.getElementById('btnRestartCfTunnel');
  if (btnRestartCf) {
    btnRestartCf.addEventListener('click', function () {
      postTunnelAction({ action: 'restart' }, 'Cloudflare Tunnel restarted');
    });
  }
  var btnClearCf = document.getElementById('btnClearCfTunnel');
  if (btnClearCf) {
    btnClearCf.addEventListener('click', function () {
      postTunnelAction({ action: 'clear' }, 'Cleared dashboard override (using env if set)');
    });
  }

  document.getElementById('chkFilterAaaa').addEventListener('change', function (ev) {
    setSyncField('filter_aaaa', ev.target.checked, 'IPv6 AAAA Filter (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkFakeIp').addEventListener('change', function (ev) {
    setSyncField('fake_ip', ev.target.checked, 'FakeIP Instant DNS (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkAutoReturn').addEventListener('change', function (ev) {
    setSyncField('auto_return_primary', ev.target.checked, 'Auto-Return Primary (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkPqEnabled').addEventListener('change', function (ev) {
    setSyncField('pq_enabled', ev.target.checked, 'Post-Quantum ML-KEM-768 (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('chkEchEnabled').addEventListener('change', function (ev) {
    setSyncField('ech_enabled', ev.target.checked, 'TLS 1.3 ECH (' + (ev.target.checked ? 'On' : 'Off') + ')');
  });

  document.getElementById('echDomainForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var val = (document.getElementById('echDomainInput').value || '').trim() || 'auto';
    setSyncField('ech_domain', val, 'ECH Domain (' + val + ')');
  });

  document.getElementById('sniHostForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    lastLocalMutationAt = Date.now();
    var sniVal = (document.getElementById('sniHostInput').value || '').trim();
    var hostVal = (document.getElementById('hostHeaderInput').value || '').trim();
    var refVal = (document.getElementById('refererInput').value || '').trim();
    try {
      var r = await fetch(base + '/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sni_host: sniVal, host_header: hostVal, custom_referer: refVal })
      });
      if (!r.ok) {
        toast('Failed to sync SNI / Host / Referer', 'error');
        return;
      }
      var res = await r.json();
      if (lastData && res && res.sync_config) {
        lastData.sync_config = res.sync_config;
        syncProfileControls(res.sync_config);
        renderLinks();
      }
      toast('Synced SNI, Host & Referer to server & clients', 'ok');
      poll(false);
    } catch (e) {
      toast('Network error syncing SNI / Host / Referer', 'error');
    }
  });

  document.getElementById('decoyUrlForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var val = (document.getElementById('decoyUrlInput').value || '').trim();
    setSyncField('decoy_url', val, val ? ('Decoy Proxy (' + val + ')') : 'Decoy Proxy (Default HTML)');
  });

  function applyCustomPath(raw) {
    var val = (raw || '').trim();
    if (!val) {
      toast('Enter a camouflage path (e.g. /ws/sync)', 'warn');
      return;
    }
    if (val.charAt(0) !== '/') val = '/' + val;
    val = val.replace(/\/+$/, '');
    if (!val || val === '/health' || !/^\/[a-zA-Z0-9._~/-]+$/.test(val)) {
      toast('Invalid camouflage path (avoid /health or spaces)', 'warn');
      return;
    }
    var inp = document.getElementById('customPathInput');
    if (inp) inp.value = val;
    updatePathPresetHighlights(val);
    setSyncField('custom_path', val, 'Camouflage Path (' + val + ')');
  }

  document.getElementById('customPathForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var inp = document.getElementById('customPathInput');
    applyCustomPath(inp ? inp.value : '');
  });

  var pathPresetBtns = document.querySelectorAll('[data-path-preset]');
  for (var pp = 0; pp < pathPresetBtns.length; pp++) {
    pathPresetBtns[pp].addEventListener('click', function (ev) {
      var presetPath = ev.currentTarget.getAttribute('data-path-preset');
      applyCustomPath(presetPath);
    });
  }

  var modeRadios = document.querySelectorAll('input[name="prov_mode"]');
  for (var m = 0; m < modeRadios.length; m++) {
    modeRadios[m].addEventListener('change', renderLinks);
  }

  document.getElementById('btnToggleSecret').addEventListener('click', function () {
    secretVisible = !secretVisible;
    this.setAttribute('aria-pressed', secretVisible ? 'true' : 'false');
    document.getElementById('secretBtnLabel').textContent = secretVisible ? 'Hide Secret' : 'Show Secret';
    renderLinks();
  });

  document.getElementById('btnCopyProv').addEventListener('click', function () {
    var mode = getProvisionMode();
    var text = mode === 'android' ? rawAndroidUri : rawCliCmd;
    if (!text) {
      toast('Payload not ready yet', 'warn');
      return;
    }
    var msg = mode === 'android' ? 'Copied Android aether:// link' : 'Copied Laptop CLI command';
    var copyLabel = document.getElementById('copyBtnLabel');

    function onCopied() {
      copyLabel.textContent = 'Copied';
      toast(msg, 'ok');
      setTimeout(function () { copyLabel.textContent = 'Copy'; }, 1600);
    }

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(onCopied).catch(function () {
        toast('Clipboard permission denied', 'error');
      });
    } else {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
        onCopied();
      } catch (e) {
        toast('Unable to copy to clipboard', 'error');
      }
      ta.remove();
    }
  });

  document.getElementById('sessBody').addEventListener('click', function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest('button[data-kick]') : null;
    if (!btn) return;
    kickSession(btn.getAttribute('data-kick'), btn);
  });

  // ── Init ────────────────────────────────────────────────────────────────
  resizeChart();
  ensureProvisionPsk();
  poll(false);
  setInterval(function () {
    if (!document.hidden) poll(false);
  }, POLL_MS);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) poll(false);
  });
})();
</script>
</body>
</html>`
