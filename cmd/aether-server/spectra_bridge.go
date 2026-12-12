package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aether-vpn/aether/core/adblock"
	"github.com/aether-vpn/aether/core/netguard"
	"github.com/aether-vpn/aether/core/session"
	"github.com/aether-vpn/aether/core/spectra"
)

func (s *Server) initSpectraServer() {
	s.spectraSrv = spectra.NewServer(
		s.psk,
		s.serveDecoy,
		s.handleSpectraStream,
		s.handleSpectraUDP,
		s.handleSpectraSync,
		func() time.Duration {
			s.cfgMu.RLock()
			sec := s.sessionTTLSec
			s.cfgMu.RUnlock()
			if sec < 30 {
				sec = 90
			}
			return time.Duration(sec) * time.Second
		},
	)
	s.spectraSrv.SetOnSessionStart(func(sess *spectra.ServerSession) {
		cfg := s.getSyncConfig()
		sess.SetGamingMode(cfg.GamingMode)
		if !sess.HasClientTuning() {
			sess.SetPaddingMode(cfg.PaddingMode)
			sess.SetMorphMode(cfg.MorphMode)
			sess.SetWindowProfile(cfg.WindowProfile)
			go func() {
				time.Sleep(150 * time.Millisecond)
				s.cfgMu.RLock()
				modified := s.cfgModified
				s.cfgMu.RUnlock()
				if !modified {
					return
				}
				if raw, err := json.Marshal(s.getSyncConfig()); err == nil {
					_ = sess.SendConfigSync(raw)
				}
			}()
		}
	})

	// Optional Direct VPS Mode listeners (silent no-op on Railway / Render / CF Tunnel PaaS!).
	directCtx, directCancel := context.WithCancel(context.Background())
	go func() {
		<-s.stopCh
		directCancel()
	}()
	realityDest := strings.TrimSpace(os.Getenv("REALITY_DEST"))
	if realityDest == "" {
		realityDest = "www.microsoft.com:443"
	}
	coverSNI := strings.TrimSpace(os.Getenv("REALITY_SNI"))
	if coverSNI == "" {
		if h, _, err := net.SplitHostPort(realityDest); err == nil && h != "" {
			coverSNI = h
		} else {
			coverSNI = "www.microsoft.com"
		}
	}
	if udpAddr := strings.TrimSpace(os.Getenv("DIRECT_UDP_ADDR")); udpAddr != "" {
		if _, err := s.spectraSrv.StartDirectQUIC(directCtx, udpAddr, coverSNI); err != nil && os.Getenv("DEBUG_LOGS") == "1" {
			log.Printf("[spectra] direct QUIC listen %s failed: %v", udpAddr, err)
		}
	}
	if tlsAddr := strings.TrimSpace(os.Getenv("DIRECT_TLS_ADDR")); tlsAddr != "" {
		if _, err := s.spectraSrv.StartDirectReality(directCtx, tlsAddr, realityDest, coverSNI); err != nil && os.Getenv("DEBUG_LOGS") == "1" {
			log.Printf("[spectra] direct REALITY listen %s failed: %v", tlsAddr, err)
		}
	}
}

func (s *Server) handleSpectraStream(ctx context.Context, sess *spectra.ServerSession, st *spectra.Stream, addr spectra.Address) {
	defer st.Close()
	s.cfgMu.RLock()
	blockDoT := s.blockDoT
	dialTimeoutSec := s.dialTimeoutSec
	s.cfgMu.RUnlock()
	blocker := s.activeBlocker()
	if dialTimeoutSec < 3 {
		dialTimeoutSec = 10
	}
	if blockDoT && addr.Port == 853 {
		if sess != nil {
			sess.RecordBlockedConn(addr.Host, addr.Port)
		}
		return
	}

	var firstChunk []byte
	if blocker != nil && blocker.Enabled() {
		if blocker.IsBlocked(addr.Host) {
			s.adblockMgr.RecordBlocked(addr.Host)
			if sess != nil {
				sess.RecordBlockedConn(addr.Host, addr.Port)
			}
			return
		}
		if addr.Port == 443 && net.ParseIP(addr.Host) != nil {
			peekBuf := make([]byte, 2048)
			_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := st.Read(peekBuf)
			_ = st.SetReadDeadline(time.Time{})
			if err != nil {
				return
			}
			firstChunk = peekBuf[:n]
			if sni, ok := adblock.ExtractTLSSNI(firstChunk); ok && blocker.IsBlocked(sni) {
				s.adblockMgr.RecordBlocked(sni)
				if sess != nil {
					sess.RecordBlockedConn(sni, addr.Port)
				}
				return
			}
		}
	}

	dialDur := time.Duration(dialTimeoutSec) * time.Second
	dialCtx, cancel := context.WithTimeout(ctx, dialDur)
	defer cancel()

	remote, err := s.guard.DialTCP(dialCtx, addr.Host, addr.Port, dialDur)
	if err != nil {
		return
	}
	stopWatch := context.AfterFunc(ctx, func() { _ = remote.Close() })
	defer stopWatch()

	if len(firstChunk) > 0 {
		if _, err := remote.Write(firstChunk); err != nil {
			_ = remote.Close()
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		_, cerr := io.CopyBuffer(remote, st, *bufPtr)
		if cerr != nil {
			_ = remote.Close()
			_ = st.Close()
			return
		}
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		_, cerr := io.CopyBuffer(st, remote, *bufPtr)
		if cerr != nil {
			_ = remote.Close()
			_ = st.Close()
			return
		}
		if err := st.CloseWrite(); err != nil {
			_ = remote.Close()
			_ = st.Close()
		}
	}()

	wg.Wait()
	_ = remote.Close()
}

func (s *Server) handleSpectraUDP(sess *spectra.ServerSession, flowID uint32, addr spectra.Address, payload []byte) {
	s.cfgMu.RLock()
	blockDoT := s.blockDoT
	upstreams := s.upstreamDNS
	quicMode := s.quicMode
	s.cfgMu.RUnlock()
	blocker := s.activeBlocker()

	if blockDoT && addr.Port == 853 {
		return
	}
	if addr.Port == 53 && len(upstreams) > 0 {
		qCopy := append([]byte(nil), payload...)
		go s.resolveUDP53Reply(qCopy, upstreams,
			func(qname string) { sess.RecordBlockedConn(qname, 53) },
			func(resp []byte) { _ = sess.SendUDP(flowID, addr.Host, addr.Port, resp) },
		)
		return
	}
	if blocker != nil && blocker.Enabled() && net.ParseIP(addr.Host) == nil && blocker.IsBlocked(addr.Host) {
		s.adblockMgr.RecordBlocked(addr.Host)
		sess.RecordBlockedConn(addr.Host, addr.Port)
		return
	}
	if quicMode == "dns_only" || (quicMode == "force_tcp" && addr.Port == 443) || (quicMode == "auto" && addr.Port == 443 && !sess.DatagramActive()) {
		return
	}

	// Fast-path: reuse cached destination & Full-Cone NAT socket with zero goroutine spawn!
	sid := sess.ID()
	s.spectraUDPMu.Lock()
	if flows := s.spectraUDP[sid]; flows != nil {
		if relay, ok := flows[flowID]; ok && relay.dstAddr != nil && relay.dstHost == addr.Host && relay.dstPort == addr.Port {
			relay.lastActive = time.Now()
			dst := relay.dstAddr
			conn := relay.conn
			s.spectraUDPMu.Unlock()
			_, _ = conn.WriteToUDP(payload, dst)
			return
		}
	}
	s.spectraUDPMu.Unlock()

	if parsed := net.ParseIP(addr.Host); parsed != nil {
		if !s.guard.AllowPrivate && netguard.IsBlockedIP(parsed) {
			return
		}
		s.sendValidatedSpectraUDP(sess, flowID, addr.Host, addr.Port, parsed, payload)
		return
	}

	pktCopy := append([]byte(nil), payload...)
	go func() {
		ctx, cancel := context.WithTimeout(sess.Context(), 4*time.Second)
		defer cancel()
		ip, err := s.guard.ResolveAndValidate(ctx, addr.Host)
		if err != nil {
			return
		}
		s.sendValidatedSpectraUDP(sess, flowID, addr.Host, addr.Port, ip, pktCopy)
	}()
}

func (s *Server) sendValidatedSpectraUDP(sess *spectra.ServerSession, flowID uint32, host string, port uint16, ip net.IP, payload []byte) {
	dst := &net.UDPAddr{IP: ip, Port: int(port)}
	sid := sess.ID()

	s.spectraUDPMu.Lock()
	if s.spectraUDP == nil {
		s.spectraUDP = make(map[[16]byte]map[uint32]*udpRelay, 32)
	}
	if s.spectraUDPWatched == nil {
		s.spectraUDPWatched = make(map[[16]byte]struct{}, 32)
	}
	flows := s.spectraUDP[sid]
	if flows == nil {
		flows = make(map[uint32]*udpRelay, 16)
		s.spectraUDP[sid] = flows
	}
	if _, watched := s.spectraUDPWatched[sid]; !watched {
		s.spectraUDPWatched[sid] = struct{}{}
		go func(id [16]byte, sctx context.Context) {
			<-sctx.Done()
			s.closeSpectraSessionUDP(id)
		}(sid, sess.Context())
	}
	relay, ok := flows[flowID]
	if !ok {
		if len(flows) >= maxServerUDP {
			s.spectraUDPMu.Unlock()
			return
		}
		udpConn, err := net.ListenUDP("udp", nil)
		if err != nil {
			s.spectraUDPMu.Unlock()
			return
		}
		_ = udpConn.SetReadBuffer(1 << 20)
		_ = udpConn.SetWriteBuffer(1 << 20)
		rctx, rcancel := context.WithCancel(sess.Context())
		relay = &udpRelay{
			conn:       udpConn,
			lastActive: time.Now(),
			cancel:     rcancel,
			dstHost:    host,
			dstPort:    port,
			dstAddr:    dst,
		}
		flows[flowID] = relay
		go s.spectraUDPReadLoop(rctx, sess, sid, flowID, relay)
	} else {
		relay.lastActive = time.Now()
		relay.dstHost = host
		relay.dstPort = port
		relay.dstAddr = dst
	}
	conn := relay.conn
	s.spectraUDPMu.Unlock()

	_, _ = conn.WriteToUDP(payload, dst)
}

func (s *Server) spectraUDPReadLoop(ctx context.Context, sess *spectra.ServerSession, sid [16]byte, flowID uint32, relay *udpRelay) {
	defer func() {
		relay.cancel()
		_ = relay.conn.Close()
		s.spectraUDPMu.Lock()
		if flows := s.spectraUDP[sid]; flows != nil && flows[flowID] == relay {
			delete(flows, flowID)
			if len(flows) == 0 {
				delete(s.spectraUDP, sid)
			}
		}
		s.spectraUDPMu.Unlock()
	}()

	buf := make([]byte, 16*1024)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = relay.conn.SetReadDeadline(time.Now().Add(serverUDPIdleTTL))
		n, src, err := relay.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if src == nil || (!s.guard.AllowPrivate && netguard.IsBlockedIP(src.IP)) {
			continue
		}
		s.spectraUDPMu.Lock()
		relay.lastActive = time.Now()
		s.spectraUDPMu.Unlock()
		_ = sess.SendUDP(flowID, src.IP.String(), uint16(src.Port), buf[:n])
	}
}

func (s *Server) closeSpectraSessionUDP(sid [16]byte) {
	s.spectraUDPMu.Lock()
	flows := s.spectraUDP[sid]
	delete(s.spectraUDP, sid)
	delete(s.spectraUDPWatched, sid)
	s.spectraUDPMu.Unlock()
	for _, r := range flows {
		r.cancel()
		_ = r.conn.Close()
	}
}

func (s *Server) activeSpectraUDPFlowsFor(sid [16]byte) int {
	s.spectraUDPMu.Lock()
	n := len(s.spectraUDP[sid])
	s.spectraUDPMu.Unlock()
	return n
}

func (s *Server) handleSpectraSync(sess *spectra.ServerSession, payload []byte) {
	if len(payload) == 0 {
		return
	}
	var req struct {
		Pull bool `json:"pull"`
	}
	if json.Unmarshal(payload, &req) == nil && req.Pull {
		if raw, err := json.Marshal(s.getSyncConfig()); err == nil {
			_ = sess.SendConfigSync(raw)
		}
		return
	}
	var patch SyncPatch
	if err := json.Unmarshal(payload, &patch); err != nil {
		return
	}
	updated, err := s.applySyncPatch(patch, sess.ID(), true, false)
	if err == nil {
		updated.SyncAckSeq = patch.SyncSeq
		if raw, merr := json.Marshal(updated); merr == nil {
			_ = sess.SendConfigSync(raw)
		}
	}
}
