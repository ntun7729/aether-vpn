package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"sync"
	"time"

	"github.com/aether-vpn/aether/core/adblock"
	"github.com/aether-vpn/aether/core/netguard"
	"github.com/aether-vpn/aether/core/phantom"
	"github.com/aether-vpn/aether/core/session"
)

func (s *Server) initPhantomServer() {
	s.phantomSrv = phantom.NewServer(
		s.psk,
		s.serveDecoy,
		s.handlePhantomStream,
		s.handlePhantomUDP,
		s.handlePhantomSync,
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
	s.phantomSrv.SetOnSessionStart(func(sess *phantom.Session) {
		// If client supplied authenticated per-session handshake tuning, keep it intact!
		if !sess.HasClientTuning() {
			cfg := s.getSyncConfig()
			sess.SetPaddingMode(cfg.PaddingMode)
			sess.SetMorphMode(cfg.MorphMode)
			sess.SetWindowProfile(cfg.WindowProfile)
			sess.SetStripedMode(cfg.StripedMode)
			sess.SetFECMode(cfg.FECMode)
			sess.SetRedundantCtrl(cfg.RedundantCtrl)
			sess.SetAsymmetricSwarm(cfg.AsymmetricSwarm)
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
}

func (s *Server) handlePhantomStream(ctx context.Context, sess *phantom.Session, st *phantom.Stream, addr phantom.Address, initData []byte) {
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
	if len(initData) > 0 {
		firstChunk = initData
	}
	if blocker != nil && blocker.Enabled() {
		if blocker.IsBlocked(addr.Host) {
			s.adblockMgr.RecordBlocked(addr.Host)
			if sess != nil {
				sess.RecordBlockedConn(addr.Host, addr.Port)
			}
			return
		}
		if addr.Port == 443 && net.ParseIP(addr.Host) != nil {
			if len(firstChunk) == 0 {
				peekBuf := make([]byte, 2048)
				_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := st.Read(peekBuf)
				_ = st.SetReadDeadline(time.Time{})
				if err != nil {
					return
				}
				firstChunk = peekBuf[:n]
			}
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
			// Client CellReset or write error -> immediately close remote to halt speedtest/video downloads!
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

func (s *Server) handlePhantomUDP(sess *phantom.Session, flowID uint32, addr phantom.Address, payload []byte) {
	s.cfgMu.RLock()
	blockDoT := s.blockDoT
	upstreams := s.upstreamDNS
	quicMode := s.quicMode
	s.cfgMu.RUnlock()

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

	blocker := s.activeBlocker()
	if blocker != nil && blocker.Enabled() && net.ParseIP(addr.Host) == nil && blocker.IsBlocked(addr.Host) {
		s.adblockMgr.RecordBlocked(addr.Host)
		sess.RecordBlockedConn(addr.Host, addr.Port)
		return
	}
	if quicMode == "dns_only" || ((quicMode == "force_tcp" || quicMode == "auto") && addr.Port == 443) {
		return
	}

	// Fast-path: reuse cached destination & Full-Cone NAT socket with zero goroutine spawn!
	sid := sess.ID()
	s.phantomUDPMu.Lock()
	if flows := s.phantomUDP[sid]; flows != nil {
		if relay, ok := flows[flowID]; ok && relay.dstAddr != nil && relay.dstHost == addr.Host && relay.dstPort == addr.Port {
			relay.lastActive = time.Now()
			dst := relay.dstAddr
			conn := relay.conn
			s.phantomUDPMu.Unlock()
			_, _ = conn.WriteToUDP(payload, dst)
			return
		}
	}
	s.phantomUDPMu.Unlock()

	if parsed := net.ParseIP(addr.Host); parsed != nil {
		if !s.guard.AllowPrivate && netguard.IsBlockedIP(parsed) {
			return
		}
		s.sendValidatedPhantomUDP(sess, flowID, addr.Host, addr.Port, parsed, payload)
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
		s.sendValidatedPhantomUDP(sess, flowID, addr.Host, addr.Port, ip, pktCopy)
	}()
}

// sendValidatedPhantomUDP maintains persistent Full-Cone NAT UDP sockets per (sessionID, flowID)
// so QUIC-over-VPN, gaming, WebRTC, and multi-packet UDP flows work reliably on standalone PHANTOM!
func (s *Server) sendValidatedPhantomUDP(sess *phantom.Session, flowID uint32, host string, port uint16, ip net.IP, payload []byte) {
	dst := &net.UDPAddr{IP: ip, Port: int(port)}
	sid := sess.ID()

	s.phantomUDPMu.Lock()
	if s.phantomUDP == nil {
		s.phantomUDP = make(map[[16]byte]map[uint32]*udpRelay, 32)
	}
	if s.phantomUDPWatched == nil {
		s.phantomUDPWatched = make(map[[16]byte]struct{}, 32)
	}
	flows := s.phantomUDP[sid]
	if flows == nil {
		flows = make(map[uint32]*udpRelay, 16)
		s.phantomUDP[sid] = flows
	}
	if _, watched := s.phantomUDPWatched[sid]; !watched {
		s.phantomUDPWatched[sid] = struct{}{}
		go func(id [16]byte, sctx context.Context) {
			<-sctx.Done()
			s.closePhantomSessionUDP(id)
		}(sid, sess.Context())
	}
	relay, ok := flows[flowID]
	if !ok {
		if len(flows) >= maxServerUDP {
			s.phantomUDPMu.Unlock()
			return
		}
		udpConn, err := net.ListenUDP("udp", nil)
		if err != nil {
			s.phantomUDPMu.Unlock()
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
		go s.phantomUDPReadLoop(rctx, sess, sid, flowID, relay)
	} else {
		relay.lastActive = time.Now()
		relay.dstHost = host
		relay.dstPort = port
		relay.dstAddr = dst
	}
	conn := relay.conn
	s.phantomUDPMu.Unlock()

	_, _ = conn.WriteToUDP(payload, dst)
}

func (s *Server) phantomUDPReadLoop(ctx context.Context, sess *phantom.Session, sid [16]byte, flowID uint32, relay *udpRelay) {
	defer func() {
		relay.cancel()
		_ = relay.conn.Close()
		s.phantomUDPMu.Lock()
		if flows := s.phantomUDP[sid]; flows != nil && flows[flowID] == relay {
			delete(flows, flowID)
			if len(flows) == 0 {
				delete(s.phantomUDP, sid)
			}
		}
		s.phantomUDPMu.Unlock()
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
		s.phantomUDPMu.Lock()
		relay.lastActive = time.Now()
		s.phantomUDPMu.Unlock()
		_ = sess.SendUDP(flowID, src.IP.String(), uint16(src.Port), buf[:n])
	}
}

func (s *Server) closePhantomSessionUDP(sid [16]byte) {
	s.phantomUDPMu.Lock()
	flows := s.phantomUDP[sid]
	delete(s.phantomUDP, sid)
	delete(s.phantomUDPWatched, sid)
	s.phantomUDPMu.Unlock()
	for _, r := range flows {
		r.cancel()
		_ = r.conn.Close()
	}
}

func (s *Server) activePhantomUDPFlowsFor(sid [16]byte) int {
	s.phantomUDPMu.Lock()
	n := len(s.phantomUDP[sid])
	s.phantomUDPMu.Unlock()
	return n
}

func (s *Server) activePhantomUDPFlows() int {
	s.phantomUDPMu.Lock()
	defer s.phantomUDPMu.Unlock()
	total := 0
	for _, flows := range s.phantomUDP {
		total += len(flows)
	}
	return total
}

func (s *Server) handlePhantomSync(sess *phantom.Session, payload []byte) {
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
