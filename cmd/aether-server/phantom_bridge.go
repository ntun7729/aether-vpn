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
}

func (s *Server) handlePhantomStream(ctx context.Context, _ *phantom.Session, st *phantom.Stream, addr phantom.Address, initData []byte) {
	defer st.Close()
	s.cfgMu.RLock()
	blockDoT := s.blockDoT
	adblockSNI := s.adblockSNI
	blocker := s.blocker
	dialTimeoutSec := s.dialTimeoutSec
	s.cfgMu.RUnlock()
	if dialTimeoutSec < 3 {
		dialTimeoutSec = 10
	}
	if blockDoT && addr.Port == 853 {
		return
	}

	var firstChunk []byte
	if len(initData) > 0 {
		firstChunk = initData
	}
	if adblockSNI && blocker != nil {
		if blocker.IsBlocked(addr.Host) {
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
		_, _ = io.CopyBuffer(remote, st, *bufPtr)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(st, remote, *bufPtr)
		_ = st.CloseWrite()
	}()

	wg.Wait()
	_ = remote.Close()
}

func (s *Server) handlePhantomUDP(sess *phantom.Session, flowID uint32, addr phantom.Address, payload []byte) {
	s.cfgMu.RLock()
	blockDoT := s.blockDoT
	adblockSNI := s.adblockSNI
	blocker := s.blocker
	upstreams := s.upstreamDNS
	quicMode := s.quicMode
	s.cfgMu.RUnlock()

	if blockDoT && addr.Port == 853 {
		return
	}

	if addr.Port == 53 && len(upstreams) > 0 {
		qCopy := append([]byte(nil), payload...)
		go s.resolveUDP53Reply(qCopy, upstreams, nil, func(resp []byte) {
			_ = sess.SendUDP(flowID, addr.Host, addr.Port, resp)
		})
		return
	}

	if quicMode == "dns_only" || (quicMode == "force_tcp" && addr.Port == 443) {
		return
	}
	if adblockSNI && blocker != nil && net.ParseIP(addr.Host) == nil && blocker.IsBlocked(addr.Host) {
		return
	}

	pktCopy := append([]byte(nil), payload...)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		var ip net.IP
		if parsed := net.ParseIP(addr.Host); parsed != nil {
			if !s.guard.AllowPrivate && netguard.IsBlockedIP(parsed) {
				return
			}
			ip = parsed
		} else {
			var err error
			ip, err = s.guard.ResolveAndValidate(ctx, addr.Host)
			if err != nil {
				return
			}
		}
		conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: int(addr.Port)})
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := conn.Write(pktCopy); err != nil {
			return
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err == nil && n > 0 {
			_ = sess.SendUDP(flowID, addr.Host, addr.Port, buf[:n])
		}
	}()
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
	_, _ = s.applySyncPatch(patch, sess.ID(), true, false)
}
