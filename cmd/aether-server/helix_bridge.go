package main

import (
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/aether-vpn/aether/core/carrier"
)

// serveHelixRoute serves Aether-Helix Dual-Strand Asymmetric Full-Duplex carriers on /helix (and TOTP /helix).
//   - Non-WebSocket probes receive the stealth decoy HTML (200 OK) with zero VPN info leak.
//   - Strand A (?h=<id>&s=a) creates the HelixCarrier and binds it into the session handshake path.
//   - Strand B (?h=<id>&s=b&sig=<hmac>) verifies HMAC(PSK, id) and attaches as the dedicated Bulk TCP socket.
func (s *Server) serveHelixRoute(w http.ResponseWriter, r *http.Request) {
	if !websocket.IsWebSocketUpgrade(r) {
		s.serveDecoy(w, r)
		return
	}
	hid := strings.TrimSpace(r.URL.Query().Get("h"))
	strand := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("s")))
	if len(hid) < 16 || len(hid) > 64 {
		s.serveDecoy(w, r)
		return
	}

	if strand == "b" {
		sig := strings.TrimSpace(r.URL.Query().Get("sig"))
		if !carrier.VerifyHelixBindMAC(s.psk, hid, sig) {
			s.serveDecoy(w, r)
			return
		}
		s.xhttpMu.Lock()
		hc := s.helixMap[hid]
		s.xhttpMu.Unlock()
		if hc == nil || hc.IsClosed() {
			s.serveDecoy(w, r)
			return
		}
		conn, err := s.upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		if err := hc.AttachServerStrandB(conn); err != nil {
			_ = conn.Close()
			return
		}
		// Keep HTTP handler goroutine alive cleanly until Strand B or Helix carrier closes
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-t.C:
				if hc.IsClosed() {
					return
				}
			}
		}
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	hc, err := carrier.NewServerHelixCarrier(conn, s.psk, hid, carrier.Endpoint{
		Name:      r.RemoteAddr,
		Transport: "helix",
	})
	if err != nil {
		_ = conn.Close()
		return
	}

	s.xhttpMu.Lock()
	if prev := s.helixMap[hid]; prev != nil {
		go func(old *carrier.HelixCarrier) { _ = old.Close() }(prev)
	}
	s.helixMap[hid] = hc
	s.xhttpMu.Unlock()

	defer func() {
		s.xhttpMu.Lock()
		if s.helixMap[hid] == hc {
			delete(s.helixMap, hid)
		}
		s.xhttpMu.Unlock()
		_ = hc.Close()
	}()

	s.serveCarrier(hc)
}
