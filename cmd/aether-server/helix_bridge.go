package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/aether-vpn/aether/core/carrier"
)

// serveHelixRoute serves Aether-Helix v2 Auto-Adaptive Multi-Strand Full-Duplex carriers on /helix (and TOTP /helix).
//   - Non-WebSocket probes receive the stealth decoy HTML (200 OK) with zero VPN info leak.
//   - Strand A (?h=<id>&s=a) creates the HelixCarrier and binds it into the session handshake path.
//   - Bulk Strands B0..B2 (?h=<id>&s=b|b1|b2&sig=<hmac>) verify per-strand HMAC(PSK, id, strand) and attach
//     to the existing HelixCarrier; handler returns immediately after Upgrade hijack (zero parked goroutine leak!).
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

	if carrier.HelixBulkSlotIndex(strand) >= 0 {
		sig := strings.TrimSpace(r.URL.Query().Get("sig"))
		var gen uint64
		if gStr := strings.TrimSpace(r.URL.Query().Get("g")); gStr != "" {
			parsedGen, err := strconv.ParseUint(gStr, 10, 64)
			if err != nil {
				s.serveDecoy(w, r)
				return
			}
			gen = parsedGen
		}
		if !carrier.VerifyHelixBindMACForStrandGen(s.psk, hid, strand, gen, sig) {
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
		// gorilla/websocket hijacks the underlying TCP conn; readStrandLoop now owns conn's lifecycle cleanly!
		if err := hc.AttachServerStrandGen(strand, gen, conn); err != nil {
			_ = conn.Close()
		}
		return
	}

	s.xhttpMu.Lock()
	tooMany := len(s.helixMap) >= maxActiveCarriers && s.helixMap[hid] == nil
	s.xhttpMu.Unlock()
	if tooMany {
		s.serveDecoy(w, r)
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	hc, err := carrier.NewServerHelixCarrier(conn, s.psk, hid, carrier.Endpoint{
		Name:      r.RemoteAddr,
		Transport: "helix",
	})
	if err != nil {
		_ = conn.Close()
		return
	}

	s.xhttpMu.Lock()
	if _, dup := s.helixMap[hid]; !dup && len(s.helixMap) >= maxActiveCarriers {
		s.xhttpMu.Unlock()
		_ = hc.Close()
		return
	}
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
