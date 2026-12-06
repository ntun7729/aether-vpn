package main

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gorilla/websocket"

	"github.com/aether-vpn/aether/core/carrier"
)

// servePrismRoute serves Aether-Prism Unified Multi-ALPN Hybrid carriers on /prism (and TOTP /prism):
//   - Primary Plane (?p=<id>&lane=ws, WebSocket Upgrade): creates PrismCarrier and binds into session handshake.
//   - Secondary Downlink Planes (?p=<id>&lane=h3|h2|h1&dir=dl&gen=N&sig=<hmac>, GET streaming):
//     attaches an independent ALPN downlink stream (h3 QUIC / h2 HTTP/2 / h1 HTTP/1.1) for media/video & bonded speed.
//   - Secondary Uplink Planes (?p=<id>&lane=h3|h2|h1&dir=ul&seq=S&e=0|1&sig=<hmac>, POST):
//     ingests stateless ChaCha20-masked frames and returns 204 No Content.
//   - Any malformed or unauthenticated probe silently returns the Honey-Trap decoy HTML (200 OK).
func (s *Server) servePrismRoute(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pid := strings.TrimSpace(q.Get("p"))
	lane := strings.ToLower(strings.TrimSpace(q.Get("lane")))
	if len(pid) < 16 || len(pid) > 64 {
		s.serveDecoy(w, r)
		return
	}

	// Primary ALPN http/1.1 WebSocket anchor plane
	if websocket.IsWebSocketUpgrade(r) && (lane == "" || lane == "ws") {
		conn, err := s.upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		pc, err := carrier.NewServerPrismCarrier(conn, s.psk, pid, carrier.Endpoint{
			Name:      r.RemoteAddr,
			Transport: "prism",
		})
		if err != nil {
			_ = conn.Close()
			return
		}

		s.xhttpMu.Lock()
		if prev := s.prismMap[pid]; prev != nil {
			go func(old *carrier.PrismCarrier) { _ = old.Close() }(prev)
		}
		s.prismMap[pid] = pc
		s.xhttpMu.Unlock()

		defer func() {
			s.xhttpMu.Lock()
			if s.prismMap[pid] == pc {
				delete(s.prismMap, pid)
			}
			s.xhttpMu.Unlock()
			_ = pc.Close()
		}()

		s.serveCarrier(pc)
		return
	}

	// Secondary Multi-ALPN HTTP planes (h3 QUIC / h2 HTTP/2 / h1 HTTP/1.1)
	if carrier.PrismPlaneIndex(lane) < 0 {
		s.serveDecoy(w, r)
		return
	}
	sig := strings.TrimSpace(q.Get("sig"))
	if !carrier.VerifyPrismBindMAC(s.psk, pid, lane, sig) {
		s.serveDecoy(w, r)
		return
	}
	s.xhttpMu.Lock()
	pc := s.prismMap[pid]
	s.xhttpMu.Unlock()
	if pc == nil || pc.IsClosed() {
		s.serveDecoy(w, r)
		return
	}

	dir := strings.ToLower(strings.TrimSpace(q.Get("dir")))
	switch {
	case r.Method == http.MethodGet && dir == "dl":
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		gen, _ := strconv.ParseUint(q.Get("gen"), 10, 64)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store, no-transform")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		_ = pc.ServeDownlinkPlane(r.Context(), lane, gen, w, flusher)

	case r.Method == http.MethodPost && dir == "ul":
		seq, _ := strconv.ParseUint(q.Get("seq"), 10, 64)
		express := q.Get("e") == "1"
		if err := pc.IngestUplinkPost(r.Context(), lane, seq, express, r.Body); err != nil {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		s.serveDecoy(w, r)
	}
}
