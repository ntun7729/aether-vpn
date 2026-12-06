package main

import (
	"net/http"
	"strings"

	"github.com/aether-vpn/aether/core/carrier"
)

// serveVortexRoute serves Aether-Vortex's 3-mode Non-WebSocket H2/H3 transport:
//   - POST ?m=one&id=<id>[&xm=1]: Mode 1 full-duplex HTTP/2 stream-one (Railway/h2c: 1 stream bidi!)
//   - GET  ?m=dl&id=<id>[&xm=1]:  Mode 2/3 persistent streaming downlink over H3/H2/H1
//   - POST ?m=ul&id=<id>&s=<seq>: Mode 2 continuous streaming uplink (real-time incremental FeedStream + rollover!)
//   - POST ?m=pkt&id=<id>[&n=..]: Mode 3 0-HoL independent multiplexed burst uplink (zero orderedInbound stall!)
func (s *Server) serveVortexRoute(w http.ResponseWriter, r *http.Request) {
	vid := strings.TrimSpace(r.URL.Query().Get("id"))
	if len(vid) < 8 || len(vid) > 64 {
		s.serveDecoy(w, r)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("m")))
	key := "vortex:" + vid

	switch {
	case mode == "one" && r.Method == http.MethodPost:
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		enableMask := r.URL.Query().Get("xm") == "1"
		vc := carrier.NewVortexServerCarrier(
			r.Context(),
			w,
			flusher,
			carrier.Endpoint{Name: r.RemoteAddr, Transport: "vortex"},
			vid,
			s.psk,
			enableMask,
			true,
		)
		s.xhttpMu.Lock()
		if _, dup := s.vortexMap[key]; !dup && len(s.vortexMap) >= maxActiveCarriers {
			s.xhttpMu.Unlock()
			_ = vc.Close()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		prev := s.vortexMap[key]
		s.vortexMap[key] = vc
		s.xhttpMu.Unlock()
		if prev != nil {
			_ = prev.Close()
		}
		isGRPC := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/grpc")
		defer func() {
			s.xhttpMu.Lock()
			if s.vortexMap[key] == vc {
				delete(s.vortexMap, key)
			}
			s.xhttpMu.Unlock()
			_ = vc.Close()
			vc.WaitWriter()
			if isGRPC {
				w.Header().Set("Grpc-Status", "0")
			}
		}()

		if isGRPC {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
		} else {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
		w.Header().Set("Cache-Control", "no-store, no-transform")
		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("X-Vortex-Mode", "stream-one")
		if vc.WireMasked() {
			w.Header().Set("X-Wire-Mask", "1")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("VX1\x01"))
		flusher.Flush()

		vc.StartDownlink()
		go func() {
			_ = vc.FeedStream(r.Context(), r.Body, "one", true)
			_ = vc.Close()
		}()
		s.serveCarrier(vc)

	case mode == "dl" && r.Method == http.MethodGet:
		flusher, ok := w.(http.Flusher)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		enableMask := r.URL.Query().Get("xm") == "1"
		vc := carrier.NewVortexServerCarrier(
			r.Context(),
			w,
			flusher,
			carrier.Endpoint{Name: r.RemoteAddr, Transport: "vortex"},
			vid,
			s.psk,
			enableMask,
			false,
		)
		s.xhttpMu.Lock()
		if _, dup := s.vortexMap[key]; !dup && len(s.vortexMap) >= maxActiveCarriers {
			s.xhttpMu.Unlock()
			_ = vc.Close()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		prev := s.vortexMap[key]
		s.vortexMap[key] = vc
		s.xhttpMu.Unlock()
		if prev != nil {
			_ = prev.Close()
		}
		defer func() {
			s.xhttpMu.Lock()
			if s.vortexMap[key] == vc {
				delete(s.vortexMap, key)
			}
			s.xhttpMu.Unlock()
			_ = vc.Close()
			vc.WaitWriter()
		}()

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store, no-transform")
		w.Header().Set("X-Accel-Buffering", "no")
		w.Header().Set("X-Vortex-Mode", "split")
		if vc.WireMasked() {
			w.Header().Set("X-Wire-Mask", "1")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("VX1\x02"))
		flusher.Flush()

		vc.StartDownlink()
		s.serveCarrier(vc)

	case mode == "ul" && r.Method == http.MethodPost:
		s.xhttpMu.Lock()
		vc, ok := s.vortexMap[key]
		s.xhttpMu.Unlock()
		if !ok || vc.IsClosed() {
			w.WriteHeader(http.StatusGone)
			return
		}
		seqLabel := strings.TrimSpace(r.URL.Query().Get("s"))
		if seqLabel == "" {
			seqLabel = "1"
		}
		if err := vc.FeedStream(r.Context(), r.Body, seqLabel, false); err != nil {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)

	case mode == "pkt" && r.Method == http.MethodPost:
		s.xhttpMu.Lock()
		vc, ok := s.vortexMap[key]
		s.xhttpMu.Unlock()
		if !ok || vc.IsClosed() {
			w.WriteHeader(http.StatusGone)
			return
		}
		nonce := strings.TrimSpace(r.URL.Query().Get("n"))
		if err := vc.FeedZeroHoLBurst(r.Context(), r.Body, nonce); err != nil {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)

	default:
		s.serveDecoy(w, r)
	}
}
