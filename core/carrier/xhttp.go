package carrier

import (
	"context"
	"net/http"
	"time"
)

const MaxXHTTPPacketSize = MaxTurboPacketSize

// DialXHTTP establishes a v5.5.0 Turbo-Duplex SplitHTTP carrier:
//   - Dual-stack HTTP/2 + HTTP/1.1 ALPN (multiplexes 4x DL + 6x UL over 1 TLS socket on H2, auto-falls back to HTTP/1.1)
//   - Works over Railway Envoy, Cloudflare Workers, Clean IPs, TLS 1.3 ECH, and strict corporate proxies.
func DialXHTTP(ctx context.Context, ep Endpoint, timeout time.Duration) (*TurboCarrier, error) {
	return DialTurbo(ctx, ep, timeout, ProfileXHTTP)
}

// XHTTPServerCarrier is an alias to the unified TurboServerCarrier configured for 4-byte length-prefixed framing.
type XHTTPServerCarrier = TurboServerCarrier

// NewXHTTPServerCarrier creates a server-side SplitHTTP/H2/H3 carrier supporting both Turbo v2 (4x lanes) and legacy v1 clients.
func NewXHTTPServerCarrier(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ep Endpoint, turboSeq bool) *XHTTPServerCarrier {
	return NewTurboServerCarrier(ctx, w, flusher, ep, ProfileXHTTP, turboSeq)
}
