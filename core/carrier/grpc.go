package carrier

import (
	"context"
	"net/http"
	"time"
)

const (
	GRPCPath          = "/aether.v1.SyncService/Tunnel"    // Legacy v1-v9 route (still accepted by server)
	GRPCStealthPath   = "/telemetry.v2.EventIngest/Stream" // Neutral v10 stealth gRPC route (zero "aether" string!)
	MaxGRPCPacketSize = MaxTurboPacketSize
)

// DialGRPC opens a Turbo-Duplex v5.5.0 HTTP/2 gRPC-framed carrier (4x parallel GET lanes + 6x pipelined POST uplinks)
// supporting both default /aether.v1.SyncService/Tunnel and custom camouflage paths (<customPath>/grpc).
func DialGRPC(ctx context.Context, ep Endpoint, timeout time.Duration) (*TurboCarrier, error) {
	return DialTurbo(ctx, ep, timeout, ProfileGRPC)
}

// GRPCServerCarrier is an alias to the unified TurboServerCarrier configured for gRPC 5-byte framing.
type GRPCServerCarrier = TurboServerCarrier

// NewGRPCServerCarrier creates a server-side gRPC carrier supporting both Turbo v2 (4x lanes) and legacy v1 clients.
func NewGRPCServerCarrier(ctx context.Context, w http.ResponseWriter, flusher http.Flusher, ep Endpoint, turboSeq bool) *GRPCServerCarrier {
	return NewTurboServerCarrier(ctx, w, flusher, ep, ProfileGRPC, turboSeq)
}
