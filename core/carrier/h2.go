package carrier

import (
	"context"
	"time"
)

const MaxH2PacketSize = MaxTurboPacketSize

// DialH2 opens a Turbo-Duplex v5.5.0 HTTP/2 carrier (4x same-TCP GET downlink lanes + 6x pipelined POST uplinks)
// with TLS 1.3 ECH, uTLS fingerprinting, and optional TLS fragmentation.
func DialH2(ctx context.Context, ep Endpoint, timeout time.Duration) (*TurboCarrier, error) {
	return DialTurbo(ctx, ep, timeout, ProfileH2)
}
