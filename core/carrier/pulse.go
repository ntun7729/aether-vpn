package carrier

import (
	"context"
	"time"
)

const MaxPulsePacketSize = MaxBurstPacketSize

// DialPulse establishes an upgraded v5.5.0 Aether-Pulse stateless HTTP/2 micro-burst carrier:
//   - ZERO persistent streaming GETs
//   - 4x overlapping downlink burst polls (1 when idle, 4x under load) + 6x pipelined POST uplinks
func DialPulse(ctx context.Context, ep Endpoint, timeout time.Duration) (*BurstCarrier, error) {
	return DialBurst(ctx, ep, timeout, ProfilePulseBurst)
}

// PulseServerCarrier is an alias to BurstServerCarrier configured for Aether-Pulse.
type PulseServerCarrier = BurstServerCarrier

// NewPulseServerCarrier creates a server-side stateless Aether-Pulse carrier.
func NewPulseServerCarrier(ep Endpoint) *PulseServerCarrier {
	return NewBurstServerCarrier(ep, ProfilePulseBurst)
}
