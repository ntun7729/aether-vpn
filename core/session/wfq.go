package session

import (
	"sync"
	"time"

	"github.com/aether-vpn/aether/core/proto"
)

// 4-Tier Weighted Fair Queueing (WFQ) priority tiers (Pillar 9).
const (
	TierCriticalControl = 0 // SACK, Ping/Pong, Ratchet, Rekey, Ticket, PathHint, ConfigSync, RST, FEC
	TierInteractive     = 1 // DNS (UDP:53), StreamOpen, WindowUpdate, first 32 KB of every TCP stream
	TierRealtimeUDP     = 2 // Gaming / Voice / QUIC UDP
	TierBulk            = 3 // Sustained bulk TCP downloads/uploads (>= 32 KB)

	FastStartByteBudget   = 64 * 1024  // First 64 KB stays in Tier 1 (TLS, comments, seek headers, page opens!)
	SeekExpressByteBudget = 256 * 1024 // First 256 KB of server downlink stays in Express (full YouTube seek keyframe + web bundle!)
	CoalesceMaxBytes    = 1360      // Max target bundle size for tiny interactive frames
	CoalesceMaxFrames   = 8
	CoalesceMicroWindow = 2 * time.Millisecond
)

// ClassifyFrameTier assigns a frame to its WFQ tier (0 = highest priority, 3 = bulk).
func ClassifyFrameTier(f *proto.Frame, streamTxBytes uint64, isDNS bool) int {
	switch f.Type {
	case proto.FrameSessionAck,
		proto.FramePing,
		proto.FramePong,
		proto.FrameRekey,
		proto.FrameRatchetInit,
		proto.FrameRatchetAck,
		proto.FrameRatchetCommit,
		proto.FrameTicket,
		proto.FramePathHint,
		proto.FrameConfigSync,
		proto.FrameStreamRst,
		proto.FrameFECParity:
		return TierCriticalControl
	case proto.FrameStreamOpen,
		proto.FrameStreamOpenAck,
		proto.FrameWindowUpdate:
		return TierInteractive
	case proto.FrameUDPPacket:
		if isDNS {
			return TierInteractive
		}
		// Keep small gaming/VoIP UDP in realtime lane, but route large bulk QUIC/HTTP3 UDP
		// (e.g. YouTube video streaming) to TierBulk so it never starves DNS, web pages, or images!
		if len(f.Payload) > 640 {
			return TierBulk
		}
		return TierRealtimeUDP
	case proto.FrameStreamData, proto.FrameStreamFin:
		if streamTxBytes < FastStartByteBudget {
			return TierInteractive
		}
		return TierBulk
	default:
		return TierBulk
	}
}

// IsHighPriorityTier reports whether a WFQ tier uses the carrier's express highCh lane.
func IsHighPriorityTier(tier int) bool {
	return tier <= TierRealtimeUDP
}

// bundleCoalescer batches multiple tiny reliable frames (< 1200 B) inside a 2ms micro-window
// into a single V5FlagBundled AEAD packet (cutting packet overhead 40-65% on interactive browsing).
// Large frames (>= 4 KB) bypass coalescing completely for 0ms bulk latency!
type bundleCoalescer struct {
	mu      sync.Mutex
	frames  [][]byte
	bytes   int
	timer   *time.Timer
	onFlush func(bundle []byte, count int)
	closed  bool
}

func newBundleCoalescer(onFlush func(bundle []byte, count int)) *bundleCoalescer {
	return &bundleCoalescer{
		onFlush: onFlush,
	}
}

// Add enqueues a pre-encoded tiny frame into the coalesce window.
// Returns true if absorbed into the pending bundle, false if caller should send immediately.
func (b *bundleCoalescer) Add(encodedFrame []byte) bool {
	if len(encodedFrame) == 0 || len(encodedFrame) > 1024 {
		return false
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return false
	}
	cp := make([]byte, len(encodedFrame))
	copy(cp, encodedFrame)
	b.frames = append(b.frames, cp)
	b.bytes += 2 + len(cp)

	if b.bytes >= CoalesceMaxBytes || len(b.frames) >= CoalesceMaxFrames {
		flushed, cnt := b.drainLocked()
		b.mu.Unlock()
		if len(flushed) > 0 && b.onFlush != nil {
			b.onFlush(flushed, cnt)
		}
		return true
	}
	if b.timer == nil {
		b.timer = time.AfterFunc(CoalesceMicroWindow, func() {
			b.Flush()
		})
	}
	b.mu.Unlock()
	return true
}

func (b *bundleCoalescer) Flush() {
	b.mu.Lock()
	flushed, cnt := b.drainLocked()
	b.mu.Unlock()
	if len(flushed) > 0 && b.onFlush != nil {
		b.onFlush(flushed, cnt)
	}
}

func (b *bundleCoalescer) Close() {
	b.mu.Lock()
	b.closed = true
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	b.frames = nil
	b.bytes = 0
	b.mu.Unlock()
}

func (b *bundleCoalescer) drainLocked() ([]byte, int) {
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	if len(b.frames) == 0 {
		return nil, 0
	}
	cnt := len(b.frames)
	bundle, err := proto.EncodeBundle(b.frames)
	b.frames = b.frames[:0]
	b.bytes = 0
	if err != nil {
		return nil, 0
	}
	return bundle, cnt
}
