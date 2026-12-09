package carrier

import (
	"sync"
	"time"
)

const maxReplayEntries = 65536

// ReplayGuard rejects replayed ClientHello HMAC tags within the timestamp window,
// defeating active DPI replay probes without adding any extra round-trip.
// Hard-capped to prevent OOM or O(N^2) GC stalls under unauthenticated flood attacks.
type ReplayGuard struct {
	mu     sync.Mutex
	seen   map[[32]byte]int64
	ttlSec int64
	lastGC int64
}

// NewReplayGuard creates a replay cache with the given TTL (defaults to 245s > 2 * MaxClockSkew).
func NewReplayGuard(ttl time.Duration) *ReplayGuard {
	sec := int64(ttl.Seconds())
	if sec < 60 {
		sec = 245
	}
	return &ReplayGuard{
		seen:   make(map[[32]byte]int64, 256),
		ttlSec: sec,
		lastGC: time.Now().Unix(),
	}
}

// CheckAndRecord returns false if tag was already seen within TTL (replay attack!).
func (g *ReplayGuard) CheckAndRecord(tag [32]byte) bool {
	now := time.Now().Unix()
	g.mu.Lock()
	defer g.mu.Unlock()

	if exp, exists := g.seen[tag]; exists && exp > now {
		return false
	}
	// Rate-limited expiry sweep (at most every 5s when busy, or every 60s when idle)
	if (len(g.seen) >= 4096 && now-g.lastGC >= 5) || now-g.lastGC >= 60 {
		for k, exp := range g.seen {
			if exp <= now {
				delete(g.seen, k)
			}
		}
		g.lastGC = now
	}
	// If still at hard cap, always purge ALL expired entries first before falling back to bounded eviction.
	if len(g.seen) >= maxReplayEntries {
		for k, exp := range g.seen {
			if exp <= now {
				delete(g.seen, k)
			}
		}
		g.lastGC = now
	}
	if len(g.seen) >= maxReplayEntries {
		evict := maxReplayEntries / 8
		for k := range g.seen {
			delete(g.seen, k)
			evict--
			if evict <= 0 {
				break
			}
		}
	}
	g.seen[tag] = now + g.ttlSec
	return true
}
