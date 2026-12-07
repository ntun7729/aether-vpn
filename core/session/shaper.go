package session

import (
	mathrand "math/rand/v2"
	"sync"
)

// Markov traffic states modeled on real HTTPS/CDN web browsing + video delivery.
const (
	markovIdle         = 0
	markovRequestBurst = 1 // 256..640 B (API JSON / HTTP/2 headers)
	markovTLSRecord    = 2 // 1180..1420 B (standard TLS web records)
	markovBulkSegment  = 3 // 36..60 KB (CDN media/asset segments — zero clean-link speed loss!)
)

// markovShaper implements Pillar 6B: Hybrid Markov Web-Flow Shaping + Inner TLS-in-TLS ClientHello Splitting.
// Protects interactive flows & initial TLS handshakes (<64 KB) from website fingerprinting while smoothly
// graduating bulk transfers (>=64 KB) to jittered 36-60 KB chunks for full clean-link throughput.
type markovShaper struct {
	mu    sync.Mutex
	state int
}

func newMarkovShaper() *markovShaper {
	return &markovShaper{state: markovRequestBurst}
}

func (m *markovShaper) nextState(isBulk bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if isBulk {
		m.state = markovBulkSegment
		return m.state
	}
	r := mathrand.IntN(100)
	switch m.state {
	case markovIdle:
		if r < 65 {
			m.state = markovRequestBurst
		} else {
			m.state = markovTLSRecord
		}
	case markovRequestBurst:
		if r < 45 {
			m.state = markovRequestBurst
		} else if r < 90 {
			m.state = markovTLSRecord
		} else {
			m.state = markovIdle
		}
	default:
		if r < 60 {
			m.state = markovTLSRecord
		} else if r < 90 {
			m.state = markovRequestBurst
		} else {
			m.state = markovIdle
		}
	}
	return m.state
}

// TargetChunkSize computes the shaped chunk limit for a stream write in "phantom" morph mode.
// Opening stream bytes (<16 KB) follow Markov HTTPS record lengths to defeat TLS-in-TLS classifiers;
// sustained bulk transfers (>=16 KB) graduate to jittered 36..60 KB chunks (zero bulk throughput loss!).
func (m *markovShaper) TargetChunkSize(streamTxBytes uint64, baseChunk int) int {
	if streamTxBytes >= 16*1024 {
		m.nextState(true)
		lo := 36 * 1024
		hi := baseChunk
		if hi < lo {
			return baseChunk
		}
		return lo + mathrand.IntN(hi-lo+1)
	}
	st := m.nextState(false)
	switch st {
	case markovRequestBurst:
		return min(baseChunk, 320+mathrand.IntN(320))
	case markovTLSRecord:
		return min(baseChunk, 1180+mathrand.IntN(240))
	default:
		return min(baseChunk, 640+mathrand.IntN(640))
	}
}

// TargetPadBytes returns Markov-aligned padding bytes for a payload (bounded by 255B proto limit).
func (m *markovShaper) TargetPadBytes(payloadLen int) int {
	if payloadLen >= 4096 {
		// Subtle 0..48B jitter on bulk chunks keeps overhead <0.1% while masking exact 60KB multiples
		return mathrand.IntN(48)
	}
	// Snap small/interactive frames toward realistic TLS/HTTP2 record buckets (256, 512, 768, 1200, 1400)
	buckets := [...]int{256, 512, 768, 1200, 1400}
	for _, b := range buckets {
		if payloadLen < b {
			need := b - payloadLen + mathrand.IntN(24)
			if need > 255 {
				return 255
			}
			return need
		}
	}
	return mathrand.IntN(32)
}

// DetectInnerTLSClientHelloSplit checks whether the very first write of a tunneled TCP stream
// is a TLS ClientHello (0x16 0x03 0x01/0x03) and returns a randomized split offset to erase
// TLS-in-TLS ClientHello length fingerprints!
func DetectInnerTLSClientHelloSplit(seq uint64, data []byte) (int, bool) {
	if seq != 1 || len(data) < 96 {
		return 0, false
	}
	if data[0] == 0x16 && data[1] == 0x03 && data[2] <= 0x04 {
		// Split into 2 randomized fragments (30%..65% of the ClientHello)
		lo := len(data) * 3 / 10
		hi := len(data) * 65 / 100
		if lo < 32 {
			lo = 32
		}
		if hi <= lo {
			return lo, true
		}
		return lo + mathrand.IntN(hi-lo+1), true
	}
	return 0, false
}
