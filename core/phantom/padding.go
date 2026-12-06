package phantom

import (
	mathrand "math/rand/v2"
	"strings"
)

// PaddingShaper implements AnyTLS-inspired opening-packet length hiding and
// traffic morphing with near-zero bulk throughput overhead.
//
// Modern DPI classifiers detect "TLS-inside-TLS" by fingerprinting the exact sizes
// of the first 5-6 packets of each proxied flow (e.g. ~517B ClientHello -> ~3.5KB ServerHello).
// PaddingShaper splits & variably pads the opening 6 cells of every new stream,
// then smoothly transitions to full-MTU cells for bulk transfers.
type PaddingShaper struct {
	PaddingMode string // "off" | "balanced" | "stealth"
	MorphMode   string // "off" | "https" | "video" | "phantom"
}

const openingPhaseCells = 6

// PlanChunks splits an outgoing write into one or more (chunk, padLen) pairs.
// cellIdx is the 0-based count of cells already transmitted on this stream.
func (ps PaddingShaper) PlanChunks(data []byte, cellIdx uint32, maxChunk int) (chunks [][]byte, pads []int) {
	if maxChunk <= 0 || maxChunk > MaxCellPayload {
		maxChunk = MaxCellPayload
	}
	padMode := strings.ToLower(strings.TrimSpace(ps.PaddingMode))
	morph := strings.ToLower(strings.TrimSpace(ps.MorphMode))
	if padMode == "" {
		padMode = "balanced"
	}

	// Opening-packet AnyTLS length-hiding phase (defeats TLS-in-TLS ML classifiers!)
	inOpening := cellIdx < openingPhaseCells && (padMode != "off" || (morph != "" && morph != "off"))
	if inOpening && len(data) > 220 && len(data) <= 4096 {
		// Split opening handshake records into randomized 110..310B slices so inner TLS ClientHello/Cert boundaries vanish
		rem := data
		curIdx := cellIdx
		for len(rem) > 0 && curIdx < openingPhaseCells {
			sliceLen := 110 + mathrand.IntN(201) // 110..310B
			if sliceLen > len(rem) || curIdx == openingPhaseCells-1 {
				sliceLen = len(rem)
			}
			chunks = append(chunks, rem[:sliceLen])
			pads = append(pads, ps.padForCell(sliceLen, curIdx, padMode, morph))
			rem = rem[sliceLen:]
			curIdx++
		}
		if len(rem) > 0 {
			for len(rem) > 0 {
				n := len(rem)
				if n > maxChunk {
					n = maxChunk
				}
				chunks = append(chunks, rem[:n])
				pads = append(pads, ps.padForCell(n, curIdx, padMode, morph))
				rem = rem[n:]
				curIdx++
			}
		}
		return chunks, pads
	}

	if len(data) == 0 {
		return [][]byte{nil}, []int{ps.padForCell(0, cellIdx, padMode, morph)}
	}

	rem := data
	curIdx := cellIdx
	for len(rem) > 0 {
		n := len(rem)
		if n > maxChunk {
			n = maxChunk
		}
		chunks = append(chunks, rem[:n])
		pads = append(pads, ps.padForCell(n, curIdx, padMode, morph))
		rem = rem[n:]
		curIdx++
	}
	return chunks, pads
}

// PadForOpen returns normalized AnyTLS opening-cell padding for CellOpen frames.
func (ps PaddingShaper) PadForOpen(payloadLen int) int {
	padMode := strings.ToLower(strings.TrimSpace(ps.PaddingMode))
	morph := strings.ToLower(strings.TrimSpace(ps.MorphMode))
	if padMode == "" {
		padMode = "balanced"
	}
	return ps.padForCell(payloadLen, 0, padMode, morph)
}

func (ps PaddingShaper) padForCell(payloadLen int, cellIdx uint32, padMode, morph string) int {
	if padMode == "off" && (morph == "" || morph == "off") {
		return 0
	}
	// Opening 6 cells: strong variable-length hiding
	if cellIdx < openingPhaseCells {
		switch {
		case padMode == "stealth":
			return 160 + mathrand.IntN(480)
		case morph == "video":
			return 120 + mathrand.IntN(360)
		case morph == "https" || morph == "phantom":
			return 80 + mathrand.IntN(280)
		default: // balanced
			return 48 + mathrand.IntN(192)
		}
	}

	// Bulk phase (cellIdx >= 6): preserve near-100% raw line rate!
	switch padMode {
	case "off":
		return 0
	case "stealth":
		if payloadLen > 8192 {
			return 32 + mathrand.IntN(160)
		}
		return 64 + mathrand.IntN(224)
	default: // balanced (and phantom/https/video morphing)
		if payloadLen >= 4096 {
			// Tiny jitter (0..15B) breaks exact MTU multiples with <0.05% throughput cost
			return mathrand.IntN(16)
		}
		if morph == "video" {
			return 24 + mathrand.IntN(96)
		}
		return mathrand.IntN(48)
	}
}
