package carrier

import (
	"encoding/binary"
	mathrand "math/rand/v2"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// fragConn protects ONLY the first Write (the TLS ClientHello record) via:
//  1. Optional SNI-targeted TLS record-layer splitting (splits the single ClientHello across
//     multiple valid 0x16 0x03 0x01 TLS records right through the SNI hostname bytes, defeating
//     stateful TCP-reassembling DPI firewalls).
//  2. Optional randomized TCP-level chunk fragmentation with micro-jitter.
//
// All subsequent writes pass straight through with zero overhead.
type fragConn struct {
	net.Conn
	minSize     int
	maxSize     int
	minMs       int
	maxMs       int
	recordSplit bool
	done        atomic.Bool
}

func wrapTLSFragment(conn net.Conn, mode string) net.Conn {
	return wrapTLSFragmentWithOptions(conn, mode, 0, false)
}

func wrapTLSFragmentWithDelay(conn net.Conn, mode string, delayMs int) net.Conn {
	return wrapTLSFragmentWithOptions(conn, mode, delayMs, false)
}

func wrapTLSFragmentWithOptions(conn net.Conn, mode string, delayMs int, recordSplit bool) net.Conn {
	var minSz, maxSz, minMs, maxMs int
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "balanced", "fast":
		minSz, maxSz, minMs, maxMs = 40, 80, 1, 3
		recordSplit = true
	case "strict", "stealth", "aggressive":
		minSz, maxSz, minMs, maxMs = 10, 30, 2, 6
		recordSplit = true
	case "record", "sni_split", "tls_record":
		recordSplit = true
	default:
		if !recordSplit {
			return conn
		}
	}
	if delayMs > 0 {
		if delayMs > 100 {
			delayMs = 100
		}
		lo := (delayMs * 7) / 10
		if lo < 1 {
			lo = 1
		}
		hi := (delayMs * 13) / 10
		if hi < lo {
			hi = lo
		}
		minMs, maxMs = lo, hi
	}
	return &fragConn{
		Conn:        conn,
		minSize:     minSz,
		maxSize:     maxSz,
		minMs:       minMs,
		maxMs:       maxMs,
		recordSplit: recordSplit,
	}
}

func randBetween(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + mathrand.IntN(hi-lo+1)
}

// findClientHelloSNIMidpoint locates the midpoint byte offset of the SNI hostname inside a raw
// TLS ClientHello handshake payload (bytes after the 5-byte TLS record header).
// Returns (offset, true) when SNI is found, or (0, false) otherwise.
func findClientHelloSNIMidpoint(hs []byte) (int, bool) {
	// HandshakeType(1)=0x01, Length(3), ClientVersion(2), Random(32) => offset 38
	if len(hs) < 40 || hs[0] != 0x01 {
		return 0, false
	}
	pos := 38
	if pos >= len(hs) {
		return 0, false
	}
	sessLen := int(hs[pos])
	pos += 1 + sessLen
	if pos+2 > len(hs) {
		return 0, false
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return 0, false
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return 0, false
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(hs) {
		extEnd = len(hs)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			nameType := hs[pos+2]
			nameLen := int(binary.BigEndian.Uint16(hs[pos+3 : pos+5]))
			if nameType == 0x00 && nameLen >= 2 && 5+nameLen <= extLen {
				hostStart := pos + 5
				return hostStart + nameLen/2, true
			}
		}
		pos += extLen
	}
	return 0, false
}

// splitClientHelloRecords splits a single TLS handshake record (0x16) into multiple valid RFC 5246/8446
// TLS records right across the SNI hostname midpoint (or a safe fallback split if ECH hides SNI).
func splitClientHelloRecords(raw []byte) [][]byte {
	if len(raw) < 48 || raw[0] != 0x16 {
		return nil
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if 5+recLen != len(raw) {
		return nil
	}
	verHi, verLo := raw[1], raw[2]
	hs := raw[5:]

	mid, ok := findClientHelloSNIMidpoint(hs)
	if !ok {
		mid = len(hs) / 3
		if mid < 16 {
			return nil
		}
	}
	cut2 := mid + randBetween(3, 12)
	if cut2 >= len(hs)-8 {
		cut2 = len(hs)
	}

	makeRec := func(chunk []byte) []byte {
		out := make([]byte, 5+len(chunk))
		out[0] = 0x16
		out[1] = verHi
		out[2] = verLo
		binary.BigEndian.PutUint16(out[3:5], uint16(len(chunk)))
		copy(out[5:], chunk)
		return out
	}

	var recs [][]byte
	recs = append(recs, makeRec(hs[:mid]))
	if cut2 < len(hs) {
		recs = append(recs, makeRec(hs[mid:cut2]))
		recs = append(recs, makeRec(hs[cut2:]))
	} else {
		recs = append(recs, makeRec(hs[mid:]))
	}
	return recs
}

func (f *fragConn) writeChunked(p []byte) error {
	if f.minSize <= 0 || len(p) <= f.minSize {
		_, err := f.Conn.Write(p)
		return err
	}
	// Fragment the leading 256 bytes (TLS header + SNI area) in small jittered chunks, then emit the
	// tail (e.g. Chrome PQ X25519MLKEM768 1.2 KB keyshare) in one normal segment so strict mode never
	// burns 2–8 seconds of sleep per handshake!
	const smallChunkBudget = 256
	written := 0
	for len(p) > 0 {
		if written >= smallChunkBudget {
			_, err := f.Conn.Write(p)
			return err
		}
		sz := randBetween(f.minSize, f.maxSize)
		if sz > len(p) {
			sz = len(p)
		}
		if _, err := f.Conn.Write(p[:sz]); err != nil {
			return err
		}
		p = p[sz:]
		written += sz
		if len(p) > 0 {
			ms := randBetween(f.minMs, f.maxMs)
			if ms > 0 {
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
		}
	}
	return nil
}

func (f *fragConn) Write(p []byte) (int, error) {
	if f.done.Swap(true) {
		return f.Conn.Write(p)
	}
	if f.recordSplit {
		if recs := splitClientHelloRecords(p); len(recs) > 0 {
			for i, rec := range recs {
				if err := f.writeChunked(rec); err != nil {
					return 0, err
				}
				if i < len(recs)-1 && f.maxMs > 0 {
					ms := randBetween(f.minMs, f.maxMs)
					if ms > 0 {
						time.Sleep(time.Duration(ms) * time.Millisecond)
					}
				}
			}
			// Report original len(p) to crypto/tls / uTLS caller as expected by net.Conn.Write contract.
			return len(p), nil
		}
	}
	if f.minSize <= 0 || len(p) <= f.minSize {
		return f.Conn.Write(p)
	}
	if err := f.writeChunked(p); err != nil {
		return 0, err
	}
	return len(p), nil
}
