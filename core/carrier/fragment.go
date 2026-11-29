package carrier

import (
	"crypto/rand"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// fragConn splits ONLY the first Write (the TLS ClientHello record) into small randomized TCP
// segments with micro-jitter to defeat SNI-inspecting DPI firewalls on standard port 443,
// then passes all subsequent writes straight through with zero overhead.
type fragConn struct {
	net.Conn
	minSize int
	maxSize int
	minMs   int
	maxMs   int
	done    atomic.Bool
}

func wrapTLSFragment(conn net.Conn, mode string) net.Conn {
	return wrapTLSFragmentWithDelay(conn, mode, 0)
}

func wrapTLSFragmentWithDelay(conn net.Conn, mode string, delayMs int) net.Conn {
	var minSz, maxSz, minMs, maxMs int
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "balanced", "fast":
		minSz, maxSz, minMs, maxMs = 40, 80, 1, 3
	case "strict", "stealth", "aggressive":
		minSz, maxSz, minMs, maxMs = 10, 30, 2, 6
	default:
		return conn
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
	return &fragConn{Conn: conn, minSize: minSz, maxSize: maxSz, minMs: minMs, maxMs: maxMs}
}

func randBetween(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	var b [2]byte
	_, _ = rand.Read(b[:])
	v := int(b[0])<<8 | int(b[1])
	return lo + (v % (hi - lo + 1))
}

func (f *fragConn) Write(p []byte) (int, error) {
	if f.done.Swap(true) || len(p) <= f.minSize {
		return f.Conn.Write(p)
	}
	total := 0
	for len(p) > 0 {
		sz := randBetween(f.minSize, f.maxSize)
		if sz > len(p) {
			sz = len(p)
		}
		n, err := f.Conn.Write(p[:sz])
		total += n
		if err != nil {
			return total, err
		}
		p = p[sz:]
		if len(p) > 0 {
			ms := randBetween(f.minMs, f.maxMs)
			if ms > 0 {
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
		}
	}
	return total, nil
}
