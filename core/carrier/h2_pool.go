package carrier

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

// ---------------------------------------------------------------------------
// SHARED-H2 CONNECTION POOL
// Pools HTTP/2 transports per endpoint so Vortex H2, PHANTOM p-h2, Strata H2,
// and Quanta H2 share ONE TCP+TLS handshake across carriers/streams!
// ---------------------------------------------------------------------------

const (
	maxStreamsPerSharedH2 = 6
	sharedH2IdleGrace     = 30 * time.Second
	// Must remain strictly below golang.org/x/net/http2's hardcoded prefaceTimeout (10s)
	// so idle pre-dialed TLS sockets (which have not sent PRI * HTTP/2.0 yet) are never
	// popped after the server closes them with unexpected EOF.
	sharedH2PreDialTTL    = 7 * time.Second
)

type sharedH2Conn struct {
	key          string
	tr           *http2.Transport
	mu           sync.Mutex
	activeConns  map[net.Conn]struct{}
	preDialed    net.Conn
	preDialedAt  time.Time
	preDialTimer *time.Timer
	preDialing   bool
	refs         int
	broken       bool
	closed       atomic.Bool
	idleTimer    *time.Timer
}

// isPreDialedFreshLocked reports whether s.preDialed is present and within sharedH2PreDialTTL.
// Must be called with s.mu held.
func (s *sharedH2Conn) isPreDialedFreshLocked(now time.Time) bool {
	return s.preDialed != nil && now.Sub(s.preDialedAt) <= sharedH2PreDialTTL
}

func (s *sharedH2Conn) popPreDialed() net.Conn {
	now := time.Now()
	s.mu.Lock()
	nc := s.preDialed
	fresh := s.isPreDialedFreshLocked(now)
	s.preDialed = nil
	s.preDialedAt = time.Time{}
	if s.preDialTimer != nil {
		s.preDialTimer.Stop()
		s.preDialTimer = nil
	}
	s.mu.Unlock()
	if nc == nil {
		return nil
	}
	if !fresh {
		_ = nc.Close()
		return nil
	}
	return nc
}

func (s *sharedH2Conn) trackConn(c net.Conn) net.Conn {
	if c == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = c.Close()
		return nil
	}
	if s.activeConns == nil {
		s.activeConns = make(map[net.Conn]struct{}, 4)
	}
	s.activeConns[c] = struct{}{}
	s.mu.Unlock()
	return &trackedH2Conn{Conn: c, owner: s}
}

type trackedH2Conn struct {
	net.Conn
	owner *sharedH2Conn
	once  sync.Once
}

func (tc *trackedH2Conn) Close() error {
	tc.once.Do(func() {
		tc.owner.mu.Lock()
		delete(tc.owner.activeConns, tc.Conn)
		tc.owner.mu.Unlock()
	})
	return tc.Conn.Close()
}

func (s *sharedH2Conn) closeNow() {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return
	}
	s.closed.Store(true)
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	conns := make([]net.Conn, 0, len(s.activeConns)+1)
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	if s.preDialTimer != nil {
		s.preDialTimer.Stop()
		s.preDialTimer = nil
	}
	if s.preDialed != nil {
		conns = append(conns, s.preDialed)
		s.preDialed = nil
		s.preDialedAt = time.Time{}
	}
	s.activeConns = nil
	s.mu.Unlock()
	s.finishClose(conns)
}

// closeIfIdle atomically transitions an idle sharedH2Conn to closed while holding s.mu,
// preventing TOCTOU races where a new caller acquires a lease right before the idle timer closes it.
func (s *sharedH2Conn) closeIfIdle() {
	s.mu.Lock()
	if s.refs != 0 || s.closed.Load() {
		s.mu.Unlock()
		return
	}
	s.closed.Store(true)
	s.idleTimer = nil
	conns := make([]net.Conn, 0, len(s.activeConns)+1)
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	if s.preDialTimer != nil {
		s.preDialTimer.Stop()
		s.preDialTimer = nil
	}
	if s.preDialed != nil {
		conns = append(conns, s.preDialed)
		s.preDialed = nil
		s.preDialedAt = time.Time{}
	}
	s.activeConns = nil
	s.mu.Unlock()
	evictSharedH2Conn(s)
	s.finishClose(conns)
}

func (s *sharedH2Conn) finishClose(conns []net.Conn) {
	for _, c := range conns {
		_ = c.Close()
	}
	if s.tr != nil {
		s.tr.CloseIdleConnections()
	}
}

// SharedH2Lease is a leased reference to a pooled HTTP/2 transport.
type SharedH2Lease struct {
	conn     *sharedH2Conn
	released atomic.Bool
}

func (l *SharedH2Lease) RoundTrip(req *http.Request) (*http.Response, error) {
	if l == nil || l.conn == nil || l.released.Load() || l.conn.closed.Load() {
		return nil, net.ErrClosed
	}
	return l.conn.tr.RoundTrip(req)
}

func (l *SharedH2Lease) MarkBroken() {
	if l == nil || l.conn == nil {
		return
	}
	c := l.conn
	c.mu.Lock()
	c.broken = true
	c.mu.Unlock()
	evictSharedH2Conn(c)
}

func (l *SharedH2Lease) Release() {
	if l == nil || l.conn == nil || !l.released.CompareAndSwap(false, true) {
		return
	}
	c := l.conn
	var shouldClose bool
	c.mu.Lock()
	c.refs--
	if c.refs < 0 {
		c.refs = 0
	}
	if c.refs == 0 {
		if c.broken {
			shouldClose = true
		} else {
			if c.idleTimer != nil {
				c.idleTimer.Stop()
			}
			c.idleTimer = time.AfterFunc(sharedH2IdleGrace, func() {
				c.closeIfIdle()
			})
		}
	}
	c.mu.Unlock()
	if shouldClose {
		evictSharedH2Conn(c)
		c.closeNow()
	}
}

var (
	sharedH2Mu    sync.Mutex
	sharedH2Conns = make(map[string][]*sharedH2Conn)
)

func evictSharedH2Conn(target *sharedH2Conn) {
	sharedH2Mu.Lock()
	list := sharedH2Conns[target.key]
	out := list[:0]
	for _, item := range list {
		if item != target {
			out = append(out, item)
		}
	}
	for i := len(out); i < len(list); i++ {
		list[i] = nil
	}
	if len(out) == 0 {
		delete(sharedH2Conns, target.key)
	} else {
		sharedH2Conns[target.key] = out
	}
	sharedH2Mu.Unlock()
}

// EvictSharedH2All closes and removes all cached HTTP/2 transports (e.g. on Wi-Fi<->5G roaming).
func EvictSharedH2All() {
	sharedH2Mu.Lock()
	var all []*sharedH2Conn
	for k, list := range sharedH2Conns {
		all = append(all, list...)
		delete(sharedH2Conns, k)
	}
	sharedH2Mu.Unlock()
	for _, c := range all {
		c.closeNow()
	}
}

func sharedH2Key(ep Endpoint, host, port string, isCleartext bool) string {
	return sharedH2KeyLane(ep, host, port, isCleartext, 0)
}

func sharedH2KeyLane(ep Endpoint, host, port string, isCleartext bool, lane int) string {
	sni := effectiveSNI(ep, host)
	base := fmt.Sprintf("%s|%s|%s|%s|%v|%s|%s|%s|%d|%v|%s|%v",
		strings.ToLower(host), port, strings.ToLower(sni),
		strings.TrimSpace(ep.ResolveIP), ep.ECHEnabled, strings.ToLower(strings.TrimSpace(ep.ECHDomain)),
		strings.ToLower(strings.TrimSpace(ep.Fingerprint)), strings.ToLower(strings.TrimSpace(ep.FragmentMode)),
		ep.FragDelayMs, ep.RecordSplit, strings.TrimSpace(ep.BindInterface), isCleartext)
	if lane > 0 {
		return fmt.Sprintf("%s|L%d", base, lane)
	}
	return base
}

// AcquireSharedH2 returns a leased stream slot on a pooled HTTP/2 transport (default cap 6 streams/conn).
func AcquireSharedH2(ep Endpoint, host, port string, isCleartext bool, timeout time.Duration) *SharedH2Lease {
	return AcquireSharedH2Lane(ep, host, port, isCleartext, timeout, maxStreamsPerSharedH2, 0)
}

// AcquireSharedH2WithLimit returns a leased stream slot on a pooled HTTP/2 transport with custom maxStreams.
func AcquireSharedH2WithLimit(ep Endpoint, host, port string, isCleartext bool, timeout time.Duration, maxStreams int) *SharedH2Lease {
	return AcquireSharedH2Lane(ep, host, port, isCleartext, timeout, maxStreams, 0)
}

// IsSharedH2LaneWarm reports whether a healthy pooled Kernel-TCP HTTP/2 lane already has an active
// or pre-dialed TLS/TCP connection ready for zero-handshake stream multiplexing.
func IsSharedH2LaneWarm(ep Endpoint, host, port string, isCleartext bool, maxStreams int, lane int) bool {
	if maxStreams < 1 {
		maxStreams = maxStreamsPerSharedH2
	}
	if lane < 0 {
		lane = 0
	}
	key := sharedH2KeyLane(ep, host, port, isCleartext, lane)
	sharedH2Mu.Lock()
	defer sharedH2Mu.Unlock()
	now := time.Now()
	for _, c := range sharedH2Conns[key] {
		c.mu.Lock()
		ok := !c.broken && !c.closed.Load() && c.refs < maxStreams &&
			(len(c.activeConns) > 0 || c.isPreDialedFreshLocked(now))
		c.mu.Unlock()
		if ok {
			return true
		}
	}
	return false
}

// PrewarmSharedH2Lane asynchronously establishes the outer TCP+TLS (ALPN h2) connection for a numbered
// H2 lane in the background (zero HTTP bytes sent on wire!) so adaptive Hybrid H3+H2 schedulers can shift
// streams onto Kernel-TCP CUBIC/BBR lanes with 0ms handshake delay.
// Expired (>sharedH2PreDialTTL) pre-dialed sockets are detached and replaced cleanly; optional onDone
// callbacks run on every completion path so callers can clear in-progress flags reliably.
func PrewarmSharedH2Lane(ep Endpoint, host, port string, isCleartext bool, timeout time.Duration, maxStreams int, lane int, onDone ...func()) {
	runDone := func() {
		for _, fn := range onDone {
			if fn != nil {
				fn()
			}
		}
	}
	if lane < 0 || strings.TrimSpace(host) == "" {
		runDone()
		return
	}
	if IsSharedH2LaneWarm(ep, host, port, isCleartext, maxStreams, lane) {
		runDone()
		return
	}
	go func() {
		defer runDone()
		lease := AcquireSharedH2Lane(ep, host, port, isCleartext, timeout, maxStreams, lane)
		if lease == nil || lease.conn == nil {
			return
		}
		c := lease.conn
		now := time.Now()
		var stalePre net.Conn
		c.mu.Lock()
		if c.closed.Load() || c.broken || len(c.activeConns) > 0 || c.preDialing || c.isPreDialedFreshLocked(now) {
			c.mu.Unlock()
			lease.Release()
			return
		}
		// Detach expired pre-dialed socket under lock and close outside lock before replacement!
		if c.preDialTimer != nil {
			c.preDialTimer.Stop()
			c.preDialTimer = nil
		}
		if c.preDialed != nil {
			stalePre = c.preDialed
			c.preDialed = nil
			c.preDialedAt = time.Time{}
		}
		c.preDialing = true
		c.mu.Unlock()
		if stalePre != nil {
			_ = stalePre.Close()
		}

		dialTO := timeout
		if dialTO <= 0 || dialTO > 6*time.Second {
			dialTO = 5 * time.Second
		}
		dctx, dcancel := context.WithTimeout(context.Background(), dialTO)
		addr := net.JoinHostPort(host, port)
		var nc net.Conn
		var err error
		if isCleartext {
			nc, err = DialStealthTCP(dctx, ep, "tcp", addr, port, dialTO)
		} else {
			epH2 := ep
			epH2.ALPNMode = "h2"
			nc, err = DialStealthTLS(dctx, epH2, "tcp", addr, host, port, []string{"h2"}, dialTO)
		}
		dcancel()

		var discard net.Conn
		c.mu.Lock()
		c.preDialing = false
		if err == nil && nc != nil {
			if c.closed.Load() || c.broken || len(c.activeConns) > 0 || c.isPreDialedFreshLocked(time.Now()) {
				discard = nc
			} else {
				if c.preDialTimer != nil {
					c.preDialTimer.Stop()
					c.preDialTimer = nil
				}
				if c.preDialed != nil {
					discard = c.preDialed
				}
				c.preDialed = nc
				c.preDialedAt = time.Now()
				stored := nc
				c.preDialTimer = time.AfterFunc(sharedH2PreDialTTL, func() {
					var expired net.Conn
					c.mu.Lock()
					if c.preDialed == stored {
						expired = c.preDialed
						c.preDialed = nil
						c.preDialedAt = time.Time{}
						c.preDialTimer = nil
					}
					c.mu.Unlock()
					if expired != nil {
						_ = expired.Close()
					}
				})
			}
		}
		c.mu.Unlock()
		if discard != nil {
			_ = discard.Close()
		}
		lease.Release()
	}()
}

// AcquireSharedH2Lane returns a leased stream slot on a specific numbered Kernel-TCP HTTP/2 lane (0..3),
// giving HTTP/2 independent TCP CUBIC/BBR congestion windows and eliminating cross-lane TCP HoL blocking!
func AcquireSharedH2Lane(ep Endpoint, host, port string, isCleartext bool, timeout time.Duration, maxStreams int, lane int) *SharedH2Lease {
	if maxStreams < 1 {
		maxStreams = maxStreamsPerSharedH2
	}
	if lane < 0 {
		lane = 0
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	key := sharedH2KeyLane(ep, host, port, isCleartext, lane)

	sharedH2Mu.Lock()
	for _, c := range sharedH2Conns[key] {
		c.mu.Lock()
		ok := !c.broken && !c.closed.Load() && c.refs < maxStreams
		if ok {
			c.refs++
			if c.idleTimer != nil {
				c.idleTimer.Stop()
				c.idleTimer = nil
			}
			c.mu.Unlock()
			sharedH2Mu.Unlock()
			return &SharedH2Lease{conn: c}
		}
		c.mu.Unlock()
	}

	c := &sharedH2Conn{
		key:  key,
		refs: 1,
	}
	epCopy := ep
	baseDialTimeout := timeout
	if baseDialTimeout < 8*time.Second {
		baseDialTimeout = 8 * time.Second
	}
	effectiveDialTimeout := func(dctx context.Context) time.Duration {
		if dl, ok := dctx.Deadline(); ok {
			if rem := time.Until(dl); rem > 0 {
				if rem > 15*time.Second {
					return 15 * time.Second
				}
				return rem
			}
		}
		return baseDialTimeout
	}
	if isCleartext {
		c.tr = &http2.Transport{
			AllowHTTP:          true,
			DisableCompression: true,
			MaxReadFrameSize:   256 * 1024,
			ReadIdleTimeout:    15 * time.Second,
			PingTimeout:        5 * time.Second,
			DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				if c.closed.Load() {
					return nil, net.ErrClosed
				}
				nc := c.popPreDialed()
				var err error
				if nc == nil {
					nc, err = DialStealthTCP(dctx, epCopy, network, addr, port, effectiveDialTimeout(dctx))
					if err != nil {
						return nil, err
					}
				}
				tc := c.trackConn(nc)
				if tc == nil {
					return nil, net.ErrClosed
				}
				return tc, nil
			},
		}
	} else {
		c.tr = &http2.Transport{
			DisableCompression: true,
			MaxReadFrameSize:   256 * 1024,
			ReadIdleTimeout:    15 * time.Second,
			PingTimeout:        5 * time.Second,
			DialTLSContext: func(dctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				if c.closed.Load() {
					return nil, net.ErrClosed
				}
				nc := c.popPreDialed()
				var err error
				if nc == nil {
					epH2 := epCopy
					epH2.ALPNMode = "h2"
					nc, err = DialStealthTLS(dctx, epH2, network, addr, host, port, []string{"h2"}, effectiveDialTimeout(dctx))
					if err != nil {
						return nil, err
					}
				}
				tc := c.trackConn(nc)
				if tc == nil {
					return nil, net.ErrClosed
				}
				return tc, nil
			},
		}
	}
	sharedH2Conns[key] = append(sharedH2Conns[key], c)
	sharedH2Mu.Unlock()
	return &SharedH2Lease{conn: c}
}
