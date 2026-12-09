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
)

type sharedH2Conn struct {
	key         string
	tr          *http2.Transport
	mu          sync.Mutex
	activeConns map[net.Conn]struct{}
	refs        int
	broken      bool
	closed      atomic.Bool
	idleTimer   *time.Timer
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
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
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
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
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
	sni := effectiveSNI(ep, host)
	return fmt.Sprintf("%s|%s|%s|%s|%v|%s|%s|%s|%d|%v|%s|%v",
		strings.ToLower(host), port, strings.ToLower(sni),
		strings.TrimSpace(ep.ResolveIP), ep.ECHEnabled, strings.ToLower(strings.TrimSpace(ep.ECHDomain)),
		strings.ToLower(strings.TrimSpace(ep.Fingerprint)), strings.ToLower(strings.TrimSpace(ep.FragmentMode)),
		ep.FragDelayMs, ep.RecordSplit, strings.TrimSpace(ep.BindInterface), isCleartext)
}

// AcquireSharedH2 returns a leased stream slot on a pooled HTTP/2 transport (default cap 6 streams/conn).
func AcquireSharedH2(ep Endpoint, host, port string, isCleartext bool, timeout time.Duration) *SharedH2Lease {
	return AcquireSharedH2WithLimit(ep, host, port, isCleartext, timeout, maxStreamsPerSharedH2)
}

// AcquireSharedH2WithLimit returns a leased stream slot on a pooled HTTP/2 transport with custom maxStreams.
func AcquireSharedH2WithLimit(ep Endpoint, host, port string, isCleartext bool, timeout time.Duration, maxStreams int) *SharedH2Lease {
	if maxStreams < 1 {
		maxStreams = maxStreamsPerSharedH2
	}
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	key := sharedH2Key(ep, host, port, isCleartext)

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
				nc, err := DialStealthTCP(dctx, epCopy, network, addr, port, effectiveDialTimeout(dctx))
				if err != nil {
					return nil, err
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
				epH2 := epCopy
				epH2.ALPNMode = "h2"
				nc, err := DialStealthTLS(dctx, epH2, network, addr, host, port, []string{"h2"}, effectiveDialTimeout(dctx))
				if err != nil {
					return nil, err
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
