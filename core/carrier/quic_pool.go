package carrier

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var extraTestRootCAs atomic.Pointer[x509.CertPool]

// SetExtraRootCAsForTesting installs a custom root CA pool for local loopback QUIC/HTTP3
// integration tests while preserving full TLS certificate verification. Pass nil to clear.
func SetExtraRootCAsForTesting(pool *x509.CertPool) {
	extraTestRootCAs.Store(pool)
}

// ---------------------------------------------------------------------------
// SHARED-QUIC ZERO-HoL HTTP/3 CONNECTION POOL
// Multiple Aether carriers (Strata Express+Media, Vortex, H3, PHANTOM p-h3)
// share ONE UDP/443 QUIC connection (single congestion controller, zero Wi-Fi
// multi-CC fighting, 0ms extra handshakes, independent zero-HoL QUIC streams!).
// ---------------------------------------------------------------------------

const (
	maxStreamsPerSharedQUIC = 6
	sharedQUICIdleGrace     = 30 * time.Second
)

type sharedH3Conn struct {
	key       string
	qc        *quic.Conn
	cc        *http3.ClientConn
	qtr       *quic.Transport
	udpConn   *net.UDPConn
	mu        sync.Mutex
	refs      int
	broken    bool
	closed    atomic.Bool
	idleTimer *time.Timer
}

func (s *sharedH3Conn) isUsable() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken || s.closed.Load() || s.refs >= maxStreamsPerSharedQUIC {
		return false
	}
	select {
	case <-s.qc.Context().Done():
		return false
	default:
		return true
	}
}

func (s *sharedH3Conn) closeNow() {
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
	s.mu.Unlock()
	s.finishClose()
}

// closeIfIdle atomically marks an idle sharedH3Conn closed under s.mu before closing sockets,
// eliminating the TOCTOU race where a concurrent caller acquires a lease on a dying QUIC socket.
func (s *sharedH3Conn) closeIfIdle() {
	s.mu.Lock()
	if s.refs != 0 || s.closed.Load() {
		s.mu.Unlock()
		return
	}
	s.closed.Store(true)
	s.idleTimer = nil
	s.mu.Unlock()
	evictSharedH3Conn(s)
	s.finishClose()
}

func (s *sharedH3Conn) finishClose() {
	if s.qc != nil {
		_ = s.qc.CloseWithError(0, "pool-close")
	}
	if s.qtr != nil {
		_ = s.qtr.Close()
	}
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
}

// SharedH3Lease is a leased reference to a pooled QUIC/HTTP3 connection.
// Implements http.RoundTripper so carriers can open independent zero-HoL H3 streams.
type SharedH3Lease struct {
	conn     *sharedH3Conn
	released atomic.Bool
}

func (l *SharedH3Lease) RoundTrip(req *http.Request) (*http.Response, error) {
	if l == nil || l.conn == nil || l.released.Load() || l.conn.closed.Load() {
		return nil, net.ErrClosed
	}
	resp, err := l.conn.cc.RoundTrip(req)
	if err != nil {
		select {
		case <-l.conn.qc.Context().Done():
			l.MarkBroken()
		default:
		}
	}
	return resp, err
}

// QUICConn returns the underlying pooled *quic.Conn (for datagram/state checks).
func (l *SharedH3Lease) QUICConn() *quic.Conn {
	if l == nil || l.conn == nil {
		return nil
	}
	return l.conn.qc
}

// SupportsDatagrams reports whether the remote QUIC/H3 peer negotiated RFC 9221/9297 datagram support.
func (l *SharedH3Lease) SupportsDatagrams() bool {
	if l == nil || l.conn == nil || l.conn.qc == nil {
		return false
	}
	return l.conn.qc.ConnectionState().SupportsDatagrams.Remote
}

// MarkBroken evicts the pooled QUIC connection so subsequent dials open a fresh connection.
func (l *SharedH3Lease) MarkBroken() {
	if l == nil || l.conn == nil {
		return
	}
	c := l.conn
	c.mu.Lock()
	c.broken = true
	c.mu.Unlock()
	evictSharedH3Conn(c)
}

// Release returns this stream lease to the pool.
func (l *SharedH3Lease) Release() {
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
		if c.broken || c.qc.Context().Err() != nil {
			shouldClose = true
		} else {
			if c.idleTimer != nil {
				c.idleTimer.Stop()
			}
			c.idleTimer = time.AfterFunc(sharedQUICIdleGrace, func() {
				c.closeIfIdle()
			})
		}
	}
	c.mu.Unlock()
	if shouldClose {
		evictSharedH3Conn(c)
		c.closeNow()
	}
}

type sharedH3Waiter struct {
	done    chan struct{}
	evictCh chan struct{}
	epoch   uint64
	conn    *sharedH3Conn
	err     error
}

var (
	sharedH3Mu      sync.Mutex
	sharedH3Conns   = make(map[string][]*sharedH3Conn)
	sharedH3Dialing = make(map[string]*sharedH3Waiter)
	sharedH3Epoch   atomic.Uint64

	lastUDPRcvBuf atomic.Int64
	lastUDPSndBuf atomic.Int64
)

func recordEffectiveUDPBuffers(rcv, snd int) {
	if rcv > 0 {
		lastUDPRcvBuf.Store(int64(rcv))
	}
	if snd > 0 {
		lastUDPSndBuf.Store(int64(snd))
	}
}

// EffectiveUDPSocketBuffers returns the last kernel-granted SO_RCVBUF and SO_SNDBUF sizes (in bytes)
// observed when opening a QUIC/UDP socket, for local diagnostics.
func EffectiveUDPSocketBuffers() (rcvBuf, sndBuf int) {
	return int(lastUDPRcvBuf.Load()), int(lastUDPSndBuf.Load())
}

func evictSharedH3Conn(target *sharedH3Conn) {
	sharedH3Mu.Lock()
	list := sharedH3Conns[target.key]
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
		delete(sharedH3Conns, target.key)
	} else {
		sharedH3Conns[target.key] = out
	}
	sharedH3Mu.Unlock()
}

// EvictSharedH3All closes and removes all cached QUIC connections (e.g. on disconnect or network change),
// invalidates all pending singleflight dial waiters, and bumps sharedH3Epoch so any in-flight dials
// started before eviction immediately close instead of polluting the pool or failing the new network.
func EvictSharedH3All() {
	sharedH3Mu.Lock()
	sharedH3Epoch.Add(1)
	var all []*sharedH3Conn
	for k, list := range sharedH3Conns {
		all = append(all, list...)
		delete(sharedH3Conns, k)
	}
	for k, w := range sharedH3Dialing {
		if w != nil && w.evictCh != nil {
			close(w.evictCh)
		}
		delete(sharedH3Dialing, k)
	}
	sharedH3Mu.Unlock()
	for _, c := range all {
		c.closeNow()
	}
}

func sharedH3Key(ep Endpoint, host, port string) string {
	return sharedH3KeyLane(ep, host, port, 0)
}

func sharedH3KeyLane(ep Endpoint, host, port string, lane int) string {
	sni := effectiveSNI(ep, host)
	fragOn := (strings.TrimSpace(ep.FragmentMode) != "" && strings.ToLower(strings.TrimSpace(ep.FragmentMode)) != "off") || ep.RecordSplit
	base := fmt.Sprintf("%s|%s|%s|%s|%v|%s|%s|%v",
		strings.ToLower(host), port, strings.ToLower(sni),
		strings.TrimSpace(ep.ResolveIP), ep.ECHEnabled, strings.ToLower(strings.TrimSpace(ep.ECHDomain)),
		strings.TrimSpace(ep.BindInterface), fragOn)
	if lane > 0 {
		return fmt.Sprintf("%s|L%d", base, lane)
	}
	return base
}

// AcquireSharedH3 returns a leased stream slot on a pooled QUIC/HTTP3 connection for the target endpoint
// (default cap 6 concurrent streams per QUIC connection for tunnel-mux carriers).
func AcquireSharedH3(ctx context.Context, ep Endpoint, host, port string, timeout time.Duration) (*SharedH3Lease, error) {
	return AcquireSharedH3Lane(ctx, ep, host, port, timeout, maxStreamsPerSharedQUIC, 0)
}

// AcquireSharedH3WithLimit returns a leased stream slot on a pooled QUIC/HTTP3 connection with a custom
// concurrent stream budget (e.g. 64 streams per QUIC connection for 1:1 Zero-Mux Aether-Quanta!).
// Concurrent callers to the same endpoint coalesce onto ONE UDP/443 QUIC handshake!
func AcquireSharedH3WithLimit(ctx context.Context, ep Endpoint, host, port string, timeout time.Duration, maxStreams int) (*SharedH3Lease, error) {
	return AcquireSharedH3Lane(ctx, ep, host, port, timeout, maxStreams, 0)
}

// PrewarmSharedH3Lane asynchronously establishes an extra QUIC/HTTP3 connection lane in the background
// so multi-stream browsing bursts, simultaneous DL+UL, and lossy cellular links have 2x independent QUIC CWNDs ready.
// Optional onDone callbacks run on every completion path so callers can safely reset in-progress flags.
func PrewarmSharedH3Lane(ep Endpoint, host, port string, timeout time.Duration, maxStreams int, lane int, onDone ...func()) {
	if lane <= 0 || strings.TrimSpace(host) == "" {
		for _, fn := range onDone {
			if fn != nil {
				fn()
			}
		}
		return
	}
	go func() {
		defer func() {
			for _, fn := range onDone {
				if fn != nil {
					fn()
				}
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if l, err := AcquireSharedH3Lane(ctx, ep, host, port, timeout, maxStreams, lane); err == nil && l != nil {
			l.Release()
		}
	}()
}

// IsSharedH3LaneWarm reports whether a healthy, ready QUIC/HTTP3 connection already exists on lane
// with available stream capacity (allowing adaptive schedulers to avoid stalling live requests on cold handshakes).
func IsSharedH3LaneWarm(ep Endpoint, host, port string, maxStreams int, lane int) bool {
	if maxStreams < 1 {
		maxStreams = maxStreamsPerSharedQUIC
	}
	if lane < 0 {
		lane = 0
	}
	key := sharedH3KeyLane(ep, host, port, lane)
	sharedH3Mu.Lock()
	defer sharedH3Mu.Unlock()
	for _, c := range sharedH3Conns[key] {
		c.mu.Lock()
		ok := !c.broken && !c.closed.Load() && c.refs < maxStreams && c.qc.Context().Err() == nil
		c.mu.Unlock()
		if ok {
			return true
		}
	}
	return false
}

// SharedH3LaneConnStats returns lock-free quic.ConnectionStats for the first healthy pooled
// QUIC/HTTP3 connection on lane without dialing or acquiring a lease.
func SharedH3LaneConnStats(ep Endpoint, host, port string, lane int) (quic.ConnectionStats, bool) {
	if lane < 0 {
		lane = 0
	}
	key := sharedH3KeyLane(ep, host, port, lane)
	sharedH3Mu.Lock()
	defer sharedH3Mu.Unlock()
	for _, c := range sharedH3Conns[key] {
		c.mu.Lock()
		qc := c.qc
		ok := qc != nil && !c.broken && !c.closed.Load() && qc.Context().Err() == nil
		c.mu.Unlock()
		if ok {
			return qc.ConnectionStats(), true
		}
	}
	return quic.ConnectionStats{}, false
}

// EvictIdleSharedH3Lane closes and removes any idle (refs == 0) pooled QUIC/HTTP3 connections
// on lane so a recovery shadow probe can obtain a fresh congestion window / ssthresh without
// disturbing active streams or the control connection on lane 0.
func EvictIdleSharedH3Lane(ep Endpoint, host, port string, lane int) {
	if lane <= 0 {
		return
	}
	key := sharedH3KeyLane(ep, host, port, lane)
	var toClose []*sharedH3Conn
	sharedH3Mu.Lock()
	list := sharedH3Conns[key]
	if len(list) > 0 {
		keep := list[:0]
		for _, c := range list {
			c.mu.Lock()
			if c.refs == 0 && !c.closed.Load() {
				c.closed.Store(true)
				if c.idleTimer != nil {
					c.idleTimer.Stop()
					c.idleTimer = nil
				}
				toClose = append(toClose, c)
			} else {
				keep = append(keep, c)
			}
			c.mu.Unlock()
		}
		for i := len(keep); i < len(list); i++ {
			list[i] = nil
		}
		if len(keep) == 0 {
			delete(sharedH3Conns, key)
		} else {
			sharedH3Conns[key] = keep
		}
	}
	sharedH3Mu.Unlock()
	for _, c := range toClose {
		c.finishClose()
	}
}

// AcquireSharedH3Lane returns a leased stream slot on a specific numbered QUIC/HTTP3 connection lane (0, 1, ...)
// for the target endpoint, isolating independent congestion windows across parallel streams and UL/DL carriers.
func AcquireSharedH3Lane(ctx context.Context, ep Endpoint, host, port string, timeout time.Duration, maxStreams int, lane int) (*SharedH3Lease, error) {
	if maxStreams < 1 {
		maxStreams = maxStreamsPerSharedQUIC
	}
	if lane < 0 {
		lane = 0
	}
	key := sharedH3KeyLane(ep, host, port, lane)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sharedH3Mu.Lock()
		// 1. Reuse an existing healthy pooled QUIC connection with free stream budget
		list := sharedH3Conns[key]
		for _, c := range list {
			c.mu.Lock()
			ok := !c.broken && !c.closed.Load() && c.refs < maxStreams && c.qc.Context().Err() == nil
			if ok {
				c.refs++
				if c.idleTimer != nil {
					c.idleTimer.Stop()
					c.idleTimer = nil
				}
				c.mu.Unlock()
				sharedH3Mu.Unlock()
				return &SharedH3Lease{conn: c}, nil
			}
			c.mu.Unlock()
		}
		// 2. If another goroutine is already dialing this key in the CURRENT network generation, wait for it!
		curEpoch := sharedH3Epoch.Load()
		if w := sharedH3Dialing[key]; w != nil && w.epoch == curEpoch {
			sharedH3Mu.Unlock()
			select {
			case <-w.evictCh:
				continue
			case <-w.done:
				if w.epoch != sharedH3Epoch.Load() {
					continue
				}
				if w.err != nil {
					return nil, w.err
				}
				// Re-loop to acquire a lease from the newly pooled connection (or dial another if full)
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// 3. Become the singleflight dialer with a detached bounded context so a single short-timeout
		// caller cancelling never aborts the shared QUIC handshake for other concurrent callers.
		dialEpoch := curEpoch
		w := &sharedH3Waiter{done: make(chan struct{}), evictCh: make(chan struct{}), epoch: dialEpoch}
		sharedH3Dialing[key] = w
		sharedH3Mu.Unlock()

		sfTimeout := timeout
		if sfTimeout < 5*time.Second {
			sfTimeout = 5 * time.Second
		}
		if sfTimeout > 9*time.Second {
			sfTimeout = 9 * time.Second
		}
		go func(epCopy Endpoint, dialTO time.Duration, epoch uint64, waiter *sharedH3Waiter) {
			sfCtx, sfCancel := context.WithTimeout(context.Background(), dialTO)
			defer sfCancel()
			conn, err := dialFreshSharedH3(sfCtx, epCopy, host, port, dialTO, key)

			var discardConn *sharedH3Conn
			sharedH3Mu.Lock()
			if sharedH3Dialing[key] == waiter {
				delete(sharedH3Dialing, key)
			}
			// Check generation UNDER sharedH3Mu so eviction cannot interleave between check and publication!
			if sharedH3Epoch.Load() != epoch {
				discardConn = conn
				conn = nil
				err = net.ErrClosed
			}
			if err == nil && conn != nil {
				// Arm idle timer under c.mu so if all waiters already timed out, conn still gets reclaimed.
				conn.mu.Lock()
				conn.idleTimer = time.AfterFunc(sharedQUICIdleGrace, func() {
					conn.closeIfIdle()
				})
				conn.mu.Unlock()
				sharedH3Conns[key] = append(sharedH3Conns[key], conn)
				waiter.conn = conn
			} else {
				waiter.err = err
			}
			close(waiter.done)
			sharedH3Mu.Unlock()
			if discardConn != nil {
				discardConn.closeNow()
			}
		}(ep, sfTimeout, dialEpoch, w)

		select {
		case <-w.evictCh:
			continue
		case <-w.done:
			if w.epoch != sharedH3Epoch.Load() {
				continue
			}
			if w.err != nil {
				return nil, w.err
			}
			continue
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func dialFreshSharedH3(ctx context.Context, ep Endpoint, host, port string, timeout time.Duration, key string) (*sharedH3Conn, error) {
	udpConn, err := listenUDPInterface(ep.BindInterface)
	if err != nil {
		return nil, err
	}
	qtr := &quic.Transport{Conn: udpConn}
	sni := effectiveSNI(ep, host)

	var echList []byte
	var echPubName string
	if ep.ECHEnabled && !isECHNegCached(sni) {
		if cfgList, pubName, eerr := GetECHConfigList(ctx, ep.ECHDomain, ep.BindInterface); eerr == nil && len(cfgList) >= 16 {
			echList = cfgList
			echPubName = pubName
		}
	}

	candidates := ResolveEndpointDialCandidates(ctx, ep, host, port, 2)
	if len(candidates) == 0 {
		candidates = []string{net.JoinHostPort(host, port)}
	}

	hsTO := 3500 * time.Millisecond
	if timeout > 0 && timeout < hsTO {
		hsTO = timeout
	}
	dctx, dcancel := context.WithTimeout(ctx, hsTO)
	defer dcancel()

	quicCfg := &quic.Config{
		HandshakeIdleTimeout:           hsTO,
		MaxIdleTimeout:                 45 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		EnableDatagrams:                true,
		InitialPacketSize:              quicInitialPacketSize(ep),
		InitialStreamReceiveWindow:     1536 * 1024,
		MaxStreamReceiveWindow:         8 * 1024 * 1024,
		InitialConnectionReceiveWindow: 4 * 1024 * 1024,
		MaxConnectionReceiveWindow:     24 * 1024 * 1024,
	}
	tlsCfg := &tls.Config{
		ServerName:                     sni,
		MinVersion:                     tls.VersionTLS13,
		NextProtos:                     []string{http3.NextProtoH3},
		ClientSessionCache:             quicSessionCache,
		EncryptedClientHelloConfigList: echList,
		RootCAs:                        extraTestRootCAs.Load(),
	}

	dialOne := func(attemptCtx context.Context, targetAddr string) (*quic.Conn, error) {
		rAddr, err := resolveUDPAddrContext(attemptCtx, targetAddr)
		if err != nil {
			return nil, err
		}
		tCfg := tlsCfg.Clone()
		t0 := time.Now()
		qc, derr := qtr.DialEarly(attemptCtx, rAddr, tCfg, quicCfg)
		if derr != nil && len(tCfg.EncryptedClientHelloConfigList) > 0 {
			var rej *tls.ECHRejectionError
			if errors.As(derr, &rej) && len(rej.RetryConfigList) > 0 {
				UpdateECHCache(ep.ECHDomain, rej.RetryConfigList)
				retryTLS := tCfg.Clone()
				retryTLS.EncryptedClientHelloConfigList = rej.RetryConfigList
				qc, derr = qtr.DialEarly(attemptCtx, rAddr, retryTLS, quicCfg)
			}
			// Only negative-cache ECH and retry plain QUIC on actual TLS/ECH handshake rejection,
			// NEVER on UDP-blocked timeouts (which would poison ECH cache and double dial latency).
			var ne net.Error
			isTimeout := (errors.As(derr, &ne) && ne.Timeout()) ||
				errors.Is(derr, context.DeadlineExceeded) || errors.Is(derr, context.Canceled)
			if derr != nil && !isTimeout && attemptCtx.Err() == nil {
				markECHNegCached(sni)
				plainTLS := tCfg.Clone()
				plainTLS.EncryptedClientHelloConfigList = nil
				qc, derr = qtr.DialEarly(attemptCtx, rAddr, plainTLS, quicCfg)
			}
		}
		if derr != nil {
			if attemptCtx.Err() == nil || errors.Is(derr, context.DeadlineExceeded) {
				ReportCleanIPFailure(targetAddr)
				RecordNetworkIPOutcome(host, targetAddr, 0, false)
			}
			return nil, derr
		}
		ReportCleanIPSuccess(targetAddr)
		RecordNetworkIPOutcome(host, targetAddr, time.Since(t0).Milliseconds(), true)
		return qc, nil
	}

	var qc *quic.Conn
	var derr error
	if len(candidates) == 1 {
		qc, derr = dialOne(dctx, candidates[0])
	} else {
		// Happy-Eyeballs QUIC race: start candidate[0] immediately; if it hasn't completed
		// within 250ms (e.g. ISP drops UDP/443 on one Cloudflare prefix), launch candidate[1]
		// in parallel on the shared quic.Transport. First healthy QUIC connection wins!
		raceCtx, raceCancel := context.WithCancel(dctx)
		defer raceCancel()
		type raceRes struct {
			target string
			qc     *quic.Conn
			err    error
		}
		resCh := make(chan raceRes, len(candidates))
		launch := func(addr string) {
			go func() {
				c, e := dialOne(raceCtx, addr)
				resCh <- raceRes{target: addr, qc: c, err: e}
			}()
		}
		launch(candidates[0])
		launched := 1
		finished := 0
		stagger := time.NewTimer(250 * time.Millisecond)
		defer stagger.Stop()

		for finished < len(candidates) {
			if launched < len(candidates) {
				select {
				case r := <-resCh:
					finished++
					if r.err == nil && r.qc != nil {
						qc = r.qc
						derr = nil
						raceCancel()
						goto raceDone
					}
					derr = r.err
					// First candidate failed fast — launch second immediately!
					stagger.Stop()
					launch(candidates[launched])
					launched++
				case <-stagger.C:
					launch(candidates[launched])
					launched++
				case <-dctx.Done():
					derr = dctx.Err()
					goto raceDone
				}
			} else {
				select {
				case r := <-resCh:
					finished++
					if r.err == nil && r.qc != nil {
						qc = r.qc
						derr = nil
						raceCancel()
						// Penalize sibling candidate if it lost to a clean handshake after stagger
						for _, cand := range candidates {
							if cand != r.target {
								ReportCleanIPFailure(cand)
								RecordNetworkIPOutcome(host, cand, 0, false)
							}
						}
						goto raceDone
					}
					derr = r.err
				case <-dctx.Done():
					derr = dctx.Err()
					goto raceDone
				}
			}
		}
	raceDone:
		// Drain any in-flight loser cleanly so we never leak an extra QUIC connection.
		go func(pending int) {
			for i := 0; i < pending; i++ {
				if r := <-resCh; r.qc != nil {
					_ = r.qc.CloseWithError(0, "race-lost")
				}
			}
		}(launched - finished)
	}
	if derr != nil || qc == nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		if derr == nil {
			derr = context.DeadlineExceeded
		}
		return nil, derr
	}
	if qc.ConnectionState().TLS.ECHAccepted {
		RecordECHResult(sni, true, echPubName, ep.ECHDomain)
	} else {
		RecordECHResult(sni, false, "", "")
	}
	cc := (&http3.Transport{EnableDatagrams: true, DisableCompression: true}).NewClientConn(qc)
	return &sharedH3Conn{
		key:     key,
		qc:      qc,
		cc:      cc,
		qtr:     qtr,
		udpConn: udpConn,
	}, nil
}

func resolveUDPAddrContext(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: portNum}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %s", host)
	}
	for _, ipa := range ips {
		if ip4 := ipa.IP.To4(); ip4 != nil {
			return &net.UDPAddr{IP: ip4, Port: portNum, Zone: ipa.Zone}, nil
		}
	}
	return &net.UDPAddr{IP: ips[0].IP, Port: portNum, Zone: ips[0].Zone}, nil
}

// ---------------------------------------------------------------------------
// PER-HOST FULL-DUPLEX STREAM-ONE CAPABILITY CACHE
// Remembers whether a host (e.g. Cloudflare Tunnel vs Cloudflare Worker)
// supports single-stream full-duplex H3-gRPC / H2-gRPC stream-one!
// ---------------------------------------------------------------------------

type streamOneEntry struct {
	ok      bool
	expires time.Time
}

var (
	streamOneMu    sync.RWMutex
	streamOneCache = make(map[string]streamOneEntry)
)

// StreamOneState returns +1 if cached supported, -1 if cached unsupported, or 0 if unknown/expired.
func StreamOneState(host, proto string) int {
	k := strings.ToLower(strings.TrimSpace(host)) + "|" + strings.ToLower(strings.TrimSpace(proto))
	streamOneMu.RLock()
	e, ok := streamOneCache[k]
	streamOneMu.RUnlock()
	if !ok || time.Now().After(e.expires) {
		return 0
	}
	if e.ok {
		return 1
	}
	return -1
}

// ClearStreamOneCache flushes all cached stream-one probe results (called on VPN stop/settings change).
func ClearStreamOneCache() {
	streamOneMu.Lock()
	clear(streamOneCache)
	streamOneMu.Unlock()
}

// RecordStreamOne caches full-duplex stream-one probe outcome per (host, proto).
func RecordStreamOne(host, proto string, supported bool) {
	k := strings.ToLower(strings.TrimSpace(host)) + "|" + strings.ToLower(strings.TrimSpace(proto))
	ttl := 10 * time.Minute
	if supported {
		ttl = 30 * time.Minute
	}
	streamOneMu.Lock()
	streamOneCache[k] = streamOneEntry{ok: supported, expires: time.Now().Add(ttl)}
	streamOneMu.Unlock()
}
