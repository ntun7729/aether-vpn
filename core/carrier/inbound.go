package carrier

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxInboundReorderBytes caps buffered out-of-order + ready uplink packets per carrier (4 MB).
	MaxInboundReorderBytes = 4 * 1024 * 1024
	// MaxInboundPendingSeq caps the number of out-of-order POST batches buffered per carrier.
	MaxInboundPendingSeq = 64
)

var ErrInboundOverflow = errors.New("aether/carrier: inbound reorder buffer overflow")

// orderedInbound provides strictly-ordered, memory-bounded, race-free inbound packet delivery
// for HTTP POST-based server carriers (TurboServerCarrier, MediaServerCarrier, BurstServerCarrier).
type orderedInbound struct {
	mu           sync.Mutex
	cond         *sync.Cond
	nextSeq      uint64
	pending      map[uint64][][]byte
	pendingBytes int
	express      [][]byte // Priority Express queue (batchSeq == 0): always drained BEFORE bulk ready!
	expressHead  int
	expressBytes int
	ready        [][]byte
	readyHead    int
	readyBytes   int
	waiters      int
	gotFirst     atomic.Bool
	closed       bool
}

func newOrderedInbound() *orderedInbound {
	q := &orderedInbound{
		nextSeq: 1,
		pending: make(map[uint64][][]byte, 16),
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func batchByteSize(pkts [][]byte) int {
	n := 0
	for _, p := range pkts {
		n += len(p)
	}
	return n
}

// Feed inserts a decoded POST batch into the ordered queue.
// When batchSeq == 0 (legacy unsequenced), packets are appended directly.
// When batchSeq > 0, packets are delivered strictly in order 1, 2, 3, ... without releasing ordering lock.
func (q *orderedInbound) Feed(ctx context.Context, batchSeq uint64, pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	sz := batchByteSize(pkts)

	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return net.ErrClosed
	}

	// Before the first batch (batchSeq=1) arrives, allow a reasonable pipelined window (batchSeq <= 12, <= 1 MB)
	// so legitimate pipelined uplink workers racing seq=1..8 succeed, while rejecting speculative DoS spam.
	if !q.gotFirst.Load() && q.nextSeq == 1 && batchSeq > 1 {
		if batchSeq > 12 || q.pendingBytes+sz > 1024*1024 {
			return ErrInboundOverflow
		}
	}

	if batchSeq == 0 {
		// Express uplink (Ping/DNS/StreamOpen/WindowUpdate): jump straight to priority Express queue
		// so control frames never sit behind 4 MB of buffered bulk upload frames, while bounding express memory!
		if q.expressBytes+sz > 1024*1024 {
			if err := q.waitExpressSpaceLocked(ctx, sz); err != nil {
				return err
			}
		}
		q.express = append(q.express, pkts...)
		q.expressBytes += sz
		q.gotFirst.Store(true)
		q.cond.Broadcast()
		return nil
	}

	if batchSeq < q.nextSeq {
		return nil // duplicate/stale retry
	}

	if batchSeq > q.nextSeq {
		if _, dup := q.pending[batchSeq]; dup {
			return nil
		}
		if len(q.pending) >= MaxInboundPendingSeq || q.pendingBytes+q.readyBytes+sz > MaxInboundReorderBytes {
			return ErrInboundOverflow
		}
		q.pending[batchSeq] = pkts
		q.pendingBytes += sz
		return nil
	}

	// batchSeq == q.nextSeq: wait for space if ready queue is temporarily full, then re-verify sequence
	// (because q.cond.Wait temporarily released q.mu and a duplicate retry may have already delivered batchSeq).
	if err := q.waitSpaceLocked(ctx, sz); err != nil {
		return err
	}
	if batchSeq < q.nextSeq {
		return nil
	}
	if batchSeq > q.nextSeq {
		if _, dup := q.pending[batchSeq]; dup {
			return nil
		}
		if len(q.pending) >= MaxInboundPendingSeq || q.pendingBytes+q.readyBytes+sz > MaxInboundReorderBytes {
			return ErrInboundOverflow
		}
		q.pending[batchSeq] = pkts
		q.pendingBytes += sz
		return nil
	}
	q.ready = append(q.ready, pkts...)
	q.readyBytes += sz
	q.gotFirst.Store(true)
	q.nextSeq++
	for {
		nextPkts, ok := q.pending[q.nextSeq]
		if !ok {
			break
		}
		delete(q.pending, q.nextSeq)
		nsz := batchByteSize(nextPkts)
		q.pendingBytes -= nsz
		q.ready = append(q.ready, nextPkts...)
		q.readyBytes += nsz
		q.nextSeq++
	}
	q.cond.Broadcast()
	return nil
}

func (q *orderedInbound) waitSpaceLocked(ctx context.Context, need int) error {
	if q.readyBytes+need <= MaxInboundReorderBytes {
		return nil
	}
	var stop func() bool
	if ctx != nil {
		stop = context.AfterFunc(ctx, func() {
			q.mu.Lock()
			q.cond.Broadcast()
			q.mu.Unlock()
		})
		defer stop()
	}
	q.waiters++
	defer func() { q.waiters-- }()
	for q.readyBytes > 0 && q.readyBytes+need > MaxInboundReorderBytes && !q.closed {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		q.cond.Wait()
	}
	if q.closed {
		return net.ErrClosed
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

func (q *orderedInbound) waitExpressSpaceLocked(ctx context.Context, need int) error {
	const maxExpressBytes = 1024 * 1024
	if q.expressBytes+need <= maxExpressBytes {
		return nil
	}
	var stop func() bool
	if ctx != nil {
		stop = context.AfterFunc(ctx, func() {
			q.mu.Lock()
			q.cond.Broadcast()
			q.mu.Unlock()
		})
		defer stop()
	}
	q.waiters++
	defer func() { q.waiters-- }()
	for q.expressBytes > 0 && q.expressBytes+need > maxExpressBytes && !q.closed {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		q.cond.Wait()
	}
	if q.closed {
		return net.ErrClosed
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

// Read returns the next ordered packet, enforcing firstTimeout before handshake and idleTimeout afterward.
func (q *orderedInbound) Read(firstTimeout, idleTimeout time.Duration) ([]byte, error) {
	timeout := idleTimeout
	if !q.gotFirst.Load() {
		timeout = firstTimeout
	}

	q.mu.Lock()
	if q.hasReadyLocked() {
		pkt := q.popLocked()
		q.mu.Unlock()
		return pkt, nil
	}
	if q.closed {
		q.mu.Unlock()
		return nil, io.EOF
	}

	var timedOut atomic.Bool
	var timer *time.Timer
	if timeout > 0 {
		timer = time.AfterFunc(timeout, func() {
			timedOut.Store(true)
			q.mu.Lock()
			q.cond.Broadcast()
			q.mu.Unlock()
		})
	}
	for !q.hasReadyLocked() && !q.closed && !timedOut.Load() {
		q.cond.Wait()
	}
	if timer != nil {
		timer.Stop()
	}
	if q.hasReadyLocked() {
		pkt := q.popLocked()
		q.mu.Unlock()
		return pkt, nil
	}
	closed := q.closed
	q.mu.Unlock()
	if timedOut.Load() {
		return nil, context.DeadlineExceeded
	}
	if closed {
		return nil, io.EOF
	}
	return nil, io.EOF
}

func (q *orderedInbound) hasReadyLocked() bool {
	return q.expressHead < len(q.express) || q.readyHead < len(q.ready)
}

func (q *orderedInbound) popLocked() []byte {
	if q.expressHead < len(q.express) {
		pkt := q.express[q.expressHead]
		q.express[q.expressHead] = nil
		q.expressHead++
		q.expressBytes -= len(pkt)
		if q.expressBytes < 0 {
			q.expressBytes = 0
		}
		if q.expressHead == len(q.express) {
			q.express = q.express[:0]
			q.expressHead = 0
		} else if q.expressHead >= 64 && q.expressHead*2 >= len(q.express) {
			n := copy(q.express, q.express[q.expressHead:])
			for i := n; i < len(q.express); i++ {
				q.express[i] = nil
			}
			q.express = q.express[:n]
			q.expressHead = 0
		}
		if q.waiters > 0 {
			q.cond.Broadcast()
		}
		return pkt
	}
	pkt := q.ready[q.readyHead]
	q.ready[q.readyHead] = nil
	q.readyHead++
	q.readyBytes -= len(pkt)
	if q.readyBytes < 0 {
		q.readyBytes = 0
	}
	if q.readyHead == len(q.ready) {
		q.ready = q.ready[:0]
		q.readyHead = 0
	} else if q.readyHead >= 128 && q.readyHead*2 >= len(q.ready) {
		n := copy(q.ready, q.ready[q.readyHead:])
		for i := n; i < len(q.ready); i++ {
			q.ready[i] = nil
		}
		q.ready = q.ready[:n]
		q.readyHead = 0
	}
	if q.waiters > 0 {
		q.cond.Broadcast()
	}
	return pkt
}

func (q *orderedInbound) GotFirst() bool {
	return q.gotFirst.Load()
}

func (q *orderedInbound) Close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		q.pending = nil
		q.pendingBytes = 0
		q.cond.Broadcast()
	}
	q.mu.Unlock()
}
