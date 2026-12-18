package carrier

import (
	"io"
	"sync"
)

// AsyncPipe is a bounded lock-guarded ring-buffer pipe decoupling frame/chunk
// encoders from HTTP/3 and HTTP/2 request-body readers. Unlike Go's unbuffered
// io.Pipe(), writers do not block in lockstep on every chunk, boosting upload
// throughput across Quanta, Vortex, and Strata while preserving backpressure.
type AsyncPipe struct {
	mu          sync.Mutex
	notEmpty    *sync.Cond
	notFull     *sync.Cond
	buf         []byte
	r, w, count int
	writeClosed bool
	readClosed  bool
	wErr        error
	rErr        error
	onRead      func(int)
}

// SetOnRead installs an optional callback invoked with the byte count each time Read drains
// bytes from the ring buffer toward the underlying transport (outside the internal mutex).
func (p *AsyncPipe) SetOnRead(fn func(int)) {
	p.mu.Lock()
	p.onRead = fn
	p.mu.Unlock()
}

// NewAsyncPipe allocates a bounded AsyncPipe (minimum 16 KiB, recommended 256 KiB).
func NewAsyncPipe(capacity int) *AsyncPipe {
	if capacity < 16*1024 {
		capacity = 16 * 1024
	}
	p := &AsyncPipe{
		buf: make([]byte, capacity),
	}
	p.notEmpty = sync.NewCond(&p.mu)
	p.notFull = sync.NewCond(&p.mu)
	return p
}

func (p *AsyncPipe) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	p.mu.Lock()

	for p.count == 0 {
		if p.readClosed {
			err := p.rErr
			p.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.ErrClosedPipe
		}
		if p.writeClosed {
			err := p.wErr
			p.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		p.notEmpty.Wait()
	}

	n := len(dst)
	if n > p.count {
		n = p.count
	}
	first := len(p.buf) - p.r
	if first >= n {
		copy(dst[:n], p.buf[p.r:p.r+n])
		p.r += n
		if p.r == len(p.buf) {
			p.r = 0
		}
	} else {
		copy(dst[:first], p.buf[p.r:])
		rem := n - first
		copy(dst[first:n], p.buf[:rem])
		p.r = rem
	}
	p.count -= n
	onRead := p.onRead
	p.notFull.Signal()
	p.mu.Unlock()
	if onRead != nil && n > 0 {
		onRead(n)
	}
	return n, nil
}

func (p *AsyncPipe) Write(src []byte) (int, error) {
	if len(src) == 0 {
		return 0, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	total := 0
	for len(src) > 0 {
		for p.count == len(p.buf) && !p.readClosed && !p.writeClosed {
			p.notFull.Wait()
		}
		if p.writeClosed {
			if p.wErr != nil {
				return total, p.wErr
			}
			return total, io.ErrClosedPipe
		}
		if p.readClosed {
			if p.rErr != nil {
				return total, p.rErr
			}
			return total, io.ErrClosedPipe
		}

		avail := len(p.buf) - p.count
		n := len(src)
		if n > avail {
			n = avail
		}
		first := len(p.buf) - p.w
		if first >= n {
			copy(p.buf[p.w:p.w+n], src[:n])
			p.w += n
			if p.w == len(p.buf) {
				p.w = 0
			}
		} else {
			copy(p.buf[p.w:], src[:first])
			rem := n - first
			copy(p.buf[:rem], src[first:n])
			p.w = rem
		}
		p.count += n
		total += n
		src = src[n:]
		p.notEmpty.Signal()
	}
	return total, nil
}

// CloseWrite signals EOF to the reader once all buffered bytes are drained.
func (p *AsyncPipe) CloseWrite() error {
	p.mu.Lock()
	p.writeClosed = true
	p.notEmpty.Broadcast()
	p.notFull.Broadcast()
	p.mu.Unlock()
	return nil
}

// Close closes the read side (called by http.Transport when the request finishes or aborts).
func (p *AsyncPipe) Close() error {
	p.mu.Lock()
	p.readClosed = true
	p.notEmpty.Broadcast()
	p.notFull.Broadcast()
	p.mu.Unlock()
	return nil
}

// CloseWithError terminates both sides with err and wakes all blocked readers/writers.
func (p *AsyncPipe) CloseWithError(err error) error {
	p.mu.Lock()
	p.readClosed = true
	p.writeClosed = true
	if err != nil {
		if p.rErr == nil {
			p.rErr = err
		}
		if p.wErr == nil {
			p.wErr = err
		}
	}
	p.notEmpty.Broadcast()
	p.notFull.Broadcast()
	p.mu.Unlock()
	return nil
}

// CloseBoth immediately terminates both directions and wakes all waiters.
func (p *AsyncPipe) CloseBoth() {
	_ = p.CloseWithError(nil)
}
