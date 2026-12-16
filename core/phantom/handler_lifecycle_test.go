package phantom

import (
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

type trackingBodyR17 struct {
	r            *io.PipeReader
	readActive   atomic.Int32
	readReturned chan struct{}
}

func (b *trackingBodyR17) Read(p []byte) (int, error) {
	b.readActive.Add(1)
	n, err := b.r.Read(p)
	b.readActive.Add(-1)
	if err != nil {
		select {
		case <-b.readReturned:
		default:
			close(b.readReturned)
		}
	}
	return n, err
}
func (b *trackingBodyR17) Close() error { return b.r.Close() }

// F-09 regression: PHANTOM m=one ServeHTTP must interrupt r.Body and join ingestPost before returning.
func TestPhantomStreamOneJoinsIngestPostBeforeServeHTTPReturn(t *testing.T) {
	psk := []byte("phantom-r17-m-one-test-psk-01234")
	token := "r17audit1234567890"
	psv := NewServer(psk, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}, nil, nil, nil, nil)
	defer psv.CloseAll()

	pr, pw := io.Pipe()
	defer pw.Close()
	tb := &trackingBodyR17{r: pr, readReturned: make(chan struct{})}

	go func() {
		mask, err := newH3LenMask(psk, token, "c2s")
		if err != nil {
			return
		}
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 16)
		mask.XORKeyStream(hdr[:], hdr[:])
		_, _ = pw.Write(append(hdr[:], make([]byte, 16)...))
	}()

	req := httptest.NewRequest(http.MethodPost, "http://example.com/ws/sync/p?s="+token+"&m=one&v=2", tb)
	rec := httptest.NewRecorder()
	psv.ServeHTTP(rec, req)

	if tb.readActive.Load() != 0 {
		t.Fatalf("ingestPost still reading r.Body after ServeHTTP returned (readActive=%d)", tb.readActive.Load())
	}
	select {
	case <-tb.readReturned:
	default:
		t.Fatalf("ingestPost had not exited before ServeHTTP returned")
	}
}

type blockingRW17 struct {
	hdr          http.Header
	inWrite      chan struct{}
	releaseWrite chan struct{}
	wroteAfter   atomic.Bool
	handlerDone  atomic.Bool
}

func (b *blockingRW17) Header() http.Header        { return b.hdr }
func (b *blockingRW17) WriteHeader(statusCode int) {}
func (b *blockingRW17) Flush() {
	if b.handlerDone.Load() {
		b.wroteAfter.Store(true)
	}
}
func (b *blockingRW17) Write(p []byte) (int, error) {
	if b.handlerDone.Load() {
		b.wroteAfter.Store(true)
	}
	select {
	case <-b.inWrite:
	default:
		close(b.inWrite)
	}
	<-b.releaseWrite
	if b.handlerDone.Load() {
		b.wroteAfter.Store(true)
	}
	return len(p), nil
}

// F-09 regression: laneConn.close() must wait for writerLoop exit before firing onClose (ServeHTTP return).
func TestPhantomH3ServerLaneWaitsForWriterLoopBeforeOnClose(t *testing.T) {
	rw := &blockingRW17{
		hdr:          make(http.Header),
		inWrite:      make(chan struct{}),
		releaseWrite: make(chan struct{}),
	}
	lane, err := newH3ServerLane("r17-token-1234567890", []byte("phantom-r17-rw-test-psk-01234567"), rw, rw)
	if err != nil {
		t.Fatalf("newH3ServerLane: %v", err)
	}
	var sec [32]byte
	sendC, _ := NewCellCipher(acrypto.CipherXChaCha20, sec[:], "s2c")
	recvC, _ := NewCellCipher(acrypto.CipherXChaCha20, sec[:], "c2s")

	onCloseDone := make(chan struct{})
	var sessTx atomic.Uint64
	lc := newLaneConn(1, lane, sendC, recvC, sec, false, &sessTx, func(*laneConn) {
		close(onCloseDone)
	})

	if err := lc.enqueue(0, outboundCell{cell: Cell{Type: CellPing, Payload: make([]byte, 8)}}); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	<-rw.inWrite

	closeDone := make(chan struct{})
	go func() {
		lc.close()
		close(closeDone)
	}()

	// While rw.Write is still blocked, onClose MUST NOT fire yet!
	select {
	case <-onCloseDone:
		t.Fatalf("onClose fired while writerLoop was still inside rw.Write!")
	case <-time.After(60 * time.Millisecond):
	}

	close(rw.releaseWrite)
	<-closeDone
	select {
	case <-onCloseDone:
	case <-time.After(time.Second):
		t.Fatalf("onClose did not fire after writerLoop exited")
	}
	rw.handlerDone.Store(true)
	time.Sleep(30 * time.Millisecond)
	if rw.wroteAfter.Load() {
		t.Fatalf("writerLoop wrote/flushed after onClose completed!")
	}
}
