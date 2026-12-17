package carrier

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"time"
)

func TestVortexRound19BoundedBulkQueueAndExpressPriorityFlush(t *testing.T) {
	pw := NewAsyncPipe(256 * 1024)
	defer pw.CloseBoth()

	vc := &VortexCarrier{
		id:            nextCarrierID.Add(1),
		onePipeW:      pw,
		gotDLActivity: make(chan struct{}),
		highCh:        make(chan queuedPacket, 256),
		bulkCh:        make(chan queuedPacket, vortexBulkQueueCap),
		closeCh:       make(chan struct{}),
	}
	if cap(vc.bulkCh) != 8 {
		t.Fatalf("expected bounded vortex bulkCh cap 8, got %d", cap(vc.bulkCh))
	}

	qt := NewQueueTelemetry()
	vc.SetQueueTelemetry(qt)

	// Pre-fill bulkCh and highCh BEFORE starting writerLoop so both queues are populated simultaneously.
	bulkPayload := bytes.Repeat([]byte("B"), 20*1024)
	highPayload := []byte("EXPRESS-PROBE-19")
	if err := vc.WritePacketPriority(append([]byte(nil), bulkPayload...), false); err != nil {
		t.Fatalf("enqueue bulk 1: %v", err)
	}
	if err := vc.WritePacketPriority(append([]byte(nil), bulkPayload...), false); err != nil {
		t.Fatalf("enqueue bulk 2: %v", err)
	}
	if err := vc.WritePacketPriority(append([]byte(nil), highPayload...), true); err != nil {
		t.Fatalf("enqueue high: %v", err)
	}

	go vc.streamOneWriterLoop()
	defer func() { _ = vc.Close() }()

	// Read frames in wire order: the VERY FIRST frame emitted MUST be highPayload (strict priority!),
	// followed by both 20 KB bulk frames.
	type frameRes struct {
		data []byte
		err  error
	}
	readFrame := func() frameRes {
		var hdr [4]byte
		if _, err := io.ReadFull(pw, hdr[:]); err != nil {
			return frameRes{err: err}
		}
		n := binary.BigEndian.Uint32(hdr[:])
		out := make([]byte, n)
		if _, err := io.ReadFull(pw, out); err != nil {
			return frameRes{err: err}
		}
		return frameRes{data: out}
	}

	doneCh := make(chan frameRes, 3)
	go func() {
		for i := 0; i < 3; i++ {
			doneCh <- readFrame()
		}
	}()

	var frames [][]byte
	for i := 0; i < 3; i++ {
		select {
		case r := <-doneCh:
			if r.err != nil {
				t.Fatalf("read frame %d: %v", i, r.err)
			}
			frames = append(frames, r.data)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for frame %d", i)
		}
	}
	if !bytes.Equal(frames[0], highPayload) {
		t.Fatalf("expected first emitted frame to be express highPayload, got len=%d", len(frames[0]))
	}
	if !bytes.Equal(frames[1], bulkPayload) || !bytes.Equal(frames[2], bulkPayload) {
		t.Fatalf("expected frames 1..2 to be bulkPayload, got lens %d, %d", len(frames[1]), len(frames[2]))
	}

	// Allow writerLoop's flush post-write telemetry to settle.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snap := qt.Snapshot()
		if snap.EnqueueToWriterHigh.Count >= 1 && snap.EnqueueToWriterBulk.Count >= 2 && snap.OutstandingBytes == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	snap := qt.Snapshot()
	t.Fatalf("unexpected Vortex queue telemetry after drain: high=%d bulk=%d out=%d",
		snap.EnqueueToWriterHigh.Count, snap.EnqueueToWriterBulk.Count, snap.OutstandingBytes)
}

func TestVortexRound19QueueTelemetryReconcilesOnClose(t *testing.T) {
	vc := &VortexCarrier{
		id:            nextCarrierID.Add(1),
		gotDLActivity: make(chan struct{}),
		highCh:        make(chan queuedPacket, 16),
		bulkCh:        make(chan queuedPacket, vortexBulkQueueCap),
		closeCh:       make(chan struct{}),
	}
	qt := NewQueueTelemetry()
	vc.SetQueueTelemetry(qt)

	// Enqueue packets without a running writer, then close -> reconcileAbandoned must zero OutstandingBytes!
	_ = vc.WritePacketPriority(make([]byte, 4096), false)
	_ = vc.WritePacketPriority(make([]byte, 512), true)
	if got := qt.Snapshot().OutstandingBytes; got != 4608 {
		t.Fatalf("expected 4608 outstanding bytes before close, got %d", got)
	}
	_ = vc.Close()
	if got := qt.Snapshot().OutstandingBytes; got != 0 {
		t.Fatalf("expected 0 outstanding bytes after close reconciliation, got %d", got)
	}
}

func TestVortexRound19MultiLaneH2RoundRobin(t *testing.T) {
	vortexH2LaneRR.Store(0)
	ep := Endpoint{Name: "vx-rr-test", URL: "http://127.0.0.1:19999/ws/sync", Transport: "vortex"}
	entries := make(map[*sharedH2Conn]bool, 4)
	leases := make([]*SharedH2Lease, 0, 4)
	defer func() {
		for _, l := range leases {
			l.Release()
		}
	}()
	for i := 0; i < 4; i++ {
		lane := int((vortexH2LaneRR.Add(1) - 1) % 4)
		if i == 0 && lane != 0 {
			t.Fatalf("expected first Vortex H2 dial to start on lane 0, got %d", lane)
		}
		lease := AcquireSharedH2Lane(ep, "127.0.0.1", "19999", true, time.Second, maxStreamsPerSharedH2, lane)
		leases = append(leases, lease)
		entries[lease.conn] = true
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 distinct SharedH2 entries across 4 Vortex dials, got %d", len(entries))
	}
}
