package carrier

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestBoundedHistogramMonotonicAndPercentiles(t *testing.T) {
	var h BoundedHistogram
	t0 := MonotonicNowNs()
	time.Sleep(2 * time.Millisecond)
	t1 := MonotonicNowNs()
	if t1 <= t0 {
		t.Fatalf("expected strictly increasing monotonic clock: t0=%d t1=%d", t0, t1)
	}

	samples := []int64{50, 120, 400, 900, 1500, 4000, 8000, 20000, 40000, 95000}
	for _, s := range samples {
		h.RecordUs(s)
	}
	snap := h.Snapshot()
	if snap.Count != uint64(len(samples)) {
		t.Fatalf("count=%d want %d", snap.Count, len(samples))
	}
	if snap.MinUs != 50 || snap.MaxUs != 95000 || snap.LastUs != 95000 {
		t.Fatalf("unexpected min/max/last: %+v", snap)
	}
	if snap.P50Us < 1500 || snap.P50Us > 2000 {
		t.Fatalf("unexpected p50 bucket bound: %d", snap.P50Us)
	}
	if snap.P95Us < 95000 || snap.P95Us > 100000 {
		t.Fatalf("unexpected p95 bucket bound: %d", snap.P95Us)
	}
}

func TestQueueTelemetryGenerationAtomicity(t *testing.T) {
	qt := NewQueueTelemetry()
	const gens = 2000

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			snap := qt.Snapshot()
			// If a generation > 0 has recorded samples, its min/max must encode that exact generation!
			if snap.WindowGeneration > 0 && snap.EnqueueToWriterBulk.Count > 0 {
				wantUs := int64(snap.WindowGeneration) * 100
				if snap.EnqueueToWriterBulk.MinUs != wantUs || snap.EnqueueToWriterBulk.MaxUs != wantUs {
					t.Errorf("mixed generation in QueueTelemetry snapshot: gen=%d min=%d max=%d want=%d",
						snap.WindowGeneration, snap.EnqueueToWriterBulk.MinUs, snap.EnqueueToWriterBulk.MaxUs, wantUs)
					return
				}
			}
		}
	}()

	for g := uint64(1); g <= gens; g++ {
		qt.ResetForGeneration(g)
		d := time.Duration(g*100) * time.Microsecond
		qt.RecordEnqueueToWriter(g, false, d)
		qt.RecordFirstUsefulReply(g, d)
		qt.RecordCancelToRelease(g, d)
		qt.RecordRetransmittedBytes(g, 128)
		qt.RecordPathChange(g)
		// Stale generation write must be dropped without contaminating gen g.
		if g > 1 {
			qt.RecordEnqueueToWriter(g-1, false, time.Second)
		}
	}
	close(done)
	wg.Wait()

	final := qt.Snapshot()
	if final.WindowGeneration != gens {
		t.Fatalf("final gen=%d want %d", final.WindowGeneration, gens)
	}
	if final.StaleGenDrops == 0 {
		t.Fatal("expected stale generation drops to be recorded")
	}
	if final.RetransmittedBytes != 128 || final.PathChanges != 1 {
		t.Fatalf("expected gen-scoped counters retrans=128 paths=1, got %+v", final)
	}
}

func TestH3DatagramMetricsSupportedUnavailableAndFallback(t *testing.T) {
	t.Run("supported_and_delivered", func(t *testing.T) {
		var m H3DatagramMetrics
		m.SetNegotiated(true)
		m.RecordSend(nil)
		m.RecordReceive()
		snap := m.Snapshot()
		if !snap.NegotiatedSupport || snap.SendAttempts != 1 || snap.SendDelivered != 1 || snap.SendErrors != 0 || snap.ReceiveDelivered != 1 || snap.FallbacksToStream != 0 {
			t.Fatalf("unexpected supported snapshot: %+v", snap)
		}
	})

	t.Run("unavailable_and_stream_fallback", func(t *testing.T) {
		c := &H3Carrier{}
		c.dgramMetrics.SetNegotiated(false)
		if c.SupportsDatagrams() {
			t.Fatal("expected SupportsDatagrams() == false when unnegotiated")
		}
		err := c.WriteDatagram([]byte("probe"))
		if err == nil {
			t.Fatal("expected error writing datagram when QUIC conn unavailable")
		}
		c.RecordDatagramFallback()
		snap := c.DatagramTelemetry()
		if snap.NegotiatedSupport || snap.SendAttempts != 1 || snap.SendDelivered != 0 || snap.SendErrors != 1 || snap.FallbacksToStream != 1 {
			t.Fatalf("unexpected unavailable/fallback snapshot: %+v", snap)
		}
	})

	t.Run("negotiated_but_send_error_triggers_fallback", func(t *testing.T) {
		var m H3DatagramMetrics
		m.SetNegotiated(true)
		m.RecordSend(errors.New("udp blocked"))
		m.RecordFallbackToStream()
		snap := m.Snapshot()
		if !snap.NegotiatedSupport || snap.SendAttempts != 1 || snap.SendDelivered != 0 || snap.SendErrors != 1 || snap.FallbacksToStream != 1 {
			t.Fatalf("unexpected send-error fallback snapshot: %+v", snap)
		}
	})
}
