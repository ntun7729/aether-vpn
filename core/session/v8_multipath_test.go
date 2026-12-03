package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/proto"
)

// TestPhase3TelemetryMorphAdaptiveAndRedundantCtrl exercises per-carrier live telemetry,
// Make-Before-Break PingCarrier, RTT/jitter-adaptive chunking, traffic morphing, and
// P10 redundant express-lane deduplication under -race.
func TestPhase3TelemetryMorphAdaptiveAndRedundantCtrl(t *testing.T) {
	var openCount atomic.Int32
	var udpCount atomic.Int32

	client, server := newTestSessionPair(t, func(ctx context.Context, st *Stream, addr proto.Address) error {
		openCount.Add(1)
		_, err := io.Copy(st, st)
		_ = st.CloseWrite()
		return err
	})
	server.onUDP = func(flowID uint32, addr proto.Address, payload []byte) {
		udpCount.Add(1)
	}

	c1, s1 := newFakeCarrierPair(5001, 6001, 2*time.Millisecond, 2*time.Millisecond)
	c2, s2 := newFakeCarrierPair(5002, 6002, 2*time.Millisecond, 2*time.Millisecond)
	client.AttachCarrier(c1, nil)
	server.AttachCarrier(s1, nil)
	client.AttachCarrier(c2, nil)
	server.AttachCarrier(s2, nil)

	// 1. Make-Before-Break PingCarrier verifies encrypted RTT on a specific carrier
	rtt, err := client.PingCarrier(c1.CarrierID(), 2*time.Second)
	if err != nil || rtt <= 0 {
		t.Fatalf("PingCarrier c1 failed: rtt=%v err=%v", rtt, err)
	}
	if _, err := client.PingCarrier(c2.CarrierID(), 2*time.Second); err != nil {
		t.Fatalf("PingCarrier c2 failed: %v", err)
	}

	// 2. Redundant Express Lane: FrameStreamOpen & DNS UDP mirrored on 2 carriers must execute ONCE!
	client.SetRedundantCtrl(true)
	client.SetMorphMode("https")
	client.SetWindowProfile("auto")

	if err := client.SendUDP(77, "1.1.1.1", 53, []byte("dns-query-bytes")); err != nil {
		t.Fatalf("SendUDP: %v", err)
	}

	st, err := client.OpenStream(context.Background(), "morph.example.com", 443)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	payload := make([]byte, 256*1024)
	_, _ = rand.Read(payload)
	go func() {
		_, _ = st.Write(payload)
		_ = st.CloseWrite()
	}()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d want %d", len(got), len(payload))
	}

	time.Sleep(50 * time.Millisecond)
	if openCount.Load() != 1 {
		t.Fatalf("redundant FrameStreamOpen opened %d streams, want strictly 1", openCount.Load())
	}
	if udpCount.Load() != 1 {
		t.Fatalf("redundant DNS UDP delivered %d times, want strictly 1", udpCount.Load())
	}

	// 3. Per-carrier live telemetry populated cleanly
	stats := client.Stats()
	if len(stats.Carriers) != 2 {
		t.Fatalf("expected 2 CarrierStat entries, got %d", len(stats.Carriers))
	}
	for _, cs := range stats.Carriers {
		if cs.TxBytes == 0 || cs.RxBytes == 0 {
			t.Fatalf("carrier #%d missing tx/rx telemetry: %+v", cs.ID, cs)
		}
	}

	// 4. Adaptive chunk sizing responds to high RTT/jitter
	client.rttMs.Store(180)
	client.SetMorphMode("off")
	if gotChunk := client.getChunkSize(); gotChunk != 16*1024 {
		t.Fatalf("auto window profile at 180ms RTT expected 16KB chunk, got %d", gotChunk)
	}
	client.rttMs.Store(20)
	client.jitterMs.Store(3)
	if gotChunk := client.getChunkSize(); gotChunk != StreamChunkSize {
		t.Fatalf("auto window profile at 20ms RTT expected 60KB chunk, got %d", gotChunk)
	}
}
