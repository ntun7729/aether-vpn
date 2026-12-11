package carrier

import (
	"testing"
	"time"
)

func TestHybridTransportBrainAdaptsToLossyAndCleanLinks(t *testing.T) {
	b := NewHybridTransportBrain()

	// Explicit overrides always respected
	if b.PickTransport("h2", true, true, 1, 0, 0) {
		t.Fatal("expected h2 override to pick H2")
	}
	if !b.PickTransport("h3", true, true, 1, 0, 0) {
		t.Fatal("expected h3 override to pick H3")
	}

	// Unwarmed H2 -> never stalls, uses H3
	if !b.PickTransport("auto", true, false, 1, 0, 0) {
		t.Fatal("expected unwarmed H2 to stay on H3")
	}

	// Lossy mobile link: quic-go NewReno delivers 8 Mbps while Multi-Lane Kernel-TCP H2 delivers 28 Mbps
	b.RecordThroughput(true, 1*1024*1024, time.Second)            // ~8.4 Mbps
	b.RecordThroughput(false, 3500*1024, time.Second)             // ~28.7 Mbps
	b.RecordTTFB(true, 180*time.Millisecond)
	b.RecordTTFB(false, 95*time.Millisecond)
	if b.PickTransport("auto", true, true, 2, 0, 0) {
		t.Fatal("expected brain to pick Multi-Lane Kernel-TCP H2 when H2 beats NewReno H3 (28 vs 8 Mbps)")
	}

	// TCP-throttled ISP: H3 delivers 45 Mbps while H2 delivers 12 Mbps -> picks H3!
	b2 := NewHybridTransportBrain()
	b2.RecordThroughput(true, 5600*1024, time.Second)             // ~45.9 Mbps
	b2.RecordThroughput(false, 1500*1024, time.Second)            // ~12.3 Mbps
	if !b2.PickTransport("auto", true, true, 2, 0, 0) {
		t.Fatal("expected brain to pick H3 when H3 beats H2 (45 vs 12 Mbps)")
	}

	// Hard error suppression: 2 H3 errors immediately shift traffic to H2
	b3 := NewHybridTransportBrain()
	b3.RecordError(true)
	b3.RecordError(true)
	if b3.PickTransport("auto", true, true, 1, 0, 0) {
		t.Fatal("expected brain to suppress sick H3 after 2 errors")
	}
}
