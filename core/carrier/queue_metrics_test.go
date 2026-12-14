package carrier

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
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

func TestQueueTelemetryGenerationAtomicityAndZeroIsolation(t *testing.T) {
	t.Run("zero_generation_is_fenced_after_transition", func(t *testing.T) {
		qt := NewQueueTelemetry()
		if qt.Generation() != 0 {
			t.Fatalf("initial gen=%d want 0", qt.Generation())
		}
		// Capture generation 0 before transition.
		gen0 := qt.Generation()
		if next := qt.AdvanceGeneration(); next != 1 {
			t.Fatalf("AdvanceGeneration=%d want 1", next)
		}
		// Delayed generation-0 sample must be dropped as stale and never enter generation 1.
		qt.RecordEnqueueToWriter(gen0, false, 25*time.Millisecond)
		snap := qt.Snapshot()
		if snap.WindowGeneration != 1 {
			t.Fatalf("window gen=%d want 1", snap.WindowGeneration)
		}
		if snap.StaleGenDrops != 1 {
			t.Fatalf("stale drops=%d want 1", snap.StaleGenDrops)
		}
		if snap.EnqueueToWriterBulk.Count != 0 {
			t.Fatalf("gen-0 sample contaminated gen-1 window: %+v", snap.EnqueueToWriterBulk)
		}
	})

	t.Run("concurrent_generation_atomicity", func(t *testing.T) {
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
			qt.RecordEnqueueToWriter(g-1, false, time.Second)
		}
		close(done)
		wg.Wait()

		final := qt.Snapshot()
		if final.WindowGeneration != gens {
			t.Fatalf("final gen=%d want %d", final.WindowGeneration, gens)
		}
		if final.StaleGenDrops != gens {
			t.Fatalf("stale drops=%d want %d", final.StaleGenDrops, gens)
		}
		if final.RetransmittedBytes != 128 || final.PathChanges != 1 {
			t.Fatalf("expected gen-scoped counters retrans=128 paths=1, got %+v", final)
		}
	})
}

func TestWSOutstandingBytesZeroResidualBothPriorities(t *testing.T) {
	for _, tc := range []struct {
		name string
		high bool
		cap  int
	}{
		{name: "bulk_cap8", high: false, cap: 8},
		{name: "high_cap256", high: true, cap: 256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := NewQueueTelemetry()
			c := &Carrier{
				highCh:  make(chan queuedPacket, 256),
				bulkCh:  make(chan queuedPacket, 8),
				closeCh: make(chan struct{}),
			}
			c.SetQueueTelemetry(q)
			ch := c.bulkCh
			if tc.high {
				ch = c.highCh
			}
			const total = 100000
			done := make(chan struct{})
			go func() {
				defer close(done)
				for i := 0; i < total; i++ {
					p := <-ch
					if p.qt != nil {
						p.qt.AddOutstandingBytes(-int64(len(p.data)))
					}
				}
			}()
			b := make([]byte, 1024)
			for i := 0; i < total; i++ {
				if err := c.WritePacketPriority(b, tc.high); err != nil {
					t.Fatalf("WritePacketPriority(%d): %v", i, err)
				}
			}
			<-done
			if got := q.Snapshot().OutstandingBytes; got != 0 {
				t.Fatalf("empty queue outstanding=%d want 0", got)
			}
		})
	}
}

func TestWSOutstandingBytesCloseUnderSaturationAndSharedTelemetry(t *testing.T) {
	q := NewQueueTelemetry()
	c1 := &Carrier{
		highCh:  make(chan queuedPacket, 4),
		bulkCh:  make(chan queuedPacket, 4),
		closeCh: make(chan struct{}),
	}
	c2 := &Carrier{
		highCh:  make(chan queuedPacket, 4),
		bulkCh:  make(chan queuedPacket, 4),
		closeCh: make(chan struct{}),
	}
	c1.SetQueueTelemetry(q)
	c2.SetQueueTelemetry(q)

	pkt := make([]byte, 512)
	// Queue 3 packets on c2 (remains open while c1 closes).
	for i := 0; i < 3; i++ {
		if err := c2.WritePacketPriority(pkt, false); err != nil {
			t.Fatalf("c2 write %d: %v", i, err)
		}
	}
	// Saturate both lanes on c1.
	for i := 0; i < 4; i++ {
		if err := c1.WritePacketPriority(pkt, true); err != nil {
			t.Fatalf("c1 high fill %d: %v", i, err)
		}
		if err := c1.WritePacketPriority(pkt, false); err != nil {
			t.Fatalf("c1 bulk fill %d: %v", i, err)
		}
	}
	// Launch blocked producers on both lanes of c1.
	const blockedProducers = 12
	var wg sync.WaitGroup
	wg.Add(blockedProducers)
	for i := 0; i < blockedProducers; i++ {
		high := i%2 == 0
		go func(h bool) {
			defer wg.Done()
			err := c1.WritePacketPriority(pkt, h)
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("blocked producer err=%v want net.ErrClosed", err)
			}
		}(high)
	}
	time.Sleep(15 * time.Millisecond)

	// Closing c1 must unblock producers, reconcile c1's abandoned entries exactly once,
	// and preserve c2's exact 3*512 = 1536 outstanding bytes on the shared QueueTelemetry.
	_ = c1.Close()
	wg.Wait()
	wantC2 := int64(3 * len(pkt))
	if got := q.Snapshot().OutstandingBytes; got != wantC2 {
		t.Fatalf("after c1.Close() outstanding=%d want c2 residual %d", got, wantC2)
	}

	// Closing c2 must reconcile its 3 packets down to exactly zero.
	_ = c2.Close()
	if got := q.Snapshot().OutstandingBytes; got != 0 {
		t.Fatalf("after c2.Close() outstanding=%d want 0", got)
	}
}

func TestWSOutstandingBytesMidHandshakeTelemetryAttachment(t *testing.T) {
	q1 := NewQueueTelemetry()
	q2 := NewQueueTelemetry()
	c := &Carrier{
		highCh:  make(chan queuedPacket, 32),
		bulkCh:  make(chan queuedPacket, 32),
		closeCh: make(chan struct{}),
	}
	pkt := make([]byte, 256)

	// 1. Handshake packets before any telemetry is attached (item.qt == nil).
	for i := 0; i < 4; i++ {
		if err := c.WritePacketPriority(pkt, true); err != nil {
			t.Fatalf("pre-attach write: %v", err)
		}
	}
	// 2. Attach q1 mid-handshake and enqueue more packets.
	c.SetQueueTelemetry(q1)
	for i := 0; i < 5; i++ {
		if err := c.WritePacketPriority(pkt, true); err != nil {
			t.Fatalf("q1 write: %v", err)
		}
	}
	// 3. Rebind to q2 while q1 packets are still queued.
	c.SetQueueTelemetry(q2)
	for i := 0; i < 3; i++ {
		if err := c.WritePacketPriority(pkt, true); err != nil {
			t.Fatalf("q2 write: %v", err)
		}
	}

	if got := q1.Snapshot().OutstandingBytes; got != int64(5*len(pkt)) {
		t.Fatalf("q1 outstanding=%d want %d", got, 5*len(pkt))
	}
	if got := q2.Snapshot().OutstandingBytes; got != int64(3*len(pkt)) {
		t.Fatalf("q2 outstanding=%d want %d", got, 3*len(pkt))
	}

	// Drain all 12 items mimicking writerLoop using item.qt owner.
	for i := 0; i < 12; i++ {
		item := <-c.highCh
		recordDequeuedPacket(item, true)
	}
	if got := q1.Snapshot().OutstandingBytes; got != 0 {
		t.Fatalf("q1 residual=%d want 0", got)
	}
	if got := q2.Snapshot().OutstandingBytes; got != 0 {
		t.Fatalf("q2 residual=%d want 0", got)
	}
}

func TestWSQueuedPacketGenerationStampedAtAdmission(t *testing.T) {
	q := NewQueueTelemetry()
	c := &Carrier{
		highCh:  make(chan queuedPacket, 8),
		bulkCh:  make(chan queuedPacket, 8),
		closeCh: make(chan struct{}),
	}
	c.SetQueueTelemetry(q)

	// Enqueue one packet at generation 0.
	if err := c.WritePacketPriority(make([]byte, 128), false); err != nil {
		t.Fatalf("enqueue gen0: %v", err)
	}
	// Advance generation to 1 while packet is held in bulkCh.
	if next := q.AdvanceGeneration(); next != 1 {
		t.Fatalf("AdvanceGeneration=%d want 1", next)
	}
	// Release held gen-0 packet.
	item := <-c.bulkCh
	recordDequeuedPacket(item, false)

	snap := q.Snapshot()
	if snap.WindowGeneration != 1 {
		t.Fatalf("window gen=%d want 1", snap.WindowGeneration)
	}
	if snap.StaleGenDrops != 1 {
		t.Fatalf("stale gen drops=%d want 1", snap.StaleGenDrops)
	}
	if snap.EnqueueToWriterBulk.Count != 0 {
		t.Fatalf("gen-0 packet entered gen-1 histogram: %+v", snap.EnqueueToWriterBulk)
	}
	if snap.OutstandingBytes != 0 {
		t.Fatalf("outstanding=%d want 0", snap.OutstandingBytes)
	}
}

func selfSignedQUICTLSConfig(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"aether-dgram-test"},
	}
	cliTLS := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"aether-dgram-test"},
	}
	return srvTLS, cliTLS
}

func TestH3DatagramMetricsRealQUICEndpointsAndForcedFailure(t *testing.T) {
	srvTLS, cliTLS := selfSignedQUICTLSConfig(t)
	qCfg := &quic.Config{EnableDatagrams: true}

	ln, err := quic.ListenAddr("127.0.0.1:0", srvTLS, qCfg)
	if err != nil {
		t.Fatalf("quic.ListenAddr: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srvConnCh := make(chan *quic.Conn, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		sc, aerr := ln.Accept(ctx)
		if aerr != nil {
			srvErrCh <- aerr
			return
		}
		srvConnCh <- sc
	}()

	cliQC, err := quic.DialAddr(ctx, ln.Addr().String(), cliTLS, qCfg)
	if err != nil {
		t.Fatalf("quic.DialAddr: %v", err)
	}
	defer cliQC.CloseWithError(0, "done")

	var srvQC *quic.Conn
	select {
	case srvQC = <-srvConnCh:
	case aerr := <-srvErrCh:
		t.Fatalf("quic Accept: %v", aerr)
	case <-ctx.Done():
		t.Fatal("timeout waiting for QUIC server accept")
	}
	defer srvQC.CloseWithError(0, "done")

	// Wire real H3Carrier sender & receiver over the two real QUIC endpoints.
	sender := &H3Carrier{
		closeCh: make(chan struct{}),
		runCtx:  ctx,
	}
	sender.rawDatagramsOK.Store(true)
	sender.quicConn.Store(cliQC)
	sender.dgramMetrics.SetNegotiated(cliQC.ConnectionState().SupportsDatagrams.Remote)

	receiver := &H3Carrier{
		closeCh:     make(chan struct{}),
		runCtx:      ctx,
		nextDownSeq: 1,
		pendingDown: make(map[uint64][]byte),
	}
	receiver.downCond = sync.NewCond(&receiver.downMu)
	receiver.rawDatagramsOK.Store(true)
	receiver.quicConn.Store(srvQC)
	receiver.dgramMetrics.SetNegotiated(srvQC.ConnectionState().SupportsDatagrams.Remote)
	go receiver.readDatagramLoop(srvQC)

	if !sender.SupportsDatagrams() || !receiver.SupportsDatagrams() {
		t.Fatalf("expected SupportsDatagrams=true on both real QUIC endpoints")
	}

	const count = 5
	for i := 0; i < count; i++ {
		payload := []byte("real-quic-dgram-payload")
		if err := sender.WriteDatagram(payload); err != nil {
			t.Fatalf("WriteDatagram(%d): %v", i, err)
		}
		got, err := receiver.ReadPacket()
		if err != nil {
			t.Fatalf("receiver.ReadPacket(%d): %v", i, err)
		}
		if string(got) != string(payload) {
			t.Fatalf("received payload=%q want %q", got, payload)
		}
	}

	// Independently verify local send acceptance vs remote receive delivery.
	sSnap := sender.DatagramTelemetry()
	rSnap := receiver.DatagramTelemetry()
	if !sSnap.NegotiatedSupport || sSnap.SendAttempts != count || sSnap.SendAccepted != count || sSnap.SendErrors != 0 {
		t.Fatalf("unexpected sender datagram telemetry: %+v", sSnap)
	}
	if !rSnap.NegotiatedSupport || rSnap.ReceiveDelivered != count {
		t.Fatalf("unexpected receiver datagram telemetry: %+v", rSnap)
	}

	// Force a real QUIC SendDatagram error via oversized payload (> max QUIC datagram size)
	// and verify SendErrors increments while SendAccepted & remote ReceiveDelivered stay unchanged.
	oversized := make([]byte, 32*1024)
	if err := sender.WriteDatagram(oversized); err == nil {
		t.Fatal("expected forced SendDatagram error for oversized 32 KiB payload")
	}
	sender.RecordDatagramFallbackSendError()

	sSnap2 := sender.DatagramTelemetry()
	if sSnap2.SendAttempts != count+1 || sSnap2.SendAccepted != count || sSnap2.SendErrors != 1 {
		t.Fatalf("unexpected sender telemetry after forced failure: %+v", sSnap2)
	}
	if sSnap2.FallbacksToStream != 1 || sSnap2.FallbacksSendError != 1 || sSnap2.FallbacksUnavailable != 0 {
		t.Fatalf("unexpected fallback breakdown after send error: %+v", sSnap2)
	}

	// Verify unavailable fallback stays distinct from send-error fallback.
	unavail := &H3Carrier{closeCh: make(chan struct{})}
	if unavail.SupportsDatagrams() {
		t.Fatal("expected unnegotiated carrier SupportsDatagrams == false")
	}
	unavail.RecordDatagramFallbackUnavailable()
	uSnap := unavail.DatagramTelemetry()
	if uSnap.NegotiatedSupport || uSnap.SendAttempts != 0 || uSnap.FallbacksToStream != 1 || uSnap.FallbacksUnavailable != 1 || uSnap.FallbacksSendError != 0 {
		t.Fatalf("unexpected unavailable fallback snapshot: %+v", uSnap)
	}
}
