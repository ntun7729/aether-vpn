package spectra

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/transportpolicy"
)

func TestEdgeMetricsDurationRingPercentilesAndConcurrency(t *testing.T) {
	var m EdgeMetrics
	var wg sync.WaitGroup
	wg.Add(4)
	for g := 0; g < 4; g++ {
		go func(offset int) {
			defer wg.Done()
			for i := 1; i <= 50; i++ {
				m.recordDataFirstResp(time.Duration(i+offset) * time.Millisecond)
				m.recordAbortRelease(time.Duration(i) * time.Microsecond)
			}
		}(g * 10)
	}
	wg.Wait()

	snap := m.Snapshot(0, [3]int32{}, [3]int32{}, [4]int32{}, [4]int32{})
	if snap.DataFirstRespUs.Count != 200 {
		t.Fatalf("expected 200 samples counted, got %d", snap.DataFirstRespUs.Count)
	}
	if snap.DataFirstRespUs.P50Us <= 0 || snap.DataFirstRespUs.P95Us < snap.DataFirstRespUs.P50Us || snap.DataFirstRespUs.MaxUs < snap.DataFirstRespUs.P95Us {
		t.Fatalf("invalid percentile ordering: %+v", snap.DataFirstRespUs)
	}
	if snap.AbortToLeaseReleaseUs.Count != 200 || snap.AbortToLeaseReleaseUs.P95Us <= 0 {
		t.Fatalf("unexpected abort timing summary: %+v", snap.AbortToLeaseReleaseUs)
	}
}

func TestEdgeMetricsPassiveRecordingLiveSession(t *testing.T) {
	psk := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(0x31 + i)
	}

	sv := NewServer(
		psk,
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
		func(ctx context.Context, sess *ServerSession, st *Stream, addr Address) {
			defer st.Close()
			_, _ = io.Copy(st, st)
		},
		nil,
		nil,
		nil,
	)
	defer sv.Close()

	h2cServer := newH2CTestServer(t, sv.ServeHTTP)
	defer h2cServer.Close()

	ep := carrier.Endpoint{
		Name:        "local-metrics-h2c",
		URL:         h2cServer.URL + "/ws/sync",
		PSK:         string(psk),
		SpectraMode: "edge",
		OuterPolicy: transportpolicy.OuterRequireH2,
	}
	hsCfg := HandshakeConfig{
		PSK:      psk,
		CipherID: acrypto.CipherXChaCha20,
		PQLevel:  "768",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := DialSession(ctx, ep, hsCfg, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("DialSession failed: %v", err)
	}
	defer sess.Close()

	// Open 3 sequential echo streams and close each to verify passive counters & abort-release timings.
	for i := 0; i < 3; i++ {
		st, err := sess.OpenStream(ctx, "secret.internal.example", 443)
		if err != nil {
			t.Fatalf("OpenStream %d failed: %v", i, err)
		}
		if _, err := st.Write([]byte("ping")); err != nil {
			_ = st.Close()
			t.Fatalf("Write %d failed: %v", i, err)
		}
		var buf [16]byte
		n, err := st.Read(buf[:])
		if err != nil || string(buf[:n]) != "ping" {
			_ = st.Close()
			t.Fatalf("Read %d failed: n=%d err=%v", i, n, err)
		}
		_ = st.Close()
	}

	snap := sess.EdgeMetrics()
	if snap.ControlDialsH2 < 1 || snap.ControlDialsH3 != 0 {
		t.Fatalf("expected H2 control dial >= 1 and H3 == 0 under require_h2, got h2=%d h3=%d", snap.ControlDialsH2, snap.ControlDialsH3)
	}
	if snap.ControlHandshakeUs.Count < 1 {
		t.Fatalf("expected >= 1 control handshake timing sample, got %+v", snap.ControlHandshakeUs)
	}
	if snap.DataOpensH2 < 3 || snap.DataOpensH3 != 0 {
		t.Fatalf("expected >= 3 H2 data opens and 0 H3 opens, got h2=%d h3=%d", snap.DataOpensH2, snap.DataOpensH3)
	}
	if snap.DataFirstRespUs.Count < 3 {
		t.Fatalf("expected >= 3 data first-response samples, got %+v", snap.DataFirstRespUs)
	}
	if snap.StreamAborts < 3 || snap.AbortToLeaseReleaseUs.Count < 3 {
		t.Fatalf("expected >= 3 abort-to-lease-release samples, got aborts=%d summary=%+v", snap.StreamAborts, snap.AbortToLeaseReleaseUs)
	}

	// Privacy check: serialized metrics must NEVER contain destination hosts, URLs, or payloads.
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal EdgeMetricsSnapshot: %v", err)
	}
	js := string(raw)
	if strings.Contains(js, "secret.internal.example") || strings.Contains(js, "/ws/sync") || strings.Contains(js, "ping") {
		t.Fatalf("EdgeMetricsSnapshot leaked destination/URL/payload: %s", js)
	}
}
