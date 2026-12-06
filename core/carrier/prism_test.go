package carrier

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestPrismMultiALPNTrafficSteeringAndZeroDrop(t *testing.T) {
	const psk = "prism-v14-multi-alpn-unit-test-psk"
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"graphql-transport-ws"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}

	var mu sync.Mutex
	carriers := make(map[string]*PrismCarrier)

	srv := newH2CTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		pid := q.Get("p")
		lane := q.Get("lane")
		if websocket.IsWebSocketUpgrade(r) && (lane == "" || lane == "ws") {
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			pc, err := NewServerPrismCarrier(ws, []byte(psk), pid, Endpoint{Name: "srv", Transport: "prism"})
			if err != nil {
				_ = ws.Close()
				return
			}
			mu.Lock()
			carriers[pid] = pc
			mu.Unlock()
			defer func() {
				mu.Lock()
				delete(carriers, pid)
				mu.Unlock()
				_ = pc.Close()
			}()
			for {
				pkt, err := pc.ReadPacket()
				if err != nil {
					return
				}
				if err := pc.WritePacketPriority(pkt, len(pkt) <= 2048); err != nil {
					return
				}
			}
		}

		sig := q.Get("sig")
		if !VerifyPrismBindMAC([]byte(psk), pid, lane, sig) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		pc := carriers[pid]
		mu.Unlock()
		if pc == nil {
			w.WriteHeader(http.StatusGone)
			return
		}
		dir := q.Get("dir")
		if r.Method == http.MethodGet && dir == "dl" {
			fl := w.(http.Flusher)
			gen, _ := strconv.ParseUint(q.Get("gen"), 10, 64)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			fl.Flush()
			_ = pc.ServeDownlinkPlane(r.Context(), lane, gen, w, fl)
			return
		}
		if r.Method == http.MethodPost && dir == "ul" {
			seq, _ := strconv.ParseUint(q.Get("seq"), 10, 64)
			if err := pc.IngestUplinkPost(r.Context(), lane, seq, q.Get("e") == "1", r.Body); err != nil {
				w.WriteHeader(http.StatusGone)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	cli, err := DialPrism(ctx, Endpoint{
		Name:      "prism-test",
		URL:       srv.URL + "/ws/sync",
		Transport: "prism",
		ALPNMode:  "auto", // Over plain http:// h2c test server: activates WS (h1.1) + H2 + H1 simultaneously!
		PSK:       psk,
	}, 4*time.Second)
	if err != nil {
		t.Fatalf("DialPrism: %v", err)
	}
	defer cli.Close()

	// Wait for secondary H2/H1 ALPN planes to attach asynchronously
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(cli.ActivePlanes(), "h2") {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(cli.ActivePlanes(), "ws") || !strings.Contains(cli.ActivePlanes(), "h2") {
		t.Fatalf("expected multi-ALPN planes ws+h2 active, got %q", cli.ActivePlanes())
	}

	// Send Express (<=2KB), Media/Image (12KB), and Bulk (48KB) frames and verify 100% lossless round-trip!
	expressMsg := []byte("PRISM-EXPRESS-DNS-PING")
	mediaMsg := bytes.Repeat([]byte("MANHUA-IMG-"), 1100) // ~12 KB
	bulkMsg := bytes.Repeat([]byte("BULK-SPEED-"), 4400)  // ~48 KB

	for i := 0; i < 8; i++ {
		if _, err := cli.WritePacketLane(expressMsg, true); err != nil {
			t.Fatalf("write express %d: %v", i, err)
		}
		if _, err := cli.WritePacketLane(mediaMsg, false); err != nil {
			t.Fatalf("write media %d: %v", i, err)
		}
		if _, err := cli.WritePacketLane(bulkMsg, false); err != nil {
			t.Fatalf("write bulk %d: %v", i, err)
		}
	}

	gotExp, gotMed, gotBulk := 0, 0, 0
	for i := 0; i < 24; i++ {
		pkt, err := cli.ReadPacket()
		if err != nil {
			t.Fatalf("ReadPacket %d: %v", i, err)
		}
		switch {
		case bytes.Equal(pkt, expressMsg):
			gotExp++
		case bytes.Equal(pkt, mediaMsg):
			gotMed++
		case bytes.Equal(pkt, bulkMsg):
			gotBulk++
		default:
			t.Fatalf("unexpected payload len=%d", len(pkt))
		}
	}
	if gotExp != 8 || gotMed != 8 || gotBulk != 8 {
		t.Fatalf("counts mismatch: exp=%d media=%d bulk=%d", gotExp, gotMed, gotBulk)
	}
	// Verify traffic actually distributed across BOTH WS and H2/H1 planes!
	if cli.wsWrites.Load() == 0 || (cli.h2Writes.Load()+cli.h1Writes.Load()) == 0 {
		t.Fatalf("expected multi-ALPN split writes, got ws=%d h2=%d h1=%d",
			cli.wsWrites.Load(), cli.h2Writes.Load(), cli.h1Writes.Load())
	}
}
