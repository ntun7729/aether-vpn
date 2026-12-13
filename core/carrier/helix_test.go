package carrier

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestNormalizeCleanTargetIPsAndDomains(t *testing.T) {
	cases := []struct {
		in       string
		wantHost string
		wantPort string
	}{
		{"104.16.1.1", "104.16.1.1", ""},
		{"104.16.1.1:8443", "104.16.1.1", "8443"},
		{"2606:4700::1", "2606:4700::1", ""},
		{"[2606:4700::1]:443", "2606:4700::1", "443"},
		{"saas.sin.fan", "saas.sin.fan", ""},
		{"saas.sin.fan:443", "saas.sin.fan", "443"},
		{"https://saas.sin.fan/test?x=1", "saas.sin.fan", ""},
		{"https://icook.hk:8443/", "icook.hk", "8443"},
		{"  www.visa.com.  ", "www.visa.com", ""},
		{"", "", ""},
	}
	for _, tc := range cases {
		h, p := NormalizeCleanTarget(tc.in)
		if h != tc.wantHost || p != tc.wantPort {
			t.Fatalf("NormalizeCleanTarget(%q) = (%q, %q), want (%q, %q)", tc.in, h, p, tc.wantHost, tc.wantPort)
		}
	}
}

func TestHelixDualStrandQoSAndWireCloaking(t *testing.T) {
	const psk = "helix-v13-unit-test-psk-secret-999"
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"graphql-transport-ws"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}

	var mu sync.Mutex
	pairs := make(map[string]*HelixCarrier)
	serverDone := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !websocket.IsWebSocketUpgrade(r) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>decoy</html>"))
			return
		}
		hid := r.URL.Query().Get("h")
		strand := r.URL.Query().Get("s")
		sig := r.URL.Query().Get("sig")

		if HelixBulkSlotIndex(strand) >= 0 {
			var gen uint64
			if gStr := strings.TrimSpace(r.URL.Query().Get("g")); gStr != "" {
				parsedGen, err := strconv.ParseUint(gStr, 10, 64)
				if err != nil {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				gen = parsedGen
			}
			if !VerifyHelixBindMACForStrandGen([]byte(psk), hid, strand, gen, sig) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			hc := pairs[hid]
			mu.Unlock()
			if hc == nil || hc.IsClosed() {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>decoy</html>"))
				return
			}
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			if err := hc.AttachServerStrandGen(strand, gen, ws); err != nil {
				_ = ws.Close()
			}
			return
		}

		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		hc, err := NewServerHelixCarrier(ws, []byte(psk), hid, Endpoint{Name: "srv", Transport: "helix"})
		if err != nil {
			_ = ws.Close()
			return
		}
		mu.Lock()
		pairs[hid] = hc
		mu.Unlock()

		// Echo server: echoes small packets with high=true (Strand A) and large packets with high=false (Strand B)
		go func() {
			defer close(serverDone)
			for {
				pkt, err := hc.ReadPacket()
				if err != nil {
					return
				}
				_ = hc.WritePacketPriority(pkt, len(pkt) <= HelixExpressMaxBytes)
			}
		}()
		<-hc.closeCh
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/sync"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := DialHelix(ctx, Endpoint{
		Name:      "test-helix",
		URL:       wsURL,
		Transport: "helix",
		ALPNMode:  "h2", // Regression test: Helix MUST force http/1.1 WS upgrade and never break on ALPNMode="h2"!
		PSK:       psk,
	}, 4*time.Second)
	if err != nil {
		t.Fatalf("DialHelix failed: %v", err)
	}
	defer client.Close()

	// Wait briefly for Strand B async attach
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !client.HasStrandB() {
		time.Sleep(15 * time.Millisecond)
	}
	if !client.HasStrandB() {
		t.Fatalf("expected Strand B to attach automatically")
	}

	// Send 10 Express packets (<=4KB -> Strand A) and 10 Bulk packets (32KB -> Strand B)
	smallMsg := []byte("EXPRESS-PING-OR-MANHUA-GET")
	bulkMsg := bytes.Repeat([]byte("BULK-IMAGE-DATA-"), 2048) // 32 KB

	for i := 0; i < 10; i++ {
		if err := client.WritePacketPriority(smallMsg, true); err != nil {
			t.Fatalf("write small %d: %v", i, err)
		}
		if err := client.WritePacketPriority(bulkMsg, false); err != nil {
			t.Fatalf("write bulk %d: %v", i, err)
		}
	}

	gotSmall, gotBulk := 0, 0
	for i := 0; i < 20; i++ {
		pkt, err := client.ReadPacket()
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if bytes.Equal(pkt, smallMsg) {
			gotSmall++
		} else if bytes.Equal(pkt, bulkMsg) {
			gotBulk++
		} else {
			t.Fatalf("corrupted echoed packet len=%d", len(pkt))
		}
	}
	if gotSmall != 10 || gotBulk != 10 {
		t.Fatalf("expected 10 small + 10 bulk, got %d small + %d bulk", gotSmall, gotBulk)
	}
	if client.strandAWrites.Load() < 10 || client.strandBWrites.Load() < 10 {
		t.Fatalf("expected physical strand separation: A=%d B=%d", client.strandAWrites.Load(), client.strandBWrites.Load())
	}
}

func TestOrderedInboundExpressPriority(t *testing.T) {
	q := newOrderedInbound()
	defer q.Close()
	ctx := context.Background()
	if err := q.Feed(ctx, 1, [][]byte{[]byte("bulk-1"), []byte("bulk-2")}); err != nil {
		t.Fatalf("Feed bulk: %v", err)
	}
	if err := q.Feed(ctx, 0, [][]byte{[]byte("express-ping")}); err != nil {
		t.Fatalf("Feed express: %v", err)
	}
	first, err := q.Read(time.Second, time.Second)
	if err != nil {
		t.Fatalf("Read first: %v", err)
	}
	if string(first) != "express-ping" {
		t.Fatalf("expected express-ping to jump ahead of queued bulk frames, got %q", string(first))
	}
}

// Round 8: Explicitly test delayed primary Helix registration so Strand B retries with advancing
// generation and attaches cleanly without rejecting valid generation-aware HMAC binds.
func TestHelixDelayedPrimaryRegistrationRecoversOnRetry(t *testing.T) {
	const psk = "helix-delayed-reg-psk"
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"graphql-transport-ws"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}

	var mu sync.Mutex
	pairs := make(map[string]*HelixCarrier)
	var rejectedBeforeReg atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !websocket.IsWebSocketUpgrade(r) {
			w.WriteHeader(http.StatusOK)
			return
		}
		hid := r.URL.Query().Get("h")
		strand := r.URL.Query().Get("s")
		sig := r.URL.Query().Get("sig")

		if HelixBulkSlotIndex(strand) >= 0 {
			var gen uint64
			if gStr := strings.TrimSpace(r.URL.Query().Get("g")); gStr != "" {
				parsedGen, err := strconv.ParseUint(gStr, 10, 64)
				if err != nil {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				gen = parsedGen
			}
			if !VerifyHelixBindMACForStrandGen([]byte(psk), hid, strand, gen, sig) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			mu.Lock()
			hc := pairs[hid]
			mu.Unlock()
			if hc == nil || hc.IsClosed() {
				rejectedBeforeReg.Add(1)
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("<html>decoy</html>"))
				return
			}
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			if err := hc.AttachServerStrandGen(strand, gen, ws); err != nil {
				_ = ws.Close()
			}
			return
		}

		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		hc, err := NewServerHelixCarrier(ws, []byte(psk), hid, Endpoint{Name: "srv-delay", Transport: "helix"})
		if err != nil {
			_ = ws.Close()
			return
		}
		time.Sleep(120 * time.Millisecond)
		mu.Lock()
		pairs[hid] = hc
		mu.Unlock()
		<-hc.closeCh
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/sync"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := DialHelix(ctx, Endpoint{
		Name:      "test-helix-delay",
		URL:       wsURL,
		Transport: "helix",
		PSK:       psk,
	}, 4*time.Second)
	if err != nil {
		t.Fatalf("DialHelix failed: %v", err)
	}
	defer client.Close()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !client.HasStrandB() {
		time.Sleep(20 * time.Millisecond)
	}
	if !client.HasStrandB() {
		t.Fatalf("expected Strand B to attach after delayed primary registration (earlyRejects=%d)", rejectedBeforeReg.Load())
	}
}
