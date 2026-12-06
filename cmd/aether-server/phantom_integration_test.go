package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/phantom"
	"github.com/aether-vpn/aether/core/session"
)

func TestStandalonePhantomServerIntegration(t *testing.T) {
	const psk = "phantom-v12-integration-psk-test-secret"
	const adminKey = "phantom-v12-admin-key-test"

	// Local TCP echo server to verify real end-to-end stream proxying through standalone PHANTOM /p
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := strconv.Atoi(echoPortStr)

	// AllowPrivate=true so SSRF guard permits connecting to 127.0.0.1 echo server in unit test
	srv := NewServer(psk, adminKey, "/ws/sync", true, false, false, []string{"1.1.1.1:53"}, "")
	defer srv.CloseAll()

	tsrv := httptest.NewServer(srv)
	defer tsrv.Close()

	// 1. Active-probe decoy: unauthenticated GET /ws/sync/p must return stealth HTML decoy
	decoyResp, err := tsrv.Client().Get(tsrv.URL + "/ws/sync/p")
	if err != nil {
		t.Fatalf("decoy GET /p: %v", err)
	}
	decoyBody, _ := io.ReadAll(decoyResp.Body)
	decoyResp.Body.Close()
	if !strings.Contains(decoyResp.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(decoyBody), "Edge Sync") {
		t.Fatalf("expected stealth HTML decoy on /ws/sync/p, got ct=%q body=%q", decoyResp.Header.Get("Content-Type"), string(decoyBody))
	}

	// 2. Zero-orphan ProbeEndpoint verification
	wsURL := "ws" + strings.TrimPrefix(tsrv.URL, "http") + "/ws/sync"
	pCtx, pCancel := context.WithTimeout(context.Background(), 5*time.Second)
	ms, pqOK, err := phantom.ProbeEndpoint(pCtx, carrier.Endpoint{
		Name:      "test",
		URL:       wsURL,
		Transport: "phantom",
	}, phantom.HandshakeConfig{
		PSK:      []byte(psk),
		CipherID: phantom.CipherXChaCha20,
		PQLevel:  "1024",
	}, 4*time.Second)
	pCancel()
	if err != nil || ms < 0 || !pqOK {
		t.Fatalf("ProbeEndpoint failed: ms=%d pq=%v err=%v", ms, pqOK, err)
	}
	if n := srv.phantomSrv.ActiveSessionCount(); n != 0 {
		t.Fatalf("ProbeEndpoint leaked orphan session: count=%d", n)
	}

	// 3. Full ClientManager connecting over standalone PHANTOM (/p with TOTP paths + ML-KEM-1024 + 3 lanes)
	syncCh := make(chan SyncConfig, 4)
	pqOn := true
	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:         psk,
		Carriers:    3,
		Cipher:      "xchacha20-poly1305",
		PaddingMode: "balanced",
		MorphMode:   "phantom",
		StripedMode: "smart",
		PQEnabled:   &pqOn,
		PQLevel:     "1024",
		TOTPPaths:   true,
		Endpoints: []carrier.Endpoint{
			{Name: "primary", URL: wsURL, Transport: "phantom", Priority: 0},
		},
		OnConfigSync: func(raw []byte) {
			var sc SyncConfig
			if json.Unmarshal(raw, &sc) == nil {
				select {
				case syncCh <- sc:
				default:
				}
			}
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	defer mgr.Close()

	startCtx, startCancel := context.WithTimeout(context.Background(), 8*time.Second)
	if err := mgr.Start(startCtx); err != nil {
		startCancel()
		t.Fatalf("mgr.Start(phantom): %v", err)
	}
	startCancel()

	// Wait briefly for extra lanes to attach
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Stats().ActiveCarriers >= 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	st0 := mgr.Stats()
	if st0.ActiveTransport != "phantom" || !st0.PQActive || st0.PQLevel != "mlkem1024" {
		t.Fatalf("unexpected PHANTOM client stats: %+v", st0)
	}

	// 4. Proxy real 128 KB TCP stream through standalone PHANTOM -> aether-server -> echo server
	openCtx, openCancel := context.WithTimeout(context.Background(), 5*time.Second)
	stream, err := mgr.OpenStream(openCtx, echoHost, uint16(echoPort))
	openCancel()
	if err != nil {
		t.Fatalf("OpenStream over PHANTOM: %v", err)
	}
	payload := bytes.Repeat([]byte("AETHER-PHANTOM-V12-STANDALONE!"), 4096) // ~120 KB
	errCh := make(chan error, 1)
	go func() {
		_, werr := stream.Write(payload)
		if werr != nil {
			errCh <- werr
			return
		}
		errCh <- stream.CloseWrite()
	}()
	echoed, err := io.ReadAll(stream)
	stream.Close()
	if err != nil {
		t.Fatalf("read echoed stream: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("write/CloseWrite stream: %v", werr)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d bytes", len(echoed), len(payload))
	}

	// 5. Server admin live SyncConfig broadcast -> delivered to standalone PHANTOM client over CellSync!
	_, err = srv.applySyncPatch(SyncPatch{PaddingMode: "stealth"}, [16]byte{}, false, true)
	if err != nil {
		t.Fatalf("applySyncPatch: %v", err)
	}
	select {
	case got := <-syncCh:
		if got.PaddingMode != "stealth" {
			t.Fatalf("expected pushed padding_mode=stealth, got %q", got.PaddingMode)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for live CellSync push over standalone PHANTOM")
	}

	// 6. Dashboard /<adminKey>/api/stats reports the standalone PHANTOM session, and /<adminKey>/api/kick terminates it cleanly
	resStats, err := tsrv.Client().Get(tsrv.URL + "/" + adminKey + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats: %v", err)
	}
	var statsBody struct {
		ActiveSessions int `json:"active_sessions"`
		Sessions       []struct {
			ID        string `json:"id"`
			Transport string `json:"transport"`
		} `json:"sessions"`
	}
	if err := json.NewDecoder(resStats.Body).Decode(&statsBody); err != nil {
		resStats.Body.Close()
		t.Fatalf("decode /api/stats: %v", err)
	}
	resStats.Body.Close()
	if statsBody.ActiveSessions < 1 || len(statsBody.Sessions) < 1 || statsBody.Sessions[0].Transport != "phantom" {
		t.Fatalf("expected phantom session in dashboard /api/stats, got %+v", statsBody)
	}

	kickPayload := `{"session_id":"` + statsBody.Sessions[0].ID + `"}`
	reqKick, _ := http.NewRequest(http.MethodPost, tsrv.URL+"/"+adminKey+"/api/kick", strings.NewReader(kickPayload))
	reqKick.Header.Set("Content-Type", "application/json")
	resKick, err := tsrv.Client().Do(reqKick)
	if err != nil {
		t.Fatalf("POST /api/kick: %v", err)
	}
	resKick.Body.Close()
	if resKick.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on kicking PHANTOM session, got %d", resKick.StatusCode)
	}
}
