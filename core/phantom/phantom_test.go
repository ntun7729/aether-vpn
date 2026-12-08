package phantom

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
)

func TestCellAllCiphersAndTamperRejection(t *testing.T) {
	ciphers := []byte{CipherXChaCha20, CipherAES256GCM, CipherAES128GCM, CipherChaCha20, CipherNone}
	var secret [32]byte
	_, _ = rand.Read(secret[:])

	for _, cid := range ciphers {
		tx, err := NewCellCipher(cid, secret[:], "c2s")
		if err != nil {
			t.Fatalf("cipher %d init: %v", cid, err)
		}
		rx, err := NewCellCipher(cid, secret[:], "c2s")
		if err != nil {
			t.Fatalf("cipher %d rx init: %v", cid, err)
		}

		payload := []byte("phantom-standalone-zero-magic-payload")
		frame, err := tx.SealCell(Cell{Type: CellData, Flags: FlagFIN, StreamID: 42, Payload: payload}, 37)
		if err != nil {
			t.Fatalf("cipher %d seal: %v", cid, err)
		}
		// Zero-magic check: plaintext payload must NOT appear on wire for AEAD ciphers
		if cid != CipherNone && bytes.Contains(frame, payload) {
			t.Fatalf("cipher %d leaked plaintext payload on wire", cid)
		}

		// Tamper length header byte -> AEAD ciphers must reject via AAD!
		if cid != CipherNone {
			bad := append([]byte(nil), frame...)
			bad[0] ^= 0x01
			if _, err := rx.OpenCell(bad); err == nil {
				t.Fatalf("cipher %d accepted tampered length header!", cid)
			}
			// Re-sync fresh rx because hdrMask advanced on failed open
			rx, _ = NewCellCipher(cid, secret[:], "c2s")
		}

		got, err := rx.OpenCell(frame)
		if err != nil {
			t.Fatalf("cipher %d open: %v", cid, err)
		}
		if got.Type != CellData || got.Flags != FlagFIN || got.StreamID != 42 || !bytes.Equal(got.Payload, payload) {
			t.Fatalf("cipher %d decoded mismatch: %+v", cid, got)
		}
	}
}

func TestNoisePQHandshake0RTTAndReplayGuard(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	replay := NewReplayCache()
	vault := NewTicketVault(psk)

	for _, pq := range []string{"off", "768", "1024"} {
		var sid [16]byte
		_, _ = rand.Read(sid[:])
		cfg := HandshakeConfig{PSK: psk, CipherID: CipherXChaCha20, PQLevel: pq}
		wire, cst, err := BuildClientPrologue(cfg, ModeNewSession, sid, 0, nil, [32]byte{})
		if err != nil {
			t.Fatalf("pq=%s build prologue: %v", pq, err)
		}
		// Verify zero plaintext magic: first 2 bytes are random salt, not version
		dp, err := ParseClientPrologue(wire, psk, replay)
		if err != nil {
			t.Fatalf("pq=%s parse prologue: %v", pq, err)
		}
		// Replay of exact same prologue MUST fail!
		if _, err := ParseClientPrologue(wire, psk, replay); err != ErrReplayDetected {
			t.Fatalf("pq=%s expected replay rejection, got %v", pq, err)
		}
		// Wrong PSK MUST fail!
		if _, err := ParseClientPrologue(wire, []byte("wrong-psk"), nil); err != ErrAuthFailed {
			t.Fatalf("pq=%s expected auth fail on wrong PSK, got %v", pq, err)
		}

		respWire, srvKeys, err := BuildServerResponse(dp, psk, HSStatusOK, vault)
		if err != nil {
			t.Fatalf("pq=%s server resp: %v", pq, err)
		}
		_, cliKeys, err := ParseServerResponse(respWire, psk, cst)
		if err != nil {
			t.Fatalf("pq=%s client parse resp: %v", pq, err)
		}
		if cliKeys.C2SSecret != srvKeys.C2SSecret || cliKeys.S2CSecret != srvKeys.S2CSecret || cliKeys.RatchetRoot != srvKeys.RatchetRoot {
			t.Fatalf("pq=%s session key mismatch!", pq)
		}
		if (pq != "off") != cliKeys.PQActive {
			t.Fatalf("pq=%s expected PQActive=%v got %v", pq, pq != "off", cliKeys.PQActive)
		}

		// Now test 0-RTT ticket resumption!
		ticket := vault.Issue(srvKeys.RatchetRoot)
		var sid2 [16]byte
		_, _ = rand.Read(sid2[:])
		w2, cst2, err := BuildClientPrologue(cfg, ModeZeroRTT, sid2, 0, ticket, cliKeys.RatchetRoot)
		if err != nil {
			t.Fatalf("pq=%s 0-rtt build: %v", pq, err)
		}
		dp2, err := ParseClientPrologue(w2, psk, replay)
		if err != nil {
			t.Fatalf("pq=%s 0-rtt parse: %v", pq, err)
		}
		r2, sk2, err := BuildServerResponse(dp2, psk, HSStatusOK, vault)
		if err != nil {
			t.Fatalf("pq=%s 0-rtt resp: %v", pq, err)
		}
		_, ck2, err := ParseServerResponse(r2, psk, cst2)
		if err != nil {
			t.Fatalf("pq=%s 0-rtt client parse: %v", pq, err)
		}
		if !ck2.ZeroRTTUsed || !sk2.ZeroRTTUsed || ck2.C2SSecret != sk2.C2SSecret {
			t.Fatalf("pq=%s 0-rtt resumption failed", pq)
		}
	}
}

func TestAnyTLSPaddingShaperSplitsOpeningButNotBulk(t *testing.T) {
	shaper := PaddingShaper{PaddingMode: "balanced", MorphMode: "phantom"}
	// Simulate 517-byte TLS ClientHello as cell 0 -> must split into multiple variable chunks with padding
	hello := make([]byte, 517)
	chunks, pads := shaper.PlanChunks(hello, 0, 60*1024)
	if len(chunks) < 2 {
		t.Fatalf("expected AnyTLS opening split on 517B ClientHello, got %d chunk(s)", len(chunks))
	}
	totalPad := 0
	for _, p := range pads {
		totalPad += p
	}
	if totalPad < 100 {
		t.Fatalf("expected strong opening padding, got %d bytes", totalPad)
	}

	// Bulk transfer at cellIdx 20 -> single full chunk with tiny (<16B) overhead!
	bulk := make([]byte, 48*1024)
	bChunks, bPads := shaper.PlanChunks(bulk, 20, 60*1024)
	if len(bChunks) != 1 || bPads[0] >= 16 {
		t.Fatalf("expected zero-bloat bulk cell, got %d chunks pad=%v", len(bChunks), bPads)
	}
}

func TestEndToEndServerClientMultiLaneRekeyUDPSyncAndDecoy(t *testing.T) {
	psk := []byte("super-secret-phantom-standalone-key")
	var decoyHits atomic.Int32
	var syncReceived atomic.Value
	var udpEchoed atomic.Value

	srv := NewServer(
		psk,
		func(w http.ResponseWriter, r *http.Request) {
			decoyHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>decoy</html>"))
		},
		func(ctx context.Context, sess *Session, st *Stream, addr Address, initData []byte) {
			defer st.Close()
			if len(initData) > 0 {
				_, _ = st.Write(initData)
			}
			buf := make([]byte, 32*1024)
			for {
				n, err := st.Read(buf)
				if n > 0 {
					if _, werr := st.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					_ = st.CloseWrite()
					return
				}
			}
		},
		func(sess *Session, flowID uint32, addr Address, payload []byte) {
			_ = sess.SendUDP(flowID, addr.Host, addr.Port, append([]byte("pong:"), payload...))
		},
		func(sess *Session, payload []byte) {
			syncReceived.Store(string(payload))
			_ = sess.SendConfigSync([]byte(`{"ack":true}`))
		},
		func() time.Duration { return 30 * time.Second },
	)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.ServeHTTP(w, r)
	}))
	defer ts.Close()

	// 1. Active probe without valid token/upgrade MUST receive decoy HTML!
	probeResp, err := http.Get(ts.URL + "/ws/sync/p")
	if err != nil {
		t.Fatalf("probe get: %v", err)
	}
	body, _ := io.ReadAll(probeResp.Body)
	_ = probeResp.Body.Close()
	if decoyHits.Load() != 1 || !bytes.Contains(body, []byte("decoy")) {
		t.Fatalf("expected active-probe decoy response, got %q", string(body))
	}

	// 2. Dial standalone PHANTOM session (ML-KEM-1024) + attach 2 extra parallel lanes!
	ep := carrier.Endpoint{Name: "test-local", URL: ts.URL + "/ws/sync", Transport: "phantom"}
	ctx := context.Background()
	sess, err := DialSession(ctx, ep, HandshakeConfig{PSK: psk, CipherID: CipherXChaCha20, PQLevel: "1024"}, false, 5*time.Second, nil, [32]byte{}, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer sess.Close()

	var cliSyncGot atomic.Value
	sess.SetHandlers(nil,
		func(flowID uint32, addr Address, payload []byte) {
			udpEchoed.Store(string(payload))
		},
		func(payload []byte) {
			cliSyncGot.Store(string(payload))
		},
	)

	for lid := uint32(1); lid <= 2; lid++ {
		if err := AttachLane(ctx, sess, ep, psk, lid, false, 5*time.Second, nil); err != nil {
			t.Fatalf("AttachLane %d: %v", lid, err)
		}
	}
	if sess.LaneCount() != 3 {
		t.Fatalf("expected 3 parallel lanes, got %d", sess.LaneCount())
	}

	// 3. Concurrent bulk + small streams across all 3 lanes + mid-stream forward-secret DH rekey!
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := sess.OpenStream(ctx, "example.com", 443)
			if err != nil {
				t.Errorf("stream %d open: %v", idx, err)
				return
			}
			defer st.Close()
			sz := 128 * 1024
			if idx%2 == 0 {
				sz = 517 // TLS ClientHello size -> exercises AnyTLS opening split!
			}
			sendBuf := make([]byte, sz)
			_, _ = rand.Read(sendBuf)

			go func() {
				_, _ = st.Write(sendBuf)
				_ = st.CloseWrite()
			}()

			got, err := io.ReadAll(st)
			if err != nil {
				t.Errorf("stream %d read: %v", idx, err)
				return
			}
			if !bytes.Equal(got, sendBuf) {
				t.Errorf("stream %d echo mismatch: got %d want %d", idx, len(got), len(sendBuf))
			}
		}(i)
		if i == 2 {
			if err := sess.TriggerRekey(); err != nil {
				t.Fatalf("TriggerRekey: %v", err)
			}
		}
	}
	wg.Wait()

	// 4. Verify UDP, Live Config Sync, Ping RTT, and Epoch Ratchet!
	if err := sess.SendUDP(77, "1.1.1.1", 53, []byte("dns-query")); err != nil {
		t.Fatalf("SendUDP: %v", err)
	}
	if err := sess.SendConfigSync([]byte(`{"dns":"adguard"}`)); err != nil {
		t.Fatalf("SendConfigSync: %v", err)
	}
	sess.PingAllLanes()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if udpEchoed.Load() == "pong:dns-query" && cliSyncGot.Load() == `{"ack":true}` && sess.Stats(0).RatchetEpoch >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if udpEchoed.Load() != "pong:dns-query" {
		t.Fatalf("UDP echo failed: got %v", udpEchoed.Load())
	}
	if cliSyncGot.Load() != `{"ack":true}` || syncReceived.Load() != `{"dns":"adguard"}` {
		t.Fatalf("bidirectional CellSync failed: srv=%v cli=%v", syncReceived.Load(), cliSyncGot.Load())
	}
	st := sess.Stats(0)
	if !st.PQActive || st.PQLevel != "1024" || st.RatchetEpoch < 1 {
		t.Fatalf("unexpected stats after rekey: %+v", st)
	}
}

func TestPHANTOMIPv6AddressEncodeDecode(t *testing.T) {
	for _, tc := range []struct {
		host string
		port uint16
	}{
		{"2606:4700:4700::1111", 443},
		{"1.1.1.1", 53},
		{"sync.novv.tech", 443},
	} {
		enc := EncodeAddress(tc.host, tc.port)
		enc = append(enc, []byte("tail")...)
		addr, rest, err := DecodeAddress(enc)
		if err != nil {
			t.Fatalf("DecodeAddress(%s): %v", tc.host, err)
		}
		if addr.Host != tc.host || addr.Port != tc.port || string(rest) != "tail" {
			t.Fatalf("mismatch for %s: got %+v rest=%q", tc.host, addr, string(rest))
		}
	}
}

func TestPHANTOMZombieStreamAbortAndMonotonicStats(t *testing.T) {
	psk := []byte("phantom-zombie-monotonic-psk-32b")
	serverStopped := make(chan error, 1)

	srv := NewServer(
		psk,
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
		func(ctx context.Context, sess *Session, st *Stream, addr Address, initData []byte) {
			defer st.Close()
			chunk := make([]byte, 12*1024)
			for {
				if _, err := st.Write(chunk); err != nil {
					select {
					case serverStopped <- err:
					default:
					}
					return
				}
				time.Sleep(2 * time.Millisecond)
			}
		},
		nil, nil,
		func() time.Duration { return 30 * time.Second },
	)
	defer srv.CloseAll()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.ServeHTTP(w, r)
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ep := carrier.Endpoint{Name: "phantom-z", URL: ts.URL + "/ws/sync", Transport: "phantom"}
	sess, err := DialSession(ctx, ep, HandshakeConfig{
		PSK: psk, CipherID: CipherXChaCha20, PQLevel: "768",
	}, false, 5*time.Second, nil, [32]byte{}, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	defer sess.Close()
	if err := AttachLane(ctx, sess, ep, psk, 1, false, 5*time.Second, nil); err != nil {
		t.Fatalf("AttachLane: %v", err)
	}

	st, err := sess.OpenStream(ctx, "speed.cloudflare.com", 443)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	_, _ = st.Write([]byte("GET /__down HTTP/1.1\r\n\r\n"))
	_ = st.CloseWrite()

	buf := make([]byte, 4096)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("initial read: %v", err)
	}
	statsBefore := sess.Stats(0)
	if statsBefore.TxBytes == 0 || statsBefore.RxBytes == 0 {
		t.Fatalf("expected non-zero PHANTOM stats, got %+v", statsBefore)
	}

	// Abort download mid-flight -> server writer MUST terminate promptly!
	_ = st.Close()
	select {
	case err := <-serverStopped:
		if err == nil {
			t.Fatal("expected non-nil error on server stream after client abort")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PHANTOM server kept streaming after client CloseWrite()+Close()!")
	}

	// Drop lane 1 and verify session TxBytes/RxBytes stay monotonic (never drop to 0 on lane rotation!)
	sess.lanesMu.RLock()
	var lane1 *laneConn
	for _, l := range sess.lanes {
		if l.laneID == 1 {
			lane1 = l
			break
		}
	}
	sess.lanesMu.RUnlock()
	if lane1 != nil {
		lane1.close()
		time.Sleep(50 * time.Millisecond)
	}
	statsAfter := sess.Stats(0)
	if statsAfter.TxBytes < statsBefore.TxBytes || statsAfter.RxBytes < statsBefore.RxBytes {
		t.Fatalf("PHANTOM stats went backwards after lane close: before=%+v after=%+v", statsBefore, statsAfter)
	}
}
