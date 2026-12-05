package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeV5Pair(t *testing.T, cipherID byte) (client, server *SessionCipher) {
	t.Helper()
	ckp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	skp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pqDK, err := GeneratePQ1024KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pqSharedS, pqCT, err := EncapsulatePQ1024(pqDK.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pqSharedC, err := pqDK.Decapsulate(pqCT)
	if err != nil {
		t.Fatal(err)
	}
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	psk := []byte("phantom-v5-test-psk")
	th := sha256.Sum256([]byte("transcript-v5"))

	client, err = DeriveSessionCipherV5(psk, ckp.Private, skp.Public, pqSharedC, "mlkem1024", th[:], sid, false, cipherID)
	if err != nil {
		t.Fatalf("client DeriveSessionCipherV5: %v", err)
	}
	server, err = DeriveSessionCipherV5(psk, skp.Private, ckp.Public, pqSharedS, "mlkem1024", th[:], sid, true, cipherID)
	if err != nil {
		t.Fatalf("server DeriveSessionCipherV5: %v", err)
	}
	return client, server
}

func TestV5HeaderProtectionAndTamperRejection(t *testing.T) {
	for _, cid := range []byte{CipherXChaCha20, CipherAES256GCM, CipherAES128GCM, CipherChaCha20} {
		cli, srv := makeV5Pair(t, cid)

		msg := []byte("hello phantom v5 encrypted header")
		pkt1 := cli.SealV5(V5FlagReliable|V5FlagBundled, msg)
		pkt2 := cli.SealV5(V5FlagReliable|V5FlagBundled, msg)

		// Masked 12-byte headers must differ completely across consecutive packets (no cleartext seq!)
		if bytes.Equal(pkt1[:V5HeaderSize], pkt2[:V5HeaderSize]) {
			t.Fatalf("cipher %d: consecutive v5 headers matched!", cid)
		}

		// Tampering with 1 bit in the masked header must fail AAD authentication
		tampered := append([]byte(nil), pkt1...)
		tampered[3] ^= 0x01
		if _, _, err := srv.OpenV5(tampered); err == nil {
			t.Fatalf("cipher %d: tampered v5 header should fail AEAD!", cid)
		}

		// Valid open succeeds and returns exact flags + plaintext
		flags, plain, err := srv.OpenV5(pkt1)
		if err != nil {
			t.Fatalf("cipher %d: OpenV5 failed: %v", cid, err)
		}
		if flags != (V5FlagReliable | V5FlagBundled) {
			t.Fatalf("cipher %d: flags=%x want=%x", cid, flags, V5FlagReliable|V5FlagBundled)
		}
		if !bytes.Equal(plain, msg) {
			t.Fatalf("cipher %d: plaintext mismatch", cid)
		}
		// Replay must be rejected
		if _, _, err := srv.OpenV5(pkt1); err != ErrReplayDetected {
			t.Fatalf("cipher %d: expected ErrReplayDetected, got %v", cid, err)
		}
	}
}

func TestV5SymmetricRatchetOutOfOrderMultiCarrier(t *testing.T) {
	cli, srv := makeV5Pair(t, CipherXChaCha20)
	// Force fast symmetric ratchet every 64 bytes
	cli.SetSymRatchetThresholds(64, time.Hour)

	payload := bytes.Repeat([]byte("A"), 48)
	var pkts [][]byte
	for i := 0; i < 8; i++ {
		pkts = append(pkts, cli.SealV5(V5FlagReliable, payload))
	}
	// Deliver packets out-of-order across multiple epochs (simulate parallel carriers!)
	order := []int{0, 3, 1, 2, 7, 5, 4, 6}
	for _, idx := range order {
		flags, plain, err := srv.OpenV5(pkts[idx])
		if err != nil {
			t.Fatalf("packet #%d failed out-of-order ratchet open: %v", idx, err)
		}
		if flags != V5FlagReliable || !bytes.Equal(plain, payload) {
			t.Fatalf("packet #%d payload mismatch", idx)
		}
	}
	if cli.RatchetCount() == 0 || srv.RatchetCount() == 0 {
		t.Fatalf("expected symmetric ratchets > 0, got cli=%d srv=%d", cli.RatchetCount(), srv.RatchetCount())
	}
}

func TestV5AsymmetricPQDoubleRatchetWithCrossCarrierOvertake(t *testing.T) {
	cli, srv := makeV5Pair(t, CipherXChaCha20)

	// Client generates fresh ephemeral X25519 + ML-KEM-1024 for PQ generation 1
	cEph, _ := GenerateKeyPair()
	sEph, _ := GenerateKeyPair()
	pqDK, _ := GeneratePQ1024KeyPair()
	pqSharedS, pqCT, err := EncapsulatePQ1024(pqDK.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pqSharedC, err := pqDK.Decapsulate(pqCT)
	if err != nil {
		t.Fatal(err)
	}
	dhC := make([]byte, 32)
	copy(dhC, cEph.Public[:]) // simplified symmetric test secret; verify identical on both sides
	_ = sEph

	// Stage PQ generation 1 on both sides
	if err := srv.StagePQAsymmetricRatchet(1, dhC, pqSharedS); err != nil {
		t.Fatalf("srv StagePQAsymmetricRatchet: %v", err)
	}
	if err := cli.StagePQAsymmetricRatchet(1, dhC, pqSharedC); err != nil {
		t.Fatalf("cli StagePQAsymmetricRatchet: %v", err)
	}

	// Send packet under gen 0 BEFORE commit (simulates slow carrier A still in flight)
	oldPkt := cli.SealV5(V5FlagReliable, []byte("gen0-slow-carrier"))

	// Client commits send PQ gen 1 and immediately sends on fast carrier B
	if err := cli.CommitSendPQRatchet(1); err != nil {
		t.Fatalf("cli CommitSendPQRatchet: %v", err)
	}
	newPkt := cli.SealV5(V5FlagReliable, []byte("gen1-fast-carrier-overtake"))

	// Fast carrier B arrives at server BEFORE FrameRatchetCommit AND before slow carrier A!
	_, plainNew, err := srv.OpenV5(newPkt)
	if err != nil {
		t.Fatalf("server failed cross-carrier PQ overtake open: %v", err)
	}
	if string(plainNew) != "gen1-fast-carrier-overtake" {
		t.Fatalf("unexpected newPkt plaintext: %q", plainNew)
	}

	// Explicit commit arriving late must be idempotent
	if err := srv.PromoteRecvPQRatchet(1); err != nil {
		t.Fatalf("late PromoteRecvPQRatchet failed: %v", err)
	}

	// Slow carrier A's gen-0 packet arriving AFTER gen-1 promotion must STILL decrypt via recvPrev!
	_, plainOld, err := srv.OpenV5(oldPkt)
	if err != nil {
		t.Fatalf("server failed gen-0 overlap decrypt after gen-1 promotion: %v", err)
	}
	if string(plainOld) != "gen0-slow-carrier" {
		t.Fatalf("unexpected oldPkt plaintext: %q", plainOld)
	}
}

func TestV5TicketSealOpenReplayAndEarlyData(t *testing.T) {
	psk := []byte("ticket-test-psk-v5")
	cli, srv := makeV5Pair(t, CipherXChaCha20)

	blob, tid, err := SealTicket(psk, srv.MasterSecret(), CipherXChaCha20, "mlkem1024")
	if err != nil {
		t.Fatalf("SealTicket: %v", err)
	}
	now := time.Now()
	td, err := OpenTicket(psk, blob, now)
	if err != nil {
		t.Fatalf("OpenTicket: %v", err)
	}
	if td.TicketID != tid || td.MasterSecret != cli.MasterSecret() || td.PQLevelCode != 2 {
		t.Fatalf("ticket data mismatch: %+v", td)
	}

	// Replay guard burns ticket on first use
	guard := NewTicketReplayGuard()
	if !guard.CheckAndBurn(td.TicketID, now) {
		t.Fatal("first CheckAndBurn should succeed")
	}
	if guard.CheckAndBurn(td.TicketID, now) {
		t.Fatal("second CheckAndBurn must reject replay")
	}

	// Expired ticket rejected
	if _, err := OpenTicket(psk, blob, now.Add(TicketTTL+5*time.Minute)); err != ErrExpiredTicket {
		t.Fatalf("expected ErrExpiredTicket, got %v", err)
	}

	// 0-RTT early data round-trip
	var earlyNonce [16]byte
	_, _ = rand.Read(earlyNonce[:])
	cEarly, err := DeriveEarlyCipher(cli.MasterSecret(), earlyNonce, CipherXChaCha20, false)
	if err != nil {
		t.Fatal(err)
	}
	sEarly, err := DeriveEarlyCipher(td.MasterSecret, earlyNonce, td.CipherID, true)
	if err != nil {
		t.Fatal(err)
	}
	earlyPkt := cEarly.SealV5(V5ClassEarly0RTT|V5FlagReliable, []byte("0rtt-dns-query"))
	fl, pl, err := sEarly.OpenV5(earlyPkt)
	if err != nil || fl != (V5ClassEarly0RTT|V5FlagReliable) || string(pl) != "0rtt-dns-query" {
		t.Fatalf("0-RTT early open failed: fl=%x pl=%q err=%v", fl, pl, err)
	}
}

func TestConcurrentMultiCarrierSymRatchetNoDecryptFail(t *testing.T) {
	cli, srv := makeV5Pair(t, CipherXChaCha20)
	// Trigger 4 symmetric ratchets across 256 packets (every 64 KiB) while 8 simulated carriers
	// race across every single epoch boundary simultaneously!
	srv.SetSymRatchetThresholds(64*1024, time.Hour)

	const totalPkts = 256
	pkts := make([][]byte, totalPkts)
	payload := bytes.Repeat([]byte{0x5A}, 1024)
	for i := 0; i < totalPkts; i++ {
		pkts[i] = srv.SealV5(V5ClassNormal, payload)
	}

	var wg sync.WaitGroup
	var failCount atomic.Int64
	start := make(chan struct{})
	const workers = 8
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			<-start
			for i := offset; i < totalPkts; i += workers {
				if _, plain, err := cli.OpenV5(pkts[i]); err != nil || len(plain) != len(payload) {
					failCount.Add(1)
					t.Errorf("worker %d pkt %d OpenV5 failed: err=%v len=%d", offset, i, err, len(plain))
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()
	if failCount.Load() != 0 {
		t.Fatalf("expected 0 concurrent multi-carrier decrypt failures, got %d", failCount.Load())
	}
}
