package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestSessionCipherReplayProtectionAndRekeyDedupe(t *testing.T) {
	psk := []byte("replay-and-rekey-test-psk")
	cKP, _ := GenerateKeyPair()
	sKP, _ := GenerateKeyPair()
	var sid [16]byte
	_, _ = rand.Read(sid[:])

	client, err := DeriveSessionCipherWithID(psk, cKP.Private, sKP.Public, sid, false, CipherXChaCha20)
	if err != nil {
		t.Fatalf("client cipher: %v", err)
	}
	server, err := DeriveSessionCipherWithID(psk, sKP.Private, cKP.Public, sid, true, CipherXChaCha20)
	if err != nil {
		t.Fatalf("server cipher: %v", err)
	}

	// 1. Out-of-order packets within 4096 window succeed; exact duplicates fail with ErrReplayDetected
	p1 := client.Seal([]byte("pkt-1"))
	p2 := client.Seal([]byte("pkt-2"))
	p3 := client.Seal([]byte("pkt-3"))

	if got, err := server.OpenInPlace(append([]byte(nil), p3...)); err != nil || string(got) != "pkt-3" {
		t.Fatalf("p3 failed: %v %q", err, got)
	}
	if got, err := server.OpenInPlace(append([]byte(nil), p1...)); err != nil || string(got) != "pkt-1" {
		t.Fatalf("p1 out-of-order failed: %v %q", err, got)
	}
	if _, err := server.OpenInPlace(append([]byte(nil), p1...)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on duplicate p1, got %v", err)
	}
	if got, err := server.OpenInPlace(append([]byte(nil), p2...)); err != nil || string(got) != "pkt-2" {
		t.Fatalf("p2 out-of-order failed: %v %q", err, got)
	}
	if _, err := server.OpenInPlace(append([]byte(nil), p3...)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on duplicate p3, got %v", err)
	}

	// 2. Packet older than 4096-bit sliding window is rejected
	ancient := client.Seal([]byte("ancient"))
	for i := 0; i < 4200; i++ {
		pkt := client.Seal([]byte("advance"))
		if _, err := server.OpenInPlace(pkt); err != nil {
			t.Fatalf("advance %d: %v", i, err)
		}
	}
	if _, err := server.OpenInPlace(append([]byte(nil), ancient...)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on out-of-window ancient packet, got %v", err)
	}

	// 3. Duplicate RotateRecvKey with identical salt must be idempotent (multi-carrier FrameRekey broadcast)
	var salt [32]byte
	_, _ = rand.Read(salt[:])
	if err := client.RotateSendKey(salt[:]); err != nil {
		t.Fatalf("rotate send: %v", err)
	}
	if err := server.RotateRecvKey(salt[:]); err != nil {
		t.Fatalf("rotate recv 1: %v", err)
	}
	if err := server.RotateRecvKey(salt[:]); err != nil {
		t.Fatalf("rotate recv duplicate: %v", err)
	}
	postRekey := client.Seal([]byte("after-dup-salt"))
	got, err := server.OpenInPlace(append([]byte(nil), postRekey...))
	if err != nil || !bytes.Equal(got, []byte("after-dup-salt")) {
		t.Fatalf("decrypt after duplicate RotateRecvKey failed: err=%v got=%q", err, got)
	}
	// Replay of postRekey must also be rejected
	if _, err := server.OpenInPlace(append([]byte(nil), postRekey...)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on post-rekey duplicate, got %v", err)
	}
}
