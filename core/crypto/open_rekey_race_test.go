package crypto

import (
	"bytes"
	"crypto/rand"
	"sync"
	"testing"
	"time"
)

// F-08 regression: verifies that expired-prev concurrent RotateRecvKey retry never clobbers
// ciphertext in-place before attempt==1, and nPrev==0 steady-state OpenInPlace holds RLock safely.
func TestOpenInPlaceDoesNotClobberCiphertextOnConcurrentRekey(t *testing.T) {
	psk := []byte("super-secret-psk-for-rekey-open-test")
	cKP, _ := GenerateKeyPair()
	sKP, _ := GenerateKeyPair()
	plaintext := []byte("aether-openinplace-rekey-payload-0123456789")

	for _, cid := range []byte{CipherXChaCha20, CipherChaCha20, CipherAES256GCM, CipherAES128GCM} {
		var sid [16]byte
		_, _ = rand.Read(sid[:])
		client, err := DeriveSessionCipherWithID(psk, cKP.Private, sKP.Public, sid, false, cid)
		if err != nil {
			t.Fatalf("client cipher %d: %v", cid, err)
		}
		server, err := DeriveSessionCipherWithID(psk, sKP.Private, cKP.Public, sid, true, cid)
		if err != nil {
			t.Fatalf("server cipher %d: %v", cid, err)
		}

		// Force expired prevRecv entry so OpenInPlace enters the attempt==0 non-clobbering retry path.
		var salt1 [32]byte
		_, _ = rand.Read(salt1[:])
		if err := client.RotateSendKey(salt1[:]); err != nil {
			t.Fatalf("RotateSendKey 1: %v", err)
		}
		if err := server.RotateRecvKey(salt1[:]); err != nil {
			t.Fatalf("RotateRecvKey 1: %v", err)
		}
		server.recvMu.Lock()
		for i := range server.recvPrev {
			server.recvPrev[i].until = time.Now().Add(-time.Second)
		}
		server.recvMu.Unlock()

		var salt2 [32]byte
		_, _ = rand.Read(salt2[:])
		if err := client.RotateSendKey(salt2[:]); err != nil {
			t.Fatalf("RotateSendKey 2: %v", err)
		}
		if err := server.RotateRecvKey(salt2[:]); err != nil {
			t.Fatalf("RotateRecvKey 2: %v", err)
		}

		// Concurrent readers decrypting distinct packets sealed under salt2 must all succeed under -race.
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			pkt := client.Seal(plaintext)
			wg.Add(1)
			go func(p []byte) {
				defer wg.Done()
				got, oerr := server.OpenInPlace(p)
				if oerr != nil || !bytes.Equal(got, plaintext) {
					t.Errorf("cipher %d OpenInPlace failed: err=%v", cid, oerr)
				}
			}(pkt)
		}
		wg.Wait()
	}
}

// F-27 regression: concurrent WireMask.XORKeyStream across a forced rekey boundary must pass -race.
func TestWireMaskConcurrentXORKeyStreamRaceFree(t *testing.T) {
	wm, err := NewWireMask([]byte("wiremask-race-psk-0123456789abcd"), "race-session-id", "c2s")
	if err != nil || wm == nil {
		t.Fatalf("NewWireMask failed: %v", err)
	}
	wm.mu.Lock()
	wm.bytesUsed = wireMaskRekeyBytes - 16
	wm.mu.Unlock()

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64)
			for i := 0; i < 20; i++ {
				wm.XORKeyStream(buf, buf)
			}
		}()
	}
	wg.Wait()
}
