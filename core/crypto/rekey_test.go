package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestSessionCipherZeroDropRekey(t *testing.T) {
	psk := []byte("super-secret-psk-for-rekey-test")
	cKP, _ := GenerateKeyPair()
	sKP, _ := GenerateKeyPair()
	var sid [16]byte
	_, _ = rand.Read(sid[:])

	for _, cid := range []byte{CipherXChaCha20, CipherAES256GCM, CipherAES128GCM, CipherChaCha20, CipherNone} {
		client, err := DeriveSessionCipherWithID(psk, cKP.Private, sKP.Public, sid, false, cid)
		if err != nil {
			t.Fatalf("client cipher %d: %v", cid, err)
		}
		server, err := DeriveSessionCipherWithID(psk, sKP.Private, cKP.Public, sid, true, cid)
		if err != nil {
			t.Fatalf("server cipher %d: %v", cid, err)
		}

		// In-flight packet sealed with epoch 0
		inFlight := client.Seal([]byte("in-flight-epoch-0"))

		// Rotate keys with 32-byte salt
		var salt [32]byte
		_, _ = rand.Read(salt[:])
		if err := client.RotateSendKey(salt[:]); err != nil {
			t.Fatalf("rotate send %d: %v", cid, err)
		}
		if err := server.RotateRecvKey(salt[:]); err != nil {
			t.Fatalf("rotate recv %d: %v", cid, err)
		}

		// New packet sealed with epoch 1
		epoch1 := client.Seal([]byte("fresh-epoch-1"))

		// Server must decrypt BOTH epoch-1 AND delayed in-flight epoch-0 packet!
		got1, err := server.OpenInPlace(append([]byte(nil), epoch1...))
		if err != nil || !bytes.Equal(got1, []byte("fresh-epoch-1")) {
			t.Fatalf("cipher %d failed epoch-1 decrypt: err=%v got=%q", cid, err, got1)
		}
		got0, err := server.OpenInPlace(append([]byte(nil), inFlight...))
		if err != nil || !bytes.Equal(got0, []byte("in-flight-epoch-0")) {
			t.Fatalf("cipher %d failed in-flight epoch-0 decrypt: err=%v got=%q", cid, err, got0)
		}
	}
}
