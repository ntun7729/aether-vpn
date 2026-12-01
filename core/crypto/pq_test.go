package crypto

import (
	"bytes"
	"testing"
)

func TestPQHybridMLKEM768KeyDerivation(t *testing.T) {
	psk := []byte("super-secret-psk-v600")
	var sid [16]byte
	copy(sid[:], "0123456789abcdef")

	cliKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	srvKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cliPQ, err := GeneratePQKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	srvPQShared, ct, err := EncapsulatePQ(cliPQ.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	cliPQShared, err := cliPQ.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(srvPQShared, cliPQShared) {
		t.Fatal("ML-KEM-768 shared secrets mismatch")
	}

	cliCipher, err := DeriveSessionCipherPQ(psk, cliKP.Private, srvKP.Public, cliPQShared, sid, false, CipherXChaCha20)
	if err != nil {
		t.Fatal(err)
	}
	srvCipher, err := DeriveSessionCipherPQ(psk, srvKP.Private, cliKP.Public, srvPQShared, sid, true, CipherXChaCha20)
	if err != nil {
		t.Fatal(err)
	}
	if !cliCipher.PQActive || !srvCipher.PQActive {
		t.Fatal("expected PQActive=true on both sides")
	}

	msg := []byte("quantum-safe-aether-v6-payload")
	sealed := cliCipher.Seal(msg)
	opened, err := srvCipher.Open(sealed)
	if err != nil || !bytes.Equal(opened, msg) {
		t.Fatalf("PQ decrypt failed: err=%v got=%q", err, opened)
	}
}
