package crypto

import (
	"bytes"
	"testing"
)

func TestMLKEM1024AndTranscriptBoundV4(t *testing.T) {
	psk := []byte("v800-test-psk-secret")
	var sid [16]byte
	copy(sid[:], "0123456789abcdef")

	ckp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	skp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dk1024, err := GeneratePQ1024KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ekBytes := dk1024.EncapsulationKey().Bytes()
	if len(ekBytes) != MLKEM1024EncapKeySize {
		t.Fatalf("unexpected ML-KEM-1024 ek size: %d", len(ekBytes))
	}
	ssServer, ct, err := EncapsulatePQ1024(ekBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != MLKEM1024CiphertextSize {
		t.Fatalf("unexpected ML-KEM-1024 ct size: %d", len(ct))
	}
	ssClient, err := dk1024.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssServer, ssClient) {
		t.Fatal("ML-KEM-1024 shared secret mismatch")
	}

	th := ComputeTranscriptHash([]byte("client-hello-raw"), []byte("server-hello-raw"))
	cCipher, err := DeriveSessionCipherV4(psk, ckp.Private, skp.Public, ssClient, "mlkem1024", th[:], sid, false, CipherXChaCha20)
	if err != nil {
		t.Fatal(err)
	}
	sCipher, err := DeriveSessionCipherV4(psk, skp.Private, ckp.Public, ssServer, "mlkem1024", th[:], sid, true, CipherXChaCha20)
	if err != nil {
		t.Fatal(err)
	}
	if !cCipher.PQActive || cCipher.PQLevel != "mlkem1024" || !cCipher.TranscriptBound {
		t.Fatalf("unexpected client cipher flags: %+v", cCipher)
	}

	msg := []byte("hello post-quantum ml-kem-1024 transcript-bound world")
	ctWire := cCipher.Seal(msg)
	plain, err := sCipher.Open(ctWire)
	if err != nil || !bytes.Equal(plain, msg) {
		t.Fatalf("decrypt failed: err=%v", err)
	}

	// Tampered transcript MUST derive incompatible keys and fail AEAD authentication!
	thTampered := ComputeTranscriptHash([]byte("client-hello-raw"), []byte("server-hello-TAMPERED"))
	badServer, err := DeriveSessionCipherV4(psk, skp.Private, ckp.Public, ssServer, "mlkem1024", thTampered[:], sid, true, CipherXChaCha20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badServer.Open(ctWire); err == nil {
		t.Fatal("tampered transcript unexpectedly decrypted valid packet")
	}
}

func TestBlindedSessionIDAndWireMask(t *testing.T) {
	psk := []byte("mask-psk-secret")
	var sid [16]byte
	copy(sid[:], "session-id-12345")
	ts := []byte{0, 0, 0, 0, 0x67, 0x50, 0x11, 0x22}
	n1 := bytes.Repeat([]byte{0xAA}, 32)
	n2 := bytes.Repeat([]byte{0xBB}, 32)

	m1 := MaskSessionID(psk, sid, ts, n1)
	m2 := MaskSessionID(psk, sid, ts, n2)
	if m1 == sid || m2 == sid || m1 == m2 {
		t.Fatalf("blinded session IDs must differ from raw SID and from each other")
	}
	if MaskSessionID(psk, m1, ts, n1) != sid {
		t.Fatal("unmasking blinded session ID failed")
	}

	txMask, err := NewWireMask(psk, "stream-abc", "s2c")
	if err != nil {
		t.Fatal(err)
	}
	rxMask, err := NewWireMask(psk, "stream-abc", "s2c")
	if err != nil {
		t.Fatal(err)
	}
	orig := []byte("mdat\x00\x00\x00\x10secret-header")
	buf := append([]byte(nil), orig...)
	txMask.XORKeyStream(buf, buf)
	if bytes.Equal(buf, orig) {
		t.Fatal("wire mask left header unchanged")
	}
	rxMask.XORKeyStream(buf, buf)
	if !bytes.Equal(buf, orig) {
		t.Fatal("wire unmask did not restore original bytes")
	}
}
