package carrier

import (
	"crypto/rand"
	"testing"
	"time"

	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/proto"
)

func TestVariableLengthHandshakeAndReplayGuard(t *testing.T) {
	psk := []byte("aether-v5-handshake-test-psk")
	kp, err := acrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var sid [16]byte
	_, _ = rand.Read(sid[:])

	ch := ClientHello{
		Version:   proto.Version,
		Mode:      ModeNewSession,
		CipherID:  acrypto.CipherAES256GCM,
		SessionID: sid,
		PubKey:    kp.Public,
		Timestamp: time.Now().Unix(),
	}

	raw1 := EncodeClientHello(ch, psk)
	raw2 := EncodeClientHello(ch, psk)
	if len(raw1) <= ClientHelloSize || len(raw1) > ClientHelloSize+1+255 {
		t.Fatalf("unexpected variable ClientHello length: %d", len(raw1))
	}

	dec, err := DecodeClientHello(raw1, psk)
	if err != nil {
		t.Fatalf("DecodeClientHello v2 failed: %v", err)
	}
	if dec.CipherID != acrypto.CipherAES256GCM || dec.SessionID != sid {
		t.Fatalf("decoded ClientHello mismatch: %+v", dec)
	}

	// Verify legacy 90-byte ClientHello still decodes cleanly (100% backward compatibility)
	if _, err := DecodeClientHello(raw1[:ClientHelloSize], psk); err != nil {
		t.Fatalf("legacy 90B ClientHello failed: %v", err)
	}

	// Verify ReplayGuard accepts first tag and rejects replay
	rg := NewReplayGuard(240 * time.Second)
	if !rg.CheckAndRecord(dec.AuthTag) {
		t.Fatal("first handshake tag should be accepted")
	}
	dec2, err := DecodeClientHello(raw2, psk)
	if err != nil {
		t.Fatalf("second decode failed: %v", err)
	}
	if rg.CheckAndRecord(dec2.AuthTag) {
		t.Fatal("replayed handshake tag must be rejected")
	}

	// Verify variable-length ServerHello + legacy 66B compatibility
	sh := ServerHello{Version: proto.Version, Status: StatusOK, PubKey: kp.Public}
	shRaw := EncodeServerHello(sh, sid, psk)
	if len(shRaw) <= ServerHelloSize {
		t.Fatalf("expected padded ServerHello, got len=%d", len(shRaw))
	}
	if _, err := DecodeServerHello(shRaw, sid, psk); err != nil {
		t.Fatalf("DecodeServerHello v2 failed: %v", err)
	}
	if _, err := DecodeServerHello(shRaw[:ServerHelloSize], sid, psk); err != nil {
		t.Fatalf("legacy 66B ServerHello failed: %v", err)
	}
}
