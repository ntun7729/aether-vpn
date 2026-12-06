package carrier

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"

	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/proto"
)

func TestTOTPPathDeterministicAndClockSkewTolerance(t *testing.T) {
	psk := []byte("phantom-totp-psk-v10")
	now := time.Unix(1796304000, 0)

	for slot := 0; slot < TOTPSlotCount; slot++ {
		p := TOTPPathForSlot(psk, now, slot)
		if r := MatchTOTPPath(psk, p, now); r != "ws" {
			t.Fatalf("slot %d path %q expected ws route, got %q", slot, p, r)
		}
		if r := MatchTOTPPath(psk, p+"/h3", now.Add(4*time.Minute)); r != "h2" {
			t.Fatalf("slot %d path %q/h3 should match within +1 epoch skew, got %q", slot, p, r)
		}
		if r := MatchTOTPPath(psk, p+"/vortex", now.Add(-4*time.Minute)); r != "vortex" {
			t.Fatalf("slot %d path %q/vortex should match within -1 epoch skew, got %q", slot, p, r)
		}
		// Expired epoch (>2 epochs away) or wrong PSK must NEVER match
		if r := MatchTOTPPath(psk, p, now.Add(16*time.Minute)); r != "" {
			t.Fatalf("expired TOTP path should not match, got %q", r)
		}
		if r := MatchTOTPPath([]byte("wrong-psk"), p, now); r != "" {
			t.Fatalf("wrong PSK TOTP path should not match, got %q", r)
		}
	}
}

func TestV5ClientHelloZeroRTTAndBlindedSIDRoundTrip(t *testing.T) {
	psk := []byte("phantom-v5-handshake-psk")
	kp, _ := acrypto.GenerateKeyPair()
	pqDK, _ := acrypto.GeneratePQ1024KeyPair()
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	var master [acrypto.KeySize]byte
	_, _ = rand.Read(master[:])
	ticketBlob, _, err := acrypto.SealTicket(psk, master, acrypto.CipherXChaCha20, "mlkem1024")
	if err != nil {
		t.Fatal(err)
	}

	raw := EncodeClientHello(ClientHello{
		Version:    proto.VersionV5,
		Mode:       ModeZeroRTT,
		CipherID:   acrypto.CipherXChaCha20,
		SessionID:  sid,
		PubKey:     kp.Public,
		Timestamp:  time.Now().Unix(),
		PQEncapKey: pqDK.EncapsulationKey().Bytes(),
		Ticket:     ticketBlob,
		BlindedSID: true,
	}, psk)

	dec, err := DecodeClientHello(raw, psk)
	if err != nil {
		t.Fatalf("DecodeClientHello v5 ModeZeroRTT failed: %v", err)
	}
	if dec.Version != proto.VersionV5 || dec.Mode != ModeZeroRTT || dec.SessionID != sid {
		t.Fatalf("decoded v5 ClientHello mismatch: ver=%d mode=%d sidMatch=%v", dec.Version, dec.Mode, dec.SessionID == sid)
	}
	if !bytes.Equal(dec.Ticket, ticketBlob) {
		t.Fatal("decoded v5 Ticket mismatch")
	}
	if len(dec.PQEncapKey) != acrypto.MLKEM1024EncapKeySize {
		t.Fatalf("expected ML-KEM-1024 key, got %d", len(dec.PQEncapKey))
	}

	// Verify ServerHello EarlyAccepted bit
	shRaw := EncodeServerHello(ServerHello{
		Version:       proto.VersionV5,
		Status:        StatusOK,
		PubKey:        kp.Public,
		TranscriptV4:  true,
		EarlyAccepted: true,
	}, sid, psk)
	shDec, err := DecodeServerHello(shRaw, sid, psk)
	if err != nil || !shDec.EarlyAccepted || shDec.Version != proto.VersionV5 || shDec.Status != StatusOK {
		t.Fatalf("DecodeServerHello v5 mismatch: %+v err=%v", shDec, err)
	}
}

func TestDoHDynamicPrefixParsingCompat(t *testing.T) {
	// Both new randomized QNAME/TxID prefixes AND legacy static dohQueryPrefix must decode cleanly!
	for i := 0; i < 6; i++ {
		var buf bytes.Buffer
		if i == 0 {
			buf.Write(dohQueryPrefix)
		} else {
			buf.Write(buildDoHPrefix(false))
		}
		pkt := []byte("encrypted-doh-payload")
		encodeBurstPkt(&buf, append([]byte(nil), pkt...))
		_, pkts, err := decodeBurstPkts(&buf, BurstDoH, false)
		if err != nil || len(pkts) != 1 || !bytes.Equal(pkts[0], pkt) {
			t.Fatalf("iter %d: decodeBurstPkts DoH failed: pkts=%v err=%v", i, pkts, err)
		}
	}
}
