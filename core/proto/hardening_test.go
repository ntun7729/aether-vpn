package proto

import (
	"bytes"
	"errors"
	"testing"
)

func TestMaxPayloadBoundaryAndIPv6Address(t *testing.T) {
	// Exactly 65535 bytes must round-trip cleanly without uint16 wraparound
	maxPayload := bytes.Repeat([]byte{0x5A}, MaxPayloadSize)
	f := &Frame{Type: FrameStreamData, StreamID: 42, Seq: 99, Payload: maxPayload}
	raw, err := f.Encode(16)
	if err != nil {
		t.Fatalf("Encode(65535): %v", err)
	}
	dec, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("DecodeFrame(65535): %v", err)
	}
	if len(dec.Payload) != MaxPayloadSize || !bytes.Equal(dec.Payload, maxPayload) {
		t.Fatalf("payload mismatch: got %d bytes", len(dec.Payload))
	}

	// 65536 bytes must fail cleanly with ErrFrameTooLarge
	over := &Frame{Type: FrameStreamData, StreamID: 42, Seq: 100, Payload: make([]byte, MaxPayloadSize+1)}
	if _, err := over.Encode(0); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge for 65536 bytes, got %v", err)
	}

	// IPv6 address encode/decode + String() bracket formatting
	enc := EncodeAddress("2606:4700:4700::1111", 443)
	addr, consumed, err := DecodeAddress(enc)
	if err != nil || consumed != len(enc) {
		t.Fatalf("DecodeAddress IPv6: err=%v consumed=%d len=%d", err, consumed, len(enc))
	}
	if addr.Host != "2606:4700:4700::1111" || addr.Port != 443 {
		t.Fatalf("unexpected IPv6 addr: %+v", addr)
	}
	if got := addr.String(); got != "[2606:4700:4700::1111]:443" {
		t.Fatalf("unexpected IPv6 String(): %q", got)
	}
}
