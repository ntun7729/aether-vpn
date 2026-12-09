package spectra

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"
	"time"
)

func TestAsyncPipeWrapAroundAndDrain(t *testing.T) {
	p := newAsyncPipe(32 * 1024)
	payload := make([]byte, 512*1024+777)
	_, _ = rand.Read(payload)

	errCh := make(chan error, 1)
	go func() {
		defer p.CloseWrite()
		off := 0
		for off < len(payload) {
			end := off + 13000
			if end > len(payload) {
				end = len(payload)
			}
			n, err := p.Write(payload[off:end])
			if err != nil {
				errCh <- err
				return
			}
			off += n
		}
		errCh <- nil
	}()

	got, err := io.ReadAll(p)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
}

func TestAsyncPipeCloseBothWakesBlockedWriter(t *testing.T) {
	p := newAsyncPipe(16 * 1024)
	done := make(chan error, 1)
	go func() {
		_, err := p.Write(make([]byte, 64*1024))
		done <- err
	}()
	p.CloseBoth()
	if err := <-done; err == nil {
		t.Fatalf("expected error after CloseBoth")
	}
}

func TestStreamOpenEnvelopeCarriesPQTLSClientHello0RTT(t *testing.T) {
	psk := []byte("spectra-0rtt-test-psk")
	var sid [16]byte
	var salt [12]byte
	_, _ = rand.Read(sid[:])
	_, _ = rand.Read(salt[:])

	// Simulate a 1,800-byte PQ TLS 1.3 ClientHello (X25519MLKEM768)
	hello := make([]byte, 1800)
	_, _ = rand.Read(hello)

	wire, err := BuildStreamOpenEnvelope(psk, EnvKindStream, sid, 1, salt, false, Address{Host: "speed.cloudflare.com", Port: 443}, hello)
	if err != nil {
		t.Fatalf("BuildStreamOpenEnvelope: %v", err)
	}
	plain, _, err := ReadEnvelope(bytes.NewReader(wire), psk, "spectra-v1-open-c2s", NewReplayCache(64, time.Minute))
	if err != nil {
		t.Fatalf("ReadEnvelope: %v", err)
	}
	dec, err := ParseStreamOpenEnvelope(plain)
	if err != nil {
		t.Fatalf("ParseStreamOpenEnvelope: %v", err)
	}
	if !bytes.Equal(dec.InitialData, hello) {
		t.Fatalf("0-RTT payload truncated/corrupted: got %d bytes, want %d bytes", len(dec.InitialData), len(hello))
	}
}
