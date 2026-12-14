package spectra

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"testing"

	acrypto "github.com/aether-vpn/aether/core/crypto"
)

type flushRecordingWriter struct {
	buf       bytes.Buffer
	flushLens []int
}

func (w *flushRecordingWriter) Header() http.Header         { return http.Header{} }
func (w *flushRecordingWriter) WriteHeader(int)             {}
func (w *flushRecordingWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *flushRecordingWriter) Flush()                      { w.flushLens = append(w.flushLens, w.buf.Len()) }

func TestServerFirstChunkIW10DefaultOff(t *testing.T) {
	prev := ServerFirstChunkIW10Enabled()
	SetServerFirstChunkIW10(false)
	t.Cleanup(func() { SetServerFirstChunkIW10(prev) })

	if ServerFirstChunkIW10Enabled() {
		t.Fatal("expected ServerFirstChunkIW10Enabled to be false when disabled")
	}

	var key [32]byte
	var salt [12]byte
	_, _ = rand.Read(key[:])
	_, _ = rand.Read(salt[:])

	srvCipher, err := NewStreamCipher(key, salt[:], acrypto.CipherXChaCha20, true, "data")
	if err != nil {
		t.Fatalf("NewStreamCipher(srv): %v", err)
	}
	cliCipher, err := NewStreamCipher(key, salt[:], acrypto.CipherXChaCha20, false, "data")
	if err != nil {
		t.Fatalf("NewStreamCipher(cli): %v", err)
	}

	rec := &flushRecordingWriter{}
	st := newServerHTTPStream(context.Background(), bytes.NewReader(nil), rec, rec, Address{Host: "127.0.0.1", Port: 443}, srvCipher, false, false, nil, func() PaddingShaper {
		return PaddingShaper{PaddingMode: "off"}
	}, nil, nil, nil)
	defer st.Close()

	payload := make([]byte, MaxChunkPayload)
	_, _ = rand.Read(payload)
	if n, err := st.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write: n=%d err=%v", n, err)
	}
	if len(rec.flushLens) != 1 {
		t.Fatalf("default-off expected 1 coalesced flush, got flushLens=%v", rec.flushLens)
	}

	r := bytes.NewReader(rec.buf.Bytes())
	scratch := make([]byte, MaxChunkPayload+MaxChunkPad+32)
	_, pl, err := cliCipher.ReadChunk(r, scratch)
	if err != nil {
		t.Fatalf("ReadChunk: %v", err)
	}
	if len(pl) != MaxChunkPayload {
		t.Fatalf("default-off chunk #0 len=%d want %d", len(pl), MaxChunkPayload)
	}
	if r.Len() != 0 {
		t.Fatalf("unexpected trailing wire bytes=%d", r.Len())
	}
	if !bytes.Equal(pl, payload) {
		t.Fatal("decoded payload mismatch")
	}
}

func TestServerFirstChunkIW10CapAndSteadyStateMaxChunk(t *testing.T) {
	prev := ServerFirstChunkIW10Enabled()
	SetServerFirstChunkIW10(true)
	t.Cleanup(func() { SetServerFirstChunkIW10(prev) })

	for _, padMode := range []string{"off", "balanced", "stealth"} {
		t.Run(padMode, func(t *testing.T) {
			var key [32]byte
			var salt [12]byte
			_, _ = rand.Read(key[:])
			_, _ = rand.Read(salt[:])

			srvCipher, err := NewStreamCipher(key, salt[:], acrypto.CipherXChaCha20, true, "data")
			if err != nil {
				t.Fatalf("NewStreamCipher(srv): %v", err)
			}
			cliCipher, err := NewStreamCipher(key, salt[:], acrypto.CipherXChaCha20, false, "data")
			if err != nil {
				t.Fatalf("NewStreamCipher(cli): %v", err)
			}

			rec := &flushRecordingWriter{}
			pm := padMode
			st := newServerHTTPStream(context.Background(), bytes.NewReader(nil), rec, rec, Address{Host: "127.0.0.1", Port: 443}, srvCipher, false, false, nil, func() PaddingShaper {
				return PaddingShaper{PaddingMode: pm}
			}, nil, nil, nil)
			defer st.Close()

			firstPayload := make([]byte, MaxChunkPayload)
			secondPayload := make([]byte, MaxChunkPayload)
			_, _ = rand.Read(firstPayload)
			_, _ = rand.Read(secondPayload)

			if n, err := st.Write(firstPayload); err != nil || n != len(firstPayload) {
				t.Fatalf("first Write: n=%d err=%v", n, err)
			}
			// First Write must flush once right after the 8 KiB IW10 chunk and once at the end of Write.
			if len(rec.flushLens) < 2 {
				t.Fatalf("expected immediate flush after IW10 chunk #0, got flushLens=%v", rec.flushLens)
			}
			if rec.flushLens[0] >= 10*1024 {
				t.Fatalf("chunk #0 flushed wire size=%d exceeds IW10 budget (<10 KiB)", rec.flushLens[0])
			}

			if n, err := st.Write(secondPayload); err != nil || n != len(secondPayload) {
				t.Fatalf("second Write: n=%d err=%v", n, err)
			}

			// Verify client decrypts exact chunks: 8192, 24576, 32768 and byte-exact payload!
			r := bytes.NewReader(rec.buf.Bytes())
			scratch := make([]byte, MaxChunkPayload+MaxChunkPad+32)
			var gotSizes []int
			var decoded bytes.Buffer
			for r.Len() > 0 {
				_, pl, rerr := cliCipher.ReadChunk(r, scratch)
				if rerr != nil {
					t.Fatalf("ReadChunk: %v", rerr)
				}
				gotSizes = append(gotSizes, len(pl))
				decoded.Write(pl)
			}
			wantSizes := []int{8192, MaxChunkPayload - 8192, MaxChunkPayload}
			if len(gotSizes) != len(wantSizes) {
				t.Fatalf("chunk sizes=%v want %v", gotSizes, wantSizes)
			}
			for i := range wantSizes {
				if gotSizes[i] != wantSizes[i] {
					t.Fatalf("chunk[%d] len=%d want %d (all=%v)", i, gotSizes[i], wantSizes[i], gotSizes)
				}
			}
			wantAll := append(append([]byte(nil), firstPayload...), secondPayload...)
			if !bytes.Equal(decoded.Bytes(), wantAll) {
				t.Fatalf("decoded payload mismatch: got %d bytes want %d", decoded.Len(), len(wantAll))
			}
		})
	}
}
