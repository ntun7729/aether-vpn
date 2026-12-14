package quanta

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
	st := newServerStream(context.Background(), Address{Host: "127.0.0.1", Port: 443}, srvCipher, bytes.NewReader(nil), rec, rec, func() PaddingShaper {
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
	pl, flags, _, err := cliCipher.ReadChunk(r, nil)
	if err != nil {
		t.Fatalf("ReadChunk: %v", err)
	}
	if len(pl) != MaxChunkPayload {
		t.Fatalf("default-off chunk #0 len=%d want %d", len(pl), MaxChunkPayload)
	}
	if flags&FlagPad != 0 {
		t.Fatalf("expected no FlagPad in off mode, got flags=0x%x", flags)
	}
	if r.Len() != 0 {
		t.Fatalf("unexpected trailing wire bytes=%d", r.Len())
	}
	if !bytes.Equal(pl, payload) {
		t.Fatal("decoded payload mismatch")
	}
}

func TestQuantaPlanChunksWithFirstCapPaddingPolicy(t *testing.T) {
	modes := []struct {
		name           string
		shaper         PaddingShaper
		openingMinPad  int
		openingMaxPad  int
		expectPadOnOff bool
	}{
		{name: "off", shaper: PaddingShaper{PaddingMode: "off", MorphMode: "off"}, openingMinPad: 0, openingMaxPad: 0},
		{name: "balanced", shaper: PaddingShaper{PaddingMode: "balanced"}, openingMinPad: 48, openingMaxPad: 207},
		{name: "stealth", shaper: PaddingShaper{PaddingMode: "stealth"}, openingMinPad: 160, openingMaxPad: 599},
		{name: "video", shaper: PaddingShaper{PaddingMode: "balanced", MorphMode: "video"}, openingMinPad: 120, openingMaxPad: 439},
		{name: "https", shaper: PaddingShaper{PaddingMode: "balanced", MorphMode: "https"}, openingMinPad: 80, openingMaxPad: 319},
	}

	sizes := []int{8192, 8193, MaxChunkPayload, MaxChunkPayload + 17000}

	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			for _, sz := range sizes {
				data := make([]byte, sz)
				_, _ = rand.Read(data)

				chunks, pads := m.shaper.PlanChunksWithFirstCap(data, 0, 8192)
				if len(chunks) != len(pads) || len(chunks) == 0 {
					t.Fatalf("sz=%d invalid plan chunks=%d pads=%d", sz, len(chunks), len(pads))
				}
				if len(chunks[0]) > 8192 {
					t.Fatalf("sz=%d chunk[0]=%d exceeds 8192 firstCap", sz, len(chunks[0]))
				}
				if sz == 8192 && len(chunks) != 1 {
					t.Fatalf("sz=8192 expected 1 chunk, got %d", len(chunks))
				}
				if sz > 8192 && len(chunks) < 2 {
					t.Fatalf("sz=%d expected >=2 chunks, got %d", sz, len(chunks))
				}
				var reassembled bytes.Buffer
				for i, c := range chunks {
					reassembled.Write(c)
					if i > 0 && len(c) > MaxChunkPayload {
						t.Fatalf("sz=%d chunk[%d]=%d exceeds MaxChunkPayload", sz, i, len(c))
					}
					if i < openingPhaseChunks {
						if pads[i] < m.openingMinPad || pads[i] > m.openingMaxPad {
							t.Fatalf("sz=%d mode=%s chunk[%d] pad=%d outside opening range [%d,%d]",
								sz, m.name, i, pads[i], m.openingMinPad, m.openingMaxPad)
						}
					}
				}
				if !bytes.Equal(reassembled.Bytes(), data) {
					t.Fatalf("sz=%d reassembled payload mismatch", sz)
				}
			}

			// Verify openingPhaseChunks transition when chunk #0 was split:
			// chunkIdx=0 (32768 -> chunks 0,1), then writes at chunkIdx=2..6 cross openingPhaseChunks=6.
			curIdx := uint32(0)
			for step := 0; step < 6; step++ {
				buf := make([]byte, MaxChunkPayload)
				capArg := 0
				if curIdx == 0 {
					capArg = 8192
				}
				chunks, pads := m.shaper.PlanChunksWithFirstCap(buf, curIdx, capArg)
				for i := range chunks {
					idx := curIdx + uint32(i)
					if idx < openingPhaseChunks {
						if pads[i] < m.openingMinPad || pads[i] > m.openingMaxPad {
							t.Fatalf("mode=%s idx=%d pad=%d outside opening range [%d,%d]",
								m.name, idx, pads[i], m.openingMinPad, m.openingMaxPad)
						}
					} else {
						// Post-opening steady-state bounds for 32 KiB payload.
						switch m.name {
						case "off":
							if pads[i] != 0 {
								t.Fatalf("off mode post-opening idx=%d got pad=%d want 0", idx, pads[i])
							}
						case "stealth":
							if pads[i] < 32 || pads[i] > 191 {
								t.Fatalf("stealth post-opening idx=%d pad=%d outside [32,191]", idx, pads[i])
							}
						default:
							if pads[i] < 0 || pads[i] >= 16 {
								t.Fatalf("%s post-opening idx=%d pad=%d outside [0,15]", m.name, idx, pads[i])
							}
						}
					}
				}
				curIdx += uint32(len(chunks))
			}
			if curIdx != 7 {
				t.Fatalf("expected 7 total chunks after 1 split + 5 steady writes, got %d", curIdx)
			}
		})
	}
}

func TestServerFirstChunkIW10CapAcrossPaddingModesAndOpeningTransitions(t *testing.T) {
	prev := ServerFirstChunkIW10Enabled()
	SetServerFirstChunkIW10(true)
	t.Cleanup(func() { SetServerFirstChunkIW10(prev) })

	modes := []struct {
		name           string
		shaper         PaddingShaper
		expectSplitPad bool
	}{
		{name: "off", shaper: PaddingShaper{PaddingMode: "off", MorphMode: "off"}, expectSplitPad: false},
		{name: "balanced", shaper: PaddingShaper{PaddingMode: "balanced"}, expectSplitPad: true},
		{name: "stealth", shaper: PaddingShaper{PaddingMode: "stealth"}, expectSplitPad: true},
		{name: "video", shaper: PaddingShaper{PaddingMode: "balanced", MorphMode: "video"}, expectSplitPad: true},
		{name: "https", shaper: PaddingShaper{PaddingMode: "balanced", MorphMode: "https"}, expectSplitPad: true},
	}

	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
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
			sh := m.shaper
			st := newServerStream(context.Background(), Address{Host: "127.0.0.1", Port: 443}, srvCipher, bytes.NewReader(nil), rec, rec, func() PaddingShaper {
				return sh
			}, nil, nil, nil)
			defer st.Close()

			// Multi-chunk first write (> 32 KiB) + 5 follow-up writes to cross openingPhaseChunks=6.
			writes := [][]byte{
				make([]byte, MaxChunkPayload+8192), // chunks: 8192 (idx 0), 32768 (idx 1)
				make([]byte, 8192),                 // idx 2
				make([]byte, MaxChunkPayload),      // idx 3
				make([]byte, MaxChunkPayload),      // idx 4
				make([]byte, MaxChunkPayload),      // idx 5 (last opening chunk)
				make([]byte, MaxChunkPayload),      // idx 6 (post-opening chunk)
			}
			var wantAll bytes.Buffer
			for i := range writes {
				_, _ = rand.Read(writes[i])
				wantAll.Write(writes[i])
				n, werr := st.Write(writes[i])
				if werr != nil || n != len(writes[i]) {
					t.Fatalf("write[%d]: n=%d err=%v", i, n, werr)
				}
				if i == 0 {
					if len(rec.flushLens) < 2 {
						t.Fatalf("expected immediate flush after IW10 chunk #0, got flushLens=%v", rec.flushLens)
					}
					if rec.flushLens[0] >= 10*1024 {
						t.Fatalf("chunk #0 flushed wire size=%d exceeds IW10 budget (<10 KiB)", rec.flushLens[0])
					}
				}
			}

			r := bytes.NewReader(rec.buf.Bytes())
			var scratch []byte
			var gotSizes []int
			var gotFlags []byte
			var decoded bytes.Buffer
			for r.Len() > 0 {
				pl, flags, nextScratch, rerr := cliCipher.ReadChunk(r, scratch)
				scratch = nextScratch
				if rerr != nil {
					t.Fatalf("ReadChunk: %v", rerr)
				}
				gotSizes = append(gotSizes, len(pl))
				gotFlags = append(gotFlags, flags)
				decoded.Write(pl)
			}

			wantSizes := []int{8192, MaxChunkPayload, 8192, MaxChunkPayload, MaxChunkPayload, MaxChunkPayload, MaxChunkPayload}
			if len(gotSizes) != len(wantSizes) {
				t.Fatalf("chunk sizes=%v want %v", gotSizes, wantSizes)
			}
			for i := range wantSizes {
				if gotSizes[i] != wantSizes[i] {
					t.Fatalf("chunk[%d] len=%d want %d (all=%v)", i, gotSizes[i], wantSizes[i], gotSizes)
				}
			}
			// Chunk #1 (the split remainder) and all opening chunks 0..5 MUST carry FlagPad when padding is enabled!
			for i := 0; i < openingPhaseChunks; i++ {
				hasPad := (gotFlags[i] & FlagPad) != 0
				if hasPad != m.expectSplitPad {
					t.Fatalf("mode=%s chunk[%d] FlagPad=%v want %v (flags=0x%x)", m.name, i, hasPad, m.expectSplitPad, gotFlags[i])
				}
			}
			if !bytes.Equal(decoded.Bytes(), wantAll.Bytes()) {
				t.Fatalf("decoded payload mismatch: got %d bytes want %d", decoded.Len(), wantAll.Len())
			}
		})
	}
}
