package phantom

import (
	"crypto/rand"
	"testing"
)

func benchmarkCellPayload(tb testing.TB, size int) []byte {
	tb.Helper()
	b := make([]byte, size)
	_, _ = rand.Read(b)
	return b
}

func BenchmarkCellSealAndOpen(b *testing.B) {
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	for _, tc := range []struct {
		name string
		size int
	}{
		{"32KiB", 32 * 1024},
		{"60KiB", 60 * 1024},
	} {
		payload := benchmarkCellPayload(b, tc.size)
		cell := Cell{Type: CellData, Flags: FlagSeq, StreamID: 1, Payload: payload}

		b.Run("Legacy_"+tc.name, func(b *testing.B) {
			tx, err := NewCellCipher(CipherXChaCha20, secret[:], "c2s")
			if err != nil {
				b.Fatal(err)
			}
			rx, err := NewCellCipher(CipherXChaCha20, secret[:], "c2s")
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				frame, err := tx.SealCell(cell, 0)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := rx.OpenCell(frame); err != nil {
					b.Fatal(err)
				}
			}
		})

		b.Run("PooledInPlace_"+tc.name, func(b *testing.B) {
			tx, err := NewCellCipher(CipherXChaCha20, secret[:], "c2s")
			if err != nil {
				b.Fatal(err)
			}
			rx, err := NewCellCipher(CipherXChaCha20, secret[:], "c2s")
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				frame, bp, err := tx.SealCellPooled(cell, 0)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := rx.OpenCellInPlace(frame); err != nil {
					returnBuf(bp)
					b.Fatal(err)
				}
				returnBuf(bp)
			}
		})
	}
}
