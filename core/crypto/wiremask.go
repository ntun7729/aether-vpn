package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"sync"

	"golang.org/x/crypto/chacha20"
)

// WireMask provides a PSK-derived per-carrier ChaCha20 keystream for masking outer
// framing lengths and container tags (Turbo/Media/Burst) so middleboxes see zero
// static header signatures. Safe for concurrent use via internal mutex.
type WireMask struct {
	mu     sync.Mutex
	stream *chacha20.Cipher
}

// NewWireMask derives an independent ChaCha20 stream from (psk, streamID, direction).
// direction should be "c2s" or "s2c" (or "c2s-seq-<n>" for stateless per-POST masking).
func NewWireMask(psk []byte, streamID, direction string) (*WireMask, error) {
	if len(psk) == 0 || streamID == "" {
		return nil, ErrAuthFailed
	}
	mat, err := hkdf.Key(sha256.New, psk, []byte(streamID), "aether-wire-mask-v1:"+direction, 32+12)
	if err != nil {
		return nil, err
	}
	defer clear(mat)
	c, err := chacha20.NewUnauthenticatedCipher(mat[:32], mat[32:44])
	if err != nil {
		return nil, err
	}
	return &WireMask{stream: c}, nil
}

// XORKeyStream masks or unmasks src into dst (dst and src may alias for in-place masking).
func (m *WireMask) XORKeyStream(dst, src []byte) {
	if m == nil || m.stream == nil || len(src) == 0 {
		return
	}
	m.mu.Lock()
	m.stream.XORKeyStream(dst, src)
	m.mu.Unlock()
}
