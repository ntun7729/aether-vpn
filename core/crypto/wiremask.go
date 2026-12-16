package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20"
)

// Rekey WireMask deterministically every 64 GiB (well below ChaCha20's 256 GiB 32-bit block-counter limit)
// so long-lived WS/Helix/Vortex carriers can never hit chacha20's counter-overflow panic.
const wireMaskRekeyBytes uint64 = 64 << 30

// WireMask provides a PSK-derived per-carrier ChaCha20 keystream for masking outer
// framing lengths and container tags (Turbo/Media/Burst) so middleboxes see zero
// static header signatures. Safe for concurrent use via internal mutex.
type WireMask struct {
	mu        sync.Mutex
	stream    *chacha20.Cipher
	rekeyRoot [32]byte
	epoch     uint64
	bytesUsed uint64
}

// NewWireMask derives an independent ChaCha20 stream from (psk, streamID, direction).
// direction should be "c2s" or "s2c" (or "c2s-seq-<n>" for stateless per-POST masking).
// Epoch 0 output is 100% wire-compatible with existing peers up to 64 GiB.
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
	m := &WireMask{stream: c}
	if root, rerr := hkdf.Key(sha256.New, psk, []byte(streamID), "aether-wire-mask-root-v1:"+direction, 32); rerr == nil {
		copy(m.rekeyRoot[:], root)
		clear(root)
	}
	return m, nil
}

func (m *WireMask) rekeyLocked() {
	m.epoch++
	mat, err := hkdf.Key(sha256.New, m.rekeyRoot[:], nil, fmt.Sprintf("aether-wire-mask-rekey-%d", m.epoch), 32+12+32)
	if err != nil {
		return
	}
	defer clear(mat)
	if c, cerr := chacha20.NewUnauthenticatedCipher(mat[:32], mat[32:44]); cerr == nil {
		m.stream = c
		copy(m.rekeyRoot[:], mat[44:76])
		m.bytesUsed = 0
	}
}

// XORKeyStream masks or unmasks src into dst (dst and src may alias for in-place masking).
func (m *WireMask) XORKeyStream(dst, src []byte) {
	if m == nil || len(src) == 0 || len(dst) < len(src) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stream == nil {
		return
	}
	for len(src) > 0 {
		rem := wireMaskRekeyBytes - m.bytesUsed
		if rem == 0 {
			m.rekeyLocked()
			rem = wireMaskRekeyBytes
		}
		n := uint64(len(src))
		if n > rem {
			n = rem
		}
		m.stream.XORKeyStream(dst[:n], src[:n])
		m.bytesUsed += n
		dst = dst[n:]
		src = src[n:]
	}
}
