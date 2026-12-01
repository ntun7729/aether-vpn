package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	KeySize  = 32
	AuthSize = 32

	// CipherIDs encoded in high nibble of ClientHello.Mode (backward compatible: 0 = XChaCha20).
	CipherXChaCha20 byte = 0
	CipherAES256GCM byte = 1
	CipherAES128GCM byte = 2
	CipherChaCha20  byte = 3
	CipherNone      byte = 4 // VLESS-style: relies on outer uTLS 1.3 encryption (zero double-encrypt overhead)

	// Post-Quantum Hybrid ML-KEM-768 (NIST FIPS 203) wire sizes
	MLKEM768EncapKeySize   = mlkem.EncapsulationKeySize768 // 1184 bytes
	MLKEM768CiphertextSize = mlkem.CiphertextSize768       // 1088 bytes

	// Legacy constants kept for tests/callers.
	NonceSize = chacha20poly1305.NonceSizeX // 24 bytes
	TagSize   = chacha20poly1305.Overhead   // 16 bytes
)

var (
	ErrAuthFailed    = errors.New("aether: psk authentication failed")
	ErrDecryptFailed = errors.New("aether: decryption failed")
	ErrShortMessage  = errors.New("aether: message too short")
)

// ParseCipher converts a user-facing cipher name into its wire CipherID.
func ParseCipher(name string) byte {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "aes-256-gcm", "aes256gcm", "aes256":
		return CipherAES256GCM
	case "aes-128-gcm", "aes128gcm", "aes128":
		return CipherAES128GCM
	case "chacha20-poly1305", "chacha20":
		return CipherChaCha20
	case "none", "tls-only", "vless":
		return CipherNone
	default:
		return CipherXChaCha20
	}
}

// CipherName returns the canonical name for a CipherID.
func CipherName(id byte) string {
	switch id {
	case CipherAES256GCM:
		return "aes-256-gcm"
	case CipherAES128GCM:
		return "aes-128-gcm"
	case CipherChaCha20:
		return "chacha20-poly1305"
	case CipherNone:
		return "none"
	default:
		return "xchacha20-poly1305"
	}
}

// KeyPair holds an ephemeral X25519 key pair.
type KeyPair struct {
	Private [KeySize]byte
	Public  [KeySize]byte
}

// GenerateKeyPair creates a fresh ephemeral X25519 key pair.
func GenerateKeyPair() (*KeyPair, error) {
	kp := &KeyPair{}
	if _, err := io.ReadFull(rand.Reader, kp.Private[:]); err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(kp.Private[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(kp.Public[:], pub)
	return kp, nil
}

// GeneratePQKeyPair creates an ephemeral NIST FIPS 203 ML-KEM-768 decapsulation key pair.
func GeneratePQKeyPair() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

// EncapsulatePQ generates a fresh ML-KEM-768 shared secret and 1088-byte ciphertext for a peer's 1184-byte encapsulation key.
func EncapsulatePQ(encapKeyBytes []byte) (sharedSecret []byte, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(encapKeyBytes)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

// ComputeAuthTag computes HMAC-SHA256(psk, context || data...) to authenticate handshakes.
func ComputeAuthTag(psk []byte, parts ...[]byte) [AuthSize]byte {
	mac := hmac.New(sha256.New, psk)
	for _, p := range parts {
		mac.Write(p)
	}
	var out [AuthSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// VerifyAuthTag compares two auth tags in constant time.
func VerifyAuthTag(expected, actual []byte) bool {
	return hmac.Equal(expected, actual)
}

// SessionCipher provides bidirectional AEAD (XChaCha20-Poly1305, AES-256-GCM, AES-128-GCM,
// ChaCha20-Poly1305, or VLESS-style TLS-only passthrough) with monotonic counters mixed with
// per-direction salts and zero-drop forward-secret key rotation across parallel carriers.
type SessionCipher struct {
	CipherID  byte
	PQActive  bool // True when keys were derived with Post-Quantum Hybrid X25519 + ML-KEM-768
	nonceSize int
	tagSize   int

	sendMu   sync.RWMutex
	sendKey  [KeySize]byte
	sendAEAD cipher.AEAD
	sendSalt [16]byte
	sendSeq  atomic.Uint64

	recvMu        sync.RWMutex
	recvKey       [KeySize]byte
	recvAEAD      cipher.AEAD
	recvSalt      [16]byte
	recvPrevAEAD  cipher.AEAD
	recvPrevSalt  [16]byte
	recvPrevUntil time.Time
	rekeyCount    atomic.Uint64
}

// DeriveSessionCipher derives XChaCha20-Poly1305 session keys (default / backward compatible).
func DeriveSessionCipher(psk []byte, localPriv, remotePub [KeySize]byte, sessionID [16]byte, isServer bool) (*SessionCipher, error) {
	return DeriveSessionCipherWithID(psk, localPriv, remotePub, sessionID, isServer, CipherXChaCha20)
}

// DeriveSessionCipherWithID derives session keys for the requested CipherID via X25519 + HKDF-SHA256.
func DeriveSessionCipherWithID(psk []byte, localPriv, remotePub [KeySize]byte, sessionID [16]byte, isServer bool, cipherID byte) (*SessionCipher, error) {
	return DeriveSessionCipherPQ(psk, localPriv, remotePub, nil, sessionID, isServer, cipherID)
}

// DeriveSessionCipherPQ derives session keys via X25519 + optional Post-Quantum ML-KEM-768 hybrid secret + HKDF-SHA256.
// When len(pqShared) == 0, it is 100% wire-compatible with classical X25519 peers.
func DeriveSessionCipherPQ(psk []byte, localPriv, remotePub [KeySize]byte, pqShared []byte, sessionID [16]byte, isServer bool, cipherID byte) (*SessionCipher, error) {
	shared, err := curve25519.X25519(localPriv[:], remotePub[:])
	if err != nil {
		return nil, err
	}

	ikm := make([]byte, 0, len(shared)+len(pqShared)+len(psk))
	ikm = append(ikm, shared...)
	if len(pqShared) > 0 {
		ikm = append(ikm, pqShared...)
	}
	ikm = append(ikm, psk...)

	var info []byte
	if len(pqShared) > 0 {
		if cipherID != CipherXChaCha20 {
			info = []byte(fmt.Sprintf("aether-vpn-v2-pq-mlkem768-keys-%d", cipherID))
		} else {
			info = []byte("aether-vpn-v2-pq-mlkem768-keys")
		}
	} else {
		info = []byte("aether-vpn-v1-session-keys")
		if cipherID != CipherXChaCha20 {
			info = []byte(fmt.Sprintf("aether-vpn-v1-session-keys-%d", cipherID))
		}
	}

	reader := hkdf.New(sha256.New, ikm, sessionID[:], info)
	material := make([]byte, KeySize*2+16*2)
	if _, err := io.ReadFull(reader, material); err != nil {
		return nil, err
	}

	c2sKey := material[0:KeySize]
	s2cKey := material[KeySize : KeySize*2]
	c2sSalt := material[KeySize*2 : KeySize*2+16]
	s2cSalt := material[KeySize*2+16 : KeySize*2+32]

	var sendKey, recvKey, sendSalt, recvSalt []byte
	if isServer {
		sendKey, recvKey = s2cKey, c2sKey
		sendSalt, recvSalt = s2cSalt, c2sSalt
	} else {
		sendKey, recvKey = c2sKey, s2cKey
		sendSalt, recvSalt = c2sSalt, s2cSalt
	}

	sc := &SessionCipher{
		CipherID: cipherID,
		PQActive: len(pqShared) > 0,
	}
	copy(sc.sendKey[:], sendKey)
	copy(sc.recvKey[:], recvKey)
	copy(sc.sendSalt[:], sendSalt)
	copy(sc.recvSalt[:], recvSalt)

	if cipherID == CipherNone {
		sc.nonceSize = 0
		sc.tagSize = 0
		return sc, nil
	}

	sendAEAD, err := buildAEADForID(cipherID, sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := buildAEADForID(cipherID, recvKey)
	if err != nil {
		return nil, err
	}
	sc.sendAEAD = sendAEAD
	sc.recvAEAD = recvAEAD
	sc.nonceSize = sendAEAD.NonceSize()
	sc.tagSize = sendAEAD.Overhead()
	return sc, nil
}

func buildAEADForID(cipherID byte, key []byte) (cipher.AEAD, error) {
	switch cipherID {
	case CipherXChaCha20:
		return chacha20poly1305.NewX(key)
	case CipherChaCha20:
		return chacha20poly1305.New(key)
	case CipherAES256GCM:
		block, err := aes.NewCipher(key[:32])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case CipherAES128GCM:
		block, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	default:
		return nil, fmt.Errorf("aether: unsupported cipher id %d", cipherID)
	}
}

func deriveNextKeyMaterial(curKey [KeySize]byte, salt []byte) (newKey [KeySize]byte, newSalt [16]byte, err error) {
	reader := hkdf.New(sha256.New, curKey[:], salt, []byte("aether-rekey-v2"))
	var mat [KeySize + 16]byte
	if _, err = io.ReadFull(reader, mat[:]); err != nil {
		return
	}
	copy(newKey[:], mat[:KeySize])
	copy(newSalt[:], mat[KeySize:])
	return
}

// RekeyCount returns how many live key rotations have completed on this session.
func (sc *SessionCipher) RekeyCount() uint64 {
	return sc.rekeyCount.Load()
}

// RotateSendKey derives a fresh forward-secret send AEAD key from the given 32-byte salt.
// Caller must send FrameRekey(salt) BEFORE calling RotateSendKey so the peer rotates recv cleanly.
func (sc *SessionCipher) RotateSendKey(salt []byte) error {
	if sc.CipherID == CipherNone || len(salt) < 16 {
		return nil
	}
	sc.sendMu.Lock()
	defer sc.sendMu.Unlock()
	nk, ns, err := deriveNextKeyMaterial(sc.sendKey, salt)
	if err != nil {
		return err
	}
	aead, err := buildAEADForID(sc.CipherID, nk[:])
	if err != nil {
		return err
	}
	sc.sendKey = nk
	sc.sendSalt = ns
	sc.sendAEAD = aead
	sc.rekeyCount.Add(1)
	return nil
}

// RotateRecvKey derives a fresh recv AEAD key from salt while retaining the previous key for 12s
// so in-flight packets on parallel carriers decrypt with zero packet loss.
func (sc *SessionCipher) RotateRecvKey(salt []byte) error {
	if sc.CipherID == CipherNone || len(salt) < 16 {
		return nil
	}
	sc.recvMu.Lock()
	defer sc.recvMu.Unlock()
	nk, ns, err := deriveNextKeyMaterial(sc.recvKey, salt)
	if err != nil {
		return err
	}
	aead, err := buildAEADForID(sc.CipherID, nk[:])
	if err != nil {
		return err
	}
	sc.recvPrevAEAD = sc.recvAEAD
	sc.recvPrevSalt = sc.recvSalt
	sc.recvPrevUntil = time.Now().Add(12 * time.Second)
	sc.recvKey = nk
	sc.recvSalt = ns
	sc.recvAEAD = aead
	return nil
}

func fillNonce(dst []byte, salt [16]byte, seq uint64) {
	saltLen := len(dst) - 8
	if saltLen > 0 {
		copy(dst[:saltLen], salt[:saltLen])
	}
	binary.BigEndian.PutUint64(dst[saltLen:], seq)
}

// Seal encrypts plaintext and prepends the 8-byte nonce counter.
func (sc *SessionCipher) Seal(plaintext []byte) []byte {
	seq := sc.sendSeq.Add(1)
	if sc.CipherID == CipherNone {
		out := make([]byte, 8+len(plaintext))
		binary.BigEndian.PutUint64(out[:8], seq)
		copy(out[8:], plaintext)
		return out
	}
	sc.sendMu.RLock()
	aead := sc.sendAEAD
	salt := sc.sendSalt
	sc.sendMu.RUnlock()

	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]
	fillNonce(nonce, salt, seq)

	out := make([]byte, 8, 8+len(plaintext)+sc.tagSize)
	binary.BigEndian.PutUint64(out[:8], seq)
	return aead.Seal(out, nonce, plaintext, nil)
}

// SealInPlace encrypts plaintext already written at buf[8 : 8+plainLen] in-place.
// Caller must guarantee cap(buf) >= 8 + plainLen + TagSize. Zero heap allocations!
func (sc *SessionCipher) SealInPlace(buf []byte, plainLen int) []byte {
	seq := sc.sendSeq.Add(1)
	binary.BigEndian.PutUint64(buf[:8], seq)
	if sc.CipherID == CipherNone {
		return buf[:8+plainLen]
	}
	sc.sendMu.RLock()
	aead := sc.sendAEAD
	salt := sc.sendSalt
	sc.sendMu.RUnlock()

	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]
	fillNonce(nonce, salt, seq)
	return aead.Seal(buf[:8], nonce, buf[8:8+plainLen], nil)
}

// Open decrypts a sealed packet produced by Seal.
func (sc *SessionCipher) Open(packet []byte) ([]byte, error) {
	if len(packet) < 8+sc.tagSize {
		return nil, ErrShortMessage
	}
	if sc.CipherID == CipherNone {
		out := make([]byte, len(packet)-8)
		copy(out, packet[8:])
		return out, nil
	}
	seq := binary.BigEndian.Uint64(packet[:8])
	sc.recvMu.RLock()
	currAEAD, currSalt := sc.recvAEAD, sc.recvSalt
	prevAEAD, prevSalt, prevUntil := sc.recvPrevAEAD, sc.recvPrevSalt, sc.recvPrevUntil
	sc.recvMu.RUnlock()

	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]
	fillNonce(nonce, currSalt, seq)
	if plain, err := currAEAD.Open(nil, nonce, packet[8:], nil); err == nil {
		return plain, nil
	}
	if prevAEAD != nil && time.Now().Before(prevUntil) {
		fillNonce(nonce, prevSalt, seq)
		if plain, err := prevAEAD.Open(nil, nonce, packet[8:], nil); err == nil {
			return plain, nil
		}
	}
	return nil, ErrDecryptFailed
}

// OpenInPlace decrypts a sealed packet in-place into packet[8:], returning the plaintext slice.
// Zero heap allocations on the steady-state path; safely preserves ciphertext during rekey overlap!
func (sc *SessionCipher) OpenInPlace(packet []byte) ([]byte, error) {
	if len(packet) < 8+sc.tagSize {
		return nil, ErrShortMessage
	}
	if sc.CipherID == CipherNone {
		return packet[8:], nil
	}
	seq := binary.BigEndian.Uint64(packet[:8])
	sc.recvMu.RLock()
	currAEAD, currSalt := sc.recvAEAD, sc.recvSalt
	prevAEAD, prevSalt, prevUntil := sc.recvPrevAEAD, sc.recvPrevSalt, sc.recvPrevUntil
	sc.recvMu.RUnlock()

	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]
	fillNonce(nonce, currSalt, seq)

	if prevAEAD != nil {
		if time.Now().Before(prevUntil) {
			if plain, err := currAEAD.Open(nil, nonce, packet[8:], nil); err == nil {
				return plain, nil
			}
			fillNonce(nonce, prevSalt, seq)
			if plain, err := prevAEAD.Open(nil, nonce, packet[8:], nil); err == nil {
				return plain, nil
			}
			return nil, ErrDecryptFailed
		}
		// Grace window expired — clear previous key for immediate forward secrecy & zero-alloc fast path
		sc.recvMu.Lock()
		if time.Now().After(sc.recvPrevUntil) {
			sc.recvPrevAEAD = nil
		}
		sc.recvMu.Unlock()
	}

	plain, err := currAEAD.Open(packet[8:8], nonce, packet[8:], nil)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}
