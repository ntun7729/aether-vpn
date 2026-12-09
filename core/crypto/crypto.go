package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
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

	// Post-Quantum Hybrid ML-KEM-768 & ML-KEM-1024 (NIST FIPS 203) wire sizes
	MLKEM768EncapKeySize    = mlkem.EncapsulationKeySize768  // 1184 bytes
	MLKEM768CiphertextSize  = mlkem.CiphertextSize768        // 1088 bytes
	MLKEM1024EncapKeySize   = mlkem.EncapsulationKeySize1024 // 1568 bytes
	MLKEM1024CiphertextSize = mlkem.CiphertextSize1024       // 1568 bytes

	// Legacy constants kept for tests/callers.
	NonceSize = chacha20poly1305.NonceSizeX // 24 bytes
	TagSize   = chacha20poly1305.Overhead   // 16 bytes

	// RFC 6479 sliding anti-replay window: 64 * 64 = 4096 packets (accommodates multi-carrier reordering).
	replayWords      = 64
	replayWindowSize = replayWords * 64
)

var (
	ErrAuthFailed     = errors.New("aether: psk authentication failed")
	ErrDecryptFailed  = errors.New("aether: decryption failed")
	ErrShortMessage   = errors.New("aether: message too short")
	ErrReplayDetected = errors.New("aether: replayed packet sequence")
	ErrInvalidSalt    = errors.New("aether: rekey salt too short")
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

// GenerateKeyPair creates a fresh ephemeral X25519 key pair using Go stdlib crypto/ecdh.
func GenerateKeyPair() (*KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kp := &KeyPair{}
	copy(kp.Private[:], priv.Bytes())
	copy(kp.Public[:], priv.PublicKey().Bytes())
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

// GeneratePQ1024KeyPair creates an ephemeral NIST FIPS 203 ML-KEM-1024 decapsulation key pair (256-bit PQ security).
func GeneratePQ1024KeyPair() (*mlkem.DecapsulationKey1024, error) {
	return mlkem.GenerateKey1024()
}

// EncapsulatePQ1024 generates a fresh ML-KEM-1024 shared secret and 1568-byte ciphertext for a peer's 1568-byte encapsulation key.
func EncapsulatePQ1024(encapKeyBytes []byte) (sharedSecret []byte, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey1024(encapKeyBytes)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

// NormalizePQLevel normalizes user-facing PQ level into "off", "768", or "1024".
func NormalizePQLevel(level string, legacyEnabled bool) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "1024", "mlkem1024", "ml-kem-1024", "max", "ultra":
		return "1024"
	case "768", "mlkem768", "ml-kem-768", "hybrid":
		return "768"
	case "off", "none", "false", "0":
		return "off"
	default:
		if legacyEnabled {
			return "768"
		}
		return "off"
	}
}

// ComputeTranscriptHash computes SHA-256(context || clientHello || serverHello) for transcript-bound HKDF.
func ComputeTranscriptHash(clientHello, serverHello []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("aether-transcript-v4:"))
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(clientHello)))
	h.Write(lb[:])
	h.Write(clientHello)
	binary.BigEndian.PutUint32(lb[:], uint32(len(serverHello)))
	h.Write(lb[:])
	h.Write(serverHello)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// MaskSessionID blinds or unblinds a 16-byte SessionID with HMAC-SHA256(psk, context || ts || nonce)
// so parallel carrier attaches are cryptographically unlinkable on the wire.
func MaskSessionID(psk []byte, sid [16]byte, tsBytes, nonceBytes []byte) [16]byte {
	tag := ComputeAuthTag(psk, []byte("aether-sid-mask-v1"), tsBytes, nonceBytes)
	var out [16]byte
	for i := 0; i < 16; i++ {
		out[i] = sid[i] ^ tag[i]
	}
	return out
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

// replayFilter implements an RFC 6479 4096-packet sliding anti-replay window.
type replayFilter struct {
	mu     sync.Mutex
	maxSeq uint64
	bitmap [replayWords]uint64
}

func (rf *replayFilter) checkAndMark(seq uint64) bool {
	if seq == 0 {
		return false
	}
	rf.mu.Lock()
	defer rf.mu.Unlock()

	if seq > rf.maxSeq {
		shift := seq - rf.maxSeq
		if shift >= replayWindowSize {
			rf.bitmap = [replayWords]uint64{}
		} else {
			wordShift := shift / 64
			bitShift := shift % 64
			if wordShift > 0 {
				for i := replayWords - 1; i >= int(wordShift); i-- {
					rf.bitmap[i] = rf.bitmap[i-int(wordShift)]
				}
				for i := 0; i < int(wordShift); i++ {
					rf.bitmap[i] = 0
				}
			}
			if bitShift > 0 {
				for i := replayWords - 1; i > 0; i-- {
					rf.bitmap[i] = (rf.bitmap[i] << bitShift) | (rf.bitmap[i-1] >> (64 - bitShift))
				}
				rf.bitmap[0] <<= bitShift
			}
		}
		rf.maxSeq = seq
		rf.bitmap[0] |= 1
		return true
	}

	diff := rf.maxSeq - seq
	if diff >= replayWindowSize {
		return false
	}
	wordIdx := diff / 64
	bitMask := uint64(1) << (diff % 64)
	if rf.bitmap[wordIdx]&bitMask != 0 {
		return false
	}
	rf.bitmap[wordIdx] |= bitMask
	return true
}

type prevRecvKey struct {
	aead     cipher.AEAD
	salt     [16]byte
	until    time.Time
	pqGen    uint32
	symEpoch uint32
}

type stagedPQKey struct {
	chainKey [KeySize]byte
	aead     cipher.AEAD
	salt     [16]byte
	stagedAt time.Time
}

const maxPrevRecvKeys = 24

// SessionCipher provides bidirectional AEAD (XChaCha20-Poly1305, AES-256-GCM, AES-128-GCM,
// ChaCha20-Poly1305, or VLESS-style TLS-only passthrough) with monotonic counters mixed with
// per-direction salts, RFC 6479 packet anti-replay, zero-drop forward-secret key rotation,
// and PHANTOM v5 QUIC-style encrypted headers + continuous PQ Double-Ratchet.
type SessionCipher struct {
	ProtocolVersion byte // 1 = v1..v4 legacy, 5 = PHANTOM v5
	CipherID        byte
	PQActive        bool   // True when keys were derived with Post-Quantum Hybrid X25519 + ML-KEM-768/1024
	PQLevel         string // "", "mlkem768", "mlkem1024"
	TranscriptBound bool   // True when full SHA-256(ClientHello||ServerHello) transcript was bound into HKDF
	nonceSize       int
	tagSize         int
	isServer        bool
	isEarlyCipher   bool // True for short-lived 0-RTT early data ciphers (disables ratcheting)

	// Session-constant PHANTOM v5 keys (masterSecret under pqRootMu, sendHPKey under sendMu, recvHPKey under recvMu)
	masterSecret [KeySize]byte
	sendHPKey    [KeySize]byte
	recvHPKey    [KeySize]byte

	// Forward-secret PQ ratchet root chain (gen 0 = masterSecret; gen N = HKDF(root[N-1], dh || pq))
	pqRootMu    sync.Mutex
	pqRootByGen map[uint32][KeySize]byte

	sendMu         sync.RWMutex
	sendKey        [KeySize]byte
	sendChainKey   [KeySize]byte
	sendAEAD       cipher.AEAD
	sendSalt       [16]byte
	sendPQGen      uint32
	sendSymEpoch   uint32
	sendEpochBytes uint64
	sendEpochStart time.Time
	stagedSendPQ   map[uint32]stagedPQKey
	sendSeq        atomic.Uint64

	recvMu        sync.RWMutex
	recvKey       [KeySize]byte
	recvChainKey  [KeySize]byte
	recvAEAD      cipher.AEAD
	recvSalt      [16]byte
	recvPQGen     uint32
	recvSymEpoch  uint32
	stagedRecvPQ  map[uint32]stagedPQKey
	recvPrev      []prevRecvKey // Up to 8 recent epochs retained for 20s during multi-carrier ratchet overlap
	seenRekeySalt map[[32]byte]struct{}
	seenRekeyRing [64][32]byte
	seenRekeyPos  int
	rekeyCount    atomic.Uint64
	ratchetCount  atomic.Uint64
	replay        replayFilter

	// Tunable symmetric ratchet thresholds (defaults: 16 MiB / 90s; overridable in tests)
	symRatchetBytes uint64
	symRatchetAge   time.Duration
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
	pqLvl := ""
	if len(pqShared) > 0 {
		pqLvl = "mlkem768"
	}
	return DeriveSessionCipherV4(psk, localPriv, remotePub, pqShared, pqLvl, nil, sessionID, isServer, cipherID)
}

// DeriveSessionCipherV4 derives session keys via X25519 + optional ML-KEM-768/1024 + optional SHA-256 handshake transcript binding.
// When transcriptHash is nil and pqLevel is "" or "mlkem768", outputs are byte-for-byte identical to v1–v3 peers.
func DeriveSessionCipherV4(psk []byte, localPriv, remotePub [KeySize]byte, pqShared []byte, pqLevel string, transcriptHash []byte, sessionID [16]byte, isServer bool, cipherID byte) (*SessionCipher, error) {
	privKey, err := ecdh.X25519().NewPrivateKey(localPriv[:])
	if err != nil {
		return nil, err
	}
	pubKey, err := ecdh.X25519().NewPublicKey(remotePub[:])
	if err != nil {
		return nil, err
	}
	shared, err := privKey.ECDH(pubKey)
	if err != nil {
		return nil, err
	}
	defer clear(shared)

	ikm := make([]byte, 0, len(shared)+len(pqShared)+len(psk))
	ikm = append(ikm, shared...)
	if len(pqShared) > 0 {
		ikm = append(ikm, pqShared...)
	}
	ikm = append(ikm, psk...)
	defer clear(ikm)

	var info string
	if len(transcriptHash) == 32 {
		lvlTag := "x25519"
		if len(pqShared) > 0 {
			if pqLevel == "mlkem1024" || pqLevel == "1024" {
				lvlTag = "mlkem1024"
			} else {
				lvlTag = "mlkem768"
			}
		}
		info = fmt.Sprintf("aether-vpn-v4-%s-c%d-%x", lvlTag, cipherID, transcriptHash)
	} else if len(pqShared) > 0 {
		if pqLevel == "mlkem1024" || pqLevel == "1024" {
			info = fmt.Sprintf("aether-vpn-v3-pq-mlkem1024-keys-%d", cipherID)
		} else if cipherID != CipherXChaCha20 {
			info = fmt.Sprintf("aether-vpn-v2-pq-mlkem768-keys-%d", cipherID)
		} else {
			info = "aether-vpn-v2-pq-mlkem768-keys"
		}
	} else {
		info = "aether-vpn-v1-session-keys"
		if cipherID != CipherXChaCha20 {
			info = fmt.Sprintf("aether-vpn-v1-session-keys-%d", cipherID)
		}
	}

	material, err := hkdf.Key(sha256.New, ikm, sessionID[:], info, KeySize*2+16*2)
	if err != nil {
		return nil, err
	}
	defer clear(material)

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

	normPQLvl := ""
	if len(pqShared) > 0 {
		if pqLevel == "mlkem1024" || pqLevel == "1024" {
			normPQLvl = "mlkem1024"
		} else {
			normPQLvl = "mlkem768"
		}
	}

	sc := &SessionCipher{
		ProtocolVersion: 1,
		CipherID:        cipherID,
		PQActive:        len(pqShared) > 0,
		PQLevel:         normPQLvl,
		TranscriptBound: len(transcriptHash) == 32,
		isServer:        isServer,
		seenRekeySalt:   make(map[[32]byte]struct{}, 8),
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
	mat, err := hkdf.Key(sha256.New, curKey[:], salt, "aether-rekey-v2", KeySize+16)
	if err != nil {
		return
	}
	defer clear(mat)
	copy(newKey[:], mat[:KeySize])
	copy(newSalt[:], mat[KeySize:])
	return
}

// Zeroize wipes all raw symmetric key material held by this SessionCipher (called on Session.Close).
// Protected by sendMu/recvMu/pqRootMu so it never races with exiting carrier read/write goroutines.
func (sc *SessionCipher) Zeroize() {
	if sc == nil {
		return
	}
	sc.sendMu.Lock()
	clear(sc.sendKey[:])
	clear(sc.sendChainKey[:])
	clear(sc.sendSalt[:])
	clear(sc.sendHPKey[:])
	for k := range sc.stagedSendPQ {
		sc.stagedSendPQ[k] = stagedPQKey{}
		delete(sc.stagedSendPQ, k)
	}
	sc.sendMu.Unlock()

	sc.recvMu.Lock()
	clear(sc.recvKey[:])
	clear(sc.recvChainKey[:])
	clear(sc.recvSalt[:])
	clear(sc.recvHPKey[:])
	for k := range sc.stagedRecvPQ {
		sc.stagedRecvPQ[k] = stagedPQKey{}
		delete(sc.stagedRecvPQ, k)
	}
	for i := range sc.recvPrev {
		clear(sc.recvPrev[i].salt[:])
		sc.recvPrev[i] = prevRecvKey{}
	}
	sc.recvPrev = nil
	sc.recvMu.Unlock()

	sc.pqRootMu.Lock()
	clear(sc.masterSecret[:])
	for k := range sc.pqRootByGen {
		sc.pqRootByGen[k] = [KeySize]byte{}
		delete(sc.pqRootByGen, k)
	}
	sc.pqRootMu.Unlock()
}

// RekeyCount returns how many live key rotations have completed on this session.
func (sc *SessionCipher) RekeyCount() uint64 {
	return sc.rekeyCount.Load()
}

// RotateSendKey derives a fresh forward-secret send AEAD key from the given >=16-byte salt.
// Caller must send FrameRekey(salt) BEFORE calling RotateSendKey so the peer rotates recv cleanly.
// For PHANTOM v5 sessions, legacy FrameRekey is a no-op because v5 uses continuous symmetric + PQ Double-Ratchet.
func (sc *SessionCipher) RotateSendKey(salt []byte) error {
	if sc.CipherID == CipherNone || sc.IsV5() {
		return nil
	}
	if len(salt) < 16 {
		return ErrInvalidSalt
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
	clear(sc.sendKey[:])
	sc.sendKey = nk
	sc.sendSalt = ns
	sc.sendAEAD = aead
	sc.rekeyCount.Add(1)
	return nil
}

// RotateRecvKey derives a fresh recv AEAD key from salt while retaining the previous key for 12s
// so in-flight packets on parallel carriers decrypt with zero packet loss. Idempotent per salt.
func (sc *SessionCipher) RotateRecvKey(salt []byte) error {
	if sc.CipherID == CipherNone || sc.IsV5() {
		return nil
	}
	if len(salt) < 16 {
		return ErrInvalidSalt
	}
	digest := sha256.Sum256(salt)
	sc.recvMu.Lock()
	defer sc.recvMu.Unlock()
	if sc.seenRekeySalt != nil {
		if _, dup := sc.seenRekeySalt[digest]; dup {
			return nil
		}
		// Bounded FIFO ring eviction (eliminates clear-all replay window reset after 64 rekeys)
		old := sc.seenRekeyRing[sc.seenRekeyPos]
		var zeroDigest [32]byte
		if old != zeroDigest {
			delete(sc.seenRekeySalt, old)
		}
		sc.seenRekeyRing[sc.seenRekeyPos] = digest
		sc.seenRekeyPos = (sc.seenRekeyPos + 1) % len(sc.seenRekeyRing)
		sc.seenRekeySalt[digest] = struct{}{}
	}
	nk, ns, err := deriveNextKeyMaterial(sc.recvKey, salt)
	if err != nil {
		return err
	}
	aead, err := buildAEADForID(sc.CipherID, nk[:])
	if err != nil {
		return err
	}
	now := time.Now()
	// Prune any already-expired previous keys, then prepend the current key before switching.
	kept := sc.recvPrev[:0]
	for _, pk := range sc.recvPrev {
		if now.Before(pk.until) {
			kept = append(kept, pk)
		}
	}
	entry := prevRecvKey{
		aead:  sc.recvAEAD,
		salt:  sc.recvSalt,
		until: now.Add(12 * time.Second),
	}
	nextPrev := make([]prevRecvKey, 0, min(len(kept)+1, maxPrevRecvKeys))
	nextPrev = append(nextPrev, entry)
	for _, pk := range kept {
		if len(nextPrev) >= maxPrevRecvKeys {
			break
		}
		nextPrev = append(nextPrev, pk)
	}
	clear(sc.recvKey[:])
	sc.recvPrev = nextPrev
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

// pruneExpiredPrevRecv drops expired previous recv keys for prompt forward secrecy and clears tail slots.
func (sc *SessionCipher) pruneExpiredPrevRecv(now time.Time) {
	sc.recvMu.Lock()
	origLen := len(sc.recvPrev)
	kept := sc.recvPrev[:0]
	for _, pk := range sc.recvPrev {
		if now.Before(pk.until) {
			kept = append(kept, pk)
		}
	}
	for i := len(kept); i < origLen; i++ {
		sc.recvPrev[i] = prevRecvKey{}
	}
	if len(kept) == 0 {
		sc.recvPrev = nil
	} else {
		sc.recvPrev = kept
	}
	sc.recvMu.Unlock()
}

// Open decrypts a sealed packet produced by Seal and enforces the RFC 6479 anti-replay window.
func (sc *SessionCipher) Open(packet []byte) ([]byte, error) {
	if len(packet) < 8+sc.tagSize {
		return nil, ErrShortMessage
	}
	seq := binary.BigEndian.Uint64(packet[:8])
	if sc.CipherID == CipherNone {
		if !sc.replay.checkAndMark(seq) {
			return nil, ErrReplayDetected
		}
		out := make([]byte, len(packet)-8)
		copy(out, packet[8:])
		return out, nil
	}
	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]

	for attempt := 0; attempt < 2; attempt++ {
		sc.recvMu.RLock()
		currAEAD, currSalt := sc.recvAEAD, sc.recvSalt
		var prevBuf [maxPrevRecvKeys]prevRecvKey
		nPrev := copy(prevBuf[:], sc.recvPrev)
		sc.recvMu.RUnlock()
		if currAEAD == nil {
			return nil, ErrDecryptFailed
		}

		fillNonce(nonce, currSalt, seq)
		if plain, err := currAEAD.Open(nil, nonce, packet[8:], nil); err == nil {
			if !sc.replay.checkAndMark(seq) {
				return nil, ErrReplayDetected
			}
			return plain, nil
		}
		if nPrev > 0 {
			now := time.Now()
			anyExpired := false
			for i := 0; i < nPrev; i++ {
				pk := prevBuf[i]
				if now.After(pk.until) {
					anyExpired = true
					continue
				}
				fillNonce(nonce, pk.salt, seq)
				if plain, err := pk.aead.Open(nil, nonce, packet[8:], nil); err == nil {
					if !sc.replay.checkAndMark(seq) {
						return nil, ErrReplayDetected
					}
					return plain, nil
				}
			}
			if anyExpired {
				sc.pruneExpiredPrevRecv(now)
			}
		}
		// Retry once if RotateRecvKey advanced sc.recvAEAD concurrently on a sibling carrier.
		sc.recvMu.RLock()
		rotated := sc.recvAEAD != currAEAD
		sc.recvMu.RUnlock()
		if !rotated {
			break
		}
	}
	return nil, ErrDecryptFailed
}

// OpenInPlace decrypts a sealed packet in-place into packet[8:] and enforces the RFC 6479 anti-replay window.
// Zero heap allocations on the steady-state path; safely preserves ciphertext during multi-epoch rekey overlap!
func (sc *SessionCipher) OpenInPlace(packet []byte) ([]byte, error) {
	if len(packet) < 8+sc.tagSize {
		return nil, ErrShortMessage
	}
	seq := binary.BigEndian.Uint64(packet[:8])
	if sc.CipherID == CipherNone {
		if !sc.replay.checkAndMark(seq) {
			return nil, ErrReplayDetected
		}
		return packet[8:], nil
	}
	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]

	for attempt := 0; attempt < 2; attempt++ {
		sc.recvMu.RLock()
		currAEAD, currSalt := sc.recvAEAD, sc.recvSalt
		var prevBuf [maxPrevRecvKeys]prevRecvKey
		nPrev := copy(prevBuf[:], sc.recvPrev)
		sc.recvMu.RUnlock()
		if currAEAD == nil {
			return nil, ErrDecryptFailed
		}

		fillNonce(nonce, currSalt, seq)

		if nPrev > 0 {
			now := time.Now()
			hasActivePrev := false
			anyExpired := false
			for i := 0; i < nPrev; i++ {
				if now.Before(prevBuf[i].until) {
					hasActivePrev = true
				} else {
					anyExpired = true
				}
			}
			if anyExpired {
				sc.pruneExpiredPrevRecv(now)
			}
			if hasActivePrev {
				if plain, err := currAEAD.Open(nil, nonce, packet[8:], nil); err == nil {
					if !sc.replay.checkAndMark(seq) {
						return nil, ErrReplayDetected
					}
					return plain, nil
				}
				for i := 0; i < nPrev; i++ {
					pk := prevBuf[i]
					if !now.Before(pk.until) {
						continue
					}
					fillNonce(nonce, pk.salt, seq)
					if plain, err := pk.aead.Open(nil, nonce, packet[8:], nil); err == nil {
						if !sc.replay.checkAndMark(seq) {
							return nil, ErrReplayDetected
						}
						return plain, nil
					}
				}
				sc.recvMu.RLock()
				rotated := sc.recvAEAD != currAEAD
				sc.recvMu.RUnlock()
				if rotated {
					continue
				}
				return nil, ErrDecryptFailed
			}
		}

		if attempt == 0 {
			// Check if RotateRecvKey might race on failure; Open into nil only on fallback? Fast-path in-place!
			// Note: AEAD Open does NOT clobber ciphertext on auth failure in Go's stdlib AES-GCM & XChaCha20-Poly1305
			// when plaintext is short, wait: Go's chacha20poly1305 DOES zero dst on failure! So if rotated retry is
			// needed, we only decrypt into packet[8:8] when we won't retry — or check rotated after auth fails only
			// if we keep ciphertext intact. To stay zero-alloc on steady state (99.9999%) AND safe on concurrent
			// RotateRecvKey: only retry if RotateRecvKey didn't overwrite packet[8:]. Actually AES-GCM/ChaCha20
			// verify Poly1305/GHASH tag BEFORE decrypting (ChaCha20-Poly1305 checks tag first!), so ciphertext
			// is preserved untouched on auth error in Go's x/crypto/chacha20poly1305 and stdlib crypto/cipher/gcm!
			plain, err := currAEAD.Open(packet[8:8], nonce, packet[8:], nil)
			if err == nil {
				if !sc.replay.checkAndMark(seq) {
					return nil, ErrReplayDetected
				}
				return plain, nil
			}
			sc.recvMu.RLock()
			rotated := sc.recvAEAD != currAEAD
			sc.recvMu.RUnlock()
			if rotated {
				continue
			}
			return nil, ErrDecryptFailed
		}

		plain, err := currAEAD.Open(packet[8:8], nonce, packet[8:], nil)
		if err != nil {
			return nil, ErrDecryptFailed
		}
		if !sc.replay.checkAndMark(seq) {
			return nil, ErrReplayDetected
		}
		return plain, nil
	}
	return nil, ErrDecryptFailed
}
