package quanta

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

const (
	ProtocolVersion byte = 0x01 // Aether-Quanta v1 (1:1 Zero-Mux Native QUIC/H3 & H2 Direct-Stream)

	CtrlPreamble   = "QU1\x01"
	StreamPreamble = "QS1\x01"

	ModeNewSession byte = 0x00
	ModeResume     byte = 0x01

	HSFlagPQ768  byte = 0x01
	HSFlagPQ1024 byte = 0x02

	HSStatusOK          byte = 0x00
	HSStatusUnknownSess byte = 0x01

	// Control stream message types
	CtrlPing     byte = 0x01
	CtrlPong     byte = 0x02
	CtrlUDP      byte = 0x03
	CtrlSync     byte = 0x04
	CtrlRekey    byte = 0x05
	CtrlRekeyAck byte = 0x06

	// Encrypted chunk flags
	FlagFIN byte = 0x01
	FlagPad byte = 0x02

	// Wire limits
	MaxChunkPayload  = 32768
	MaxChunkPad      = 2048
	MaxCtrlPayload   = 65536
	maxHandshakeWire = 4096
	maxOpenHeaderLen = 1024
	maxHandshakeSkew = 120 * time.Second

	// Address wire types
	addrTypeIPv4   byte = 0x01
	addrTypeDomain byte = 0x03
	addrTypeIPv6   byte = 0x04

	// Shared QUIC / H2 stream concurrency cap for 1:1 Zero-Mux Quanta
	MaxStreamsPerSharedConn = 64

	// Proactive control stream upload rollover (well below CF Free 100 MB POST limit)
	CtrlRolloverBytes = 48 * 1024 * 1024
)

var (
	ErrUnsupportedEdge = errors.New("quanta: edge does not support full-duplex direct streams")
	ErrInvalidPolicy   = errors.New("quanta: invalid transport policy")
	ErrAuthFailed      = errors.New("quanta: handshake authentication failed")
	ErrReplayDetected  = errors.New("quanta: replay detected")
	ErrUnknownSession  = errors.New("quanta: unknown session")
	ErrSessionClosed   = errors.New("quanta: session closed")
	ErrInvalidChunk    = errors.New("quanta: invalid encrypted chunk")
)

// Address is a proxied TCP/UDP destination.
type Address struct {
	Host string
	Port uint16
}

func (a Address) String() string {
	return net.JoinHostPort(a.Host, fmt.Sprintf("%d", a.Port))
}

func encodeAddress(dst []byte, a Address) ([]byte, error) {
	if ip := net.ParseIP(a.Host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			dst = append(dst, addrTypeIPv4)
			dst = append(dst, ip4...)
		} else {
			dst = append(dst, addrTypeIPv6)
			dst = append(dst, ip.To16()...)
		}
	} else {
		host := strings.TrimSpace(a.Host)
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("quanta: invalid destination host length")
		}
		dst = append(dst, addrTypeDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	dst = binary.BigEndian.AppendUint16(dst, a.Port)
	return dst, nil
}

func decodeAddress(b []byte) (Address, int, error) {
	if len(b) < 4 {
		return Address{}, 0, errors.New("quanta: short address")
	}
	atyp := b[0]
	off := 1
	var host string
	switch atyp {
	case addrTypeIPv4:
		if len(b) < off+4+2 {
			return Address{}, 0, errors.New("quanta: short ipv4 address")
		}
		host = net.IP(b[off : off+4]).String()
		off += 4
	case addrTypeIPv6:
		if len(b) < off+16+2 {
			return Address{}, 0, errors.New("quanta: short ipv6 address")
		}
		host = net.IP(b[off : off+16]).String()
		off += 16
	case addrTypeDomain:
		if len(b) < off+1 {
			return Address{}, 0, errors.New("quanta: short domain length")
		}
		n := int(b[off])
		off++
		if n == 0 || len(b) < off+n+2 {
			return Address{}, 0, errors.New("quanta: short domain address")
		}
		host = string(b[off : off+n])
		off += n
	default:
		return Address{}, 0, errors.New("quanta: unknown address type")
	}
	port := binary.BigEndian.Uint16(b[off : off+2])
	off += 2
	return Address{Host: host, Port: port}, off, nil
}

// HandshakeConfig configures Quanta's 1-RTT Post-Quantum Hybrid handshake.
type HandshakeConfig struct {
	PSK      []byte
	CipherID byte                  // acrypto.CipherXChaCha20 .. acrypto.CipherNone
	PQLevel  string                // "1024", "768", or "off"
	Tuning   carrier.RuntimeTuning // Authenticated per-session runtime tuning TLV
}

// ParseCipherID maps user-facing cipher strings onto core/crypto CipherID constants.
func ParseCipherID(name string) byte {
	return acrypto.ParseCipher(name)
}

// CipherName returns the canonical user-facing cipher name.
func CipherName(id byte) string {
	return acrypto.CipherName(id)
}

// ClientHandshakeState holds ephemeral handshake secrets until ServerHandshake completes.
type ClientHandshakeState struct {
	Mode        byte
	SessionID   [16]byte
	CipherID    byte
	ClientSalt  [24]byte
	ClientInner []byte
	EphemeralDH *ecdh.PrivateKey
	DK768       *mlkem.DecapsulationKey768
	DK1024      *mlkem.DecapsulationKey1024
	PQLevel     string
}

// DecodedClientHandshake is the authenticated plaintext extracted on the server.
type DecodedClientHandshake struct {
	Mode         byte
	CipherID     byte
	SessionID    [16]byte
	ClientSalt   [24]byte
	ClientInner  []byte
	ClientPub    [32]byte
	PQLevel      string
	PQEncapKey   []byte
	TimestampSec int64
	Tuning       carrier.RuntimeTuning
}

// ReplayCache is a bounded TTL ring-cache preventing handshake & 0-RTT stream open replays.
type ReplayCache struct {
	mu      sync.Mutex
	entries map[[24]byte]time.Time
	ring    [][24]byte
	pos     int
	capSize int
	ttl     time.Duration
}

// NewReplayCache constructs a bounded replay cache with maxEntries capacity and ttl expiry.
func NewReplayCache(maxEntries int, ttl time.Duration) *ReplayCache {
	if maxEntries < 256 {
		maxEntries = 256
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &ReplayCache{
		entries: make(map[[24]byte]time.Time, maxEntries),
		ring:    make([][24]byte, maxEntries),
		capSize: maxEntries,
		ttl:     ttl,
	}
}

// CheckAndAdd returns true if key was NOT seen within TTL (and records it), or false on replay.
func (rc *ReplayCache) CheckAndAdd(key [24]byte) bool {
	if rc == nil {
		return true
	}
	now := time.Now()
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if exp, ok := rc.entries[key]; ok && now.Before(exp) {
		return false
	}
	old := rc.ring[rc.pos]
	if old != ([24]byte{}) {
		delete(rc.entries, old)
	}
	rc.ring[rc.pos] = key
	rc.pos = (rc.pos + 1) % rc.capSize
	rc.entries[key] = now.Add(rc.ttl)
	return true
}

func hkdfBytes(secret, salt []byte, info string, n int) []byte {
	out, err := hkdf.Key(sha256.New, secret, salt, info, n)
	if err != nil {
		// Fallback should never happen for valid n <= 255*32
		h := sha256.Sum256(append(append(append([]byte(nil), secret...), salt...), info...))
		buf := make([]byte, n)
		copy(buf, h[:])
		return buf
	}
	return out
}

func deriveHandshakeKeyAndMask(psk, salt []byte, label string) (key [32]byte, mask [2]byte) {
	raw := hkdfBytes(psk, salt, label, 34)
	copy(key[:], raw[:32])
	copy(mask[:], raw[32:34])
	return
}

// BuildClientHandshake builds a 100% opaque, uniform-random-looking authenticated ClientHandshake
// (ModeNewSession with X25519 + optional ML-KEM-768/1024, or ModeResume for control-stream resume).
func BuildClientHandshake(cfg HandshakeConfig, mode byte, sessionID [16]byte, resumeKey [32]byte) ([]byte, *ClientHandshakeState, error) {
	if len(cfg.PSK) == 0 {
		return nil, nil, ErrAuthFailed
	}

	var privDH *ecdh.PrivateKey
	var pubBytes [32]byte
	var pqFlags byte
	var pqEncap []byte
	var dk768 *mlkem.DecapsulationKey768
	var dk1024 *mlkem.DecapsulationKey1024
	pqLvl := "off"

	if mode == ModeNewSession {
		var err error
		privDH, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		copy(pubBytes[:], privDH.PublicKey().Bytes())

		switch strings.ToLower(strings.TrimSpace(cfg.PQLevel)) {
		case "1024", "mlkem1024", "ml-kem-1024", "max", "ultra":
			pqLvl = "1024"
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				return nil, nil, err
			}
			dk1024 = dk
			pqEncap = dk.EncapsulationKey().Bytes()
			pqFlags |= HSFlagPQ1024
		case "off", "none", "false", "0", "":
			pqLvl = "off"
		default:
			pqLvl = "768"
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				return nil, nil, err
			}
			dk768 = dk
			pqEncap = dk.EncapsulationKey().Bytes()
			pqFlags |= HSFlagPQ768
		}
	} else {
		// ModeResume: prove possession of current MasterSecret inside ClientPub slot via HMAC/HKDF proof!
		proof := hkdfBytes(resumeKey[:], sessionID[:], "quanta-v1-resume-proof", 32)
		copy(pubBytes[:], proof)
	}

	var padSeed [1]byte
	_, _ = rand.Read(padSeed[:])
	padLen := 24 + int(padSeed[0]%65) // 24..88 bytes random padding

	// Inner layout:
	// Ver(1) | Mode(1) | Flags(1) | CipherID(1) | Timestamp(8) | SessionID(16) | ClientPub/Proof(32) |
	// PQLen(2) | PQEncap | PadLen(1) | Pad
	innerSize := 1 + 1 + 1 + 1 + 8 + 16 + 32 + 2 + len(pqEncap) + 1 + padLen
	inner := make([]byte, innerSize)
	off := 0
	inner[off] = ProtocolVersion
	off++
	inner[off] = mode
	off++
	inner[off] = pqFlags
	off++
	inner[off] = cfg.CipherID
	off++
	binary.BigEndian.PutUint64(inner[off:off+8], uint64(time.Now().Unix()))
	off += 8
	copy(inner[off:off+16], sessionID[:])
	off += 16
	copy(inner[off:off+32], pubBytes[:])
	off += 32
	binary.BigEndian.PutUint16(inner[off:off+2], uint16(len(pqEncap)))
	off += 2
	copy(inner[off:off+len(pqEncap)], pqEncap)
	off += len(pqEncap)
	inner[off] = byte(padLen)
	off++
	_, _ = rand.Read(inner[off : off+padLen])
	if mode == ModeNewSession && cfg.Tuning.Present && padLen >= 12 {
		slot := carrier.SealTuningSlot(cfg.PSK, inner[:60], cfg.Tuning)
		copy(inner[off:off+12], slot[:])
	}

	var salt [24]byte
	_, _ = rand.Read(salt[:])

	key, lenMask := deriveHandshakeKeyAndMask(cfg.PSK, salt[:], "quanta-v1-hs-c2s")
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, nil, err
	}
	var encLen [2]byte
	binary.BigEndian.PutUint16(encLen[:], uint16(len(inner)))
	encLen[0] ^= lenMask[0]
	encLen[1] ^= lenMask[1]

	wire := make([]byte, 24+2+len(inner)+aead.Overhead())
	copy(wire[:24], salt[:])
	copy(wire[24:26], encLen[:])
	aead.Seal(wire[26:26], salt[:], inner, encLen[:])

	return wire, &ClientHandshakeState{
		Mode:        mode,
		SessionID:   sessionID,
		CipherID:    cfg.CipherID,
		ClientSalt:  salt,
		ClientInner: inner,
		EphemeralDH: privDH,
		DK768:       dk768,
		DK1024:      dk1024,
		PQLevel:     pqLvl,
	}, nil
}

// ReadClientHandshake reads and authenticates a ClientHandshake directly from r.
func ReadClientHandshake(r io.Reader, psk []byte, replay *ReplayCache) (DecodedClientHandshake, error) {
	if len(psk) == 0 {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	var hdr [26]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	var salt [24]byte
	copy(salt[:], hdr[:24])
	key, lenMask := deriveHandshakeKeyAndMask(psk, salt[:], "quanta-v1-hs-c2s")
	rawLen := binary.BigEndian.Uint16([]byte{hdr[24] ^ lenMask[0], hdr[25] ^ lenMask[1]})
	if int(rawLen) < 63 || int(rawLen) > maxHandshakeWire {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	ct := make([]byte, int(rawLen)+chacha20poly1305.Overhead)
	if _, err := io.ReadFull(r, ct); err != nil {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	inner, err := aead.Open(nil, salt[:], ct, hdr[24:26])
	if err != nil || len(inner) != int(rawLen) {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	if inner[0] != ProtocolVersion {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	mode := inner[1]
	flags := inner[2]
	cipherID := inner[3]
	if (mode != ModeNewSession && mode != ModeResume) || cipherID > acrypto.CipherNone {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	ts := int64(binary.BigEndian.Uint64(inner[4:12]))
	now := time.Now().Unix()
	skew := int64(maxHandshakeSkew / time.Second)
	if ts < now-skew || ts > now+skew {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	if replay != nil && !replay.CheckAndAdd(salt) {
		return DecodedClientHandshake{}, ErrReplayDetected
	}

	var sid [16]byte
	copy(sid[:], inner[12:28])
	var cpub [32]byte
	copy(cpub[:], inner[28:60])

	off := 60
	if off+2 > len(inner) {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	pqLen := int(binary.BigEndian.Uint16(inner[off : off+2]))
	off += 2
	if off+pqLen+1 > len(inner) {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	pqEncap := append([]byte(nil), inner[off:off+pqLen]...)
	off += pqLen
	padLen := int(inner[off])
	off++
	if off+padLen != len(inner) {
		return DecodedClientHandshake{}, ErrAuthFailed
	}
	padBytes := inner[off:]

	pqLvl := "off"
	if flags&HSFlagPQ1024 != 0 && pqLen == acrypto.MLKEM1024EncapKeySize {
		pqLvl = "1024"
	} else if flags&HSFlagPQ768 != 0 && pqLen == acrypto.MLKEM768EncapKeySize {
		pqLvl = "768"
	} else if pqLen != 0 {
		return DecodedClientHandshake{}, ErrAuthFailed
	}

	var tuning carrier.RuntimeTuning
	if mode == ModeNewSession && len(padBytes) >= 12 {
		if rt, ok := carrier.OpenTuningSlot(psk, inner[:60], padBytes[:12]); ok {
			tuning = rt
		}
	}

	return DecodedClientHandshake{
		Mode:         mode,
		CipherID:     cipherID,
		SessionID:    sid,
		ClientSalt:   salt,
		ClientInner:  inner,
		ClientPub:    cpub,
		PQLevel:      pqLvl,
		PQEncapKey:   pqEncap,
		TimestampSec: ts,
		Tuning:       tuning,
	}, nil
}

// VerifyResumeProof checks that a ModeResume ClientHandshake matches the session's MasterSecret.
func VerifyResumeProof(masterSecret [32]byte, sid [16]byte, proof [32]byte) bool {
	expected := hkdfBytes(masterSecret[:], sid[:], "quanta-v1-resume-proof", 32)
	return acrypto.VerifyAuthTag(expected, proof[:])
}

func computeTranscriptHash(clientInner, serverInner []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("quanta-v1-transcript:"))
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(clientInner)))
	h.Write(lb[:])
	h.Write(clientInner)
	binary.BigEndian.PutUint32(lb[:], uint32(len(serverInner)))
	h.Write(lb[:])
	h.Write(serverInner)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// BuildServerHandshake computes X25519 + ML-KEM shared secrets, derives transcript-bound MasterSecret,
// and returns the opaque encrypted ServerHandshake wire blob.
func BuildServerHandshake(psk []byte, req DecodedClientHandshake, status byte) (wire []byte, masterSecret [32]byte, pqActive bool, err error) {
	var serverPub [32]byte
	var dhShared []byte
	var pqShared []byte
	var pqCT []byte

	if status == HSStatusOK && req.Mode == ModeNewSession {
		privDH, derr := ecdh.X25519().GenerateKey(rand.Reader)
		if derr != nil {
			return nil, masterSecret, false, derr
		}
		peerPub, perr := ecdh.X25519().NewPublicKey(req.ClientPub[:])
		if perr != nil {
			return nil, masterSecret, false, ErrAuthFailed
		}
		dhShared, derr = privDH.ECDH(peerPub)
		if derr != nil {
			return nil, masterSecret, false, ErrAuthFailed
		}
		copy(serverPub[:], privDH.PublicKey().Bytes())

		switch req.PQLevel {
		case "1024":
			ss, ct, eerr := acrypto.EncapsulatePQ1024(req.PQEncapKey)
			if eerr != nil {
				return nil, masterSecret, false, ErrAuthFailed
			}
			pqShared = ss
			pqCT = ct
			pqActive = true
		case "768":
			ss, ct, eerr := acrypto.EncapsulatePQ(req.PQEncapKey)
			if eerr != nil {
				return nil, masterSecret, false, ErrAuthFailed
			}
			pqShared = ss
			pqCT = ct
			pqActive = true
		}
	}

	var padSeed [1]byte
	_, _ = rand.Read(padSeed[:])
	padLen := 16 + int(padSeed[0]%49) // 16..64 bytes random padding

	// ServerInner: Ver(1) | Status(1) | ServerPub(32) | PQCTLen(2) | PQCT | PadLen(1) | Pad
	inner := make([]byte, 1+1+32+2+len(pqCT)+1+padLen)
	off := 0
	inner[off] = ProtocolVersion
	off++
	inner[off] = status
	off++
	copy(inner[off:off+32], serverPub[:])
	off += 32
	binary.BigEndian.PutUint16(inner[off:off+2], uint16(len(pqCT)))
	off += 2
	copy(inner[off:off+len(pqCT)], pqCT)
	off += len(pqCT)
	inner[off] = byte(padLen)
	off++
	_, _ = rand.Read(inner[off : off+padLen])

	if status == HSStatusOK && req.Mode == ModeNewSession {
		ikm := make([]byte, 0, len(dhShared)+len(pqShared)+len(psk))
		ikm = append(ikm, dhShared...)
		ikm = append(ikm, pqShared...)
		ikm = append(ikm, psk...)
		th := computeTranscriptHash(req.ClientInner, inner)
		copy(masterSecret[:], hkdfBytes(ikm, th[:], "quanta-v1-master", 32))
	}

	var sSalt [24]byte
	_, _ = rand.Read(sSalt[:])
	combSalt := make([]byte, 48)
	copy(combSalt[:24], req.ClientSalt[:])
	copy(combSalt[24:], sSalt[:])

	key, lenMask := deriveHandshakeKeyAndMask(psk, combSalt, "quanta-v1-hs-s2c")
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, masterSecret, false, err
	}
	var encLen [2]byte
	binary.BigEndian.PutUint16(encLen[:], uint16(len(inner)))
	encLen[0] ^= lenMask[0]
	encLen[1] ^= lenMask[1]

	wire = make([]byte, 24+2+len(inner)+aead.Overhead())
	copy(wire[:24], sSalt[:])
	copy(wire[24:26], encLen[:])
	aead.Seal(wire[26:26], sSalt[:], inner, encLen[:])
	return wire, masterSecret, pqActive, nil
}

// ReadServerHandshake reads, decrypts, and finishes key agreement on the client.
func ReadServerHandshake(r io.Reader, psk []byte, st *ClientHandshakeState) (masterSecret [32]byte, status byte, pqActive bool, err error) {
	var hdr [26]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return masterSecret, 0, false, err
	}
	var sSalt [24]byte
	copy(sSalt[:], hdr[:24])
	combSalt := make([]byte, 48)
	copy(combSalt[:24], st.ClientSalt[:])
	copy(combSalt[24:], sSalt[:])

	key, lenMask := deriveHandshakeKeyAndMask(psk, combSalt, "quanta-v1-hs-s2c")
	rawLen := binary.BigEndian.Uint16([]byte{hdr[24] ^ lenMask[0], hdr[25] ^ lenMask[1]})
	if int(rawLen) < 37 || int(rawLen) > maxHandshakeWire {
		return masterSecret, 0, false, ErrAuthFailed
	}
	ct := make([]byte, int(rawLen)+chacha20poly1305.Overhead)
	if _, err = io.ReadFull(r, ct); err != nil {
		return masterSecret, 0, false, err
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return masterSecret, 0, false, err
	}
	inner, err := aead.Open(nil, sSalt[:], ct, hdr[24:26])
	if err != nil || len(inner) != int(rawLen) || inner[0] != ProtocolVersion {
		return masterSecret, 0, false, ErrAuthFailed
	}
	status = inner[1]
	if status != HSStatusOK {
		if status == HSStatusUnknownSess {
			return masterSecret, status, false, ErrUnknownSession
		}
		return masterSecret, status, false, ErrAuthFailed
	}
	if st.Mode == ModeResume {
		return masterSecret, HSStatusOK, false, nil
	}

	serverPub, err := ecdh.X25519().NewPublicKey(inner[2:34])
	if err != nil {
		return masterSecret, 0, false, ErrAuthFailed
	}
	dhShared, err := st.EphemeralDH.ECDH(serverPub)
	if err != nil {
		return masterSecret, 0, false, ErrAuthFailed
	}
	pqCTLen := int(binary.BigEndian.Uint16(inner[34:36]))
	if 36+pqCTLen+1 > len(inner) {
		return masterSecret, 0, false, ErrAuthFailed
	}
	pqCT := inner[36 : 36+pqCTLen]
	var pqShared []byte
	switch st.PQLevel {
	case "1024":
		if st.DK1024 == nil || len(pqCT) != acrypto.MLKEM1024CiphertextSize {
			return masterSecret, 0, false, ErrAuthFailed
		}
		pqShared, err = st.DK1024.Decapsulate(pqCT)
		if err != nil {
			return masterSecret, 0, false, ErrAuthFailed
		}
		pqActive = true
	case "768":
		if st.DK768 == nil || len(pqCT) != acrypto.MLKEM768CiphertextSize {
			return masterSecret, 0, false, ErrAuthFailed
		}
		pqShared, err = st.DK768.Decapsulate(pqCT)
		if err != nil {
			return masterSecret, 0, false, ErrAuthFailed
		}
		pqActive = true
	default:
		if len(pqCT) != 0 {
			return masterSecret, 0, false, ErrAuthFailed
		}
	}

	ikm := make([]byte, 0, len(dhShared)+len(pqShared)+len(psk))
	ikm = append(ikm, dhShared...)
	ikm = append(ikm, pqShared...)
	ikm = append(ikm, psk...)
	th := computeTranscriptHash(st.ClientInner, inner)
	copy(masterSecret[:], hkdfBytes(ikm, th[:], "quanta-v1-master", 32))
	return masterSecret, HSStatusOK, pqActive, nil
}

// DeriveEpochKey ratchets forward-secret epoch keys via HKDF-SHA256.
func DeriveEpochKey(prevKey [32]byte, newEpoch uint32, salt [32]byte) [32]byte {
	var info [36]byte
	copy(info[:32], salt[:])
	binary.BigEndian.PutUint32(info[32:36], newEpoch)
	var out [32]byte
	copy(out[:], hkdfBytes(prevKey[:], info[:], "quanta-v1-epoch", 32))
	return out
}

// SealStreamOpen builds a 0-RTT zero-magic blinded Open Header for a 1:1 Quanta data stream:
// Wire: [12B Salt][16B MaskedSID][4B MaskedEpoch][2B MaskedBodyLen][XChaCha20-Poly1305(OpenBody)]
func SealStreamOpen(psk []byte, epochKey [32]byte, epoch uint32, sid [16]byte, salt [12]byte, addr Address, padLen int) ([]byte, error) {
	if padLen < 0 {
		padLen = 0
	}
	if padLen > 240 {
		padLen = 240
	}
	plain := make([]byte, 0, 64+padLen)
	plain = append(plain, ProtocolVersion, 0)
	var err error
	plain, err = encodeAddress(plain, addr)
	if err != nil {
		return nil, err
	}
	plain = append(plain, byte(padLen))
	if padLen > 0 {
		padOff := len(plain)
		plain = append(plain, make([]byte, padLen)...)
		_, _ = rand.Read(plain[padOff:])
	}

	mask := hkdfBytes(psk, salt[:], "quanta-v1-open-mask", 22)
	var prefix [34]byte
	copy(prefix[0:12], salt[:])
	for i := 0; i < 16; i++ {
		prefix[12+i] = sid[i] ^ mask[i]
	}
	var epBytes [4]byte
	binary.BigEndian.PutUint32(epBytes[:], epoch)
	for i := 0; i < 4; i++ {
		prefix[28+i] = epBytes[i] ^ mask[16+i]
	}
	var lenBytes [2]byte
	binary.BigEndian.PutUint16(lenBytes[:], uint16(len(plain)))
	prefix[32] = lenBytes[0] ^ mask[20]
	prefix[33] = lenBytes[1] ^ mask[21]

	openMat := hkdfBytes(epochKey[:], salt[:], "quanta-v1-open-aead", 56)
	aead, err := chacha20poly1305.NewX(openMat[:32])
	if err != nil {
		return nil, err
	}
	wire := make([]byte, 34+len(plain)+aead.Overhead())
	copy(wire[:34], prefix[:])
	aead.Seal(wire[34:34], openMat[32:56], plain, prefix[:])
	return wire, nil
}

// ReadStreamOpen reads, unmasks, looks up session/epoch/replay, and authenticates a 0-RTT Stream Open Header.
func ReadStreamOpen(
	r io.Reader,
	psk []byte,
	lookup func(sid [16]byte, epoch uint32, salt [12]byte) (epochKey [32]byte, ok bool),
) (sid [16]byte, epoch uint32, salt [12]byte, epochKey [32]byte, addr Address, err error) {
	var prefix [34]byte
	if _, err = io.ReadFull(r, prefix[:]); err != nil {
		return sid, 0, salt, epochKey, addr, ErrAuthFailed
	}
	copy(salt[:], prefix[0:12])
	mask := hkdfBytes(psk, salt[:], "quanta-v1-open-mask", 22)
	for i := 0; i < 16; i++ {
		sid[i] = prefix[12+i] ^ mask[i]
	}
	var epBytes [4]byte
	for i := 0; i < 4; i++ {
		epBytes[i] = prefix[28+i] ^ mask[16+i]
	}
	epoch = binary.BigEndian.Uint32(epBytes[:])
	bodyLen := int(binary.BigEndian.Uint16([]byte{prefix[32] ^ mask[20], prefix[33] ^ mask[21]}))
	if bodyLen < 7 || bodyLen > maxOpenHeaderLen {
		return sid, 0, salt, epochKey, addr, ErrAuthFailed
	}
	ct := make([]byte, bodyLen+chacha20poly1305.Overhead)
	if _, err = io.ReadFull(r, ct); err != nil {
		return sid, 0, salt, epochKey, addr, ErrAuthFailed
	}
	var ok bool
	epochKey, ok = lookup(sid, epoch, salt)
	if !ok {
		return sid, 0, salt, epochKey, addr, ErrUnknownSession
	}

	openMat := hkdfBytes(epochKey[:], salt[:], "quanta-v1-open-aead", 56)
	aead, aerr := chacha20poly1305.NewX(openMat[:32])
	if aerr != nil {
		return sid, 0, salt, epochKey, addr, ErrAuthFailed
	}
	plain, derr := aead.Open(nil, openMat[32:56], ct, prefix[:])
	if derr != nil || len(plain) != bodyLen || plain[0] != ProtocolVersion {
		return sid, 0, salt, epochKey, addr, ErrAuthFailed
	}
	addr, consumed, aerr := decodeAddress(plain[2:])
	if aerr != nil {
		return sid, 0, salt, epochKey, addr, ErrAuthFailed
	}
	padOff := 2 + consumed
	if padOff >= len(plain) || padOff+1+int(plain[padOff]) != len(plain) {
		return sid, 0, salt, epochKey, addr, ErrAuthFailed
	}
	return sid, epoch, salt, epochKey, addr, nil
}

// StreamCipher encrypts & masks bidirectional chunks on one 1:1 Quanta stream (or control stream).
// Supports all 5 ciphers: XChaCha20-Poly1305, AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305, and None (TLS-only).
type StreamCipher struct {
	cipherID byte

	sendAEAD      cipher.AEAD
	sendNonceBase [24]byte
	sendNonceLen  int
	sendMask      *chacha20.Cipher
	sendSeq       uint64

	recvAEAD      cipher.AEAD
	recvNonceBase [24]byte
	recvNonceLen  int
	recvMask      *chacha20.Cipher
	recvSeq       uint64
}

func makeAEAD(cipherID byte, key []byte) (cipher.AEAD, int, error) {
	switch cipherID {
	case acrypto.CipherNone:
		return nil, 0, nil
	case acrypto.CipherAES256GCM:
		blk, err := aes.NewCipher(key[:32])
		if err != nil {
			return nil, 0, err
		}
		a, err := cipher.NewGCM(blk)
		return a, 12, err
	case acrypto.CipherAES128GCM:
		blk, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, 0, err
		}
		a, err := cipher.NewGCM(blk)
		return a, 12, err
	case acrypto.CipherChaCha20:
		a, err := chacha20poly1305.New(key[:32])
		return a, 12, err
	default: // CipherXChaCha20
		a, err := chacha20poly1305.NewX(key[:32])
		return a, 24, err
	}
}

// NewStreamCipher derives independent bidirectional AEAD + header-length ChaCha20 mask streams.
func NewStreamCipher(epochKey [32]byte, salt []byte, cipherID byte, isServer bool, label string) (*StreamCipher, error) {
	// 2 directions * (32B AEAD key + 24B nonce base + 32B mask key + 12B mask IV) = 200 bytes
	mat := hkdfBytes(epochKey[:], salt, "quanta-v1-stream-"+label, 200)
	c2sMat := mat[0:100]
	s2cMat := mat[100:200]

	sendMat, recvMat := c2sMat, s2cMat
	if isServer {
		sendMat, recvMat = s2cMat, c2sMat
	}

	sAEAD, sNLen, err := makeAEAD(cipherID, sendMat[0:32])
	if err != nil {
		return nil, err
	}
	rAEAD, rNLen, err := makeAEAD(cipherID, recvMat[0:32])
	if err != nil {
		return nil, err
	}
	sMask, err := chacha20.NewUnauthenticatedCipher(sendMat[56:88], sendMat[88:100])
	if err != nil {
		return nil, err
	}
	rMask, err := chacha20.NewUnauthenticatedCipher(recvMat[56:88], recvMat[88:100])
	if err != nil {
		return nil, err
	}

	sc := &StreamCipher{
		cipherID:     cipherID,
		sendAEAD:     sAEAD,
		sendNonceLen: sNLen,
		sendMask:     sMask,
		recvAEAD:     rAEAD,
		recvNonceLen: rNLen,
		recvMask:     rMask,
	}
	copy(sc.sendNonceBase[:], sendMat[32:56])
	copy(sc.recvNonceBase[:], recvMat[32:56])
	return sc, nil
}

// EncodeChunk encodes a chunk (with optional padding and FIN flag) into dst and returns the wire slice.
// Caller must serialize calls to EncodeChunk (sendSeq & sendMask are stateful).
func (sc *StreamCipher) EncodeChunk(dst []byte, payload []byte, flags byte, padLen int) ([]byte, error) {
	if len(payload) > MaxChunkPayload {
		return nil, ErrInvalidChunk
	}
	if padLen < 0 {
		padLen = 0
	}
	if padLen > MaxChunkPad {
		padLen = MaxChunkPad
	}
	if padLen > 0 {
		flags |= FlagPad
	}
	plainLen := len(payload)
	if flags&FlagPad != 0 {
		plainLen += 2 + padLen
	}
	if plainLen > 65535 {
		return nil, ErrInvalidChunk
	}

	overhead := 0
	if sc.sendAEAD != nil {
		overhead = sc.sendAEAD.Overhead()
	}
	total := 3 + plainLen + overhead
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}

	// Build 3-byte masked chunk header: [2B plainLen][1B flags]
	var hdr [3]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(plainLen))
	hdr[2] = flags
	sc.sendMask.XORKeyStream(dst[0:3], hdr[:])

	// Assemble plaintext in-place inside dst[3 : 3+plainLen]
	off := 3
	if flags&FlagPad != 0 {
		binary.BigEndian.PutUint16(dst[off:off+2], uint16(padLen))
		off += 2
	}
	copy(dst[off:off+len(payload)], payload)
	off += len(payload)
	if padLen > 0 {
		// Fast pseudo-random padding (ciphertext will be AEAD-encrypted; for CipherNone, fill with random bytes)
		if sc.sendAEAD == nil {
			_, _ = rand.Read(dst[off : off+padLen])
		} else {
			clear(dst[off : off+padLen])
		}
	}

	seq := sc.sendSeq
	sc.sendSeq++

	if sc.sendAEAD != nil {
		var nonce [24]byte
		copy(nonce[:sc.sendNonceLen], sc.sendNonceBase[:sc.sendNonceLen])
		// XOR last 8 bytes of nonce with monotonic seq
		baseOff := sc.sendNonceLen - 8
		v := binary.BigEndian.Uint64(nonce[baseOff:sc.sendNonceLen]) ^ seq
		binary.BigEndian.PutUint64(nonce[baseOff:sc.sendNonceLen], v)

		var aad [11]byte
		copy(aad[0:3], dst[0:3])
		binary.BigEndian.PutUint64(aad[3:11], seq)
		sc.sendAEAD.Seal(dst[3:3], nonce[:sc.sendNonceLen], dst[3:3+plainLen], aad[:])
	}
	return dst, nil
}

// ReadChunk reads and decrypts the next chunk from r into buf, returning the payload slice and flags.
// Caller must serialize calls to ReadChunk (recvSeq & recvMask are stateful).
func (sc *StreamCipher) ReadChunk(r io.Reader, scratch []byte) (payload []byte, flags byte, newScratch []byte, err error) {
	var maskedHdr [3]byte
	if _, err = io.ReadFull(r, maskedHdr[:]); err != nil {
		return nil, 0, scratch, err
	}
	var hdr [3]byte
	sc.recvMask.XORKeyStream(hdr[:], maskedHdr[:])
	plainLen := int(binary.BigEndian.Uint16(hdr[0:2]))
	flags = hdr[2]
	if plainLen > MaxChunkPayload+MaxChunkPad+4 {
		return nil, 0, scratch, ErrInvalidChunk
	}
	overhead := 0
	if sc.recvAEAD != nil {
		overhead = sc.recvAEAD.Overhead()
	}
	wireLen := plainLen + overhead
	if cap(scratch) < wireLen {
		scratch = make([]byte, wireLen)
	} else {
		scratch = scratch[:wireLen]
	}
	if wireLen > 0 {
		if _, err = io.ReadFull(r, scratch); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, 0, scratch, io.ErrUnexpectedEOF
			}
			return nil, 0, scratch, err
		}
	}

	seq := sc.recvSeq
	sc.recvSeq++

	var plain []byte
	if sc.recvAEAD != nil {
		var nonce [24]byte
		copy(nonce[:sc.recvNonceLen], sc.recvNonceBase[:sc.recvNonceLen])
		baseOff := sc.recvNonceLen - 8
		v := binary.BigEndian.Uint64(nonce[baseOff:sc.recvNonceLen]) ^ seq
		binary.BigEndian.PutUint64(nonce[baseOff:sc.recvNonceLen], v)

		var aad [11]byte
		copy(aad[0:3], maskedHdr[:])
		binary.BigEndian.PutUint64(aad[3:11], seq)
		plain, err = sc.recvAEAD.Open(scratch[:0], nonce[:sc.recvNonceLen], scratch, aad[:])
		if err != nil || len(plain) != plainLen {
			return nil, 0, scratch, ErrInvalidChunk
		}
	} else {
		plain = scratch[:plainLen]
	}

	if flags&FlagPad != 0 {
		if len(plain) < 2 {
			return nil, 0, scratch, ErrInvalidChunk
		}
		padLen := int(binary.BigEndian.Uint16(plain[0:2]))
		if 2+padLen > len(plain) {
			return nil, 0, scratch, ErrInvalidChunk
		}
		return plain[2 : len(plain)-padLen], flags, scratch, nil
	}
	return plain, flags, scratch, nil
}

// PaddingShaper implements AnyTLS opening-packet splitting & traffic morphing for Quanta streams.
type PaddingShaper struct {
	PaddingMode string // "off" | "balanced" | "stealth"
	MorphMode   string // "off" | "https" | "video" | "phantom"
}

const openingPhaseChunks = 6

func (ps PaddingShaper) PadForOpen() int {
	padMode := strings.ToLower(strings.TrimSpace(ps.PaddingMode))
	morph := strings.ToLower(strings.TrimSpace(ps.MorphMode))
	if padMode == "off" && (morph == "" || morph == "off") {
		return 0
	}
	switch {
	case padMode == "stealth":
		return 64 + mathrand.IntN(160)
	case morph == "video":
		return 48 + mathrand.IntN(128)
	default:
		return 24 + mathrand.IntN(88)
	}
}

func (ps PaddingShaper) PlanChunks(data []byte, chunkIdx uint32) (chunks [][]byte, pads []int) {
	return ps.PlanChunksWithFirstCap(data, chunkIdx, 0)
}

// PlanChunksWithFirstCap splits data into wire chunks and assigns padding lengths using each
// chunk's actual outgoing index. When firstCap > 0 and chunkIdx == 0, only chunk #0 is capped
// to firstCap bytes before padding is planned so chunk #1 and all subsequent chunks receive
// their configured padding policy at their true outgoing indices.
func (ps PaddingShaper) PlanChunksWithFirstCap(data []byte, chunkIdx uint32, firstCap int) (chunks [][]byte, pads []int) {
	if len(data) == 0 {
		return nil, nil
	}
	padMode := strings.ToLower(strings.TrimSpace(ps.PaddingMode))
	morph := strings.ToLower(strings.TrimSpace(ps.MorphMode))
	if padMode == "" {
		padMode = "balanced"
	}

	inOpening := chunkIdx < openingPhaseChunks && (padMode != "off" || (morph != "" && morph != "off"))
	if inOpening && len(data) > 220 && len(data) <= 4096 {
		rem := data
		curIdx := chunkIdx
		for len(rem) > 0 && curIdx < openingPhaseChunks {
			sliceLen := 110 + mathrand.IntN(201)
			if curIdx == 0 && firstCap > 0 && sliceLen > firstCap {
				sliceLen = firstCap
			}
			if sliceLen > len(rem) || curIdx == openingPhaseChunks-1 {
				sliceLen = len(rem)
			}
			chunks = append(chunks, rem[:sliceLen])
			pads = append(pads, ps.padForChunk(sliceLen, curIdx, padMode, morph))
			rem = rem[sliceLen:]
			curIdx++
		}
		for len(rem) > 0 {
			n := min(len(rem), MaxChunkPayload)
			chunks = append(chunks, rem[:n])
			pads = append(pads, ps.padForChunk(n, curIdx, padMode, morph))
			rem = rem[n:]
			curIdx++
		}
		return chunks, pads
	}

	rem := data
	curIdx := chunkIdx
	for len(rem) > 0 {
		limit := MaxChunkPayload
		if curIdx == 0 && firstCap > 0 && firstCap < limit {
			limit = firstCap
		}
		n := min(len(rem), limit)
		chunks = append(chunks, rem[:n])
		pads = append(pads, ps.padForChunk(n, curIdx, padMode, morph))
		rem = rem[n:]
		curIdx++
	}
	return chunks, pads
}

func (ps PaddingShaper) padForChunk(payloadLen int, chunkIdx uint32, padMode, morph string) int {
	if padMode == "off" && (morph == "" || morph == "off") {
		return 0
	}
	if chunkIdx < openingPhaseChunks {
		switch {
		case padMode == "stealth":
			return 160 + mathrand.IntN(440)
		case morph == "video":
			return 120 + mathrand.IntN(320)
		case morph == "https" || morph == "phantom":
			return 80 + mathrand.IntN(240)
		default:
			return 48 + mathrand.IntN(160)
		}
	}
	switch padMode {
	case "off":
		return 0
	case "stealth":
		if payloadLen > 8192 {
			return 32 + mathrand.IntN(160)
		}
		return 64 + mathrand.IntN(200)
	default:
		if payloadLen >= 4096 {
			return mathrand.IntN(16)
		}
		if morph == "video" {
			return 24 + mathrand.IntN(96)
		}
		return mathrand.IntN(48)
	}
}
