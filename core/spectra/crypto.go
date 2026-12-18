package spectra

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
)

const (
	// ProtocolVersion is Aether-Spectra v1 (Dual-Mode Adaptive Stealth + 1:1 Streams + Unreliable Datagrams).
	ProtocolVersion byte = 0x01

	// Envelope kinds inside zero-magic AEAD opening envelopes (never sent in plaintext!).
	EnvKindControl byte = 0x01
	EnvKindStream  byte = 0x02
	EnvKindUDPLane byte = 0x03
	EnvKindSplitUL byte = 0x04 // Split 2-Domain upload leg (client -> server on UploadURL)
	EnvKindSplitDL byte = 0x05 // Split 2-Domain download leg (server -> client on DownloadURL)
	EnvKindProbe   byte = 0x06 // Bounded internal transport shadow probe (opt-in experiment)

	// Bounded internal shadow probe byte limits (hard-capped server-side).
	MinShadowProbeBytes     = 64 * 1024
	DefaultShadowProbeBytes = 384 * 1024
	MaxShadowProbeBytes     = 512 * 1024

	// Control handshake modes.
	ModeNewSession byte = 0x00
	ModeResume     byte = 0x01

	// Handshake capability flags.
	HSFlagPQ768       byte = 0x01
	HSFlagPQ1024      byte = 0x02
	HSFlagDatagramCap byte = 0x04
	HSFlagZeroCopyCap byte = 0x08
	HSFlagDirectMode  byte = 0x10

	// Handshake response status codes.
	HSStatusOK          byte = 0x00
	HSStatusUnknownSess byte = 0x01

	// Control stream message types.
	CtrlPing     byte = 0x01
	CtrlPong     byte = 0x02
	CtrlUDP      byte = 0x03
	CtrlSync     byte = 0x04
	CtrlRekey    byte = 0x05
	CtrlRekeyAck byte = 0x06
	CtrlUDPDedup byte = 0x07 // [4B seq][4B flowID][addr][payload] — mirrored anti-loss Gaming UDP

	// Encrypted chunk flags.
	FlagFIN       byte = 0x01
	FlagPad       byte = 0x02
	FlagSwitchRaw byte = 0x04 // Opt-in Direct VPS Vision zero-copy transition after opening schedule

	// Opening TLS-in-TLS de-fingerprinting ("Vision") schedule length.
	VisionOpeningPackets = 5

	// Wire bounds.
	MaxChunkPayload       = 32768
	MaxChunkPad           = 2048
	MaxCtrlPayload        = 65536
	MaxZeroRTTInitialData = 3200 // Covers full PQ ML-KEM-768/1024 TLS 1.3 ClientHellos inside maxEnvelopeWire=4096
	maxEnvelopeWire       = 4096
	maxHandshakeSkew = 120 * time.Second

	// Address wire types.
	addrTypeIPv4   byte = 0x01
	addrTypeDomain byte = 0x03
	addrTypeIPv6   byte = 0x04

	// Shared QUIC / H2 stream concurrency cap for 1:1 Zero-Mux Spectra Edge mode.
	MaxStreamsPerSharedConn = 64

	// Proactive control & priority-UDP stream rollover (below CF Tunnel 100 MB / 100 s caps).
	EdgeRolloverBytes = 48 * 1024 * 1024
	EdgeRolloverAge   = 65 * time.Second

	envNonceSize = 12
	envTagSize   = 16
	tuningSize   = 12
)

var (
	ErrUnsupportedEdge = errors.New("spectra: edge does not support full-duplex direct streams")
	ErrInvalidPolicy   = errors.New("spectra: invalid transport policy")
	ErrAuthFailed      = errors.New("spectra: handshake authentication failed")
	ErrReplayDetected  = errors.New("spectra: replay detected")
	ErrUnknownSession  = errors.New("spectra: unknown session")
	ErrSessionClosed   = errors.New("spectra: session closed")
	ErrInvalidChunk    = errors.New("spectra: invalid encrypted chunk")
)

// Address represents a proxied TCP or UDP destination.
type Address struct {
	Host string
	Port uint16
}

func (a Address) String() string {
	return net.JoinHostPort(a.Host, fmt.Sprintf("%d", a.Port))
}

func encodeAddress(dst []byte, a Address) ([]byte, error) {
	if addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(a.Host), "[]")); err == nil {
		addr = addr.Unmap().WithZone("")
		if addr.Is4() {
			b4 := addr.As4()
			dst = append(dst, addrTypeIPv4)
			dst = append(dst, b4[:]...)
		} else {
			b16 := addr.As16()
			dst = append(dst, addrTypeIPv6)
			dst = append(dst, b16[:]...)
		}
	} else {
		host := strings.TrimSpace(a.Host)
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("spectra: invalid destination host length")
		}
		dst = append(dst, addrTypeDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	dst = binary.BigEndian.AppendUint16(dst, a.Port)
	return dst, nil
}

func decodeAddress(b []byte) (Address, int, error) {
	if len(b) < 4 {
		return Address{}, 0, errors.New("spectra: short address")
	}
	atyp := b[0]
	off := 1
	var host string
	switch atyp {
	case addrTypeIPv4:
		if len(b) < off+6 {
			return Address{}, 0, errors.New("spectra: short ipv4 address")
		}
		host = netip.AddrFrom4([4]byte{b[off], b[off+1], b[off+2], b[off+3]}).String()
		off += 4
	case addrTypeIPv6:
		if len(b) < off+18 {
			return Address{}, 0, errors.New("spectra: short ipv6 address")
		}
		var b16 [16]byte
		copy(b16[:], b[off:off+16])
		host = netip.AddrFrom16(b16).String()
		off += 16
	case addrTypeDomain:
		if len(b) < off+1 {
			return Address{}, 0, errors.New("spectra: short domain length")
		}
		n := int(b[off])
		off++
		if n == 0 || len(b) < off+n+2 {
			return Address{}, 0, errors.New("spectra: short domain address")
		}
		host = string(b[off : off+n])
		off += n
	default:
		return Address{}, 0, errors.New("spectra: unknown address type")
	}
	port := binary.BigEndian.Uint16(b[off : off+2])
	off += 2
	return Address{Host: host, Port: port}, off, nil
}

// ParseCipherID maps user-facing cipher strings onto core/crypto CipherID constants.
func ParseCipherID(name string) byte {
	return acrypto.ParseCipher(name)
}

// CipherName returns the canonical user-facing cipher name.
func CipherName(id byte) string {
	return acrypto.CipherName(id)
}

// HandshakeConfig configures Aether-Spectra's zero-magic Post-Quantum Hybrid handshake.
type HandshakeConfig struct {
	PSK            []byte
	CipherID       byte
	PQLevel        string // "1024" (default) | "768" | "off"
	DirectMode     bool
	DirectZeroCopy bool // Opt-in Vision zero-copy (honored ONLY when DirectMode == true)
	DatagramCap    bool
	Tuning         carrier.RuntimeTuning
}

// ReplayCache is a bounded TTL ring-cache defeating handshake and 0-RTT stream open replays.
type ReplayCache struct {
	mu      sync.Mutex
	entries map[[24]byte]time.Time
	ring    [][24]byte
	pos     int
	capSize int
	ttl     time.Duration
}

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
		h := sha256.Sum256(append(append(append([]byte(nil), secret...), salt...), info...))
		res := make([]byte, n)
		copy(res, h[:])
		return res
	}
	return out
}

func deriveEnvelopeAEAD(psk []byte, contextLabel string) (cipher.AEAD, [32]byte, error) {
	var lenKey [32]byte
	if len(psk) == 0 {
		return nil, lenKey, ErrAuthFailed
	}
	mat := hkdfBytes(psk, []byte("spectra-v1-env-salt"), "spectra-v1-env:"+contextLabel, 64)
	defer clear(mat)
	aead, err := chacha20poly1305.New(mat[:32])
	if err != nil {
		return nil, lenKey, err
	}
	copy(lenKey[:], mat[32:64])
	return aead, lenKey, nil
}

// maskEnvelopeLength XORs the 2-byte envelope length using ChaCha20(lenKey, nonce) so even the
// opening length prefix looks like uniform CSPRNG noise (zero static header signature!).
func maskEnvelopeLength(lenKey [32]byte, nonce []byte, rawLen uint16) [2]byte {
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], rawLen)
	c, err := chacha20.NewUnauthenticatedCipher(lenKey[:], nonce[:envNonceSize])
	if err == nil {
		c.XORKeyStream(out[:], out[:])
	}
	return out
}

// SealEnvelope wraps any Spectra opening plaintext in a zero-magic AEAD envelope:
//   [ nonce (12B CSPRNG) ][ maskedLen (2B) ][ AEAD_ChaCha20Poly1305(envKey, nonce, AAD=contextLabel||maskedLen, plaintext) ]
func SealEnvelope(psk []byte, contextLabel string, plaintext []byte) ([]byte, [envNonceSize]byte, error) {
	var nonce [envNonceSize]byte
	if len(plaintext) == 0 || len(plaintext)+envTagSize > maxEnvelopeWire {
		return nil, nonce, errors.New("spectra: invalid envelope size")
	}
	aead, lenKey, err := deriveEnvelopeAEAD(psk, contextLabel)
	if err != nil {
		return nil, nonce, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nonce, err
	}
	ctLen := uint16(len(plaintext) + aead.Overhead())
	maskedLen := maskEnvelopeLength(lenKey, nonce[:], ctLen)

	aad := make([]byte, len(contextLabel)+2)
	copy(aad, contextLabel)
	copy(aad[len(contextLabel):], maskedLen[:])

	out := make([]byte, envNonceSize+2, envNonceSize+2+int(ctLen))
	copy(out[0:envNonceSize], nonce[:])
	copy(out[envNonceSize:envNonceSize+2], maskedLen[:])
	out = aead.Seal(out, nonce[:], plaintext, aad)
	return out, nonce, nil
}

// ReadEnvelope reads and authenticates a zero-magic opening envelope from r.
// Returns ErrAuthFailed immediately on any invalid length, bad tag, or replay.
func ReadEnvelope(r io.Reader, psk []byte, contextLabel string, replay *ReplayCache) ([]byte, [envNonceSize]byte, error) {
	var nonce [envNonceSize]byte
	aead, lenKey, err := deriveEnvelopeAEAD(psk, contextLabel)
	if err != nil {
		return nil, nonce, err
	}
	var hdr [envNonceSize + 2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nonce, ErrAuthFailed
	}
	copy(nonce[:], hdr[0:envNonceSize])
	maskedLen := [2]byte{hdr[envNonceSize], hdr[envNonceSize+1]}
	unmasked := maskEnvelopeLength(lenKey, nonce[:], binary.BigEndian.Uint16(maskedLen[:]))
	ctLen := int(binary.BigEndian.Uint16(unmasked[:]))
	if ctLen < aead.Overhead()+2 || ctLen > maxEnvelopeWire {
		return nil, nonce, ErrAuthFailed
	}
	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, nonce, ErrAuthFailed
	}
	aad := make([]byte, len(contextLabel)+2)
	copy(aad, contextLabel)
	copy(aad[len(contextLabel):], maskedLen[:])

	plain, err := aead.Open(nil, nonce[:], ct, aad)
	if err != nil {
		return nil, nonce, ErrAuthFailed
	}
	if replay != nil {
		var rkey [24]byte
		h := sha256.Sum256(append(append([]byte(contextLabel), nonce[:]...), ct[:min(16, len(ct))]...))
		copy(rkey[:], h[:24])
		if !replay.CheckAndAdd(rkey) {
			return nil, nonce, ErrReplayDetected
		}
	}
	return plain, nonce, nil
}

// ClientHandshakeState stores ephemeral client handshake keys until the server reply arrives.
type ClientHandshakeState struct {
	Mode           byte
	SessionID      [16]byte
	CipherID       byte
	DirectMode     bool
	DirectZeroCopy bool
	DatagramCap    bool
	ClientNonce    [envNonceSize]byte
	ClientPlain    []byte
	EphemeralDH    *ecdh.PrivateKey
	DK768          *mlkem.DecapsulationKey768
	DK1024         *mlkem.DecapsulationKey1024
	PQLevel        string
}

// DecodedClientHandshake is the authenticated control opening envelope on the server.
type DecodedClientHandshake struct {
	Mode           byte
	Flags          byte
	CipherID       byte
	SessionID      [16]byte
	ClientNonce    [envNonceSize]byte
	ClientPlain    []byte
	ClientPub      [32]byte
	PQLevel        string
	PQEncapKey     []byte
	TimestampSec   int64
	DirectMode     bool
	DirectZeroCopy bool
	DatagramCap    bool
	Tuning         carrier.RuntimeTuning
}

// BuildClientControlEnvelope creates a zero-magic control opening envelope (NewSession or Resume).
func BuildClientControlEnvelope(cfg HandshakeConfig, mode byte, resumeSID [16]byte, resumeMaster [32]byte) ([]byte, *ClientHandshakeState, error) {
	if len(cfg.PSK) == 0 {
		return nil, nil, ErrAuthFailed
	}
	st := &ClientHandshakeState{
		Mode:           mode,
		CipherID:       cfg.CipherID,
		DirectMode:     cfg.DirectMode,
		DirectZeroCopy: cfg.DirectMode && cfg.DirectZeroCopy,
		DatagramCap:    cfg.DatagramCap,
		PQLevel:        strings.ToLower(strings.TrimSpace(cfg.PQLevel)),
	}
	if st.PQLevel == "" {
		st.PQLevel = "1024"
	}

	var flags byte
	if st.DatagramCap {
		flags |= HSFlagDatagramCap
	}
	if st.DirectMode {
		flags |= HSFlagDirectMode
		if st.DirectZeroCopy {
			flags |= HSFlagZeroCopyCap
		}
	}

	var pub32 [32]byte
	var pqEncap []byte

	if mode == ModeResume {
		st.SessionID = resumeSID
		mac := hmac.New(sha256.New, resumeMaster[:])
		mac.Write([]byte("spectra-v1-resume:"))
		mac.Write(resumeSID[:])
		copy(pub32[:], mac.Sum(nil))
	} else {
		if _, err := rand.Read(st.SessionID[:]); err != nil {
			return nil, nil, err
		}
		dhPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		st.EphemeralDH = dhPriv
		copy(pub32[:], dhPriv.PublicKey().Bytes())

		switch st.PQLevel {
		case "1024", "mlkem1024":
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				return nil, nil, err
			}
			st.DK1024 = dk
			st.PQLevel = "1024"
			pqEncap = dk.EncapsulationKey().Bytes()
			flags |= HSFlagPQ1024
		case "768", "mlkem768":
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				return nil, nil, err
			}
			st.DK768 = dk
			st.PQLevel = "768"
			pqEncap = dk.EncapsulationKey().Bytes()
			flags |= HSFlagPQ768
		default:
			st.PQLevel = "off"
		}
	}

	// Random decoy padding (16..96 bytes) so handshake envelope size varies on every dial.
	padLen := 16 + mathrand.IntN(81)
	pad := make([]byte, padLen)
	_, _ = rand.Read(pad)

	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(time.Now().Unix()))
	tuneSlot := carrier.SealTuningSlot(cfg.PSK, append(append([]byte(nil), st.SessionID[:]...), tsBuf[:]...), cfg.Tuning)

	// Plaintext layout:
	// [kind(1)=EnvKindControl][ver(1)][mode(1)][flags(1)][cipherID(1)][ts(8)][sid(16)][pub32(32)][pqLen(2)][pqEncap][tuning(12)][padLen(1)][pad]
	plain := make([]byte, 0, 1+1+1+1+1+8+16+32+2+len(pqEncap)+tuningSize+1+padLen)
	plain = append(plain, EnvKindControl, ProtocolVersion, mode, flags, cfg.CipherID)
	plain = append(plain, tsBuf[:]...)
	plain = append(plain, st.SessionID[:]...)
	plain = append(plain, pub32[:]...)
	plain = binary.BigEndian.AppendUint16(plain, uint16(len(pqEncap)))
	plain = append(plain, pqEncap...)
	plain = append(plain, tuneSlot[:]...)
	plain = append(plain, byte(padLen))
	plain = append(plain, pad...)

	wire, nonce, err := SealEnvelope(cfg.PSK, "spectra-v1-open-c2s", plain)
	if err != nil {
		return nil, nil, err
	}
	st.ClientNonce = nonce
	st.ClientPlain = plain
	return wire, st, nil
}

// ParseClientControlEnvelope validates and decodes a decrypted control plaintext envelope.
func ParseClientControlEnvelope(psk []byte, plain []byte, nonce [envNonceSize]byte) (*DecodedClientHandshake, error) {
	// Minimum size: 1+1+1+1+1+8+16+32+2+12+1 = 76
	if len(plain) < 76 {
		return nil, ErrAuthFailed
	}
	if plain[0] != EnvKindControl || plain[1] != ProtocolVersion {
		return nil, ErrAuthFailed
	}
	mode := plain[2]
	if mode != ModeNewSession && mode != ModeResume {
		return nil, ErrAuthFailed
	}
	flags := plain[3]
	cipherID := plain[4]
	tsSec := int64(binary.BigEndian.Uint64(plain[5:13]))
	nowSec := time.Now().Unix()
	diff := nowSec - tsSec
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > maxHandshakeSkew {
		return nil, ErrAuthFailed
	}

	var sid [16]byte
	copy(sid[:], plain[13:29])
	var pub32 [32]byte
	copy(pub32[:], plain[29:61])
	pqLen := int(binary.BigEndian.Uint16(plain[61:63]))
	off := 63
	if off+pqLen+tuningSize+1 > len(plain) {
		return nil, ErrAuthFailed
	}
	pqEncap := append([]byte(nil), plain[off:off+pqLen]...)
	off += pqLen
	tuneSlot := plain[off : off+tuningSize]
	off += tuningSize
	padLen := int(plain[off])
	off++
	if off+padLen != len(plain) {
		return nil, ErrAuthFailed
	}

	pqLevel := "off"
	if flags&HSFlagPQ1024 != 0 {
		pqLevel = "1024"
	} else if flags&HSFlagPQ768 != 0 {
		pqLevel = "768"
	}
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(tsSec))
	tuning, _ := carrier.OpenTuningSlot(psk, append(append([]byte(nil), sid[:]...), tsBuf[:]...), tuneSlot)

	return &DecodedClientHandshake{
		Mode:           mode,
		Flags:          flags,
		CipherID:       cipherID,
		SessionID:      sid,
		ClientNonce:    nonce,
		ClientPlain:    append([]byte(nil), plain...),
		ClientPub:      pub32,
		PQLevel:        pqLevel,
		PQEncapKey:     pqEncap,
		TimestampSec:   tsSec,
		DirectMode:     (flags & HSFlagDirectMode) != 0,
		DirectZeroCopy: (flags&HSFlagDirectMode) != 0 && (flags&HSFlagZeroCopyCap) != 0,
		DatagramCap:    (flags & HSFlagDatagramCap) != 0,
		Tuning:         tuning,
	}, nil
}

// VerifyResumeProof checks the client's HMAC proof for a ModeResume control envelope.
func VerifyResumeProof(masterSecret [32]byte, sid [16]byte, got [32]byte) bool {
	mac := hmac.New(sha256.New, masterSecret[:])
	mac.Write([]byte("spectra-v1-resume:"))
	mac.Write(sid[:])
	want := mac.Sum(nil)
	return subtle.ConstantTimeCompare(want, got[:]) == 1
}

// BuildServerControlReply constructs the zero-magic server handshake reply envelope and derives masterSecret.
func BuildServerControlReply(psk []byte, req *DecodedClientHandshake, status byte, datagramOK, zeroCopyOK bool) ([]byte, [32]byte, bool, error) {
	var masterSecret [32]byte
	var srvPub [32]byte
	var pqCT []byte
	var pqShared []byte
	var pqActive bool
	var respFlags byte

	if datagramOK {
		respFlags |= HSFlagDatagramCap
	}
	if zeroCopyOK && req.DirectMode && req.DirectZeroCopy {
		respFlags |= HSFlagZeroCopyCap
	}

	if status == HSStatusOK && req.Mode == ModeNewSession {
		srvDH, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, masterSecret, false, err
		}
		copy(srvPub[:], srvDH.PublicKey().Bytes())
		cliPub, err := ecdh.X25519().NewPublicKey(req.ClientPub[:])
		if err != nil {
			return nil, masterSecret, false, ErrAuthFailed
		}
		dhShared, err := srvDH.ECDH(cliPub)
		if err != nil {
			return nil, masterSecret, false, ErrAuthFailed
		}
		defer clear(dhShared)

		switch req.PQLevel {
		case "1024":
			if len(req.PQEncapKey) == mlkem.EncapsulationKeySize1024 {
				ek, err := mlkem.NewEncapsulationKey1024(req.PQEncapKey)
				if err != nil {
					return nil, masterSecret, false, ErrAuthFailed
				}
				pqShared, pqCT = ek.Encapsulate()
				pqActive = true
				respFlags |= HSFlagPQ1024
			}
		case "768":
			if len(req.PQEncapKey) == mlkem.EncapsulationKeySize768 {
				ek, err := mlkem.NewEncapsulationKey768(req.PQEncapKey)
				if err != nil {
					return nil, masterSecret, false, ErrAuthFailed
				}
				pqShared, pqCT = ek.Encapsulate()
				pqActive = true
				respFlags |= HSFlagPQ768
			}
		}

		// Transcript-bound master secret = HKDF(dhShared || pqShared || PSK, transcriptHash, "spectra-v1-master")
		th := sha256.New()
		th.Write([]byte("spectra-v1-transcript:"))
		th.Write(req.ClientPlain)
		th.Write(srvPub[:])
		th.Write(pqCT)
		th.Write([]byte{status, respFlags})
		transcriptHash := th.Sum(nil)

		ikm := make([]byte, 0, len(dhShared)+len(pqShared)+len(psk))
		ikm = append(ikm, dhShared...)
		ikm = append(ikm, pqShared...)
		ikm = append(ikm, psk...)
		ms := hkdfBytes(ikm, transcriptHash, "spectra-v1-master", 32)
		copy(masterSecret[:], ms)
		clear(ikm)
		clear(pqShared)
		clear(ms)
	}

	padLen := 16 + mathrand.IntN(65)
	pad := make([]byte, padLen)
	_, _ = rand.Read(pad)

	// Server reply plaintext: [ver(1)][status(1)][respFlags(1)][srvPub(32)][pqCTLen(2)][pqCT][padLen(1)][pad]
	plain := make([]byte, 0, 1+1+1+32+2+len(pqCT)+1+padLen)
	plain = append(plain, ProtocolVersion, status, respFlags)
	plain = append(plain, srvPub[:]...)
	plain = binary.BigEndian.AppendUint16(plain, uint16(len(pqCT)))
	plain = append(plain, pqCT...)
	plain = append(plain, byte(padLen))
	plain = append(plain, pad...)

	ctxLabel := "spectra-v1-ctrl-s2c:" + string(req.ClientNonce[:])
	wire, _, err := SealEnvelope(psk, ctxLabel, plain)
	if err != nil {
		return nil, masterSecret, false, err
	}
	return wire, masterSecret, pqActive, nil
}

// ReadServerControlReply authenticates the server's zero-magic handshake reply and derives masterSecret.
func ReadServerControlReply(r io.Reader, psk []byte, st *ClientHandshakeState) (status byte, masterSecret [32]byte, pqActive, datagramOK, zeroCopyOK bool, err error) {
	ctxLabel := "spectra-v1-ctrl-s2c:" + string(st.ClientNonce[:])
	plain, _, err := ReadEnvelope(r, psk, ctxLabel, nil)
	if err != nil {
		return 0, masterSecret, false, false, false, err
	}
	if len(plain) < 38 || plain[0] != ProtocolVersion {
		return 0, masterSecret, false, false, false, ErrAuthFailed
	}
	status = plain[1]
	respFlags := plain[2]
	datagramOK = (respFlags & HSFlagDatagramCap) != 0
	zeroCopyOK = (respFlags & HSFlagZeroCopyCap) != 0
	var srvPub [32]byte
	copy(srvPub[:], plain[3:35])
	pqCTLen := int(binary.BigEndian.Uint16(plain[35:37]))
	off := 37
	if off+pqCTLen+1 > len(plain) {
		return 0, masterSecret, false, false, false, ErrAuthFailed
	}
	pqCT := plain[off : off+pqCTLen]
	off += pqCTLen
	padLen := int(plain[off])
	off++
	if off+padLen != len(plain) {
		return 0, masterSecret, false, false, false, ErrAuthFailed
	}

	if status != HSStatusOK || st.Mode == ModeResume {
		return status, masterSecret, false, datagramOK, zeroCopyOK, nil
	}

	peerPub, err := ecdh.X25519().NewPublicKey(srvPub[:])
	if err != nil {
		return 0, masterSecret, false, false, false, ErrAuthFailed
	}
	dhShared, err := st.EphemeralDH.ECDH(peerPub)
	if err != nil {
		return 0, masterSecret, false, false, false, ErrAuthFailed
	}
	defer clear(dhShared)

	var pqShared []byte
	if respFlags&HSFlagPQ1024 != 0 && st.DK1024 != nil {
		pqShared, err = st.DK1024.Decapsulate(pqCT)
		if err != nil {
			return 0, masterSecret, false, false, false, ErrAuthFailed
		}
		pqActive = true
	} else if respFlags&HSFlagPQ768 != 0 && st.DK768 != nil {
		pqShared, err = st.DK768.Decapsulate(pqCT)
		if err != nil {
			return 0, masterSecret, false, false, false, ErrAuthFailed
		}
		pqActive = true
	}

	th := sha256.New()
	th.Write([]byte("spectra-v1-transcript:"))
	th.Write(st.ClientPlain)
	th.Write(srvPub[:])
	th.Write(pqCT)
	th.Write([]byte{status, respFlags})
	transcriptHash := th.Sum(nil)

	ikm := make([]byte, 0, len(dhShared)+len(pqShared)+len(psk))
	ikm = append(ikm, dhShared...)
	ikm = append(ikm, pqShared...)
	ikm = append(ikm, psk...)
	ms := hkdfBytes(ikm, transcriptHash, "spectra-v1-master", 32)
	copy(masterSecret[:], ms)
	clear(ikm)
	clear(pqShared)
	clear(ms)
	return status, masterSecret, pqActive, datagramOK, zeroCopyOK, nil
}

// DecodedStreamOpen is a 0-RTT opened 1:1 data stream header.
type DecodedStreamOpen struct {
	Kind          byte // EnvKindStream or EnvKindUDPLane
	SessionID     [16]byte
	Epoch         uint32
	StreamSalt    [12]byte
	ZeroCopyReq   bool
	Addr          Address
	InitialData   []byte
}

// BuildStreamOpenEnvelope builds a zero-magic 0-RTT stream open (or priority UDP lane) envelope.
func BuildStreamOpenEnvelope(psk []byte, kind byte, sid [16]byte, epoch uint32, salt [12]byte, zeroCopyReq bool, addr Address, initialData []byte) ([]byte, error) {
	var flags byte
	if zeroCopyReq {
		flags |= HSFlagZeroCopyCap
	}
	padLen := 16 + mathrand.IntN(49)
	pad := make([]byte, padLen)
	_, _ = rand.Read(pad)

	// Layout: [kind(1)][ver(1)][flags(1)][epoch(4)][sid(16)][salt(12)][addr...][padLen(1)][pad][initLen(2)][initData]
	plain := make([]byte, 0, 1+1+1+4+16+12+64+1+padLen+2+len(initialData))
	plain = append(plain, kind, ProtocolVersion, flags)
	plain = binary.BigEndian.AppendUint32(plain, epoch)
	plain = append(plain, sid[:]...)
	plain = append(plain, salt[:]...)
	if kind == EnvKindStream || kind == EnvKindSplitUL || kind == EnvKindSplitDL {
		var err error
		plain, err = encodeAddress(plain, addr)
		if err != nil {
			return nil, err
		}
	}
	plain = append(plain, byte(padLen))
	plain = append(plain, pad...)
	if len(initialData) > MaxZeroRTTInitialData {
		initialData = initialData[:MaxZeroRTTInitialData]
	}
	plain = binary.BigEndian.AppendUint16(plain, uint16(len(initialData)))
	plain = append(plain, initialData...)

	wire, _, err := SealEnvelope(psk, "spectra-v1-open-c2s", plain)
	return wire, err
}

// ParseStreamOpenEnvelope parses an authenticated zero-magic stream or UDP-lane opening envelope.
func ParseStreamOpenEnvelope(plain []byte) (*DecodedStreamOpen, error) {
	if len(plain) < 38 || plain[1] != ProtocolVersion {
		return nil, ErrAuthFailed
	}
	kind := plain[0]
	if kind != EnvKindStream && kind != EnvKindUDPLane && kind != EnvKindSplitUL && kind != EnvKindSplitDL && kind != EnvKindProbe {
		return nil, ErrAuthFailed
	}
	flags := plain[2]
	epoch := binary.BigEndian.Uint32(plain[3:7])
	var sid [16]byte
	copy(sid[:], plain[7:23])
	var salt [12]byte
	copy(salt[:], plain[23:35])
	off := 35
	var addr Address
	if kind == EnvKindStream || kind == EnvKindSplitUL || kind == EnvKindSplitDL {
		var n int
		var err error
		addr, n, err = decodeAddress(plain[off:])
		if err != nil {
			return nil, ErrAuthFailed
		}
		off += n
	}
	if off >= len(plain) {
		return nil, ErrAuthFailed
	}
	padLen := int(plain[off])
	off++
	if off+padLen+2 > len(plain) {
		return nil, ErrAuthFailed
	}
	off += padLen
	initLen := int(binary.BigEndian.Uint16(plain[off : off+2]))
	off += 2
	if off+initLen != len(plain) {
		return nil, ErrAuthFailed
	}
	var initData []byte
	if initLen > 0 {
		initData = append([]byte(nil), plain[off:off+initLen]...)
	}
	return &DecodedStreamOpen{
		Kind:        kind,
		SessionID:   sid,
		Epoch:       epoch,
		StreamSalt:  salt,
		ZeroCopyReq: (flags & HSFlagZeroCopyCap) != 0,
		Addr:        addr,
		InitialData: initData,
	}, nil
}

// DeriveNextEpoch derives the next forward-secret epoch key from the current epoch key + 32B rekey salt.
func DeriveNextEpoch(curKey [32]byte, nextEpoch uint32, salt [32]byte) [32]byte {
	var out [32]byte
	info := fmt.Sprintf("spectra-v1-epoch-%d", nextEpoch)
	k := hkdfBytes(curKey[:], salt[:], info, 32)
	copy(out[:], k)
	clear(k)
	return out
}

// ---------------------------------------------------------------------------
// PER-STREAM AEAD + HEADER-MASKED CHUNK CIPHER
// ---------------------------------------------------------------------------

// StreamCipher encrypts and decrypts chunked bidirectional streams with masked 4-byte length+flags
// prefixes (zero cleartext chunk lengths on the wire!).
type StreamCipher struct {
	cipherID  byte
	sendAEAD  cipher.AEAD
	recvAEAD  cipher.AEAD
	sendBase  []byte
	recvBase  []byte
	sendMask  *chacha20.Cipher
	recvMask  *chacha20.Cipher
	sendSeq   uint64
	recvSeq   uint64
	nonceSize int
}

func buildAEAD(cipherID byte, key []byte) (cipher.AEAD, int, error) {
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
	default: // XChaCha20-Poly1305
		a, err := chacha20poly1305.NewX(key[:32])
		return a, 24, err
	}
}

func NewStreamCipher(epochKey [32]byte, salt []byte, cipherID byte, isServer bool, label string) (*StreamCipher, error) {
	c2sMat := hkdfBytes(epochKey[:], salt, "spectra-v1-"+label+"-c2s", 32+24+32+12)
	s2cMat := hkdfBytes(epochKey[:], salt, "spectra-v1-"+label+"-s2c", 32+24+32+12)
	defer clear(c2sMat)
	defer clear(s2cMat)

	var sendMat, recvMat []byte
	if isServer {
		sendMat, recvMat = s2cMat, c2sMat
	} else {
		sendMat, recvMat = c2sMat, s2cMat
	}

	sAEAD, ns, err := buildAEAD(cipherID, sendMat[:32])
	if err != nil {
		return nil, err
	}
	rAEAD, _, err := buildAEAD(cipherID, recvMat[:32])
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
		cipherID:  cipherID,
		sendAEAD:  sAEAD,
		recvAEAD:  rAEAD,
		sendBase:  append([]byte(nil), sendMat[32:56]...),
		recvBase:  append([]byte(nil), recvMat[32:56]...),
		sendMask:  sMask,
		recvMask:  rMask,
		nonceSize: ns,
	}
	return sc, nil
}

func fillNonce(dst, base []byte, seq uint64, n int) {
	copy(dst[:n], base[:n])
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	off := n - 8
	for i := 0; i < 8; i++ {
		dst[off+i] ^= sb[i]
	}
}

// EncodeChunk seals one stream chunk with a masked 4-byte header [flags(1)|padLenHi(1)|bodyLen(2)]:
//   Wire: [ maskedHdr(4B) ][ AEAD(payload || randPad) ]
func (sc *StreamCipher) EncodeChunk(dst []byte, payload []byte, flags byte, padLen int) ([]byte, error) {
	if len(payload) > MaxCtrlPayload {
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
	var hdr [5]byte
	hdr[0] = flags
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(payload)))
	binary.BigEndian.PutUint16(hdr[3:5], uint16(padLen))

	var masked [5]byte
	sc.sendMask.XORKeyStream(masked[:], hdr[:])

	plainLen := len(payload) + padLen
	overhead := 0
	if sc.sendAEAD != nil {
		overhead = sc.sendAEAD.Overhead()
	}
	need := 5 + plainLen + overhead
	if cap(dst) < need {
		dst = make([]byte, 0, need)
	} else {
		dst = dst[:0]
	}
	dst = append(dst, masked[:]...)

	if sc.sendAEAD == nil {
		dst = append(dst, payload...)
		if padLen > 0 {
			start := len(dst)
			dst = dst[:start+padLen]
			_, _ = rand.Read(dst[start:])
		}
		sc.sendSeq++
		return dst, nil
	}

	var plainBuf []byte
	if padLen == 0 {
		plainBuf = payload
	} else {
		plainBuf = make([]byte, plainLen)
		copy(plainBuf, payload)
		_, _ = rand.Read(plainBuf[len(payload):])
	}
	var nonce [24]byte
	fillNonce(nonce[:], sc.sendBase, sc.sendSeq, sc.nonceSize)
	sc.sendSeq++
	dst = sc.sendAEAD.Seal(dst, nonce[:sc.nonceSize], plainBuf, hdr[:])
	return dst, nil
}

// ReadChunk reads and opens one chunk from r, returning (flags, payload, err).
func (sc *StreamCipher) ReadChunk(r io.Reader, scratch []byte) (byte, []byte, error) {
	var masked [5]byte
	if _, err := io.ReadFull(r, masked[:]); err != nil {
		return 0, nil, err
	}
	var hdr [5]byte
	sc.recvMask.XORKeyStream(hdr[:], masked[:])
	flags := hdr[0]
	payLen := int(binary.BigEndian.Uint16(hdr[1:3]))
	padLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if payLen > MaxCtrlPayload || padLen > MaxChunkPad {
		return 0, nil, ErrInvalidChunk
	}
	overhead := 0
	if sc.recvAEAD != nil {
		overhead = sc.recvAEAD.Overhead()
	}
	wireLen := payLen + padLen + overhead
	if cap(scratch) < wireLen {
		scratch = make([]byte, wireLen)
	} else {
		scratch = scratch[:wireLen]
	}
	if wireLen > 0 {
		if _, err := io.ReadFull(r, scratch); err != nil {
			if errors.Is(err, io.EOF) {
				return 0, nil, io.ErrUnexpectedEOF
			}
			return 0, nil, err
		}
	}
	if sc.recvAEAD == nil {
		sc.recvSeq++
		return flags, scratch[:payLen], nil
	}
	var nonce [24]byte
	fillNonce(nonce[:], sc.recvBase, sc.recvSeq, sc.nonceSize)
	sc.recvSeq++
	plain, err := sc.recvAEAD.Open(scratch[:0], nonce[:sc.nonceSize], scratch, hdr[:])
	if err != nil {
		return 0, nil, ErrInvalidChunk
	}
	if len(plain) < payLen {
		return 0, nil, ErrInvalidChunk
	}
	return flags, plain[:payLen], nil
}

// ---------------------------------------------------------------------------
// VISION OPENING TLS-IN-TLS DE-FINGERPRINTING SHAPER
// ---------------------------------------------------------------------------

// PaddingShaper computes opening TLS-in-TLS de-fingerprinting padding (first 5 chunks)
// and steady-state padding (0B on clean bulk unless stealth/morph requested).
type PaddingShaper struct {
	PaddingMode string
	MorphMode   string
}

// ComputePad returns randomized non-uniform padding for chunk index chunkIdx.
// On packets 0..VisionOpeningPackets-1, always pads TLS-in-TLS opening sizes (96..512B)
// to defeat ML traffic-length classifiers, then drops to 0B for steady-state bulk speed.
func (ps PaddingShaper) ComputePad(chunkIdx uint32, payloadLen int) int {
	if chunkIdx < VisionOpeningPackets {
		if strings.EqualFold(ps.PaddingMode, "off") && strings.EqualFold(ps.MorphMode, "off") {
			return 0
		}
		base := 96 + mathrand.IntN(417) // 96..512 bytes randomized opening schedule
		if payloadLen+base > MaxChunkPayload+MaxChunkPad {
			return 0
		}
		return base
	}
	switch strings.ToLower(strings.TrimSpace(ps.MorphMode)) {
	case "phantom", "https", "video":
		// Target realistic HTTP/video packet buckets without hurting large bulk chunks.
		if payloadLen < 1200 {
			return 64 + mathrand.IntN(256)
		}
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(ps.PaddingMode)) {
	case "stealth", "high":
		if payloadLen < 2048 {
			return 32 + mathrand.IntN(160)
		}
		return 0
	default: // "balanced", "off"
		return 0
	}
}

// LooksLikeInnerTLSAppData reports whether b begins with a TLS 1.2/1.3 Application Data record (0x17 0x03 0x03).
// Used by opt-in Direct Zero-Copy ("Vision") mode to switch safely after inner TLS handshake finishes.
func LooksLikeInnerTLSAppData(b []byte) bool {
	return len(b) >= 5 && b[0] == 0x17 && b[1] == 0x03 && (b[2] == 0x03 || b[2] == 0x01)
}
