package phantom

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/aether-vpn/aether/core/carrier"
)

const (
	ProtocolVersion byte = 0x02 // Standalone PHANTOM v2 wire protocol

	ModeNewSession byte = 0x00
	ModeAttachLane byte = 0x01
	ModeZeroRTT    byte = 0x02

	HSFlagPQ768   byte = 0x01
	HSFlagPQ1024  byte = 0x02
	HSFlagTicket  byte = 0x04

	HSStatusOK          byte = 0x00
	HSStatusUnknownSess byte = 0x01
	HSStatusEarlyAccept byte = 0x02

	maxHandshakeSkew = 120 * time.Second
	maxPrologueInner = 4096
	ticketTTL        = 24 * time.Hour
)

var (
	ErrAuthFailed     = errors.New("phantom: handshake authentication failed")
	ErrReplayDetected = errors.New("phantom: handshake replay detected")
	ErrUnknownSession = errors.New("phantom: unknown session on attach")
)

// HandshakeConfig controls cipher, Post-Quantum level, 0-RTT ticket, and per-session runtime tuning.
type HandshakeConfig struct {
	PSK      []byte
	CipherID byte
	PQLevel  string                // "1024", "768", or "off"
	Tuning   carrier.RuntimeTuning // Optional v15 authenticated per-session runtime tuning
}

// SessionKeys holds transcript-bound directional keys and the forward-secret ratchet root.
type SessionKeys struct {
	C2SSecret   [32]byte
	S2CSecret   [32]byte
	RatchetRoot [32]byte
	CipherID    byte
	PQActive    bool
	PQLevel     string
	ZeroRTTUsed bool
}

// ClientPrologueState holds ephemeral secrets for completing a client handshake.
type ClientPrologueState struct {
	SessionID   [16]byte
	LaneID      uint32
	CipherID    byte
	Mode        byte
	ClientSalt  [24]byte
	ClientInner []byte
	EphemeralDH *ecdh.PrivateKey
	DK768       *mlkem.DecapsulationKey768
	DK1024      *mlkem.DecapsulationKey1024
	PQLevel     string
	ResumedRoot [32]byte
	HasTicket   bool
}

// DecodedPrologue is the verified plaintext extracted by the server from an opaque client prologue.
type DecodedPrologue struct {
	Mode         byte
	CipherID     byte
	SessionID    [16]byte
	LaneID       uint32
	ClientSalt   [24]byte
	ClientInner  []byte
	ClientPub    [32]byte
	PQLevel      string
	PQEncapKey   []byte
	Ticket       []byte
	TimestampSec int64
	Tuning       carrier.RuntimeTuning
}

func derivePrologueKeyAndMask(psk, salt []byte, label string) (aeadKey [32]byte, lenMask [2]byte) {
	r := hkdf.New(sha256.New, psk, salt, []byte(label))
	var out [34]byte
	_, _ = io.ReadFull(r, out[:])
	copy(aeadKey[:], out[:32])
	copy(lenMask[:], out[32:34])
	return
}

// BuildClientPrologue creates a 100% opaque, uniform-random-looking authenticated prologue.
// Every byte on the wire (including length, version, timestamp, PQ key & ticket) is encrypted.
func BuildClientPrologue(
	cfg HandshakeConfig,
	mode byte,
	sessionID [16]byte,
	laneID uint32,
	ticket []byte,
	resumedRoot [32]byte,
) ([]byte, *ClientPrologueState, error) {
	if len(cfg.PSK) == 0 {
		return nil, nil, ErrAuthFailed
	}

	privDH, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	pqLvl := strings.ToLower(strings.TrimSpace(cfg.PQLevel))
	var pqFlags byte
	var pqEncap []byte
	var dk768 *mlkem.DecapsulationKey768
	var dk1024 *mlkem.DecapsulationKey1024

	if mode != ModeAttachLane {
		switch pqLvl {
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
		pqLvl = "off"
	}

	useTicket := mode == ModeZeroRTT && len(ticket) > 0 && len(ticket) <= 512
	if useTicket {
		pqFlags |= HSFlagTicket
	} else if mode == ModeZeroRTT {
		mode = ModeNewSession
	}

	var padSeed [1]byte
	_, _ = rand.Read(padSeed[:])
	padLen := 24 + int(padSeed[0]%73) // 24..96 bytes random prologue padding

	// Inner layout:
	// Ver(1) | Mode(1) | Flags(1) | CipherID(1) | Timestamp(8) | SessionID(16) | LaneID(4) |
	// ClientPub(32) | PQLen(2) | PQEncap | TicketLen(2) | Ticket | PadLen(1) | Pad
	innerSize := 1 + 1 + 1 + 1 + 8 + 16 + 4 + 32 + 2 + len(pqEncap) + 2 + len(ticket) + 1 + padLen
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
	binary.BigEndian.PutUint32(inner[off:off+4], laneID)
	off += 4
	copy(inner[off:off+32], privDH.PublicKey().Bytes())
	off += 32
	binary.BigEndian.PutUint16(inner[off:off+2], uint16(len(pqEncap)))
	off += 2
	copy(inner[off:off+len(pqEncap)], pqEncap)
	off += len(pqEncap)
	if useTicket {
		binary.BigEndian.PutUint16(inner[off:off+2], uint16(len(ticket)))
		off += 2
		copy(inner[off:off+len(ticket)], ticket)
		off += len(ticket)
	} else {
		binary.BigEndian.PutUint16(inner[off:off+2], 0)
		off += 2
	}
	inner[off] = byte(padLen)
	off++
	_, _ = rand.Read(inner[off : off+padLen])
	if cfg.Tuning.Present && padLen >= 12 {
		slot := carrier.SealTuningSlot(cfg.PSK, inner[:64], cfg.Tuning)
		copy(inner[off:off+12], slot[:])
	}

	var salt [24]byte
	_, _ = rand.Read(salt[:])

	key, lenMask := derivePrologueKeyAndMask(cfg.PSK, salt[:], "phantom-v2-hs-c2s")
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

	st := &ClientPrologueState{
		SessionID:   sessionID,
		LaneID:      laneID,
		CipherID:    cfg.CipherID,
		Mode:        mode,
		ClientSalt:  salt,
		ClientInner: inner,
		EphemeralDH: privDH,
		DK768:       dk768,
		DK1024:      dk1024,
		PQLevel:     pqLvl,
		ResumedRoot: resumedRoot,
		HasTicket:   useTicket,
	}
	return wire, st, nil
}

// ParseClientPrologue authenticates, decrypts, checks clock skew and replay guard on a client prologue.
func ParseClientPrologue(wire, psk []byte, replay *ReplayCache) (DecodedPrologue, error) {
	if len(psk) == 0 || len(wire) < 24+2+chacha20poly1305.Overhead+68 {
		return DecodedPrologue{}, ErrAuthFailed
	}
	var salt [24]byte
	copy(salt[:], wire[:24])
	key, lenMask := derivePrologueKeyAndMask(psk, salt[:], "phantom-v2-hs-c2s")

	rawLen := binary.BigEndian.Uint16([]byte{wire[24] ^ lenMask[0], wire[25] ^ lenMask[1]})
	if int(rawLen) < 68 || int(rawLen) > maxPrologueInner || len(wire) != 24+2+int(rawLen)+chacha20poly1305.Overhead {
		return DecodedPrologue{}, ErrAuthFailed
	}

	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return DecodedPrologue{}, ErrAuthFailed
	}
	inner, err := aead.Open(nil, salt[:], wire[26:], wire[24:26])
	if err != nil || len(inner) != int(rawLen) {
		return DecodedPrologue{}, ErrAuthFailed
	}

	if inner[0] != ProtocolVersion {
		return DecodedPrologue{}, ErrAuthFailed
	}
	mode := inner[1]
	flags := inner[2]
	cipherID := inner[3]
	if cipherID > CipherNone {
		return DecodedPrologue{}, ErrAuthFailed
	}
	ts := int64(binary.BigEndian.Uint64(inner[4:12]))
	now := time.Now().Unix()
	skew := int64(maxHandshakeSkew / time.Second)
	if ts < now-skew || ts > now+skew {
		return DecodedPrologue{}, ErrAuthFailed
	}
	if replay != nil && !replay.CheckAndAdd(salt) {
		return DecodedPrologue{}, ErrReplayDetected
	}

	var sid [16]byte
	copy(sid[:], inner[12:28])
	laneID := binary.BigEndian.Uint32(inner[28:32])
	var cpub [32]byte
	copy(cpub[:], inner[32:64])

	off := 64
	if off+2 > len(inner) {
		return DecodedPrologue{}, ErrAuthFailed
	}
	pqLen := int(binary.BigEndian.Uint16(inner[off : off+2]))
	off += 2
	if off+pqLen+2 > len(inner) {
		return DecodedPrologue{}, ErrAuthFailed
	}
	var pqKey []byte
	if pqLen > 0 {
		pqKey = append([]byte(nil), inner[off:off+pqLen]...)
	}
	off += pqLen

	ticketLen := int(binary.BigEndian.Uint16(inner[off : off+2]))
	off += 2
	if off+ticketLen+1 > len(inner) {
		return DecodedPrologue{}, ErrAuthFailed
	}
	var ticket []byte
	if ticketLen > 0 {
		ticket = append([]byte(nil), inner[off:off+ticketLen]...)
	}
	off += ticketLen

	padLen := int(inner[off])
	off++
	if off+padLen != len(inner) {
		return DecodedPrologue{}, ErrAuthFailed
	}
	var tuning carrier.RuntimeTuning
	if padLen >= 12 {
		if rt, ok := carrier.OpenTuningSlot(psk, inner[:64], inner[off:off+12]); ok {
			tuning = rt
		}
	}

	pqLevel := "off"
	if flags&HSFlagPQ1024 != 0 && len(pqKey) == mlkem.EncapsulationKeySize1024 {
		pqLevel = "1024"
	} else if flags&HSFlagPQ768 != 0 && len(pqKey) == mlkem.EncapsulationKeySize768 {
		pqLevel = "768"
	} else if len(pqKey) > 0 {
		return DecodedPrologue{}, ErrAuthFailed
	}

	return DecodedPrologue{
		Mode:         mode,
		CipherID:     cipherID,
		SessionID:    sid,
		LaneID:       laneID,
		ClientSalt:   salt,
		ClientInner:  inner,
		ClientPub:    cpub,
		PQLevel:      pqLevel,
		PQEncapKey:   pqKey,
		Ticket:       ticket,
		TimestampSec: ts,
		Tuning:       tuning,
	}, nil
}

// BuildServerResponse completes the server side of the Noise PQ handshake and emits
// an opaque, uniform-random encrypted response + derived directional session keys.
func BuildServerResponse(
	dp DecodedPrologue,
	psk []byte,
	status byte,
	tickets *TicketVault,
) ([]byte, SessionKeys, error) {
	srvDH, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, SessionKeys{}, err
	}

	var pqCT []byte
	var pqSS []byte
	pqActive := false
	if status == HSStatusOK && dp.Mode != ModeAttachLane {
		switch dp.PQLevel {
		case "1024":
			ek, err := mlkem.NewEncapsulationKey1024(dp.PQEncapKey)
			if err != nil {
				return nil, SessionKeys{}, ErrAuthFailed
			}
			pqSS, pqCT = ek.Encapsulate()
			pqActive = true
		case "768":
			ek, err := mlkem.NewEncapsulationKey768(dp.PQEncapKey)
			if err != nil {
				return nil, SessionKeys{}, ErrAuthFailed
			}
			pqSS, pqCT = ek.Encapsulate()
			pqActive = true
		}
	}

	var resumedRoot [32]byte
	zeroRTTAccepted := false
	if status == HSStatusOK && dp.Mode == ModeZeroRTT && len(dp.Ticket) > 0 && tickets != nil {
		if root, ok := tickets.Open(dp.Ticket); ok {
			resumedRoot = root
			zeroRTTAccepted = true
			status = HSStatusEarlyAccept
		}
	}

	var padSeed [1]byte
	_, _ = rand.Read(padSeed[:])
	padLen := 16 + int(padSeed[0]%49) // 16..64B random padding

	// Response inner: Status(1) | ServerPub(32) | PQCTLen(2) | PQCT | PadLen(1) | Pad
	inner := make([]byte, 1+32+2+len(pqCT)+1+padLen)
	off := 0
	inner[off] = status
	off++
	copy(inner[off:off+32], srvDH.PublicKey().Bytes())
	off += 32
	binary.BigEndian.PutUint16(inner[off:off+2], uint16(len(pqCT)))
	off += 2
	copy(inner[off:off+len(pqCT)], pqCT)
	off += len(pqCT)
	inner[off] = byte(padLen)
	off++
	_, _ = rand.Read(inner[off : off+padLen])

	var srvSalt [24]byte
	_, _ = rand.Read(srvSalt[:])

	bothSalts := make([]byte, 48)
	copy(bothSalts[:24], dp.ClientSalt[:])
	copy(bothSalts[24:], srvSalt[:])
	key, lenMask := derivePrologueKeyAndMask(psk, bothSalts, "phantom-v2-hs-s2c")
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, SessionKeys{}, err
	}

	var encLen [2]byte
	binary.BigEndian.PutUint16(encLen[:], uint16(len(inner)))
	encLen[0] ^= lenMask[0]
	encLen[1] ^= lenMask[1]

	wire := make([]byte, 24+2+len(inner)+aead.Overhead())
	copy(wire[:24], srvSalt[:])
	copy(wire[24:26], encLen[:])
	aead.Seal(wire[26:26], srvSalt[:], inner, encLen[:])

	if status == HSStatusUnknownSess {
		return wire, SessionKeys{}, nil
	}

	var keys SessionKeys
	if dp.Mode != ModeAttachLane {
		cPubKey, err := ecdh.X25519().NewPublicKey(dp.ClientPub[:])
		if err != nil {
			return nil, SessionKeys{}, ErrAuthFailed
		}
		dhShared, err := srvDH.ECDH(cPubKey)
		if err != nil {
			return nil, SessionKeys{}, ErrAuthFailed
		}
		keys = deriveSessionKeys(
			psk,
			dp.ClientSalt,
			dp.ClientInner,
			srvSalt,
			inner,
			dhShared,
			pqSS,
			resumedRoot,
			zeroRTTAccepted,
			dp.CipherID,
			pqActive,
			dp.PQLevel,
		)
	}
	return wire, keys, nil
}

// ParseServerResponse verifies the opaque server handshake response and derives matching SessionKeys.
func ParseServerResponse(wire, psk []byte, st *ClientPrologueState) (byte, SessionKeys, error) {
	if len(wire) < 24+2+chacha20poly1305.Overhead+36 {
		return 0, SessionKeys{}, ErrAuthFailed
	}
	var srvSalt [24]byte
	copy(srvSalt[:], wire[:24])
	bothSalts := make([]byte, 48)
	copy(bothSalts[:24], st.ClientSalt[:])
	copy(bothSalts[24:], srvSalt[:])

	key, lenMask := derivePrologueKeyAndMask(psk, bothSalts, "phantom-v2-hs-s2c")
	rawLen := binary.BigEndian.Uint16([]byte{wire[24] ^ lenMask[0], wire[25] ^ lenMask[1]})
	if int(rawLen) < 36 || int(rawLen) > maxPrologueInner || len(wire) != 24+2+int(rawLen)+chacha20poly1305.Overhead {
		return 0, SessionKeys{}, ErrAuthFailed
	}

	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return 0, SessionKeys{}, ErrAuthFailed
	}
	inner, err := aead.Open(nil, srvSalt[:], wire[26:], wire[24:26])
	if err != nil || len(inner) != int(rawLen) {
		return 0, SessionKeys{}, ErrAuthFailed
	}

	status := inner[0]
	if status == HSStatusUnknownSess {
		return status, SessionKeys{}, ErrUnknownSession
	}
	if status != HSStatusOK && status != HSStatusEarlyAccept {
		return status, SessionKeys{}, ErrAuthFailed
	}
	if st.Mode == ModeAttachLane {
		return status, SessionKeys{CipherID: st.CipherID}, nil
	}

	var srvPubBytes [32]byte
	copy(srvPubBytes[:], inner[1:33])
	pqCTLen := int(binary.BigEndian.Uint16(inner[33:35]))
	if 35+pqCTLen+1 > len(inner) {
		return 0, SessionKeys{}, ErrAuthFailed
	}
	pqCT := inner[35 : 35+pqCTLen]

	var pqSS []byte
	pqActive := false
	if pqCTLen > 0 {
		switch {
		case st.DK1024 != nil && pqCTLen == mlkem.CiphertextSize1024:
			ss, err := st.DK1024.Decapsulate(pqCT)
			if err != nil {
				return 0, SessionKeys{}, ErrAuthFailed
			}
			pqSS = ss
			pqActive = true
		case st.DK768 != nil && pqCTLen == mlkem.CiphertextSize768:
			ss, err := st.DK768.Decapsulate(pqCT)
			if err != nil {
				return 0, SessionKeys{}, ErrAuthFailed
			}
			pqSS = ss
			pqActive = true
		default:
			return 0, SessionKeys{}, ErrAuthFailed
		}
	}

	srvPubKey, err := ecdh.X25519().NewPublicKey(srvPubBytes[:])
	if err != nil {
		return 0, SessionKeys{}, ErrAuthFailed
	}
	dhShared, err := st.EphemeralDH.ECDH(srvPubKey)
	if err != nil {
		return 0, SessionKeys{}, ErrAuthFailed
	}

	zeroRTTAccepted := status == HSStatusEarlyAccept && st.HasTicket
	keys := deriveSessionKeys(
		psk,
		st.ClientSalt,
		st.ClientInner,
		srvSalt,
		inner,
		dhShared,
		pqSS,
		st.ResumedRoot,
		zeroRTTAccepted,
		st.CipherID,
		pqActive,
		st.PQLevel,
	)
	return status, keys, nil
}

func deriveSessionKeys(
	psk []byte,
	clientSalt [24]byte,
	clientInner []byte,
	serverSalt [24]byte,
	serverInner []byte,
	dhShared []byte,
	pqShared []byte,
	resumedRoot [32]byte,
	useResumed bool,
	cipherID byte,
	pqActive bool,
	pqLevel string,
) SessionKeys {
	th := sha256.New()
	th.Write([]byte("phantom-v2-transcript"))
	th.Write(clientSalt[:])
	th.Write(clientInner)
	th.Write(serverSalt[:])
	th.Write(serverInner)
	transcript := th.Sum(nil)

	pskSum := sha256.Sum256(psk)
	ikm := make([]byte, 0, len(dhShared)+32+len(pqShared)+32)
	ikm = append(ikm, dhShared...)
	ikm = append(ikm, pskSum[:]...)
	if len(pqShared) > 0 {
		ikm = append(ikm, pqShared...)
	}
	if useResumed {
		ikm = append(ikm, resumedRoot[:]...)
	}

	r := hkdf.New(sha256.New, ikm, transcript, []byte("phantom-v2-session-keys"))
	var out [96]byte
	_, _ = io.ReadFull(r, out[:])

	var sk SessionKeys
	copy(sk.C2SSecret[:], out[0:32])
	copy(sk.S2CSecret[:], out[32:64])
	copy(sk.RatchetRoot[:], out[64:96])
	sk.CipherID = cipherID
	sk.PQActive = pqActive
	sk.PQLevel = pqLevel
	sk.ZeroRTTUsed = useResumed
	return sk
}

// DeriveRatchetStep mixes a fresh DH shared secret into the current RatchetRoot to produce
// next-epoch directional secrets and next RatchetRoot with full forward secrecy.
func DeriveRatchetStep(root [32]byte, dhShared []byte, epoch uint32) (c2s, s2c, nextRoot [32]byte) {
	return DerivePQRatchetStep(root, dhShared, nil, epoch)
}

// DerivePQRatchetStep mixes fresh ephemeral X25519 + optional Post-Quantum ML-KEM shared secrets
// into the current RatchetRoot for Hybrid Post-Quantum Double-Ratchet forward secrecy + PCS.
// When len(pqShared) == 0, output is byte-for-byte identical to DeriveRatchetStep.
func DerivePQRatchetStep(root [32]byte, dhShared, pqShared []byte, epoch uint32) (c2s, s2c, nextRoot [32]byte) {
	var epBuf [4]byte
	binary.BigEndian.PutUint32(epBuf[:], epoch)
	ikm := make([]byte, 0, 32+len(dhShared)+len(pqShared))
	ikm = append(ikm, root[:]...)
	ikm = append(ikm, dhShared...)
	if len(pqShared) > 0 {
		ikm = append(ikm, pqShared...)
	}
	defer clear(ikm)
	info := "phantom-v2-ratchet"
	if len(pqShared) > 0 {
		info = "phantom-v2-pq-ratchet"
	}
	r := hkdf.New(sha256.New, ikm, epBuf[:], []byte(info))
	var out [96]byte
	_, _ = io.ReadFull(r, out[:])
	copy(c2s[:], out[0:32])
	copy(s2c[:], out[32:64])
	copy(nextRoot[:], out[64:96])
	clear(out[:])
	return
}

// ReplayCache is a bounded anti-replay set for 24-byte handshake salts.
type ReplayCache struct {
	mu      sync.Mutex
	entries map[[24]byte]int64
	lastGC  int64
}

func NewReplayCache() *ReplayCache {
	return &ReplayCache{entries: make(map[[24]byte]int64, 256)}
}

// CheckAndAdd returns true if salt is fresh and records it; returns false on replay.
func (rc *ReplayCache) CheckAndAdd(salt [24]byte) bool {
	now := time.Now().Unix()
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if _, exists := rc.entries[salt]; exists {
		return false
	}
	if len(rc.entries) >= 8192 || now-rc.lastGC > 60 {
		cutoff := now - int64(2*maxHandshakeSkew/time.Second)
		for k, ts := range rc.entries {
			if ts < cutoff {
				delete(rc.entries, k)
			}
		}
		rc.lastGC = now
	}
	rc.entries[salt] = now
	return true
}

// TicketVault seals and opens deterministic PSK-derived server 0-RTT resumption tickets
// (surviving server restarts & multi-replica failover) with bounded single-use replay protection.
type TicketVault struct {
	mu     sync.Mutex
	secret [32]byte
	used   map[[24]byte]int64
	lastGC int64
}

func NewTicketVault(psk []byte) *TicketVault {
	tv := &TicketVault{
		used: make(map[[24]byte]int64, 128),
	}
	// Deterministic PSK-derived vault key so 0-RTT tickets survive Railway redeploys & multi-replica failover!
	r := hkdf.New(sha256.New, psk, []byte("aether-phantom-vault-salt-v2"), []byte("phantom-v2-ticket-vault"))
	_, _ = io.ReadFull(r, tv.secret[:])
	return tv
}

// Issue seals a session's RatchetRoot with an expiration timestamp into a compact opaque ticket.
func (tv *TicketVault) Issue(root [32]byte) []byte {
	tv.mu.Lock()
	key := tv.secret
	tv.mu.Unlock()
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil
	}
	var nonce [24]byte
	_, _ = rand.Read(nonce[:])
	var pt [40]byte
	binary.BigEndian.PutUint64(pt[:8], uint64(time.Now().Add(ticketTTL).Unix()))
	copy(pt[8:40], root[:])
	out := make([]byte, 24+40+aead.Overhead())
	copy(out[:24], nonce[:])
	aead.Seal(out[24:24], nonce[:], pt[:], nil)
	return out
}

// Open verifies, unseals, and burns (single-use) a 0-RTT ticket, returning the stored RatchetRoot if unexpired.
func (tv *TicketVault) Open(blob []byte) ([32]byte, bool) {
	var zero [32]byte
	if len(blob) != 24+40+chacha20poly1305.Overhead {
		return zero, false
	}
	var nonceKey [24]byte
	copy(nonceKey[:], blob[:24])

	tv.mu.Lock()
	key := tv.secret
	tv.mu.Unlock()

	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return zero, false
	}
	pt, err := aead.Open(nil, blob[:24], blob[24:], nil)
	if err != nil || len(pt) != 40 {
		return zero, false
	}
	now := time.Now().Unix()
	exp := int64(binary.BigEndian.Uint64(pt[:8]))
	if now > exp {
		return zero, false
	}

	// Single-use anti-replay check (bounded with expired/oldest eviction)
	tv.mu.Lock()
	if tv.used == nil {
		tv.used = make(map[[24]byte]int64, 128)
	}
	if _, dup := tv.used[nonceKey]; dup {
		tv.mu.Unlock()
		return zero, false
	}
	if len(tv.used) >= 4096 || now-tv.lastGC > 300 {
		for k, e := range tv.used {
			if now > e {
				delete(tv.used, k)
			}
		}
		if len(tv.used) >= 8192 {
			evict := 2048
			for k := range tv.used {
				delete(tv.used, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
		tv.lastGC = now
	}
	tv.used[nonceKey] = exp
	tv.mu.Unlock()

	var root [32]byte
	copy(root[:], pt[8:40])
	return root, true
}
