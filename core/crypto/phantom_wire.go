package crypto

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"time"
)

// PHANTOM v5 wire packet constants.
const (
	ProtocolVersionV5 byte = 5
	V5HeaderSize           = 12

	// Packet class bits (flags & 0x03)
	V5ClassNormal    byte = 0x00
	V5ClassFEC       byte = 0x01
	V5ClassEarly0RTT byte = 0x02

	// Header flag bits
	V5FlagReliable byte = 0x04 // Payload begins with 8-byte session reliableSeq
	V5FlagBundled  byte = 0x08 // Payload is a FrameBundle of coalesced frames

	// Default automatic symmetric KDF ratchet thresholds (0-RTT, zero extra wire bytes).
	// Tuned with generous 12-step lookahead and 64 MiB / 5m thresholds so multi-carrier bursts
	// and mobile dropouts never desync the 4-bit symEpoch nibble!
	DefaultSymRatchetBytes uint64 = 64 * 1024 * 1024 // 64 MiB
	DefaultSymRatchetAge          = 5 * time.Minute
	maxSymEpochStep               = 12
)

// DeriveSessionCipherV5 derives full PHANTOM v5 session keys including:
//   - per-direction AEAD keys & salts
//   - per-direction symmetric ratchet chain keys
//   - session-constant QUIC-style Header Protection (hpKey) keys (O(1) unmasking)
//   - 32-byte masterSecret for encrypted 0-RTT resumption tickets
func DeriveSessionCipherV5(psk []byte, localPriv, remotePub [KeySize]byte, pqShared []byte, pqLevel string, transcriptHash []byte, sessionID [16]byte, isServer bool, cipherID byte) (*SessionCipher, error) {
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

	lvlTag := "x25519"
	normPQLvl := ""
	if len(pqShared) > 0 {
		if pqLevel == "mlkem1024" || pqLevel == "1024" {
			lvlTag = "mlkem1024"
			normPQLvl = "mlkem1024"
		} else {
			lvlTag = "mlkem768"
			normPQLvl = "mlkem768"
		}
	}
	info := fmt.Sprintf("aether-v5-phantom-%s-c%d-%x", lvlTag, cipherID, transcriptHash)

	// Layout:
	// [0:32]    c2sKey
	// [32:64]   s2cKey
	// [64:80]   c2sSalt
	// [80:96]   s2cSalt
	// [96:128]  c2sChain
	// [128:160] s2cChain
	// [160:192] c2sHP
	// [192:224] s2cHP
	// [224:256] masterSecret
	const totalMat = KeySize*7 + 16*2
	mat, err := hkdf.Key(sha256.New, ikm, sessionID[:], info, totalMat)
	if err != nil {
		return nil, err
	}
	defer clear(mat)

	c2sKey, s2cKey := mat[0:32], mat[32:64]
	c2sSalt, s2cSalt := mat[64:80], mat[80:96]
	c2sChain, s2cChain := mat[96:128], mat[128:160]
	c2sHP, s2cHP := mat[160:192], mat[192:224]
	masterSecret := mat[224:256]

	var sendKey, recvKey, sendSalt, recvSalt, sendChain, recvChain, sendHP, recvHP []byte
	if isServer {
		sendKey, recvKey = s2cKey, c2sKey
		sendSalt, recvSalt = s2cSalt, c2sSalt
		sendChain, recvChain = s2cChain, c2sChain
		sendHP, recvHP = s2cHP, c2sHP
	} else {
		sendKey, recvKey = c2sKey, s2cKey
		sendSalt, recvSalt = c2sSalt, s2cSalt
		sendChain, recvChain = c2sChain, s2cChain
		sendHP, recvHP = c2sHP, s2cHP
	}

	now := time.Now()
	sc := &SessionCipher{
		ProtocolVersion: ProtocolVersionV5,
		CipherID:        cipherID,
		PQActive:        len(pqShared) > 0,
		PQLevel:         normPQLvl,
		TranscriptBound: len(transcriptHash) == 32,
		isServer:        isServer,
		sendEpochStart:  now,
		stagedSendPQ:    make(map[uint32]stagedPQKey, 2),
		stagedRecvPQ:    make(map[uint32]stagedPQKey, 2),
		seenRekeySalt:   make(map[[32]byte]struct{}, 8),
		symRatchetBytes: DefaultSymRatchetBytes,
		symRatchetAge:   DefaultSymRatchetAge,
	}
	copy(sc.masterSecret[:], masterSecret)
	sc.pqRootByGen = map[uint32][KeySize]byte{0: sc.masterSecret}
	copy(sc.sendHPKey[:], sendHP)
	copy(sc.recvHPKey[:], recvHP)
	// Do NOT retain raw gen-0 AEAD keys in sc.sendKey / sc.recvKey for V5 (forward secrecy!).
	copy(sc.sendSalt[:], sendSalt)
	copy(sc.recvSalt[:], recvSalt)
	copy(sc.sendChainKey[:], sendChain)
	copy(sc.recvChainKey[:], recvChain)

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

// IsV5 reports whether this cipher uses PHANTOM v5 encrypted-header framing.
func (sc *SessionCipher) IsV5() bool {
	return sc != nil && sc.ProtocolVersion == ProtocolVersionV5
}

// MasterSecret returns a copy of the 32-byte v5 session master secret (for 0-RTT ticket issuance).
func (sc *SessionCipher) MasterSecret() [KeySize]byte {
	sc.pqRootMu.Lock()
	ms := sc.masterSecret
	sc.pqRootMu.Unlock()
	return ms
}

// RatchetCount returns total symmetric + asymmetric PQ ratchet advancements completed.
func (sc *SessionCipher) RatchetCount() uint64 {
	if sc == nil {
		return 0
	}
	return sc.ratchetCount.Load()
}

// CurrentEpoch returns (sendPQGen, sendSymEpoch) for telemetry.
func (sc *SessionCipher) CurrentEpoch() (uint32, uint32) {
	if sc == nil {
		return 0, 0
	}
	sc.sendMu.RLock()
	pq, sym := sc.sendPQGen, sc.sendSymEpoch
	sc.sendMu.RUnlock()
	return pq, sym
}

// SetSymRatchetThresholds overrides the automatic symmetric ratchet byte/age thresholds (useful for tests).
func (sc *SessionCipher) SetSymRatchetThresholds(maxBytes uint64, maxAge time.Duration) {
	sc.sendMu.Lock()
	if maxBytes > 0 {
		sc.symRatchetBytes = maxBytes
	}
	if maxAge > 0 {
		sc.symRatchetAge = maxAge
	}
	sc.sendMu.Unlock()
}

// applyHeaderMask XORs hdr[0:12] in-place with ChaCha20(hpKey, nonce=sample[0:12], counter=1).
// Stack-only RFC 8439 single-block core: 0 heap allocations per packet, 100% wire-identical to x/crypto/chacha20!
func applyHeaderMask(hpKey *[KeySize]byte, sample []byte, hdr []byte) {
	if len(sample) < 12 || len(hdr) < V5HeaderSize {
		return
	}
	const (
		j0 = 0x61707865
		j1 = 0x3320646e
		j2 = 0x79622d32
		j3 = 0x6b206574
	)
	k0 := binary.LittleEndian.Uint32(hpKey[0:4])
	k1 := binary.LittleEndian.Uint32(hpKey[4:8])
	k2 := binary.LittleEndian.Uint32(hpKey[8:12])
	k3 := binary.LittleEndian.Uint32(hpKey[12:16])
	k4 := binary.LittleEndian.Uint32(hpKey[16:20])
	k5 := binary.LittleEndian.Uint32(hpKey[20:24])
	k6 := binary.LittleEndian.Uint32(hpKey[24:28])
	k7 := binary.LittleEndian.Uint32(hpKey[28:32])
	const c0 uint32 = 1
	n0 := binary.LittleEndian.Uint32(sample[0:4])
	n1 := binary.LittleEndian.Uint32(sample[4:8])
	n2 := binary.LittleEndian.Uint32(sample[8:12])

	x0, x1, x2, x3 := uint32(j0), uint32(j1), uint32(j2), uint32(j3)
	x4, x5, x6, x7 := k0, k1, k2, k3
	x8, x9, x10, x11 := k4, k5, k6, k7
	x12, x13, x14, x15 := c0, n0, n1, n2

	for i := 0; i < 10; i++ {
		// Column rounds
		x0 += x4; x12 = bits.RotateLeft32(x12^x0, 16)
		x8 += x12; x4 = bits.RotateLeft32(x4^x8, 12)
		x0 += x4; x12 = bits.RotateLeft32(x12^x0, 8)
		x8 += x12; x4 = bits.RotateLeft32(x4^x8, 7)

		x1 += x5; x13 = bits.RotateLeft32(x13^x1, 16)
		x9 += x13; x5 = bits.RotateLeft32(x5^x9, 12)
		x1 += x5; x13 = bits.RotateLeft32(x13^x1, 8)
		x9 += x13; x5 = bits.RotateLeft32(x5^x9, 7)

		x2 += x6; x14 = bits.RotateLeft32(x14^x2, 16)
		x10 += x14; x6 = bits.RotateLeft32(x6^x10, 12)
		x2 += x6; x14 = bits.RotateLeft32(x14^x2, 8)
		x10 += x14; x6 = bits.RotateLeft32(x6^x10, 7)

		x3 += x7; x15 = bits.RotateLeft32(x15^x3, 16)
		x11 += x15; x7 = bits.RotateLeft32(x7^x11, 12)
		x3 += x7; x15 = bits.RotateLeft32(x15^x3, 8)
		x11 += x15; x7 = bits.RotateLeft32(x7^x11, 7)

		// Diagonal rounds
		x0 += x5; x15 = bits.RotateLeft32(x15^x0, 16)
		x10 += x15; x5 = bits.RotateLeft32(x5^x10, 12)
		x0 += x5; x15 = bits.RotateLeft32(x15^x0, 8)
		x10 += x15; x5 = bits.RotateLeft32(x5^x10, 7)

		x1 += x6; x12 = bits.RotateLeft32(x12^x1, 16)
		x11 += x12; x6 = bits.RotateLeft32(x6^x11, 12)
		x1 += x6; x12 = bits.RotateLeft32(x12^x1, 8)
		x11 += x12; x6 = bits.RotateLeft32(x6^x11, 7)

		x2 += x7; x13 = bits.RotateLeft32(x13^x2, 16)
		x8 += x13; x7 = bits.RotateLeft32(x7^x8, 12)
		x2 += x7; x13 = bits.RotateLeft32(x13^x2, 8)
		x8 += x13; x7 = bits.RotateLeft32(x7^x8, 7)

		x3 += x4; x14 = bits.RotateLeft32(x14^x3, 16)
		x9 += x14; x4 = bits.RotateLeft32(x4^x9, 12)
		x3 += x4; x14 = bits.RotateLeft32(x14^x3, 8)
		x9 += x14; x4 = bits.RotateLeft32(x4^x9, 7)
	}

	var mask [12]byte
	binary.LittleEndian.PutUint32(mask[0:4], x0+j0)
	binary.LittleEndian.PutUint32(mask[4:8], x1+j1)
	binary.LittleEndian.PutUint32(mask[8:12], x2+j2)
	for i := 0; i < V5HeaderSize; i++ {
		hdr[i] ^= mask[i]
	}
}

func (sc *SessionCipher) nextHeaderNoise() [3]byte {
	v := rand.Uint32()
	return [3]byte{byte(v), byte(v >> 8), byte(v >> 16)}
}

func packV5Header(dst []byte, flags byte, pqGen, symEpoch uint32, seq uint64, noise [3]byte, payloadLen int) {
	// Mix 4 bits of CSPRNG noise into top nibble of flags (flags only uses bits 0..3)
	dst[0] = (flags & 0x0F) | (noise[0] & 0xF0)
	dst[1] = byte(((pqGen & 0x0F) << 4) | (symEpoch & 0x0F))
	// 48-bit big-endian outer packet sequence number
	dst[2] = byte(seq >> 40)
	dst[3] = byte(seq >> 32)
	dst[4] = byte(seq >> 24)
	dst[5] = byte(seq >> 16)
	dst[6] = byte(seq >> 8)
	dst[7] = byte(seq)
	dst[8] = noise[1]
	dst[9] = noise[2]
	binary.BigEndian.PutUint16(dst[10:12], uint16(payloadLen))
}

func unpackV5Header(hdr []byte) (flags byte, pqGenLow, symLow uint8, seq uint64, payloadLen int) {
	flags = hdr[0] & 0x0F
	pqGenLow = (hdr[1] >> 4) & 0x0F
	symLow = hdr[1] & 0x0F
	seq = (uint64(hdr[2]) << 40) |
		(uint64(hdr[3]) << 32) |
		(uint64(hdr[4]) << 24) |
		(uint64(hdr[5]) << 16) |
		(uint64(hdr[6]) << 8) |
		uint64(hdr[7])
	payloadLen = int(binary.BigEndian.Uint16(hdr[10:12]))
	return
}

// SealV5 seals plaintext with PHANTOM v5 encrypted header protection and automatic symmetric KDF ratcheting.
// For CipherNone (tagSize == 0), preserves the 12-byte V5 header (unmasked, 0 AEAD overhead) so V5 SACK,
// Copa pacing, BDP windowing, bundling, and FEC stay 100% active for apples-to-apples speed comparisons.
func (sc *SessionCipher) SealV5(flags byte, plaintext []byte) []byte {
	if !sc.IsV5() {
		return sc.Seal(plaintext)
	}
	buf := make([]byte, V5HeaderSize+len(plaintext), V5HeaderSize+len(plaintext)+sc.tagSize)
	copy(buf[V5HeaderSize:], plaintext)
	return sc.SealV5InPlace(buf, flags, len(plaintext))
}

// SealV5InPlace encrypts plaintext already positioned at buf[V5HeaderSize : V5HeaderSize+plainLen] in-place.
// Caller must guarantee cap(buf) >= V5HeaderSize + plainLen + TagSize.
func (sc *SessionCipher) SealV5InPlace(buf []byte, flags byte, plainLen int) []byte {
	if !sc.IsV5() {
		return sc.SealInPlace(buf, plainLen)
	}
	if plainLen < 0 || plainLen > 65535 {
		return nil
	}

	seq := sc.sendSeq.Add(1) & 0x0000FFFFFFFFFFFF
	if seq == 0 {
		seq = sc.sendSeq.Add(1) & 0x0000FFFFFFFFFFFF
	}

	// CipherNone keeps full V5 header framing (flags, seq, len) without AEAD/header-mask CPU cost.
	if sc.CipherID == CipherNone {
		var plainHdr [V5HeaderSize]byte
		packV5Header(plainHdr[:], flags, 0, 0, seq, [3]byte{}, plainLen)
		copy(buf[:V5HeaderSize], plainHdr[:])
		return buf[:V5HeaderSize+plainLen]
	}

	aead, salt, hpKey, pqGen, symEpoch := sc.acquireSendKeyV5(uint64(plainLen))
	if aead == nil {
		return nil
	}

	var plainHdr [V5HeaderSize]byte
	packV5Header(plainHdr[:], flags, pqGen, symEpoch, seq, sc.nextHeaderNoise(), plainLen)
	copy(buf[:V5HeaderSize], plainHdr[:])

	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]
	fillNonce(nonce, salt, seq)

	// AEAD Seal using plaintext 12-byte header as AAD (authenticates flags, epoch, seq, len!)
	sealed := aead.Seal(buf[:V5HeaderSize], nonce, buf[V5HeaderSize:V5HeaderSize+plainLen], plainHdr[:])

	// QUIC RFC 9001 §5.4 header protection: sample first 12 bytes of the 16-byte AEAD tag
	tagStart := len(sealed) - sc.tagSize
	applyHeaderMask(&hpKey, sealed[tagStart:tagStart+12], sealed[:V5HeaderSize])
	return sealed
}

// OpenV5 decrypts a PHANTOM v5 packet, enforcing O(1) header unmasking, AAD verification,
// automatic symmetric/PQ ratchet synchronization, and RFC 6479 anti-replay.
func (sc *SessionCipher) OpenV5(packet []byte) (byte, []byte, error) {
	if !sc.IsV5() {
		p, err := sc.Open(packet)
		return 0, p, err
	}
	cp := make([]byte, len(packet))
	copy(cp, packet)
	return sc.OpenV5InPlace(cp)
}

// OpenV5InPlace decrypts a PHANTOM v5 packet in-place (zero steady-state allocs).
func (sc *SessionCipher) OpenV5InPlace(packet []byte) (byte, []byte, error) {
	if !sc.IsV5() {
		p, err := sc.OpenInPlace(packet)
		return 0, p, err
	}
	if len(packet) < V5HeaderSize+sc.tagSize {
		return 0, nil, ErrShortMessage
	}

	if sc.CipherID == CipherNone {
		flags, _, _, seq, payloadLen := unpackV5Header(packet[:V5HeaderSize])
		if seq == 0 || payloadLen != len(packet)-V5HeaderSize {
			return 0, nil, ErrDecryptFailed
		}
		if !sc.replay.checkAndMark(seq) {
			return 0, nil, ErrReplayDetected
		}
		return flags, packet[V5HeaderSize:], nil
	}

	// 1. O(1) header unmask using session-constant recvHPKey (snapshotted under recvMu to stay 100% race-free with Zeroize)
	sc.recvMu.RLock()
	hpKey := sc.recvHPKey
	hasRecv := sc.recvAEAD != nil
	sc.recvMu.RUnlock()
	if !hasRecv {
		return 0, nil, ErrDecryptFailed
	}

	tagStart := len(packet) - sc.tagSize
	var plainHdr [V5HeaderSize]byte
	copy(plainHdr[:], packet[:V5HeaderSize])
	applyHeaderMask(&hpKey, packet[tagStart:tagStart+12], plainHdr[:])

	flags, pqGenLow, symLow, seq, payloadLen := unpackV5Header(plainHdr[:])
	if seq == 0 || payloadLen != len(packet)-V5HeaderSize-sc.tagSize {
		return 0, nil, ErrDecryptFailed
	}

	// 2. Resolve exact (pqGen, symEpoch) AEAD key cleanly (fast path, staged PQ promotion, or prev overlap)
	plain, err := sc.openWithEpochV5(packet[V5HeaderSize:], plainHdr[:], seq, pqGenLow, symLow)
	if err != nil {
		return 0, nil, err
	}
	if !sc.replay.checkAndMark(seq) {
		return 0, nil, ErrReplayDetected
	}
	return flags, plain, nil
}

func (sc *SessionCipher) openWithEpochV5(ciphertext, aad []byte, seq uint64, pqGenLow, symLow uint8) ([]byte, error) {
	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]

	// Retry up to 4 times if sibling carriers concurrently promote (recvPQGen, recvSymEpoch)
	// while we are checking staged/forward epochs — eliminates multi-carrier ratchet races!
	for attempt := 0; attempt < 4; attempt++ {
		// Fast path: matches current (recvPQGen, recvSymEpoch)
		sc.recvMu.RLock()
		curPQ := sc.recvPQGen
		curSym := sc.recvSymEpoch
		curAEAD := sc.recvAEAD
		curSalt := sc.recvSalt
		var prevBuf [maxPrevRecvKeys]prevRecvKey
		nPrev := copy(prevBuf[:], sc.recvPrev)
		sc.recvMu.RUnlock()
		if curAEAD == nil {
			return nil, ErrDecryptFailed
		}

		// Lazily check expired prev keys + whether any LIVE prev key collides on (pqGenLow, symLow)
		// so steady-state packets ALWAYS stay zero-copy in-place even after ratcheting!
		var now time.Time
		anyExpired := false
		prevCollides := false
		if nPrev > 0 {
			now = time.Now()
			for i := 0; i < nPrev; i++ {
				pk := prevBuf[i]
				if now.After(pk.until) {
					anyExpired = true
					continue
				}
				if uint8(pk.pqGen&0x0F) == pqGenLow && uint8(pk.symEpoch&0x0F) == symLow {
					prevCollides = true
				}
			}
			if anyExpired {
				sc.pruneExpiredPrevRecv(now)
			}
		}

		if uint8(curPQ&0x0F) == pqGenLow && uint8(curSym&0x0F) == symLow {
			fillNonce(nonce, curSalt, seq)
			if !prevCollides {
				if plain, err := curAEAD.Open(ciphertext[:0], nonce, ciphertext, aad); err == nil {
					return plain, nil
				}
				return nil, ErrDecryptFailed
			}
			if plain, err := curAEAD.Open(nil, nonce, ciphertext, aad); err == nil {
				return plain, nil
			}
		}

		// Check previous retained epochs (multi-carrier out-of-order overlap window)
		if prevCollides {
			for i := 0; i < nPrev; i++ {
				pk := prevBuf[i]
				if now.After(pk.until) {
					continue
				}
				if uint8(pk.pqGen&0x0F) == pqGenLow && uint8(pk.symEpoch&0x0F) == symLow {
					fillNonce(nonce, pk.salt, seq)
					if plain, err := pk.aead.Open(nil, nonce, ciphertext, aad); err == nil {
						return plain, nil
					}
				}
			}
		}

		// Short-lived 0-RTT early data ciphers never ratchet.
		if sc.isEarlyCipher {
			return nil, ErrDecryptFailed
		}

		// Check staged asymmetric PQ ratchet promotion (packet on new PQ gen arrived on sibling carrier!)
		if pqGenLow == uint8((curPQ+1)&0x0F) {
			if plain, ok := sc.tryPromoteAndOpenRecvPQ(curPQ+1, symLow, ciphertext, aad, seq); ok {
				return plain, nil
			}
		}

		// Check forward symmetric KDF ratchet advancement (1..maxSymEpochStep ahead on same PQ gen)
		if uint8(curPQ&0x0F) == pqGenLow {
			diff := int((symLow - uint8(curSym&0x0F)) & 0x0F)
			if diff >= 1 && diff <= maxSymEpochStep {
				if plain, ok := sc.tryAdvanceRecvSymEpoch(curPQ, curSym, uint32(diff), ciphertext, aad, seq); ok {
					return plain, nil
				}
			}
		}

		// If another carrier's readLoop concurrently advanced recvPQGen or recvSymEpoch,
		// re-run once against the freshly promoted current/prev keys instead of failing!
		sc.recvMu.RLock()
		changed := sc.recvPQGen != curPQ || sc.recvSymEpoch != curSym
		sc.recvMu.RUnlock()
		if !changed {
			break
		}
	}

	return nil, ErrDecryptFailed
}

// unused guard to keep cipher import satisfied if refactored
var _ cipher.AEAD
