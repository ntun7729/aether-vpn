package crypto

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

var (
	ErrRatchetNotStaged = errors.New("aether/ratchet: PQ generation not staged")
)

func deriveSymRatchetStep(chainKey [KeySize]byte, cipherID byte, pqGen, symEpoch uint32) (nextChain [KeySize]byte, aead cipher.AEAD, salt [16]byte, err error) {
	info := fmt.Sprintf("aether-v5-sym-ratchet-%d-%d", pqGen, symEpoch)
	mat, err := hkdf.Key(sha256.New, chainKey[:], nil, info, KeySize*2+16)
	if err != nil {
		return
	}
	defer clear(mat)
	copy(nextChain[:], mat[0:KeySize])
	aeadKey := mat[KeySize : KeySize*2]
	copy(salt[:], mat[KeySize*2:KeySize*2+16])
	aead, err = buildAEADForID(cipherID, aeadKey)
	return
}

func derivePQRatchetRoot(curChainKey [KeySize]byte, dhSecret, pqSecret []byte, cipherID byte, newPQGen uint32, dirTag string) (nextChain [KeySize]byte, aead cipher.AEAD, salt [16]byte, err error) {
	ikm := make([]byte, 0, len(curChainKey)+len(dhSecret)+len(pqSecret))
	ikm = append(ikm, curChainKey[:]...)
	ikm = append(ikm, dhSecret...)
	ikm = append(ikm, pqSecret...)
	defer clear(ikm)

	var saltBytes [4]byte
	binary.BigEndian.PutUint32(saltBytes[:], newPQGen)
	info := fmt.Sprintf("aether-v5-pq-ratchet-%s-%d", dirTag, newPQGen)
	mat, err := hkdf.Key(sha256.New, ikm, saltBytes[:], info, KeySize*2+16)
	if err != nil {
		return
	}
	defer clear(mat)
	copy(nextChain[:], mat[0:KeySize])
	aeadKey := mat[KeySize : KeySize*2]
	copy(salt[:], mat[KeySize*2:KeySize*2+16])
	aead, err = buildAEADForID(cipherID, aeadKey)
	return
}

// acquireSendKeyV5 returns the active send AEAD/salt/epoch, automatically advancing the
// zero-RTT symmetric KDF chain whenever epochBytes >= symRatchetBytes or age >= symRatchetAge.
func (sc *SessionCipher) acquireSendKeyV5(addBytes uint64) (cipher.AEAD, [16]byte, uint32, uint32) {
	sc.sendMu.Lock()
	sc.sendEpochBytes += addBytes
	maxB := sc.symRatchetBytes
	if maxB == 0 {
		maxB = DefaultSymRatchetBytes
	}
	maxAge := sc.symRatchetAge
	if maxAge <= 0 {
		maxAge = DefaultSymRatchetAge
	}
	now := time.Now()
	if sc.sendEpochBytes >= maxB || (!sc.sendEpochStart.IsZero() && now.Sub(sc.sendEpochStart) >= maxAge) {
		nextSym := sc.sendSymEpoch + 1
		if nextChain, nextAEAD, nextSalt, err := deriveSymRatchetStep(sc.sendChainKey, sc.CipherID, sc.sendPQGen, nextSym); err == nil {
			sc.sendChainKey = nextChain
			sc.sendAEAD = nextAEAD
			sc.sendSalt = nextSalt
			sc.sendSymEpoch = nextSym
			sc.sendEpochBytes = 0
			sc.sendEpochStart = now
			sc.ratchetCount.Add(1)
		}
	}
	aead := sc.sendAEAD
	salt := sc.sendSalt
	pqGen := sc.sendPQGen
	symEpoch := sc.sendSymEpoch
	sc.sendMu.Unlock()
	return aead, salt, pqGen, symEpoch
}

func (sc *SessionCipher) pushPrevRecvLocked(aead cipher.AEAD, salt [16]byte, pqGen, symEpoch uint32, now time.Time) {
	kept := sc.recvPrev[:0]
	for _, pk := range sc.recvPrev {
		if now.Before(pk.until) {
			kept = append(kept, pk)
		}
	}
	entry := prevRecvKey{
		aead:     aead,
		salt:     salt,
		until:    now.Add(20 * time.Second),
		pqGen:    pqGen,
		symEpoch: symEpoch,
	}
	nextPrev := make([]prevRecvKey, 0, min(len(kept)+1, maxPrevRecvKeys))
	nextPrev = append(nextPrev, entry)
	for _, pk := range kept {
		if len(nextPrev) >= maxPrevRecvKeys {
			break
		}
		nextPrev = append(nextPrev, pk)
	}
	sc.recvPrev = nextPrev
}

// tryAdvanceRecvSymEpoch speculatively derives up to `steps` symmetric KDF epochs ahead,
// verifies AEAD-Open BEFORE committing state (preventing forged-header desync DoS!).
func (sc *SessionCipher) tryAdvanceRecvSymEpoch(expectedPQ, expectedSym, steps uint32, ciphertext, aad []byte, seq uint64) ([]byte, bool) {
	sc.recvMu.Lock()
	defer sc.recvMu.Unlock()
	if sc.recvPQGen != expectedPQ || sc.recvSymEpoch != expectedSym {
		return nil, false
	}

	chain := sc.recvChainKey
	type derivedStep struct {
		chain    [KeySize]byte
		aead     cipher.AEAD
		salt     [16]byte
		symEpoch uint32
	}
	var history [maxSymEpochStep]derivedStep
	for i := uint32(1); i <= steps; i++ {
		nc, na, ns, err := deriveSymRatchetStep(chain, sc.CipherID, sc.recvPQGen, sc.recvSymEpoch+i)
		if err != nil {
			return nil, false
		}
		chain = nc
		history[i-1] = derivedStep{chain: nc, aead: na, salt: ns, symEpoch: sc.recvSymEpoch + i}
	}

	target := history[steps-1]
	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]
	fillNonce(nonce, target.salt, seq)
	plain, err := target.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, false // Forged packet: do NOT mutate recv state!
	}

	// Authenticated! Retain old epoch + any skipped intermediate epochs for 12s overlap.
	now := time.Now()
	sc.pushPrevRecvLocked(sc.recvAEAD, sc.recvSalt, sc.recvPQGen, sc.recvSymEpoch, now)
	for i := uint32(0); i+1 < steps; i++ {
		sc.pushPrevRecvLocked(history[i].aead, history[i].salt, sc.recvPQGen, history[i].symEpoch, now)
	}
	sc.recvChainKey = target.chain
	sc.recvAEAD = target.aead
	sc.recvSalt = target.salt
	sc.recvSymEpoch = target.symEpoch
	sc.ratchetCount.Add(1)
	return plain, true
}

// StagePQAsymmetricRatchet mixes fresh ephemeral X25519 + ML-KEM shared secrets into BOTH
// directions' staged next PQ generation (`newPQGen`) with forward-secret root-key chaining.
// Both client and server call this after exchanging FrameRatchetInit / FrameRatchetAck.
func (sc *SessionCipher) StagePQAsymmetricRatchet(newPQGen uint32, dhSecret, pqSecret []byte) error {
	if !sc.IsV5() || sc.CipherID == CipherNone {
		return nil
	}
	sendDir, recvDir := "c2s", "s2c"
	if sc.isServer {
		sendDir, recvDir = "s2c", "c2s"
	}

	// Chain from the previous PQ generation's forward-secret root key (gen 0 = masterSecret),
	// so compromising memory later can NEVER recover past PQ generations (true forward secrecy + PCS)!
	sc.pqRootMu.Lock()
	if sc.pqRootByGen == nil {
		sc.pqRootByGen = map[uint32][KeySize]byte{0: sc.masterSecret}
	}
	prevRoot, ok := sc.pqRootByGen[newPQGen-1]
	if !ok {
		prevRoot = sc.masterSecret
	}
	sc.pqRootMu.Unlock()

	sChain, sAEAD, sSalt, err := derivePQRatchetRoot(prevRoot, dhSecret, pqSecret, sc.CipherID, newPQGen, sendDir)
	if err != nil {
		return err
	}
	rChain, rAEAD, rSalt, err := derivePQRatchetRoot(prevRoot, dhSecret, pqSecret, sc.CipherID, newPQGen, recvDir)
	if err != nil {
		return err
	}
	// Derive next chained PQ root key and wipe superseded roots older than newPQGen-1.
	nextRoot, _, _, err := derivePQRatchetRoot(prevRoot, dhSecret, pqSecret, sc.CipherID, newPQGen, "root")
	if err != nil {
		return err
	}
	sc.pqRootMu.Lock()
	sc.pqRootByGen[newPQGen] = nextRoot
	for g, old := range sc.pqRootByGen {
		if g+1 < newPQGen {
			clear(old[:])
			delete(sc.pqRootByGen, g)
		}
	}
	sc.pqRootMu.Unlock()

	now := time.Now()
	sc.sendMu.Lock()
	if sc.stagedSendPQ == nil {
		sc.stagedSendPQ = make(map[uint32]stagedPQKey, 2)
	}
	sc.stagedSendPQ[newPQGen] = stagedPQKey{chainKey: sChain, aead: sAEAD, salt: sSalt, stagedAt: now}
	sc.sendMu.Unlock()

	sc.recvMu.Lock()
	if sc.stagedRecvPQ == nil {
		sc.stagedRecvPQ = make(map[uint32]stagedPQKey, 2)
	}
	sc.stagedRecvPQ[newPQGen] = stagedPQKey{chainKey: rChain, aead: rAEAD, salt: rSalt, stagedAt: now}
	sc.recvMu.Unlock()
	return nil
}

// CommitSendPQRatchet atomically switches the send direction to the staged `newPQGen` (symEpoch=0).
// Caller should flush FrameRatchetCommit on all active carriers immediately prior to calling this.
func (sc *SessionCipher) CommitSendPQRatchet(newPQGen uint32) error {
	if !sc.IsV5() || sc.CipherID == CipherNone {
		return nil
	}
	sc.sendMu.Lock()
	defer sc.sendMu.Unlock()
	st, ok := sc.stagedSendPQ[newPQGen]
	if !ok {
		return ErrRatchetNotStaged
	}
	delete(sc.stagedSendPQ, newPQGen)
	sc.sendChainKey = st.chainKey
	sc.sendAEAD = st.aead
	sc.sendSalt = st.salt
	sc.sendPQGen = newPQGen
	sc.sendSymEpoch = 0
	sc.sendEpochBytes = 0
	sc.sendEpochStart = time.Now()
	sc.ratchetCount.Add(1)
	sc.rekeyCount.Add(1)
	return nil
}

// PromoteRecvPQRatchet explicitly promotes a staged receive PQ generation (called on FrameRatchetCommit).
// Idempotent if a sibling-carrier packet already auto-promoted `newPQGen`.
func (sc *SessionCipher) PromoteRecvPQRatchet(newPQGen uint32) error {
	if !sc.IsV5() || sc.CipherID == CipherNone {
		return nil
	}
	sc.recvMu.Lock()
	defer sc.recvMu.Unlock()
	if sc.recvPQGen >= newPQGen {
		return nil
	}
	st, ok := sc.stagedRecvPQ[newPQGen]
	if !ok {
		return ErrRatchetNotStaged
	}
	delete(sc.stagedRecvPQ, newPQGen)
	sc.pushPrevRecvLocked(sc.recvAEAD, sc.recvSalt, sc.recvPQGen, sc.recvSymEpoch, time.Now())
	sc.recvChainKey = st.chainKey
	sc.recvAEAD = st.aead
	sc.recvSalt = st.salt
	sc.recvPQGen = newPQGen
	sc.recvSymEpoch = 0
	sc.ratchetCount.Add(1)
	return nil
}

// tryPromoteAndOpenRecvPQ handles cross-carrier overtaking cleanly: if a data packet encrypted
// under staged `targetPQGen` arrives on Carrier B before FrameRatchetCommit arrives on Carrier A,
// verify AEAD-Open with the staged key first and atomically promote recv state!
func (sc *SessionCipher) tryPromoteAndOpenRecvPQ(targetPQGen uint32, symLow uint8, ciphertext, aad []byte, seq uint64) ([]byte, bool) {
	sc.recvMu.Lock()
	defer sc.recvMu.Unlock()
	st, ok := sc.stagedRecvPQ[targetPQGen]
	if !ok {
		return nil, false
	}

	testAEAD := st.aead
	testSalt := st.salt
	testChain := st.chainKey
	targetSym := uint32(0)

	type skippedSym struct {
		aead     cipher.AEAD
		salt     [16]byte
		symEpoch uint32
	}
	var skipped []skippedSym

	// Also allow 1..maxSymEpochStep symmetric advances inside the new PQ generation,
	// retaining skipped intermediate epochs (0..symLow-1) so sibling carriers don't drop!
	if symLow > 0 && symLow <= maxSymEpochStep {
		skipped = append(skipped, skippedSym{aead: testAEAD, salt: testSalt, symEpoch: 0})
		for i := uint32(1); i <= uint32(symLow); i++ {
			nc, na, ns, err := deriveSymRatchetStep(testChain, sc.CipherID, targetPQGen, i)
			if err != nil {
				return nil, false
			}
			if i < uint32(symLow) {
				skipped = append(skipped, skippedSym{aead: na, salt: ns, symEpoch: i})
			}
			testChain, testAEAD, testSalt, targetSym = nc, na, ns, i
		}
	}

	var nonceBuf [24]byte
	nonce := nonceBuf[:sc.nonceSize]
	fillNonce(nonce, testSalt, seq)
	plain, err := testAEAD.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, false
	}

	now := time.Now()
	delete(sc.stagedRecvPQ, targetPQGen)
	sc.pushPrevRecvLocked(sc.recvAEAD, sc.recvSalt, sc.recvPQGen, sc.recvSymEpoch, now)
	for _, sk := range skipped {
		sc.pushPrevRecvLocked(sk.aead, sk.salt, targetPQGen, sk.symEpoch, now)
	}
	sc.recvChainKey = testChain
	sc.recvAEAD = testAEAD
	sc.recvSalt = testSalt
	sc.recvPQGen = targetPQGen
	sc.recvSymEpoch = targetSym
	sc.ratchetCount.Add(1)
	return plain, true
}
