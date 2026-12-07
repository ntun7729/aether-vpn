package crypto

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	TicketTTL         = 1 * time.Hour
	ticketPlainSize   = 32 + 1 + 1 + 8 + 16 // masterSecret(32) + cipherID(1) + pqFlag(1) + issuedAt(8) + ticketID(16) = 58B
	TicketBlobMaxSize = 128
)

var (
	ErrInvalidTicket  = errors.New("aether/ticket: invalid or tampered resumption ticket")
	ErrExpiredTicket  = errors.New("aether/ticket: resumption ticket expired")
	ErrReplayedTicket = errors.New("aether/ticket: 0-RTT resumption ticket already used")
)

// ResumptionTicketData holds the decrypted server-side state inside an encrypted 0-RTT ticket.
type ResumptionTicketData struct {
	MasterSecret [KeySize]byte
	CipherID     byte
	PQLevelCode  byte // 0=none, 1=mlkem768, 2=mlkem1024
	IssuedAt     int64
	TicketID     [16]byte
}

func deriveTicketKey(psk []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, psk, nil, "aether-v5-ticket-v1", KeySize)
}

// SealTicket encrypts a single-use 0-RTT resumption ticket under HKDF(PSK, "aether-v5-ticket-v1").
func SealTicket(psk []byte, masterSecret [KeySize]byte, cipherID byte, pqLevel string) ([]byte, [16]byte, error) {
	tKey, err := deriveTicketKey(psk)
	if err != nil {
		return nil, [16]byte{}, err
	}
	defer clear(tKey)

	aead, err := chacha20poly1305.NewX(tKey)
	if err != nil {
		return nil, [16]byte{}, err
	}

	var tid [16]byte
	if _, err := rand.Read(tid[:]); err != nil {
		return nil, [16]byte{}, err
	}
	var pqCode byte
	switch pqLevel {
	case "mlkem768", "768":
		pqCode = 1
	case "mlkem1024", "1024":
		pqCode = 2
	}

	var plain [ticketPlainSize]byte
	copy(plain[0:32], masterSecret[:])
	plain[32] = cipherID
	plain[33] = pqCode
	binary.BigEndian.PutUint64(plain[34:42], uint64(time.Now().Unix()))
	copy(plain[42:58], tid[:])

	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, [16]byte{}, err
	}
	// Wire blob: [nonce(24B)][ciphertext(58B) + tag(16B)] = 98 bytes
	blob := aead.Seal(nonce, nonce, plain[:], []byte("aether-v5-ticket"))
	return blob, tid, nil
}

// OpenTicket decrypts and validates a 0-RTT resumption ticket blob.
func OpenTicket(psk []byte, blob []byte, now time.Time) (ResumptionTicketData, error) {
	var out ResumptionTicketData
	if len(blob) != chacha20poly1305.NonceSizeX+ticketPlainSize+chacha20poly1305.Overhead {
		return out, ErrInvalidTicket
	}
	tKey, err := deriveTicketKey(psk)
	if err != nil {
		return out, ErrInvalidTicket
	}
	defer clear(tKey)

	aead, err := chacha20poly1305.NewX(tKey)
	if err != nil {
		return out, ErrInvalidTicket
	}
	plain, err := aead.Open(nil, blob[:chacha20poly1305.NonceSizeX], blob[chacha20poly1305.NonceSizeX:], []byte("aether-v5-ticket"))
	if err != nil || len(plain) != ticketPlainSize {
		return out, ErrInvalidTicket
	}
	copy(out.MasterSecret[:], plain[0:32])
	out.CipherID = plain[32]
	out.PQLevelCode = plain[33]
	out.IssuedAt = int64(binary.BigEndian.Uint64(plain[34:42]))
	copy(out.TicketID[:], plain[42:58])

	age := now.Unix() - out.IssuedAt
	if age < -60 || time.Duration(age)*time.Second > TicketTTL {
		return ResumptionTicketData{}, ErrExpiredTicket
	}
	return out, nil
}

// TicketReplayGuard enforces single-use 0-RTT tickets across the TicketTTL window.
type TicketReplayGuard struct {
	mu   sync.Mutex
	seen map[[16]byte]time.Time
}

func NewTicketReplayGuard() *TicketReplayGuard {
	return &TicketReplayGuard{seen: make(map[[16]byte]time.Time, 128)}
}

// CheckAndBurn returns true if ticketID has never been seen and marks it consumed.
func (g *TicketReplayGuard) CheckAndBurn(ticketID [16]byte, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.seen) >= 4096 {
		for k, exp := range g.seen {
			if now.After(exp) {
				delete(g.seen, k)
			}
		}
		if len(g.seen) >= 8192 {
			// Evict oldest 1/4 entries by expiration time instead of clearing the entire anti-replay table!
			var oldest time.Time
			var newest time.Time
			for _, exp := range g.seen {
				if oldest.IsZero() || exp.Before(oldest) {
					oldest = exp
				}
				if exp.After(newest) {
					newest = exp
				}
			}
			cutoff := oldest.Add(newest.Sub(oldest) / 4)
			evicted := 0
			for k, exp := range g.seen {
				if !exp.After(cutoff) {
					delete(g.seen, k)
					evicted++
					if evicted >= 2048 {
						break
					}
				}
			}
			if evicted < 512 {
				for k := range g.seen {
					delete(g.seen, k)
					evicted++
					if evicted >= 2048 {
						break
					}
				}
			}
		}
	}
	if exp, dup := g.seen[ticketID]; dup && now.Before(exp) {
		return false
	}
	g.seen[ticketID] = now.Add(TicketTTL + 2*time.Minute)
	return true
}

// DeriveEarlyCipher derives the short-lived unidirectional c2s AEAD+HP cipher used ONLY for
// 0-RTT early data frames sent right behind ClientHello(ModeZeroRTT).
func DeriveEarlyCipher(masterSecret [KeySize]byte, ticketNonce [16]byte, cipherID byte, isServer bool) (*SessionCipher, error) {
	if cipherID == CipherNone {
		cipherID = CipherXChaCha20 // 0-RTT early frames always AEAD-encrypted
	}
	mat, err := hkdf.Key(sha256.New, masterSecret[:], ticketNonce[:], "aether-v5-0rtt-early", KeySize*2+16)
	if err != nil {
		return nil, err
	}
	defer clear(mat)

	aeadKey := mat[0:KeySize]
	hpKey := mat[KeySize : KeySize*2]
	salt := mat[KeySize*2 : KeySize*2+16]

	aead, err := buildAEADForID(cipherID, aeadKey)
	if err != nil {
		return nil, err
	}

	sc := &SessionCipher{
		ProtocolVersion: ProtocolVersionV5,
		CipherID:        cipherID,
		isServer:        isServer,
		nonceSize:       aead.NonceSize(),
		tagSize:         aead.Overhead(),
		symRatchetBytes: DefaultSymRatchetBytes,
		symRatchetAge:   DefaultSymRatchetAge,
	}
	if isServer {
		sc.recvAEAD = aead
		copy(sc.recvSalt[:], salt)
		copy(sc.recvHPKey[:], hpKey)
	} else {
		sc.sendAEAD = aead
		copy(sc.sendSalt[:], salt)
		copy(sc.sendHPKey[:], hpKey)
	}
	return sc, nil
}
