package phantom

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Cell types for the standalone PHANTOM Zero-Magic Cell protocol.
const (
	CellOpen    byte = 0x01 // 0-RTT stream open: [AddrType|AddrLen|Addr|Port|InitialData]
	CellOpenAck byte = 0x02 // Stream open ack: [Status(1): 0=OK, 1=Err]
	CellData    byte = 0x03 // Stream data payload (FlagFIN = half-close write)
	CellFlow    byte = 0x04 // Stream flow-control credit update: [4B creditDelta]
	CellReset   byte = 0x05 // Immediate stream reset
	CellUDP     byte = 0x06 // Multiplexed UDP datagram: [FlowID(4)|Addr|Port|Payload]
	CellPing    byte = 0x07 // Keepalive / RTT probe: [8B tsNano|1B isPong]
	CellChaff   byte = 0x08 // Dummy cover traffic (silently ignored on receive)
	CellRekey   byte = 0x09 // Forward-secret in-band DH ratchet: [4B epoch|32B X25519 pub]
	CellTicket  byte = 0x0A // Server-issued encrypted 0-RTT resumption ticket
	CellSync    byte = 0x0B // Live bidirectional JSON config sync
	CellFEC     byte = 0x0C // Cross-lane XOR-FEC recovery parity block

	FlagFIN  byte = 0x01
	FlagHigh byte = 0x02
	FlagSeq  byte = 0x04 // Payload starts with 4-byte big-endian per-stream seq (for multi-lane striping!)
	FlagFEC  byte = 0x08 // Payload starts with 6-byte [groupID(4)|k(1)|idx(1)] XOR-FEC tag

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04

	// MaxCellPayload is the max application payload per cell.
	MaxCellPayload = 64 * 1024
	// MaxCellPlain is the max inner cell plaintext size (header + payload + pad).
	MaxCellPlain = 65500
	cellHdrSize  = 8 // Type(1) + Flags(1) + StreamID(4) + PadLen(2)
)

// Cipher IDs negotiated inside the encrypted PHANTOM handshake prologue.
const (
	CipherXChaCha20 byte = 0
	CipherAES256GCM byte = 1
	CipherAES128GCM byte = 2
	CipherChaCha20  byte = 3
	CipherNone      byte = 4
)

var (
	ErrCellTooLarge  = errors.New("phantom: cell exceeds maximum size")
	ErrCellCorrupt   = errors.New("phantom: cell authentication or format failed")
	ErrUnsupportedAE = errors.New("phantom: unsupported cipher")
)

// ParseCipherID normalizes a user cipher name to a PHANTOM cipher ID (100% aligned with core/crypto.ParseCipher).
func ParseCipherID(name string) byte {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "aes-256-gcm", "aes256gcm", "aes256", "aes-256":
		return CipherAES256GCM
	case "aes-128-gcm", "aes128gcm", "aes128", "aes-128":
		return CipherAES128GCM
	case "chacha20-poly1305", "chacha20":
		return CipherChaCha20
	case "none", "tls-only", "vless", "null":
		return CipherNone
	default:
		return CipherXChaCha20
	}
}

// CipherName returns the canonical string name for a PHANTOM cipher ID.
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

// Cell is a decoded PHANTOM protocol unit.
type Cell struct {
	Type     byte
	Flags    byte
	StreamID uint32
	Payload  []byte
}

// Address represents a proxied TCP or UDP destination.
type Address struct {
	Host string
	Port uint16
}

// EncodeAddress encodes host+port compactly for CellOpen / CellUDP (IPv4, IPv6, or Domain).
func EncodeAddress(host string, port uint16) []byte {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out := make([]byte, 1+4+2)
			out[0] = AddrIPv4
			copy(out[1:5], ip4)
			binary.BigEndian.PutUint16(out[5:7], port)
			return out
		}
		if ip16 := ip.To16(); ip16 != nil {
			out := make([]byte, 1+16+2)
			out[0] = AddrIPv6
			copy(out[1:17], ip16)
			binary.BigEndian.PutUint16(out[17:19], port)
			return out
		}
	}
	hb := []byte(host)
	if len(hb) > 255 {
		hb = hb[:255]
	}
	out := make([]byte, 1+1+len(hb)+2)
	out[0] = AddrDomain
	out[1] = byte(len(hb))
	copy(out[2:], hb)
	binary.BigEndian.PutUint16(out[2+len(hb):], port)
	return out
}

// DecodeAddress parses an address prefix and returns the remaining bytes.
func DecodeAddress(b []byte) (Address, []byte, error) {
	if len(b) < 4 {
		return Address{}, nil, ErrCellCorrupt
	}
	aType := b[0]
	switch aType {
	case AddrDomain:
		n := int(b[1])
		if len(b) < 2+n+2 {
			return Address{}, nil, ErrCellCorrupt
		}
		host := string(b[2 : 2+n])
		port := binary.BigEndian.Uint16(b[2+n : 4+n])
		return Address{Host: host, Port: port}, b[4+n:], nil
	case AddrIPv4:
		if len(b) < 1+4+2 {
			return Address{}, nil, ErrCellCorrupt
		}
		host := fmt.Sprintf("%d.%d.%d.%d", b[1], b[2], b[3], b[4])
		port := binary.BigEndian.Uint16(b[5:7])
		return Address{Host: host, Port: port}, b[7:], nil
	case AddrIPv6:
		if len(b) < 1+16+2 {
			return Address{}, nil, ErrCellCorrupt
		}
		host := net.IP(b[1:17]).String()
		port := binary.BigEndian.Uint16(b[17:19])
		return Address{Host: host, Port: port}, b[19:], nil
	default:
		return Address{}, nil, ErrCellCorrupt
	}
}

var cellBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 72*1024)
		return &b
	},
}

func borrowBuf(minCap int) *[]byte {
	bp := cellBufPool.Get().(*[]byte)
	if cap(*bp) < minCap {
		b := make([]byte, 0, minCap)
		*bp = b
	}
	*bp = (*bp)[:0]
	return bp
}

func returnBuf(bp *[]byte) {
	if bp == nil || cap(*bp) > 256*1024 {
		return
	}
	*bp = (*bp)[:0]
	cellBufPool.Put(bp)
}

// CellCipher implements PHANTOM's Zero-Magic length-masked AEAD cell encryption
// for one direction (client->server or server->client) with in-band epoch rekeying.
type CellCipher struct {
	mu          sync.Mutex
	cipherID    byte
	aead        cipher.AEAD
	noncePrefix [16]byte
	nonceSeq    uint64
	hdrMask     *chacha20.Cipher
	epoch       atomic.Uint32
}

// NewCellCipher derives an AEAD cipher + independent ChaCha20 length-mask stream
// from directional secret material.
func NewCellCipher(cipherID byte, secret []byte, label string) (*CellCipher, error) {
	cc := &CellCipher{cipherID: cipherID}
	if err := cc.installMaterial(secret, label); err != nil {
		return nil, err
	}
	return cc, nil
}

func (cc *CellCipher) installMaterial(secret []byte, label string) error {
	// Derive 32B AEAD key + 16B nonce salt + 32B header-mask key + 12B header-mask nonce
	r := hkdf.New(sha256.New, secret, nil, []byte("phantom-v2-dir:"+label))
	var mat [92]byte
	if _, err := io.ReadFull(r, mat[:]); err != nil {
		return err
	}
	aeadKey := mat[0:32]
	copy(cc.noncePrefix[:], mat[32:48])
	hdrKey := mat[48:80]
	hdrNonce := mat[80:92]

	hm, err := chacha20.NewUnauthenticatedCipher(hdrKey, hdrNonce)
	if err != nil {
		return err
	}

	var aead cipher.AEAD
	switch cc.cipherID {
	case CipherXChaCha20:
		aead, err = chacha20poly1305.NewX(aeadKey)
	case CipherAES256GCM:
		blk, e := aes.NewCipher(aeadKey)
		if e != nil {
			return e
		}
		aead, err = cipher.NewGCM(blk)
	case CipherAES128GCM:
		blk, e := aes.NewCipher(aeadKey[:16])
		if e != nil {
			return e
		}
		aead, err = cipher.NewGCM(blk)
	case CipherChaCha20:
		aead, err = chacha20poly1305.New(aeadKey)
	case CipherNone:
		aead = nil
	default:
		return ErrUnsupportedAE
	}
	if err != nil {
		return err
	}

	cc.aead = aead
	cc.hdrMask = hm
	cc.nonceSeq = 0
	return nil
}

// Rekey smoothly rotates both AEAD and header-mask keys using fresh DH-mixed secret.
func (cc *CellCipher) Rekey(newSecret []byte, label string) error {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if err := cc.installMaterial(newSecret, label); err != nil {
		return err
	}
	cc.epoch.Add(1)
	return nil
}

// Epoch returns the current forward-secret ratchet epoch.
func (cc *CellCipher) Epoch() uint32 {
	return cc.epoch.Load()
}

func (cc *CellCipher) nextNonce(out []byte) {
	seq := cc.nonceSeq
	cc.nonceSeq++
	n := len(out)
	if n == 24 {
		copy(out[:16], cc.noncePrefix[:16])
		binary.BigEndian.PutUint64(out[16:24], seq)
	} else {
		// 12-byte GCM / ChaCha20 nonce: XOR top 4B salt + 8B seq
		copy(out[:4], cc.noncePrefix[:4])
		binary.BigEndian.PutUint64(out[4:12], seq)
	}
}

// SealCell encodes and encrypts a Cell into a fresh Zero-Magic wire frame:
// [2B masked plaintext length][AEAD ciphertext (bound to masked length via AAD)].
func (cc *CellCipher) SealCell(c Cell, padLen int) ([]byte, error) {
	if padLen < 0 {
		padLen = 0
	}
	plainLen := cellHdrSize + len(c.Payload) + padLen
	if plainLen > MaxCellPlain {
		padLen = MaxCellPlain - cellHdrSize - len(c.Payload)
		if padLen < 0 {
			return nil, ErrCellTooLarge
		}
		plainLen = cellHdrSize + len(c.Payload) + padLen
	}

	plainPtr := borrowBuf(plainLen)
	defer returnBuf(plainPtr)
	plain := (*plainPtr)[:plainLen]

	plain[0] = c.Type
	plain[1] = c.Flags
	binary.BigEndian.PutUint32(plain[2:6], c.StreamID)
	binary.BigEndian.PutUint16(plain[6:8], uint16(padLen))
	copy(plain[8:8+len(c.Payload)], c.Payload)
	if padLen > 0 {
		_, _ = rand.Read(plain[8+len(c.Payload):])
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	var lenRaw [2]byte
	var lenMasked [2]byte
	binary.BigEndian.PutUint16(lenRaw[:], uint16(plainLen))
	cc.hdrMask.XORKeyStream(lenMasked[:], lenRaw[:])

	if cc.aead == nil {
		// CipherNone (TLS-only mode): still ChaCha20-mask the 2-byte length header
		out := make([]byte, 2+plainLen)
		copy(out[:2], lenMasked[:])
		copy(out[2:], plain)
		return out, nil
	}

	overhead := cc.aead.Overhead()
	out := make([]byte, 2+plainLen+overhead)
	copy(out[:2], lenMasked[:])
	var nonceBuf [24]byte
	nonce := nonceBuf[:cc.aead.NonceSize()]
	cc.nextNonce(nonce)
	cc.aead.Seal(out[2:2], nonce, plain, lenMasked[:])
	return out, nil
}

// SealCellPooled encodes and encrypts a Cell into a pooled Zero-Magic wire frame.
// The caller MUST return the non-nil *[]byte handle via returnBuf once WriteFrame completes.
func (cc *CellCipher) SealCellPooled(c Cell, padLen int) ([]byte, *[]byte, error) {
	if padLen < 0 {
		padLen = 0
	}
	plainLen := cellHdrSize + len(c.Payload) + padLen
	if plainLen > MaxCellPlain {
		padLen = MaxCellPlain - cellHdrSize - len(c.Payload)
		if padLen < 0 {
			return nil, nil, ErrCellTooLarge
		}
		plainLen = cellHdrSize + len(c.Payload) + padLen
	}

	plainPtr := borrowBuf(plainLen)
	defer returnBuf(plainPtr)
	plain := (*plainPtr)[:plainLen]

	plain[0] = c.Type
	plain[1] = c.Flags
	binary.BigEndian.PutUint32(plain[2:6], c.StreamID)
	binary.BigEndian.PutUint16(plain[6:8], uint16(padLen))
	copy(plain[8:8+len(c.Payload)], c.Payload)
	if padLen > 0 {
		_, _ = rand.Read(plain[8+len(c.Payload):])
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	var lenRaw [2]byte
	var lenMasked [2]byte
	binary.BigEndian.PutUint16(lenRaw[:], uint16(plainLen))
	cc.hdrMask.XORKeyStream(lenMasked[:], lenRaw[:])

	if cc.aead == nil {
		outPtr := borrowBuf(2 + plainLen)
		out := (*outPtr)[:2+plainLen]
		copy(out[:2], lenMasked[:])
		copy(out[2:], plain)
		return out, outPtr, nil
	}

	overhead := cc.aead.Overhead()
	totalLen := 2 + plainLen + overhead
	outPtr := borrowBuf(totalLen)
	out := (*outPtr)[:totalLen]
	copy(out[:2], lenMasked[:])
	var nonceBuf [24]byte
	nonce := nonceBuf[:cc.aead.NonceSize()]
	cc.nextNonce(nonce)
	cc.aead.Seal(out[2:2], nonce, plain, lenMasked[:])
	return out, outPtr, nil
}

// OpenCellInPlace decrypts a Zero-Magic wire frame in place inside frame (zero extra heap
// allocations or payload copies). The returned Cell.Payload aliases frame; callers must pass
// a uniquely owned frame slice that is not returned to a pool while Cell.Payload may be retained.
func (cc *CellCipher) OpenCellInPlace(frame []byte) (Cell, error) {
	if len(frame) < 2+cellHdrSize {
		return Cell{}, ErrCellCorrupt
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()

	var lenRaw [2]byte
	cc.hdrMask.XORKeyStream(lenRaw[:], frame[:2])
	plainLen := int(binary.BigEndian.Uint16(lenRaw[:]))
	if plainLen < cellHdrSize || plainLen > MaxCellPlain {
		return Cell{}, ErrCellCorrupt
	}

	var plain []byte
	if cc.aead == nil {
		if len(frame) != 2+plainLen {
			return Cell{}, ErrCellCorrupt
		}
		plain = frame[2:]
	} else {
		if len(frame) != 2+plainLen+cc.aead.Overhead() {
			return Cell{}, ErrCellCorrupt
		}
		var nonceBuf [24]byte
		nonce := nonceBuf[:cc.aead.NonceSize()]
		cc.nextNonce(nonce)
		var err error
		plain, err = cc.aead.Open(frame[2:2], nonce, frame[2:], frame[:2])
		if err != nil || len(plain) != plainLen {
			return Cell{}, ErrCellCorrupt
		}
	}

	padLen := int(binary.BigEndian.Uint16(plain[6:8]))
	payloadLen := plainLen - cellHdrSize - padLen
	if payloadLen < 0 {
		return Cell{}, ErrCellCorrupt
	}
	return Cell{
		Type:     plain[0],
		Flags:    plain[1],
		StreamID: binary.BigEndian.Uint32(plain[2:6]),
		Payload:  plain[8 : 8+payloadLen],
	}, nil
}

// OpenCell decrypts a single Zero-Magic wire frame (given the full frame bytes).
func (cc *CellCipher) OpenCell(frame []byte) (Cell, error) {
	if len(frame) < 2+cellHdrSize {
		return Cell{}, ErrCellCorrupt
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()

	var lenRaw [2]byte
	cc.hdrMask.XORKeyStream(lenRaw[:], frame[:2])
	plainLen := int(binary.BigEndian.Uint16(lenRaw[:]))
	if plainLen < cellHdrSize || plainLen > MaxCellPlain {
		return Cell{}, ErrCellCorrupt
	}

	var plain []byte
	if cc.aead == nil {
		if len(frame) != 2+plainLen {
			return Cell{}, ErrCellCorrupt
		}
		plain = frame[2:]
	} else {
		if len(frame) != 2+plainLen+cc.aead.Overhead() {
			return Cell{}, ErrCellCorrupt
		}
		var nonceBuf [24]byte
		nonce := nonceBuf[:cc.aead.NonceSize()]
		cc.nextNonce(nonce)
		var err error
		plain, err = cc.aead.Open(nil, nonce, frame[2:], frame[:2])
		if err != nil || len(plain) != plainLen {
			return Cell{}, ErrCellCorrupt
		}
	}

	padLen := int(binary.BigEndian.Uint16(plain[6:8]))
	payloadLen := plainLen - cellHdrSize - padLen
	if payloadLen < 0 {
		return Cell{}, ErrCellCorrupt
	}
	payload := make([]byte, payloadLen)
	copy(payload, plain[8:8+payloadLen])
	return Cell{
		Type:     plain[0],
		Flags:    plain[1],
		StreamID: binary.BigEndian.Uint32(plain[2:6]),
		Payload:  payload,
	}, nil
}

// ReadCellStream reads and decrypts one Zero-Magic cell directly from a byte stream (e.g. HTTP/3 GET body).
func (cc *CellCipher) ReadCellStream(r io.Reader) (Cell, error) {
	var lenMasked [2]byte
	if _, err := io.ReadFull(r, lenMasked[:]); err != nil {
		return Cell{}, err
	}

	cc.mu.Lock()
	var lenRaw [2]byte
	cc.hdrMask.XORKeyStream(lenRaw[:], lenMasked[:])
	plainLen := int(binary.BigEndian.Uint16(lenRaw[:]))
	if plainLen < cellHdrSize || plainLen > MaxCellPlain {
		cc.mu.Unlock()
		return Cell{}, ErrCellCorrupt
	}
	bodyLen := plainLen
	if cc.aead != nil {
		bodyLen += cc.aead.Overhead()
	}
	cc.mu.Unlock()

	bodyPtr := borrowBuf(bodyLen)
	defer returnBuf(bodyPtr)
	body := (*bodyPtr)[:bodyLen]
	if _, err := io.ReadFull(r, body); err != nil {
		return Cell{}, err
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	var plain []byte
	if cc.aead == nil {
		plain = body
	} else {
		var nonceBuf [24]byte
		nonce := nonceBuf[:cc.aead.NonceSize()]
		cc.nextNonce(nonce)
		var err error
		plain, err = cc.aead.Open(nil, nonce, body, lenMasked[:])
		if err != nil || len(plain) != plainLen {
			return Cell{}, ErrCellCorrupt
		}
	}

	padLen := int(binary.BigEndian.Uint16(plain[6:8]))
	payloadLen := plainLen - cellHdrSize - padLen
	if payloadLen < 0 {
		return Cell{}, ErrCellCorrupt
	}
	payload := make([]byte, payloadLen)
	copy(payload, plain[8:8+payloadLen])
	return Cell{
		Type:     plain[0],
		Flags:    plain[1],
		StreamID: binary.BigEndian.Uint32(plain[2:6]),
		Payload:  payload,
	}, nil
}
