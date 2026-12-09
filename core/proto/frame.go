package proto

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
)

// Protocol version and frame types.
const (
	Version   byte = 1
	VersionV5 byte = 5 // Aether v5 "PHANTOM": encrypted headers, 0-RTT tickets, PQ Double-Ratchet, SACK, FEC, WFQ

	FrameStreamOpen    byte = 0x01 // Client -> Server: open TCP stream (Payload = target addr)
	FrameStreamOpenAck byte = 0x02 // Server -> Client: open result (Payload[0] = 0 ok, else err msg)
	FrameStreamData    byte = 0x03 // Bidirectional: stream data
	FrameStreamFin     byte = 0x04 // Bidirectional: half-close write side
	FrameStreamRst     byte = 0x05 // Bidirectional: abort stream
	FrameUDPPacket     byte = 0x06 // Bidirectional: full-cone UDP datagram (StreamID = UDP flow ID)
	FramePing          byte = 0x07 // Bidirectional: RTT probe
	FramePong          byte = 0x08 // Bidirectional: RTT probe response
	FrameSessionAck    byte = 0x09 // Bidirectional: cumulative + 128-bit selective ACK + rxRate feedback
	FrameWindowUpdate  byte = 0x0A // Bidirectional: per-stream receive window credit (Payload = uint32 delta)
	FrameConfigSync    byte = 0x0B // Bidirectional: live encrypted JSON configuration sync (Server <-> Client)
	FrameRekey         byte = 0x0C // Bidirectional: zero-drop forward-secret AEAD key rotation (Payload = 32-byte salt)
	FrameChaff         byte = 0x0D // Bidirectional: anti-DPI traffic shaping decoy frame (silently discarded by receiver)
	FrameTicket        byte = 0x0E // Server -> Client: encrypted 0-RTT resumption ticket blob
	FrameRatchetInit   byte = 0x0F // Client -> Server: ephemeral X25519 + ML-KEM asymmetric PQ ratchet initiation
	FrameRatchetAck    byte = 0x10 // Server -> Client: ephemeral X25519 + ML-KEM ciphertext ratchet response
	FrameFECParity     byte = 0x11 // Bidirectional: adaptive cross-carrier XOR-FEC parity frame
	FramePathHint      byte = 0x12 // Client -> Server: asymmetric split-path downlink carrier preference hints
	FrameRatchetCommit byte = 0x13 // Bidirectional: 3-step atomic PQ ratchet generation commit marker
)

// Address types for StreamOpen and UDPPacket.
const (
	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04
)

const (
	MaxPayloadSize = 65535 // uint16 wire maximum (prevents 65536 -> 0 wraparound!)
	MaxPaddingSize = 255
	HeaderSize     = 1 + 4 + 8 + 2 + 1 // type(1) + streamID(4) + seq(8) + payloadLen(2) + padLen(1) = 16 bytes
)

var (
	ErrTruncatedFrame = errors.New("aether/proto: truncated frame")
	ErrFrameTooLarge  = errors.New("aether/proto: payload exceeds max size")
	ErrInvalidAddr    = errors.New("aether/proto: invalid address encoding")
)

// Frame is the fundamental multiplexed unit inside an encrypted Aether session.
type Frame struct {
	Type     byte
	StreamID uint32
	Seq      uint64 // Monotonic reliable sequence number (0 for unreliable frames like UDP/Ping/Ack)
	Payload  []byte
}

// EncodeIntoExactPad serializes a Frame directly into dst with an exact padding length (0..255B).
// Preserves traffic-shaping TLS bucket snapping and Stealth minimum padding floors!
func (f *Frame) EncodeIntoExactPad(dst []byte, padLen int) (int, error) {
	if len(f.Payload) > MaxPayloadSize {
		return 0, ErrFrameTooLarge
	}
	if padLen < 0 {
		padLen = 0
	} else if padLen > MaxPaddingSize {
		padLen = MaxPaddingSize
	}
	total := HeaderSize + len(f.Payload) + padLen
	if len(dst) < total {
		return 0, ErrFrameTooLarge
	}
	dst[0] = f.Type
	binary.BigEndian.PutUint32(dst[1:5], f.StreamID)
	binary.BigEndian.PutUint64(dst[5:13], f.Seq)
	binary.BigEndian.PutUint16(dst[13:15], uint16(len(f.Payload)))
	dst[15] = byte(padLen)
	copy(dst[HeaderSize:HeaderSize+len(f.Payload)], f.Payload)
	if padLen > 0 {
		pad := dst[HeaderSize+len(f.Payload) : total]
		for i := 0; i < len(pad); {
			v := rand.Uint64()
			for j := 0; j < 8 && i < len(pad); j++ {
				pad[i] = byte(v)
				v >>= 8
				i++
			}
		}
	}
	return total, nil
}

// EncodeInto serializes a Frame directly into dst (which must have len >= HeaderSize+len(Payload)+maxPad)
// and returns the exact number of bytes written. Zero heap allocations!
func (f *Frame) EncodeInto(dst []byte, maxPad int) (int, error) {
	padLen := 0
	if maxPad > 0 {
		if maxPad > MaxPaddingSize {
			maxPad = MaxPaddingSize
		}
		// Fast userspace ChaCha8 PRNG (padding is inside AEAD+TLS; avoids 2 getrandom syscalls/frame)
		padLen = rand.IntN(maxPad + 1)
	}
	return f.EncodeIntoExactPad(dst, padLen)
}

// Encode serializes a Frame with optional anti-DPI random padding (0..maxPad bytes).
func (f *Frame) Encode(maxPad int) ([]byte, error) {
	if len(f.Payload) > MaxPayloadSize {
		return nil, ErrFrameTooLarge
	}
	if maxPad > MaxPaddingSize {
		maxPad = MaxPaddingSize
	}
	if maxPad < 0 {
		maxPad = 0
	}
	buf := make([]byte, HeaderSize+len(f.Payload)+maxPad)
	n, err := f.EncodeInto(buf, maxPad)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// DecodeFrameZeroCopy parses a Frame from raw bytes without copying Payload.
// Caller must consume or copy Payload before reusing data.
func DecodeFrameZeroCopy(data []byte) (Frame, error) {
	if len(data) < HeaderSize {
		return Frame{}, ErrTruncatedFrame
	}
	payloadLen := int(binary.BigEndian.Uint16(data[13:15]))
	padLen := int(data[15])
	if len(data) < HeaderSize+payloadLen+padLen {
		return Frame{}, ErrTruncatedFrame
	}
	return Frame{
		Type:     data[0],
		StreamID: binary.BigEndian.Uint32(data[1:5]),
		Seq:      binary.BigEndian.Uint64(data[5:13]),
		Payload:  data[HeaderSize : HeaderSize+payloadLen : HeaderSize+payloadLen],
	}, nil
}

// DecodeFrame parses a Frame from raw bytes, stripping anti-DPI padding.
func DecodeFrame(data []byte) (*Frame, error) {
	f, err := DecodeFrameZeroCopy(data)
	if err != nil {
		return nil, err
	}
	payload := make([]byte, len(f.Payload))
	copy(payload, f.Payload)
	f.Payload = payload
	return &f, nil
}

// EncodeBundle packs multiple pre-encoded frames into a single length-prefixed FrameBundle:
// [uint16(len1)][frame1][uint16(len2)][frame2]...
func EncodeBundle(frames [][]byte) ([]byte, error) {
	if len(frames) == 0 {
		return nil, ErrTruncatedFrame
	}
	total := 0
	for _, fr := range frames {
		if len(fr) == 0 || len(fr) > MaxPayloadSize {
			return nil, ErrFrameTooLarge
		}
		total += 2 + len(fr)
		if total > MaxPayloadSize {
			return nil, ErrFrameTooLarge
		}
	}
	out := make([]byte, total)
	off := 0
	for _, fr := range frames {
		binary.BigEndian.PutUint16(out[off:off+2], uint16(len(fr)))
		off += 2
		copy(out[off:], fr)
		off += len(fr)
	}
	return out, nil
}

// DecodeBundle unpacks a FrameBundle into individual zero-copy capacity-capped frame slices.
func DecodeBundle(bundle []byte) ([][]byte, error) {
	var out [][]byte
	off := 0
	for off < len(bundle) {
		if off+2 > len(bundle) {
			return nil, ErrTruncatedFrame
		}
		n := int(binary.BigEndian.Uint16(bundle[off : off+2]))
		off += 2
		if n == 0 || off+n > len(bundle) {
			return nil, ErrTruncatedFrame
		}
		out = append(out, bundle[off:off+n:off+n])
		off += n
	}
	if len(out) == 0 {
		return nil, ErrTruncatedFrame
	}
	return out, nil
}

// Address represents a network destination (domain, IPv4, or IPv6 + port).
type Address struct {
	Host string
	Port uint16
}

func (a Address) String() string {
	return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
}

// EncodeAddress encodes host:port compactly (SOCKS5-style), emitting native 4B IPv4 / 16B IPv6 for IP literals.
func EncodeAddress(host string, port uint16) []byte {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap().WithZone("")
		if addr.Is4() {
			b := addr.As4()
			buf := make([]byte, 7)
			buf[0] = AddrIPv4
			copy(buf[1:5], b[:])
			binary.BigEndian.PutUint16(buf[5:7], port)
			return buf
		}
		b := addr.As16()
		buf := make([]byte, 19)
		buf[0] = AddrIPv6
		copy(buf[1:17], b[:])
		binary.BigEndian.PutUint16(buf[17:19], port)
		return buf
	}
	if len(host) > 255 {
		host = host[:255]
	}
	buf := make([]byte, 1+1+len(host)+2)
	buf[0] = AddrDomain
	buf[1] = byte(len(host))
	copy(buf[2:2+len(host)], host)
	binary.BigEndian.PutUint16(buf[2+len(host):], port)
	return buf
}

// DecodeAddress decodes a compact address and returns (Address, bytesConsumed, error).
func DecodeAddress(data []byte) (Address, int, error) {
	if len(data) < 4 {
		return Address{}, 0, ErrInvalidAddr
	}
	switch data[0] {
	case AddrDomain:
		dlen := int(data[1])
		total := 2 + dlen + 2
		if len(data) < total || dlen == 0 {
			return Address{}, 0, ErrInvalidAddr
		}
		host := string(data[2 : 2+dlen])
		port := binary.BigEndian.Uint16(data[2+dlen : total])
		return Address{Host: host, Port: port}, total, nil
	case AddrIPv4:
		if len(data) < 7 {
			return Address{}, 0, ErrInvalidAddr
		}
		host := netip.AddrFrom4([4]byte{data[1], data[2], data[3], data[4]}).String()
		port := binary.BigEndian.Uint16(data[5:7])
		return Address{Host: host, Port: port}, 7, nil
	case AddrIPv6:
		if len(data) < 19 {
			return Address{}, 0, ErrInvalidAddr
		}
		var b16 [16]byte
		copy(b16[:], data[1:17])
		host := netip.AddrFrom16(b16).String()
		port := binary.BigEndian.Uint16(data[17:19])
		return Address{Host: host, Port: port}, 19, nil
	default:
		return Address{}, 0, ErrInvalidAddr
	}
}

// EncodeUDPPacket packs destination address + raw UDP payload.
func EncodeUDPPacket(host string, port uint16, payload []byte) []byte {
	addr := EncodeAddress(host, port)
	out := make([]byte, len(addr)+len(payload))
	copy(out, addr)
	copy(out[len(addr):], payload)
	return out
}

// DecodeUDPPacket unpacks destination address + raw UDP payload.
func DecodeUDPPacket(data []byte) (Address, []byte, error) {
	addr, n, err := DecodeAddress(data)
	if err != nil {
		return Address{}, nil, err
	}
	return addr, data[n:], nil
}
