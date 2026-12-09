package spectra

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"sync"
	"time"
)

// MaskedPacketConn wraps a net.PacketConn for Direct VPS Obfuscated Raw QUIC.
// Every UDP datagram's leading QUIC header bytes (first 16 bytes) are XOR-masked with a
// per-packet keystream derived from SHA256(maskKey || packetTail[last 16B]) — using the QUIC
// packet's own cryptographically random AEAD tag tail as the per-packet nonce!
// Properties:
//   - 0 bytes of wire overhead (no extra header, preserves full MTU for gaming/UDP datagrams)
//   - 100% stateless across packets & roaming (works cleanly with QUIC connection migration)
//   - Eliminates fixed QUIC Initial/Long/Short header DPI signatures on UDP/443
//   - Optional randomized Initial-packet length padding (1220..1360 bytes)
type MaskedPacketConn struct {
	net.PacketConn
	maskKey [32]byte
	bufPool sync.Pool
}

// NewMaskedPacketConn creates a PSK-keyed obfuscated QUIC PacketConn wrapper.
func NewMaskedPacketConn(inner net.PacketConn, psk []byte) *MaskedPacketConn {
	var key [32]byte
	k := hkdfBytes(psk, []byte("spectra-v1-quic-mask"), "spectra-v1-udp-header-mask", 32)
	copy(key[:], k)
	clear(k)
	return &MaskedPacketConn{
		PacketConn: inner,
		maskKey:    key,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 2048)
				return &b
			},
		},
	}
}

func (m *MaskedPacketConn) xorPacketHeader(pkt []byte) {
	// Require at least 32 bytes (16B header + 16B tail tag) so header and nonce tail NEVER overlap!
	if len(pkt) < 32 {
		return
	}
	h := sha256.New()
	h.Write(m.maskKey[:])
	h.Write(pkt[len(pkt)-16:])
	var digest [32]byte
	h.Sum(digest[:0])
	for i := 0; i < 16; i++ {
		pkt[i] ^= digest[i]
	}
}

func (m *MaskedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := m.PacketConn.ReadFrom(p)
	if n >= 32 {
		m.xorPacketHeader(p[:n])
	}
	return n, addr, err
}

func (m *MaskedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) < 32 {
		return m.PacketConn.WriteTo(p, addr)
	}
	bp := m.bufPool.Get().(*[]byte)
	buf := *bp
	if cap(buf) < len(p) {
		buf = make([]byte, len(p))
		*bp = buf
	} else {
		buf = buf[:len(p)]
	}
	copy(buf, p)
	m.xorPacketHeader(buf)
	n, err := m.PacketConn.WriteTo(buf, addr)
	m.bufPool.Put(bp)
	return n, err
}

// generateEphemeralServerTLS generates an in-memory ECDSA P-256 TLS 1.3 certificate for Direct VPS
// listeners (Obfuscated Raw QUIC and authenticated REALITY streams). Client authenticity and MITM
// resistance are cryptographically enforced by Spectra's inner PSK + X25519 + ML-KEM transcript
// binding, so no domain CA certificate is needed on bare IP VPS hosts.
func generateEphemeralServerTLS(sni string, nextProtos []string) (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	var serialBytes [16]byte
	_, _ = rand.Read(serialBytes[:])
	serialBytes[0] &= 0x7F
	serial := new(big.Int).SetBytes(serialBytes[:])

	cn := sni
	if cn == "" {
		cn = "www.microsoft.com"
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   nextProtos,
	}, nil
}

// randomizedInitialMTU returns a jittered QUIC Initial packet size (1220..1360B) to defeat static QUIC Initial DPI.
func randomizedInitialMTU() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint16(b[:])
	return uint16(1220 + (int(v)+mathrand.IntN(17))%141)
}
