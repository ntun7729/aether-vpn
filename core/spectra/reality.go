package spectra

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20"

	"github.com/aether-vpn/aether/core/carrier"
)

const (
	realitySessionIDLen = 32
	realityMaxSkewSec   = 120
	realityPeekLimit    = 16 * 1024
)

func deriveRealityKey(psk []byte) [32]byte {
	var out [32]byte
	k := hkdfBytes(psk, []byte("spectra-v1-reality-salt"), "spectra-v1-reality-sid", 32)
	copy(out[:], k)
	clear(k)
	return out
}

// BuildRealitySessionID constructs a 32-byte PSK-authenticated TLS 1.3 ClientHello SessionID:
//   [0..11]  = 12-byte CSPRNG salt
//   [12..19] = uint64(unixSec) XOR ChaCha20(realityKey, salt)[0..7]
//   [20..31] = HMAC-SHA256(realityKey, salt || unixSec || clientRandom)[0..11]
// Indistinguishable from a random 32-byte TLS 1.3 legacy_session_id to any passive DPI observer.
func BuildRealitySessionID(psk []byte, clientRandom []byte, now time.Time) ([realitySessionIDLen]byte, error) {
	var sid [realitySessionIDLen]byte
	if len(psk) == 0 || len(clientRandom) != 32 {
		return sid, ErrAuthFailed
	}
	if _, err := rand.Read(sid[0:12]); err != nil {
		return sid, err
	}
	rKey := deriveRealityKey(psk)
	defer clear(rKey[:])

	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(now.Unix()))
	cc, err := chacha20.NewUnauthenticatedCipher(rKey[:], sid[0:12])
	if err != nil {
		return sid, err
	}
	cc.XORKeyStream(sid[12:20], tsBuf[:])

	mac := hmac.New(sha256.New, rKey[:])
	mac.Write(sid[0:12])
	mac.Write(tsBuf[:])
	mac.Write(clientRandom)
	copy(sid[20:32], mac.Sum(nil)[:12])
	return sid, nil
}

// VerifyRealitySessionID verifies a 32-byte ClientHello SessionID against PSK, ClientRandom,
// timestamp skew, and replay cache.
func VerifyRealitySessionID(psk []byte, sid, clientRandom []byte, now time.Time, replay *ReplayCache) bool {
	if len(psk) == 0 || len(sid) != realitySessionIDLen || len(clientRandom) != 32 {
		return false
	}
	rKey := deriveRealityKey(psk)
	defer clear(rKey[:])

	cc, err := chacha20.NewUnauthenticatedCipher(rKey[:], sid[0:12])
	if err != nil {
		return false
	}
	var tsBuf [8]byte
	cc.XORKeyStream(tsBuf[:], sid[12:20])
	tsSec := int64(binary.BigEndian.Uint64(tsBuf[:]))
	diff := now.Unix() - tsSec
	if diff < 0 {
		diff = -diff
	}
	if diff > realityMaxSkewSec {
		return false
	}

	mac := hmac.New(sha256.New, rKey[:])
	mac.Write(sid[0:12])
	mac.Write(tsBuf[:])
	mac.Write(clientRandom)
	want := mac.Sum(nil)[:12]
	if subtle.ConstantTimeCompare(want, sid[20:32]) != 1 {
		return false
	}
	if replay != nil {
		var rkey [24]byte
		copy(rkey[0:12], sid[0:12])
		copy(rkey[12:24], sid[20:32])
		if !replay.CheckAndAdd(rkey) {
			return false
		}
	}
	return true
}

// ParseClientHelloAuth extracts ClientRandom (32B) and SessionID from a raw TLS record buffer.
func ParseClientHelloAuth(rec []byte) (clientRandom []byte, sessionID []byte, ok bool) {
	// TLS Record Header (5B): ContentType=0x16 (Handshake), Version(2B), Length(2B)
	// Handshake Header (4B): MsgType=0x01 (ClientHello), Length(3B)
	// ClientVersion (2B) + ClientRandom (32B) + SessionIDLen (1B) = 44 bytes minimum
	if len(rec) < 44 || rec[0] != 0x16 || rec[5] != 0x01 {
		return nil, nil, false
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	end := 5 + recLen
	if end > len(rec) {
		end = len(rec)
	}
	if end < 44 {
		return nil, nil, false
	}
	clientRandom = rec[11:43]
	sidLen := int(rec[43])
	if 44+sidLen > end {
		return nil, nil, false
	}
	sessionID = rec[44 : 44+sidLen]
	return clientRandom, sessionID, true
}

// PeekConn replays peeked initial bytes before reading from the underlying net.Conn.
type PeekConn struct {
	net.Conn
	buf []byte
	off int
}

func (p *PeekConn) Read(b []byte) (int, error) {
	if p.off < len(p.buf) {
		n := copy(b, p.buf[p.off:])
		p.off += n
		if p.off >= len(p.buf) {
			p.buf = nil
		}
		return n, nil
	}
	return p.Conn.Read(b)
}

// HandleRealityConn peeks the initial TLS ClientHello before terminating TLS:
//   - Authenticated Spectra client (valid PSK SessionID): upgrades into TLS 1.3 and invokes onAuth(tlsConn).
//   - Unauthorized client or active DPI probe: transparently dials realityDest and splices the peeked
//     ClientHello + raw bidirectional TCP bytes verbatim so the prober sees the real destination's
//     genuine TLS certificate, handshake, and HTTP response!
func HandleRealityConn(
	ctx context.Context,
	raw net.Conn,
	psk []byte,
	replay *ReplayCache,
	tlsCfg *tls.Config,
	realityDest string,
	onAuth func(*tls.Conn),
) {
	if raw == nil {
		return
	}
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(raw, hdr[:]); err != nil {
		_ = raw.Close()
		return
	}
	var peeked []byte
	authed := false

	if hdr[0] == 0x16 {
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 0 && recLen <= realityPeekLimit {
			peeked = make([]byte, 5+recLen)
			copy(peeked[:5], hdr[:])
			if _, err := io.ReadFull(raw, peeked[5:]); err == nil {
				if cr, sid, ok := ParseClientHelloAuth(peeked); ok {
					authed = VerifyRealitySessionID(psk, sid, cr, time.Now(), replay)
				}
			} else {
				_ = raw.Close()
				return
			}
		} else {
			peeked = hdr[:]
		}
	} else {
		peeked = hdr[:]
	}
	_ = raw.SetReadDeadline(time.Time{})

	wrapped := &PeekConn{Conn: raw, buf: peeked}

	if !authed {
		spliceToRealityDest(ctx, wrapped, realityDest)
		return
	}

	tlsConn := tls.Server(wrapped, tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	onAuth(tlsConn)
}

func spliceToRealityDest(ctx context.Context, client net.Conn, dest string) {
	defer client.Close()
	dest = strings.TrimSpace(dest)
	if dest == "" {
		dest = "www.microsoft.com:443"
	}
	if _, _, err := net.SplitHostPort(dest); err != nil {
		dest = net.JoinHostPort(dest, "443")
	}
	d := &net.Dialer{Timeout: 6 * time.Second}
	upstream, err := d.DialContext(ctx, "tcp", dest)
	if err != nil {
		return
	}
	defer upstream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// DialReality connects to a Direct VPS Spectra REALITY listener using uTLS browser impersonation,
// presenting coverSNI (e.g. "www.microsoft.com") and embedding the PSK-authenticated 32-byte
// SessionID inside ClientHello. Inner PSK+X25519+ML-KEM handshake provides end-to-end authentication
// and MITM protection.
func DialReality(ctx context.Context, ep carrier.Endpoint, addr, port, coverSNI string, psk []byte, alpn []string, timeout time.Duration) (net.Conn, error) {
	if len(psk) == 0 {
		return nil, ErrAuthFailed
	}
	if coverSNI == "" {
		coverSNI = "www.microsoft.com"
	}
	targetAddr := addr
	if _, _, splitErr := net.SplitHostPort(targetAddr); splitErr != nil {
		targetAddr = net.JoinHostPort(addr, port)
	}
	raw, err := carrier.DialStealthTCP(ctx, ep, "tcp", targetAddr, port, timeout)
	if err != nil {
		return nil, err
	}

	var helloID utls.ClientHelloID
	switch strings.ToLower(strings.TrimSpace(ep.Fingerprint)) {
	case "firefox":
		helloID = utls.HelloFirefox_Auto
	case "safari":
		helloID = utls.HelloSafari_Auto
	case "ios":
		helloID = utls.HelloIOS_Auto
	default:
		helloID = utls.HelloChrome_Auto
	}
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if len(alpn) > 0 {
		for _, ext := range spec.Extensions {
			if a, ok := ext.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = alpn
			}
		}
	}

	// Certificate verification for REALITY borrows coverSNI while our server presents an ephemeral cert;
	// cryptographic server authentication is strictly enforced by Spectra's inner PSK+X25519+ML-KEM
	// transcript-bound handshake right after TLS completes.
	uConn := utls.UClient(raw, &utls.Config{
		ServerName:                         coverSNI,
		InsecureSkipVerify:                 true,
		OmitEmptyPsk:                       true,
		PreferSkipResumptionOnNilExtension: true,
	}, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if len(uConn.HandshakeState.Hello.Random) != 32 {
		_ = raw.Close()
		return nil, errors.New("spectra/reality: missing client random")
	}
	sid, err := BuildRealitySessionID(psk, uConn.HandshakeState.Hello.Random, time.Now())
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	uConn.HandshakeState.Hello.SessionId = sid[:]
	// Re-marshal ClientHello with our PSK-authenticated SessionID embedded (never call BuildHandshakeState twice!).
	if err := uConn.MarshalClientHello(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uConn, nil
}
