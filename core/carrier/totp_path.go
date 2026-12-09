package carrier

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"time"
)

const (
	TOTPEpochSeconds = 300 // Rotate camouflage URL paths every 5 minutes
	TOTPSlotCount    = 4
)

func computeTOTPTag(psk []byte, epoch int64, slot int) string {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("aether-totp-path-v1:"))
	var buf [12]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(epoch))
	binary.BigEndian.PutUint32(buf[8:12], uint32(slot))
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:6]) // 12 lowercase hex chars
}

func formatTOTPPath(slot int, tag string) string {
	switch slot % TOTPSlotCount {
	case 0:
		return "/v3/cdn/" + tag + "/chunk"
	case 1:
		return "/api/v2/metrics/" + tag
	case 2:
		return "/assets/js/" + tag + ".mjs"
	default:
		return "/static/media/" + tag + ".m4s"
	}
}

// TOTPPathForSlot deterministically derives an authentic-looking camouflage base path for the
// current 5-minute epoch from PSK and slot index (0..3).
func TOTPPathForSlot(psk []byte, now time.Time, slot int) string {
	if len(psk) == 0 {
		return "/ws/sync"
	}
	ep := now.Unix() / TOTPEpochSeconds
	if slot < 0 {
		slot = -slot
	}
	slot %= TOTPSlotCount
	return formatTOTPPath(slot, computeTOTPTag(psk, ep, slot))
}

// MatchTOTPPath validates reqPath against all 4 slots across [epoch-1, epoch, epoch+1] (15-min skew window)
// in constant time. Returns the matched transport route ("ws", "prism", "helix", "h2", "xhttp", etc.) or "".
func MatchTOTPPath(psk []byte, reqPath string, now time.Time) string {
	if len(psk) == 0 {
		return ""
	}
	// Fast prefix dispatch to the single matching slot (0..3), cutting server HMAC work by 4x!
	var slot int
	switch {
	case strings.HasPrefix(reqPath, "/v3/cdn/"):
		slot = 0
	case strings.HasPrefix(reqPath, "/api/v2/metrics/"):
		slot = 1
	case strings.HasPrefix(reqPath, "/assets/js/"):
		slot = 2
	case strings.HasPrefix(reqPath, "/static/media/"):
		slot = 3
	default:
		return ""
	}
	curEp := now.Unix() / TOTPEpochSeconds
	for delta := int64(-1); delta <= 1; delta++ {
		ep := curEp + delta
		base := formatTOTPPath(slot, computeTOTPTag(psk, ep, slot))
		if len(reqPath) == len(base) {
			if hmac.Equal([]byte(reqPath), []byte(base)) {
				return "ws"
			}
			continue
		}
		if len(reqPath) > len(base)+1 && reqPath[len(base)] == '/' && hmac.Equal([]byte(reqPath[:len(base)]), []byte(base)) {
			switch reqPath[len(base):] {
			case "/sp":
				return "spectra"
			case "/q":
				return "quanta"
			case "/p":
				return "phantom"
			case "/vortex":
				return "vortex"
			case "/helix":
				return "helix"
			case "/h2", "/h3", "/quic":
				return "h2"
			case "/xhttp":
				return "xhttp"
			case "/grpc":
				return "grpc"
			case "/rpc":
				return "rpc"
			case "/wsh2":
				return "wsh2"
			case "/asset":
				return "asset"
			case "/range":
				return "range"
			case "/doh":
				return "doh"
			case "/pulse":
				return "pulse"
			case "/cfg":
				return "cfg"
			}
		}
	}
	return ""
}
