package carrier

import (
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestResolveEndpointPersonaLocksJA4AndJA4H(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		ep := ResolveEndpointPersona(Endpoint{
			Fingerprint: "randomized",
			UAProfile:   "auto",
		})
		switch ep.Fingerprint {
		case "chrome", "firefox", "safari", "ios":
		default:
			t.Fatalf("unexpected concrete fingerprint %q", ep.Fingerprint)
		}
		if ep.UAProfile != ep.Fingerprint {
			t.Fatalf("JA4/JA4H mismatch: fingerprint=%q ua=%q", ep.Fingerprint, ep.UAProfile)
		}
		seen[ep.Fingerprint] = true

		h := make(http.Header)
		ApplyStealthHeaders(h, ep)
		if h.Get("Cookie") != "" {
			t.Fatalf("unexpected static fingerprinting cookie: %q", h.Get("Cookie"))
		}
		switch ep.Fingerprint {
		case "chrome":
			if !strings.Contains(h.Get("User-Agent"), "Chrome/") || h.Get("Sec-Ch-Ua") == "" {
				t.Fatalf("chrome headers incomplete: %+v", h)
			}
		case "firefox":
			if !strings.Contains(h.Get("User-Agent"), "Firefox/") || h.Get("Sec-Ch-Ua") != "" {
				t.Fatalf("firefox headers leaked Sec-Ch-Ua or wrong UA: %+v", h)
			}
		case "safari", "ios":
			if !strings.Contains(h.Get("User-Agent"), "Safari/") || h.Get("Sec-Ch-Ua") != "" || h.Get("Priority") != "" {
				t.Fatalf("safari/ios headers leaked Chrome-only headers: %+v", h)
			}
		}
	}
	if len(seen) < 2 {
		t.Fatalf("randomized fingerprint did not rotate across browsers: %v", seen)
	}
}

func TestUnifiedTLSHandshakeShieldModes(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	if wrapped := wrapTLSFragmentWithOptions(c1, "off", 0, false); wrapped != c1 {
		t.Fatalf("expected unwrapped conn for off mode")
	}
	for _, mode := range []string{"record", "balanced", "strict"} {
		wrapped := wrapTLSFragmentWithOptions(c1, mode, 0, false)
		fc, ok := wrapped.(*fragConn)
		if !ok {
			t.Fatalf("mode %q did not wrap in fragConn", mode)
		}
		if !fc.recordSplit {
			t.Fatalf("mode %q must enable SNI recordSplit automatically", mode)
		}
	}
}
