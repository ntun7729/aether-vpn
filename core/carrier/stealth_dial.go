package carrier

import (
	"context"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// NormalizeTransport maps legacy/redundant transport names onto AetherVPN v16's clean 7-protocol lineup:
//   - "auto"    (Smart cascade: quanta/phantom -> strata -> helix -> vortex -> ws -> h3)
//   - "quanta"  (Aether-Quanta 1:1 Zero-Mux Native QUIC/H3 & H2 Direct-Stream Protocol — CF Tunnel / Railway)
//   - "phantom" (Flagship standalone Zero-Magic Cell + Noise PQ + AnyTLS + p-ws/p-h2/p-h3)
//   - "strata"  (Aether-Strata Session-Level Traffic-Aware Multi-ALPN Swarm; replaces legacy "prism")
//   - "vortex"  (Aether-Vortex Self-Probing 3-Mode Non-WebSocket H2/H3; replaces legacy "xhttp"/"h2"/"grpc"/"rpc")
//   - "helix"   (Aether-Helix v2.1 BDP-Capped Multi-Strand Express/Bulk WS; replaces legacy "range"/"pulse"/"doh"/"sse")
//   - "ws"      (WebSocket Binary + optional WireMask + AnyTLS opening split)
//   - "h3"      (HTTP/3 QUIC UDP-443 powered by Vortex QUIC streaming)
func NormalizeTransport(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto":
		return "auto"
	case "spectra", "sp", "spectra-quic", "spectra-reality", "spectra-h3", "spectra-h3-dgram", "spectra-h2":
		return "spectra"
	case "quanta", "q":
		return "quanta"
	case "phantom", "hybrid":
		return "phantom"
	case "strata", "prism", "multi_alpn", "multialpn", "media", "video", "stream":
		return "strata"
	case "vortex", "xhttp", "h2", "grpc", "rpc", "wsh2", "ws_h2", "asset":
		return "vortex"
	case "helix", "range", "sse", "pulse", "doh":
		return "helix"
	case "ws":
		return "ws"
	case "h3", "http3", "http/3", "quic", "quic_multi":
		return "h3"
	default:
		return "auto"
	}
}

// ResolveEndpointPersona resolves randomized browser fingerprints ONCE per connection dial and locks
// the HTTP User-Agent / Sec-CH-UA persona to the exact same concrete browser (chrome | firefox | safari | ios)
// whenever UAProfile is blank, "auto", or "random". Eliminates JA4 (TLS) vs JA4H (HTTP) DPI mismatch leaks!
func ResolveEndpointPersona(ep Endpoint) Endpoint {
	fp := strings.ToLower(strings.TrimSpace(ep.Fingerprint))
	switch fp {
	case "", "chrome":
		ep.Fingerprint = "chrome"
	case "firefox", "safari", "ios":
		ep.Fingerprint = fp
	case "randomized", "random":
		pool := []string{"chrome", "firefox", "safari", "ios"}
		ep.Fingerprint = pool[mathrand.IntN(len(pool))]
	default:
		ep.Fingerprint = "chrome"
	}
	ua := strings.ToLower(strings.TrimSpace(ep.UAProfile))
	if ua == "" || ua == "auto" || ua == "random" || ua == "randomized" {
		ep.UAProfile = ep.Fingerprint
	}
	return ep
}

// ResolveEndpointURL applies an optional custom camouflage path to rawURL.
func ResolveEndpointURL(rawURL, customPath string) string {
	return resolveEndpointURL(rawURL, customPath)
}

// EffectiveSNI returns the TLS ServerName to present for ep.
func EffectiveSNI(ep Endpoint, fallbackHost string) string {
	return effectiveSNI(ep, fallbackHost)
}

// ApplyStealthHeaders populates browser-aligned HTTP headers for ep.
func ApplyStealthHeaders(h http.Header, ep Endpoint) {
	applyStealthHeaders(h, ep)
}

// ApplyHostHeader sets req.Host when ep.HostHeader is configured.
func ApplyHostHeader(req *http.Request, ep Endpoint) {
	applyHostHeader(req, ep)
}

// DialStealthTCP connects a raw TCP socket honoring BindInterface, ResolveIP, and TCP_NODELAY.
func DialStealthTCP(ctx context.Context, ep Endpoint, network, addr, port string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 25 * time.Second,
	}
	setDialerInterface(d, ep.BindInterface)
	target := addr
	if ep.ResolveIP != "" {
		if resolved := ResolveCleanDialAddr(ctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
			target = resolved
		}
	} else if ep.BindInterface != "" {
		if h, p, err := net.SplitHostPort(addr); err == nil && net.ParseIP(h) == nil {
			if p == "" {
				p = port
			}
			if resolved := ResolveCleanDialAddr(ctx, h, p, ep.BindInterface); resolved != "" {
				target = resolved
			}
		}
	}
	conn, err := d.DialContext(ctx, network, target)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, err
}

// DialStealthTLS connects TCP + uTLS/ECH/TLS-Fragmentation/RecordSplit honoring all Endpoint stealth knobs.
func DialStealthTLS(ctx context.Context, ep Endpoint, network, addr, host, port string, defaultALPN []string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 25 * time.Second,
	}
	setDialerInterface(d, ep.BindInterface)
	target := addr
	if ep.ResolveIP != "" {
		if resolved := ResolveCleanDialAddr(ctx, ep.ResolveIP, port, ep.BindInterface); resolved != "" {
			target = resolved
		}
	} else if ep.BindInterface != "" {
		resolveHost := host
		if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
			resolveHost = h
		}
		if net.ParseIP(resolveHost) == nil {
			if resolved := ResolveCleanDialAddr(ctx, resolveHost, port, ep.BindInterface); resolved != "" {
				target = resolved
			}
		}
	}
	return dialTCPWithTLS(ctx, d, network, target, effectiveSNI(ep, host), ep, defaultALPN)
}

// BindUDPWithInterface creates a UDP socket bound to ep.BindInterface when set (used by PHANTOM H3 QUIC lanes).
func BindUDPWithInterface(ep Endpoint) (*net.UDPConn, error) {
	return listenUDPInterface(ep.BindInterface)
}

// ParseTargetHostPort extracts host, port, and normalized scheme from an endpoint URL.
func ParseTargetHostPort(rawURL string) (u *url.URL, host, port string, err error) {
	u, err = url.Parse(rawURL)
	if err != nil {
		return nil, "", "", err
	}
	host = u.Hostname()
	port = u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "ws") {
			port = "80"
		} else {
			port = "443"
		}
	}
	return u, host, port, nil
}
