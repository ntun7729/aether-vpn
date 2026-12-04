package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/session"
)

type Config struct {
	Listen            string             `json:"listen"`         // e.g. 127.0.0.1:1080 (SOCKS5 + HTTP CONNECT auto-detect)
	PSK               string             `json:"psk"`
	Carriers          int                `json:"carriers"`       // Parallel carriers (default 4)
	Cipher            string             `json:"cipher"`         // xchacha20-poly1305 | aes-256-gcm | aes-128-gcm | chacha20-poly1305 | none
	PaddingMode       string             `json:"padding_mode"`   // balanced | stealth | off
	WindowProfile     string             `json:"window_profile"` // max | balanced | gaming
	StripedMode       string             `json:"striped_mode"`   // pinned | smart | striped
	ChaffMode         string             `json:"chaff_mode"`     // off | light | heavy
	RotatePaths       bool               `json:"rotate_paths"`
	ConnRotateSec     int                `json:"conn_rotate_sec"`
	PingIntervalSec   int                `json:"ping_interval_sec"`
	RekeyIntervalMin  int                `json:"rekey_interval_min"`
	DialTimeoutSec    int                `json:"dial_timeout_sec"`
	AutoReturnPrimary *bool              `json:"auto_return_primary,omitempty"`
	PQEnabled         *bool              `json:"pq_enabled,omitempty"`
	PQLevel           string             `json:"pq_level,omitempty"`
	MorphMode         string             `json:"morph_mode,omitempty"`
	RedundantCtrl     bool               `json:"redundant_ctrl,omitempty"`
	FECMode           string             `json:"fec_mode,omitempty"`
	TOTPPaths         bool               `json:"totp_paths,omitempty"`
	ZeroRTT           *bool              `json:"zero_rtt,omitempty"`
	AsymmetricSwarm   *bool              `json:"asymmetric_swarm,omitempty"`
	IdlePower         bool               `json:"idle_power"`
	Endpoints         []carrier.Endpoint `json:"endpoints"`
}

type udpAssociation struct {
	flowID     uint32
	clientAddr atomic.Pointer[net.UDPAddr]
	udpConn    *net.UDPConn
}

type ProxyServer struct {
	mgr      *session.ClientManager
	udpMu    sync.RWMutex
	udpMap   map[uint32]*udpAssociation
	nextFlow atomic.Uint32
}

func NewProxyServer(mgr *session.ClientManager) *ProxyServer {
	return &ProxyServer{
		mgr:    mgr,
		udpMap: make(map[uint32]*udpAssociation),
	}
}

func (p *ProxyServer) OnRemoteUDP(flowID uint32, addr proto.Address, payload []byte) {
	p.udpMu.RLock()
	assoc, ok := p.udpMap[flowID]
	p.udpMu.RUnlock()
	if !ok {
		return
	}
	caddr := assoc.clientAddr.Load()
	if caddr == nil {
		return
	}
	// Build SOCKS5 UDP response header: RSV(2) + FRAG(1) + ATYP + ADDR + PORT + DATA
	pkt := make([]byte, 0, 10+len(addr.Host)+len(payload))
	pkt = append(pkt, 0x00, 0x00, 0x00)
	if ip4 := net.ParseIP(addr.Host).To4(); ip4 != nil {
		pkt = append(pkt, 0x01)
		pkt = append(pkt, ip4...)
	} else if ip6 := net.ParseIP(addr.Host).To16(); ip6 != nil {
		pkt = append(pkt, 0x04)
		pkt = append(pkt, ip6...)
	} else {
		if len(addr.Host) > 255 {
			return
		}
		pkt = append(pkt, 0x03, byte(len(addr.Host)))
		pkt = append(pkt, []byte(addr.Host)...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], addr.Port)
	pkt = append(pkt, portBuf[:]...)
	pkt = append(pkt, payload...)
	_, _ = assoc.udpConn.WriteToUDP(pkt, caddr)
}

func (p *ProxyServer) HandleConn(conn net.Conn) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(conn, 64*1024)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		p.handleSOCKS5(conn, br)
	} else {
		p.handleHTTP(conn, br)
	}
}

func (p *ProxyServer) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	// Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// No auth required
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	host, port, err := readSocksAddr(br, req[3])
	if err != nil {
		return
	}

	switch cmd {
	case 0x01: // CONNECT (TCP)
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		st, err := p.mgr.OpenStream(ctx, host, port)
		cancel()
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer st.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.SetDeadline(time.Time{})
		splice(conn, br, st)

	case 0x03: // UDP ASSOCIATE
		bindIP := net.IPv4(127, 0, 0, 1)
		if ltcp, ok := conn.LocalAddr().(*net.TCPAddr); ok && ltcp.IP != nil && !ltcp.IP.IsUnspecified() {
			bindIP = ltcp.IP
		}
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer udpConn.Close()

		flowID := p.nextFlow.Add(1)
		assoc := &udpAssociation{flowID: flowID, udpConn: udpConn}
		p.udpMu.Lock()
		p.udpMap[flowID] = assoc
		p.udpMu.Unlock()
		defer func() {
			p.udpMu.Lock()
			delete(p.udpMap, flowID)
			p.udpMu.Unlock()
		}()

		laddr := udpConn.LocalAddr().(*net.UDPAddr)
		var reply []byte
		if ip4 := laddr.IP.To4(); ip4 != nil {
			reply = []byte{0x05, 0x00, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(laddr.Port >> 8), byte(laddr.Port)}
		} else {
			ip6 := laddr.IP.To16()
			reply = append([]byte{0x05, 0x00, 0x00, 0x04}, ip6...)
			reply = append(reply, byte(laddr.Port>>8), byte(laddr.Port))
		}
		if _, err := conn.Write(reply); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})

		// Read UDP datagrams from client until TCP control socket closes
		go func() {
			buf := make([]byte, 64*1024)
			for {
				n, raddr, err := udpConn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if n < 10 || buf[2] != 0x00 {
					continue
				}
				assoc.clientAddr.Store(raddr)
				dHost, dPort, hdrLen, err := parseSocksAddrBytes(buf[3:n])
				if err != nil {
					continue
				}
				_ = p.mgr.SendUDP(flowID, dHost, dPort, buf[3+hdrLen:n])
			}
		}()

		// Hold TCP control connection open until client disconnects
		_, _ = io.Copy(io.Discard, br)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (p *ProxyServer) handleHTTP(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	host := strings.TrimSpace(req.Host)
	if host == "" && req.URL != nil {
		host = strings.TrimSpace(req.URL.Host)
	}
	h, portStr, err := net.SplitHostPort(host)
	if err != nil {
		// No explicit port (handles bare IPv4, domain, or bracketed/unbracketed IPv6)
		h = strings.Trim(host, "[]")
		if req.Method == http.MethodConnect {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || h == "" || portNum <= 0 || portNum > 65535 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	st, err := p.mgr.OpenStream(ctx, h, uint16(portNum))
	cancel()
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer st.Close()
	_ = conn.SetDeadline(time.Time{})

	if req.Method == http.MethodConnect {
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		splice(conn, br, st)
		return
	}

	// Plain HTTP proxy request: strip hop-by-hop proxy headers & force single-request close
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.Close = true
	if err := req.Write(st); err != nil {
		return
	}
	splice(conn, br, st)
}

func splice(local net.Conn, localReader io.Reader, remote *session.Stream) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(remote, localReader, *bufPtr)
		_ = remote.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(local, remote, *bufPtr)
		if tc, ok := local.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func readSocksAddr(r io.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case 0x01: // IPv4
		buf := make([]byte, 6)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return net.IP(buf[:4]).String(), binary.BigEndian.Uint16(buf[4:6]), nil
	case 0x03: // Domain
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(lb[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return string(buf[:lb[0]]), binary.BigEndian.Uint16(buf[lb[0]:]), nil
	case 0x04: // IPv6
		buf := make([]byte, 18)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return net.IP(buf[:16]).String(), binary.BigEndian.Uint16(buf[16:18]), nil
	default:
		return "", 0, fmt.Errorf("unsupported atyp %d", atyp)
	}
}

func parseSocksAddrBytes(b []byte) (string, uint16, int, error) {
	if len(b) < 2 {
		return "", 0, 0, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return "", 0, 0, io.ErrUnexpectedEOF
		}
		return net.IP(b[1:5]).String(), binary.BigEndian.Uint16(b[5:7]), 7, nil
	case 0x03:
		n := int(b[1])
		if len(b) < 2+n+2 {
			return "", 0, 0, io.ErrUnexpectedEOF
		}
		return string(b[2 : 2+n]), binary.BigEndian.Uint16(b[2+n : 4+n]), 4 + n, nil
	case 0x04:
		if len(b) < 19 {
			return "", 0, 0, io.ErrUnexpectedEOF
		}
		return net.IP(b[1:17]).String(), binary.BigEndian.Uint16(b[17:19]), 19, nil
	default:
		return "", 0, 0, fmt.Errorf("unsupported atyp %d", b[0])
	}
}

func main() {
	cfgPath := flag.String("config", "", "Path to JSON config file")
	uriFlag := flag.String("uri", "", "Import full configuration from an aether:// share URI")
	listen := flag.String("listen", "", "Local SOCKS5/HTTP proxy address (overrides config)")
	serverURL := flag.String("server", "", "Primary server URL (e.g. wss://app.up.railway.app/ws/sync)")
	fallbackURL := flag.String("fallback", "", "Optional fallback URL (e.g. Render or CF Worker)")
	cleanIP := flag.String("clean-ip", "", "Optional Cloudflare Clean IP override for CDN/Worker endpoints")
	transport := flag.String("transport", "auto", "Carrier transport: auto, ws, media, range, h3, quic, xhttp, grpc, h2, rpc, wsh2, asset, pulse, doh, or hybrid")
	mediaProfile := flag.String("media-profile", "cdn_video", "Aether-Media persona: cdn_video, google_video, video_call, or live_stream")
	echEnabled := flag.Bool("ech", false, "Enable genuine TLS 1.3 Encrypted Client Hello (ECH)")
	echDomain := flag.String("ech-domain", "auto", "Third-party public ECH domain (auto, cloudflare-ech.com, steamdb.info, etc.)")
	cipherName := flag.String("cipher", "xchacha20-poly1305", "AEAD cipher: xchacha20-poly1305, aes-256-gcm, aes-128-gcm, chacha20-poly1305, or none")
	fingerprint := flag.String("fingerprint", "chrome", "uTLS fingerprint: chrome, firefox, safari, ios, or randomized")
	fragmentMode := flag.String("fragment", "off", "TLS ClientHello fragmentation: off, balanced, or strict")
	fragDelayMs := flag.Int("frag-delay", 0, "Optional micro-delay (ms) between TLS fragment chunks (0, 5, 20)")
	uaProfile := flag.String("ua", "auto", "HTTP User-Agent persona: auto, chrome, firefox, safari, ios, api_sdk, or random")
	customReferer := flag.String("referer", "", "Optional custom HTTP Referer / Origin header")
	alpnMode := flag.String("alpn", "auto", "TLS ALPN override: auto, http/1.1, h2, or h3")
	paddingMode := flag.String("padding", "balanced", "Anti-DPI padding: balanced, stealth, or off")
	windowProfile := flag.String("window", "max", "Chunk/window profile: max, balanced, or gaming")
	stripedMode := flag.String("striped", "pinned", "Single-stream carrier striping: pinned, smart, or striped")
	customPath := flag.String("path", "", "Optional custom camouflage tunnel path (e.g. /api/v2/events)")
	sniHost := flag.String("sni", "", "Optional custom TLS SNI hostname")
	hostHeader := flag.String("host", "", "Optional custom HTTP Host header")
	rotatePaths := flag.Bool("rotate-paths", false, "Rotate camouflage endpoint path per carrier")
	chaffMode := flag.String("chaff", "off", "Traffic-shaping chaff mode: off, light, or heavy")
	connRotateSec := flag.Int("conn-rotate", 0, "Seamless carrier rotation interval in seconds (0=off, 75/180/300=all stateful protocols)")
	pingIntervalSec := flag.Int("ping-interval", 15, "Keepalive ping interval in seconds (10, 15, 30, 60)")
	rekeyIntervalMin := flag.Int("rekey-min", 10, "Live AEAD key rotation interval in minutes (-1=off, 2/5/10/30)")
	dialTimeoutSec := flag.Int("dial-timeout", 8, "Carrier dial timeout in seconds (5, 8, 15)")
	autoReturnPrimary := flag.Bool("auto-return", true, "Auto-return to primary endpoint after failover recovery")
	pqEnabled := flag.Bool("pq", true, "Enable Post-Quantum Hybrid handshake (X25519 + ML-KEM-768/1024)")
	pqLevel := flag.String("pq-level", "768", "Post-Quantum ML-KEM level: 768, 1024, or off")
	recordSplit := flag.Bool("record-split", false, "Split TLS ClientHello record across the SNI hostname")
	wireMask := flag.Bool("wire-mask", false, "Enable PSK-derived ChaCha20 outer frame wire masking")
	morphMode := flag.String("morph", "off", "Traffic morphing profile: off, https, video, or phantom")
	redundantCtrl := flag.Bool("redundant-ctrl", false, "Mirror critical control/DNS frames across 2 fast carriers")
	fecMode := flag.String("fec", "auto", "Adaptive cross-carrier XOR-FEC mode: auto, off, or always")
	totpPaths := flag.Bool("totp-paths", false, "Enable HMAC-TOTP 5-min rotating camouflage paths")
	zeroRTT := flag.Bool("zero-rtt", true, "Enable PHANTOM v5 0-RTT encrypted resumption tickets")
	asymmetricSwarm := flag.Bool("asymmetric-swarm", true, "Split UL/DL across separate carriers in phantom transport")
	idlePower := flag.Bool("idle-power", false, "Auto-scale carriers down to 1 when idle >60s")
	psk := flag.String("psk", "", "Pre-shared secret key")
	carriers := flag.Int("carriers", 4, "Number of parallel carriers (1..8)")
	bindIface := flag.String("iface", "", "Optional Linux network interface (e.g. eth0) to bypass local TUN VPN")
	exportURI := flag.Bool("export-uri", false, "Print aether:// share URI for 1-tap Android import and exit")
	flag.Parse()

	var cfg Config
	if strings.TrimSpace(*uriFlag) != "" {
		parsed, perr := parseAetherURI(*uriFlag)
		if perr != nil {
			log.Fatalf("invalid -uri: %v", perr)
		}
		cfg = parsed
		if *listen != "" {
			cfg.Listen = *listen
		}
	} else if *cfgPath != "" {
		raw, err := os.ReadFile(*cfgPath)
		if err != nil {
			log.Fatalf("failed to read config: %v", err)
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			log.Fatalf("invalid config JSON: %v", err)
		}
		if *listen != "" {
			cfg.Listen = *listen
		}
	} else {
		cfg = Config{
			Listen:            *listen,
			PSK:               strings.TrimSpace(*psk),
			Carriers:          *carriers,
			Cipher:            *cipherName,
			PaddingMode:       *paddingMode,
			WindowProfile:     *windowProfile,
			StripedMode:       *stripedMode,
			ChaffMode:         *chaffMode,
			RotatePaths:       *rotatePaths,
			ConnRotateSec:     *connRotateSec,
			PingIntervalSec:   *pingIntervalSec,
			RekeyIntervalMin:  *rekeyIntervalMin,
			DialTimeoutSec:    *dialTimeoutSec,
			AutoReturnPrimary: autoReturnPrimary,
			PQEnabled:         pqEnabled,
			PQLevel:           *pqLevel,
			MorphMode:         *morphMode,
			RedundantCtrl:     *redundantCtrl,
			FECMode:           *fecMode,
			TOTPPaths:         *totpPaths,
			ZeroRTT:           zeroRTT,
			AsymmetricSwarm:   asymmetricSwarm,
			IdlePower:         *idlePower,
		}
		if *serverURL != "" {
			cfg.Endpoints = append(cfg.Endpoints, carrier.Endpoint{Name: "primary", URL: *serverURL, Transport: *transport, MediaProfile: *mediaProfile, ECHEnabled: *echEnabled, ECHDomain: *echDomain, Fingerprint: *fingerprint, FragmentMode: *fragmentMode, FragDelayMs: *fragDelayMs, RecordSplit: *recordSplit, WireMask: *wireMask, UAProfile: *uaProfile, CustomReferer: *customReferer, ALPNMode: *alpnMode, CustomPath: *customPath, SNIHost: *sniHost, HostHeader: *hostHeader, Priority: 0})
		}
		if *fallbackURL != "" {
			cfg.Endpoints = append(cfg.Endpoints, carrier.Endpoint{Name: "fallback", URL: *fallbackURL, Transport: *transport, MediaProfile: *mediaProfile, ECHEnabled: *echEnabled, ECHDomain: *echDomain, Fingerprint: *fingerprint, FragmentMode: *fragmentMode, FragDelayMs: *fragDelayMs, RecordSplit: *recordSplit, WireMask: *wireMask, UAProfile: *uaProfile, CustomReferer: *customReferer, ALPNMode: *alpnMode, CustomPath: *customPath, SNIHost: *sniHost, HostHeader: *hostHeader, Priority: 1})
		}
	}
	if cip := strings.TrimSpace(*cleanIP); cip != "" {
		for i := range cfg.Endpoints {
			low := strings.ToLower(cfg.Endpoints[i].URL)
			isDirectPaas := strings.Contains(low, ".railway.app") || strings.Contains(low, ".onrender.com")
			if len(cfg.Endpoints) == 1 || !isDirectPaas {
				cfg.Endpoints[i].ResolveIP = cip
			}
		}
	}
	if *bindIface != "" {
		for i := range cfg.Endpoints {
			cfg.Endpoints[i].BindInterface = *bindIface
		}
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:1080"
	}

	if cfg.WindowProfile == "" {
		cfg.WindowProfile = *windowProfile
	}
	if cfg.StripedMode == "" {
		cfg.StripedMode = *stripedMode
	}
	if cfg.PingIntervalSec == 0 {
		cfg.PingIntervalSec = *pingIntervalSec
	}
	if cfg.RekeyIntervalMin == 0 {
		cfg.RekeyIntervalMin = *rekeyIntervalMin
	}
	if cfg.DialTimeoutSec == 0 {
		cfg.DialTimeoutSec = *dialTimeoutSec
	}
	if cfg.ConnRotateSec == 0 && *connRotateSec > 0 {
		cfg.ConnRotateSec = *connRotateSec
	}
	if cfg.AutoReturnPrimary == nil {
		cfg.AutoReturnPrimary = autoReturnPrimary
	}
	if cfg.PQEnabled == nil {
		cfg.PQEnabled = pqEnabled
	}
	if cfg.PQLevel == "" {
		cfg.PQLevel = *pqLevel
	}
	if cfg.MorphMode == "" {
		cfg.MorphMode = *morphMode
	}
	if !cfg.RedundantCtrl && *redundantCtrl {
		cfg.RedundantCtrl = true
	}
	if cfg.FECMode == "" {
		cfg.FECMode = *fecMode
	}
	if !cfg.TOTPPaths && *totpPaths {
		cfg.TOTPPaths = true
	}
	if cfg.ZeroRTT == nil {
		cfg.ZeroRTT = zeroRTT
	}
	if cfg.AsymmetricSwarm == nil {
		cfg.AsymmetricSwarm = asymmetricSwarm
	}
	if !cfg.IdlePower && *idlePower {
		cfg.IdlePower = true
	}

	if *exportURI {
		shareObj := map[string]any{
			"psk":                 cfg.PSK,
			"endpoints":           cfg.Endpoints,
			"carriers":            cfg.Carriers,
			"cipher":              cfg.Cipher,
			"padding_mode":        cfg.PaddingMode,
			"window_profile":      cfg.WindowProfile,
			"striped_mode":        cfg.StripedMode,
			"chaff_mode":          cfg.ChaffMode,
			"rotate_paths":        cfg.RotatePaths,
			"conn_rotate_sec":     cfg.ConnRotateSec,
			"ping_interval_sec":   cfg.PingIntervalSec,
			"rekey_interval_min":  cfg.RekeyIntervalMin,
			"dial_timeout_sec":    cfg.DialTimeoutSec,
			"auto_return_primary": *cfg.AutoReturnPrimary,
			"pq_enabled":          *cfg.PQEnabled,
			"pq_level":            cfg.PQLevel,
			"morph_mode":          cfg.MorphMode,
			"redundant_ctrl":      cfg.RedundantCtrl,
			"record_split":        *recordSplit,
			"wire_mask":           *wireMask,
			"idle_power":          cfg.IdlePower,
			"transport":           *transport,
			"media_profile":       *mediaProfile,
			"ech_enabled":         *echEnabled,
			"ech_domain":          *echDomain,
			"fingerprint":         *fingerprint,
			"fragment_mode":       *fragmentMode,
			"frag_delay_ms":       *fragDelayMs,
			"ua_profile":          *uaProfile,
			"alpn_mode":           *alpnMode,
		}
		if *customReferer != "" {
			shareObj["custom_referer"] = *customReferer
		}
		if *customPath != "" {
			shareObj["custom_path"] = *customPath
		}
		if *sniHost != "" {
			shareObj["sni_host"] = *sniHost
		}
		if *hostHeader != "" {
			shareObj["host_header"] = *hostHeader
		}
		if len(cfg.Endpoints) > 0 {
			ep0 := cfg.Endpoints[0]
			shareObj["primary_url"] = ep0.URL
			if ep0.ResolveIP != "" {
				shareObj["cf_clean_ip"] = ep0.ResolveIP
			}
			if ep0.Transport != "" {
				shareObj["transport"] = ep0.Transport
			}
			if ep0.MediaProfile != "" {
				shareObj["media_profile"] = ep0.MediaProfile
			}
			if ep0.ECHEnabled {
				shareObj["ech_enabled"] = true
			}
			if ep0.ECHDomain != "" {
				shareObj["ech_domain"] = ep0.ECHDomain
			}
			if ep0.Fingerprint != "" {
				shareObj["fingerprint"] = ep0.Fingerprint
			}
			if ep0.FragmentMode != "" {
				shareObj["fragment_mode"] = ep0.FragmentMode
			}
			if ep0.FragDelayMs > 0 {
				shareObj["frag_delay_ms"] = ep0.FragDelayMs
			}
			if ep0.RecordSplit {
				shareObj["record_split"] = true
			}
			if ep0.WireMask {
				shareObj["wire_mask"] = true
			}
			if ep0.UAProfile != "" {
				shareObj["ua_profile"] = ep0.UAProfile
			}
			if ep0.ALPNMode != "" {
				shareObj["alpn_mode"] = ep0.ALPNMode
			}
			if ep0.CustomReferer != "" {
				shareObj["custom_referer"] = ep0.CustomReferer
			}
			if ep0.CustomPath != "" {
				shareObj["custom_path"] = ep0.CustomPath
			}
			if ep0.SNIHost != "" {
				shareObj["sni_host"] = ep0.SNIHost
			}
			if ep0.HostHeader != "" {
				shareObj["host_header"] = ep0.HostHeader
			}
		}
		if len(cfg.Endpoints) > 1 {
			shareObj["fallback_url"] = cfg.Endpoints[1].URL
		}
		raw, _ := json.Marshal(shareObj)
		fmt.Println("aether://" + base64.RawURLEncoding.EncodeToString(raw))
		return
	}

	var proxy *ProxyServer
	var mgr *session.ClientManager
	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:               cfg.PSK,
		Endpoints:         cfg.Endpoints,
		Carriers:          cfg.Carriers,
		Cipher:            cfg.Cipher,
		PaddingMode:       cfg.PaddingMode,
		WindowProfile:     cfg.WindowProfile,
		StripedMode:       cfg.StripedMode,
		ChaffMode:         cfg.ChaffMode,
		RotatePaths:       cfg.RotatePaths,
		ConnRotateSec:     cfg.ConnRotateSec,
		PingIntervalSec:   cfg.PingIntervalSec,
		RekeyIntervalMin:  cfg.RekeyIntervalMin,
		DialTimeoutSec:    cfg.DialTimeoutSec,
		AutoReturnPrimary: cfg.AutoReturnPrimary,
		PQEnabled:         cfg.PQEnabled,
		PQLevel:           cfg.PQLevel,
		MorphMode:         cfg.MorphMode,
		RedundantCtrl:     cfg.RedundantCtrl,
		FECMode:           cfg.FECMode,
		TOTPPaths:         cfg.TOTPPaths,
		ZeroRTT:           cfg.ZeroRTT,
		AsymmetricSwarm:   cfg.AsymmetricSwarm,
		IdlePower:         cfg.IdlePower,
		OnConfigSync: func(payload []byte) {
			var sc struct {
				PaddingMode       string `json:"padding_mode"`
				WindowProfile     string `json:"window_profile"`
				StripedMode       string `json:"striped_mode"`
				MorphMode         string `json:"morph_mode"`
				RedundantCtrl     *bool  `json:"redundant_ctrl"`
				FECMode           string `json:"fec_mode"`
				AsymmetricSwarm   *bool  `json:"asymmetric_swarm"`
				ChaffMode         string `json:"chaff_mode"`
				DNSPreset         string `json:"dns_preset"`
				Cipher            string `json:"cipher"`
				ConnRotateSec     *int   `json:"conn_rotate_sec"`
				PingIntervalSec   *int   `json:"ping_interval_sec"`
				RekeyIntervalMin  *int   `json:"rekey_interval_min"`
				AutoReturnPrimary *bool  `json:"auto_return_primary"`
				IdlePower         *bool  `json:"idle_power"`
			}
			if json.Unmarshal(payload, &sc) == nil {
				if mgr != nil {
					if sc.PaddingMode != "" {
						mgr.SetPaddingMode(sc.PaddingMode)
					}
					if sc.WindowProfile != "" {
						mgr.SetWindowProfile(sc.WindowProfile)
					}
					if sc.StripedMode != "" {
						mgr.SetStripedMode(sc.StripedMode)
					}
					if sc.MorphMode != "" {
						mgr.SetMorphMode(sc.MorphMode)
					}
					if sc.RedundantCtrl != nil {
						mgr.SetRedundantCtrl(*sc.RedundantCtrl)
					}
					if sc.FECMode != "" {
						mgr.SetFECMode(sc.FECMode)
					}
					if sc.AsymmetricSwarm != nil {
						mgr.SetAsymmetricSwarm(*sc.AsymmetricSwarm)
					}
					if sc.ChaffMode != "" {
						mgr.SetChaffMode(sc.ChaffMode)
					}
					if sc.ConnRotateSec != nil {
						mgr.SetConnRotateSec(*sc.ConnRotateSec)
					}
					if sc.PingIntervalSec != nil {
						mgr.SetPingIntervalSec(*sc.PingIntervalSec)
					}
					if sc.RekeyIntervalMin != nil {
						mgr.SetRekeyIntervalMin(*sc.RekeyIntervalMin)
					}
					if sc.AutoReturnPrimary != nil {
						mgr.SetAutoReturnPrimary(*sc.AutoReturnPrimary)
					}
					if sc.IdlePower != nil {
						mgr.SetIdlePower(*sc.IdlePower)
					}
				}
				log.Printf("[aether] synced server config (dns=%s cipher=%s padding=%s window=%s chaff=%s)", sc.DNSPreset, sc.Cipher, sc.PaddingMode, sc.WindowProfile, sc.ChaffMode)
			}
		},
	}, func(flowID uint32, addr proto.Address, payload []byte) {
		if proxy != nil {
			proxy.OnRemoteUDP(flowID, addr, payload)
		}
	})
	if err != nil {
		log.Fatalf("client init failed: %v", err)
	}
	proxy = NewProxyServer(mgr)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	if err := mgr.Start(ctx); err != nil {
		cancel()
		log.Fatalf("failed to connect: %v", err)
	}
	cancel()

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("failed to listen on %s: %v", cfg.Listen, err)
	}
	log.Printf("[aether-client] SOCKS5 + HTTP proxy listening on %s (carriers=%d)", cfg.Listen, cfg.Carriers)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go proxy.HandleConn(conn)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	_ = ln.Close()
	_ = mgr.Close()
}

func parseAetherURI(rawURI string) (Config, error) {
	s := strings.TrimSpace(rawURI)
	if !strings.HasPrefix(s, "aether://") {
		return Config{}, fmt.Errorf("URI must start with aether://")
	}
	payload := strings.TrimPrefix(s, "aether://")
	if idx := strings.IndexByte(payload, '#'); idx >= 0 {
		payload = payload[:idx]
	}
	dec, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		dec, err = base64.URLEncoding.DecodeString(payload)
		if err != nil {
			dec, err = base64.StdEncoding.DecodeString(payload)
			if err != nil {
				return Config{}, fmt.Errorf("invalid base64 payload: %w", err)
			}
		}
	}
	var obj struct {
		PSK               string             `json:"psk"`
		PrimaryURL        string             `json:"primary_url"`
		FallbackURL       string             `json:"fallback_url"`
		CFCleanIP         string             `json:"cf_clean_ip"`
		Endpoints         []carrier.Endpoint `json:"endpoints"`
		Carriers          int                `json:"carriers"`
		Cipher            string             `json:"cipher"`
		Transport         string             `json:"transport"`
		MediaProfile      string             `json:"media_profile"`
		ECHEnabled        bool               `json:"ech_enabled"`
		ECHDomain         string             `json:"ech_domain"`
		Fingerprint       string             `json:"fingerprint"`
		PaddingMode       string             `json:"padding_mode"`
		FragmentMode      string             `json:"fragment_mode"`
		FragDelayMs       int                `json:"frag_delay_ms"`
		RecordSplit       bool               `json:"record_split"`
		WireMask          bool               `json:"wire_mask"`
		MorphMode         string             `json:"morph_mode"`
		RedundantCtrl     bool               `json:"redundant_ctrl"`
		FECMode           string             `json:"fec_mode"`
		TOTPPaths         bool               `json:"totp_paths"`
		ZeroRTT           *bool              `json:"zero_rtt"`
		AsymmetricSwarm   *bool              `json:"asymmetric_swarm"`
		UAProfile         string             `json:"ua_profile"`
		CustomReferer     string             `json:"custom_referer"`
		ALPNMode          string             `json:"alpn_mode"`
		WindowProfile     string             `json:"window_profile"`
		StripedMode       string             `json:"striped_mode"`
		CustomPath        string             `json:"custom_path"`
		SNIHost           string             `json:"sni_host"`
		HostHeader        string             `json:"host_header"`
		ChaffMode         string             `json:"chaff_mode"`
		RotatePaths       bool               `json:"rotate_paths"`
		ConnRotateSec     int                `json:"conn_rotate_sec"`
		PingIntervalSec   int                `json:"ping_interval_sec"`
		RekeyIntervalMin  int                `json:"rekey_interval_min"`
		DialTimeoutSec    int                `json:"dial_timeout_sec"`
		AutoReturnPrimary *bool              `json:"auto_return_primary"`
		PQEnabled         *bool              `json:"pq_enabled"`
		PQLevel           string             `json:"pq_level"`
		IdlePower         bool               `json:"idle_power"`
	}
	if err := json.Unmarshal(dec, &obj); err != nil {
		return Config{}, fmt.Errorf("invalid URI JSON: %w", err)
	}
	cfg := Config{
		PSK:               strings.TrimSpace(obj.PSK),
		Carriers:          obj.Carriers,
		Cipher:            obj.Cipher,
		PaddingMode:       obj.PaddingMode,
		WindowProfile:     obj.WindowProfile,
		StripedMode:       obj.StripedMode,
		ChaffMode:         obj.ChaffMode,
		RotatePaths:       obj.RotatePaths,
		ConnRotateSec:     obj.ConnRotateSec,
		PingIntervalSec:   obj.PingIntervalSec,
		RekeyIntervalMin:  obj.RekeyIntervalMin,
		DialTimeoutSec:    obj.DialTimeoutSec,
		AutoReturnPrimary: obj.AutoReturnPrimary,
		PQEnabled:         obj.PQEnabled,
		PQLevel:           obj.PQLevel,
		MorphMode:         obj.MorphMode,
		RedundantCtrl:     obj.RedundantCtrl,
		FECMode:           obj.FECMode,
		TOTPPaths:         obj.TOTPPaths,
		ZeroRTT:           obj.ZeroRTT,
		AsymmetricSwarm:   obj.AsymmetricSwarm,
		IdlePower:         obj.IdlePower,
	}
	if cfg.Carriers <= 0 {
		cfg.Carriers = 4
	}
	isDirectPaas := func(u string) bool {
		low := strings.ToLower(u)
		return strings.Contains(low, ".railway.app") || strings.Contains(low, ".onrender.com")
	}
	fillEp := func(ep carrier.Endpoint, idx int) carrier.Endpoint {
		if ep.Transport == "" {
			ep.Transport = obj.Transport
		}
		if ep.MediaProfile == "" {
			ep.MediaProfile = obj.MediaProfile
		}
		if !ep.ECHEnabled && obj.ECHEnabled {
			ep.ECHEnabled = true
		}
		if ep.ECHDomain == "" {
			ep.ECHDomain = obj.ECHDomain
		}
		if ep.Fingerprint == "" {
			ep.Fingerprint = obj.Fingerprint
		}
		if ep.FragmentMode == "" {
			ep.FragmentMode = obj.FragmentMode
		}
		if ep.FragDelayMs == 0 {
			ep.FragDelayMs = obj.FragDelayMs
		}
		if !ep.RecordSplit && obj.RecordSplit {
			ep.RecordSplit = true
		}
		if !ep.WireMask && obj.WireMask {
			ep.WireMask = true
		}
		if ep.UAProfile == "" {
			ep.UAProfile = obj.UAProfile
		}
		if ep.CustomReferer == "" {
			ep.CustomReferer = obj.CustomReferer
		}
		if ep.ALPNMode == "" {
			ep.ALPNMode = obj.ALPNMode
		}
		if ep.CustomPath == "" {
			ep.CustomPath = obj.CustomPath
		}
		if ep.SNIHost == "" {
			ep.SNIHost = obj.SNIHost
		}
		if ep.HostHeader == "" {
			ep.HostHeader = obj.HostHeader
		}
		if ep.ResolveIP == "" && strings.TrimSpace(obj.CFCleanIP) != "" && !isDirectPaas(ep.URL) {
			ep.ResolveIP = strings.TrimSpace(obj.CFCleanIP)
		}
		ep.Priority = idx
		return ep
	}
	if len(obj.Endpoints) > 0 {
		for i, ep := range obj.Endpoints {
			if strings.TrimSpace(ep.URL) == "" {
				continue
			}
			cfg.Endpoints = append(cfg.Endpoints, fillEp(ep, i))
		}
	} else {
		if u := strings.TrimSpace(obj.PrimaryURL); u != "" {
			cfg.Endpoints = append(cfg.Endpoints, fillEp(carrier.Endpoint{Name: "primary", URL: u}, 0))
		}
		if u := strings.TrimSpace(obj.FallbackURL); u != "" {
			cfg.Endpoints = append(cfg.Endpoints, fillEp(carrier.Endpoint{Name: "fallback", URL: u}, 1))
		}
	}
	if len(cfg.Endpoints) == 0 {
		return Config{}, fmt.Errorf("URI contains no endpoints")
	}
	return cfg, nil
}
