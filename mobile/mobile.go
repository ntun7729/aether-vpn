package aethermobile

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/aether-vpn/aether/core/carrier"
	adns "github.com/aether-vpn/aether/core/dns"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/session"
)

const (
	nicID       tcpip.NICID = 1
	maxUDPFlows             = 1024
	dnsIdleTTL              = 4 * time.Second
	udpIdleTTL              = 65 * time.Second
)

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 8192)
		return &b
	},
}

type MobileConfig struct {
	PSK           string             `json:"psk"`
	Carriers      int                `json:"carriers"`
	Cipher        string             `json:"cipher"`
	PaddingMode   string             `json:"padding_mode"`
	WindowProfile string             `json:"window_profile"`
	QUICMode      string             `json:"quic_mode"`
	ChaffMode     string             `json:"chaff_mode"`
	RotatePaths   bool               `json:"rotate_paths"`
	IdlePower     bool               `json:"idle_power"`
	AutoSync      *bool              `json:"auto_sync,omitempty"`
	Endpoints     []carrier.Endpoint `json:"endpoints"`
}

type udpFlowEntry struct {
	conn       *gonet.UDPConn
	isDNS      bool
	lastQuery  []byte
}

type vpnInstance struct {
	mgr       *session.ClientManager
	tunFile   *os.File
	ipStack   *stack.Stack
	linkEP    *channel.Endpoint
	dnsCache  *adns.UDPCache
	cancel    context.CancelFunc
	udpMu     sync.RWMutex
	udpFlows  map[uint32]*udpFlowEntry
	nextFlow  atomic.Uint32
	quicMode  atomic.Value // string: full | force_tcp | dns_only
	autoSync  atomic.Bool
	syncMu    sync.RWMutex
	syncJSON  string
	syncSeq   atomic.Int64
}

var (
	instMu      sync.Mutex
	active      *vpnInstance
	starting    bool
	startGen    uint64
	startCancel context.CancelFunc
)

// StartVPN starts the Aether multi-path VPN tunnel over an Android VpnService TUN fd.
// Never holds instMu across network dialing so IsRunning() / GetStatsJSON() NEVER block the UI thread!
func StartVPN(tunFd int, mtu int, configJSON string) error {
	if tunFd < 0 {
		return errors.New("invalid TUN file descriptor")
	}
	if mtu <= 0 {
		mtu = 1500
	}
	var cfg MobileConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return fmt.Errorf("invalid config JSON: %w", err)
	}

	instMu.Lock()
	if active != nil || starting {
		instMu.Unlock()
		return errors.New("aether vpn is already running or connecting")
	}
	starting = true
	startGen++
	myGen := startGen
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 15*time.Second)
	startCancel = dialCancel
	instMu.Unlock()

	cleanupStart := func() {
		dialCancel()
		instMu.Lock()
		if startGen == myGen {
			starting = false
			startCancel = nil
		}
		instMu.Unlock()
	}

	inst := &vpnInstance{
		udpFlows: make(map[uint32]*udpFlowEntry),
		dnsCache: adns.NewUDPCache(60 * time.Second),
	}
	if cfg.QUICMode == "" {
		cfg.QUICMode = "full"
	}
	inst.quicMode.Store(cfg.QUICMode)
	inst.autoSync.Store(cfg.AutoSync == nil || *cfg.AutoSync)

	var mgrPtr atomic.Pointer[session.ClientManager]
	mgr, err := session.NewClientManager(session.ClientConfig{
		PSK:           cfg.PSK,
		Endpoints:     cfg.Endpoints,
		Carriers:      cfg.Carriers,
		Cipher:        cfg.Cipher,
		PaddingMode:   cfg.PaddingMode,
		WindowProfile: cfg.WindowProfile,
		ChaffMode:     cfg.ChaffMode,
		RotatePaths:   cfg.RotatePaths,
		IdlePower:     cfg.IdlePower,
		OnConfigSync: func(payload []byte) {
			if inst.autoSync.Load() {
				var p struct {
					PaddingMode   string `json:"padding_mode"`
					WindowProfile string `json:"window_profile"`
					ChaffMode     string `json:"chaff_mode"`
					QUICMode      string `json:"quic_mode"`
					DNSPreset     string `json:"dns_preset"`
					CustomDNS     string `json:"custom_dns"`
					IdlePower     *bool  `json:"idle_power"`
				}
				if json.Unmarshal(payload, &p) == nil {
					if p.QUICMode != "" {
						inst.quicMode.Store(p.QUICMode)
					}
					if p.DNSPreset != "" || p.CustomDNS != "" {
						inst.dnsCache.Flush()
					}
					if m := mgrPtr.Load(); m != nil {
						if p.PaddingMode != "" {
							m.SetPaddingMode(p.PaddingMode)
						}
						if p.WindowProfile != "" {
							m.SetWindowProfile(p.WindowProfile)
						}
						if p.ChaffMode != "" {
							m.SetChaffMode(p.ChaffMode)
						}
						if p.IdlePower != nil {
							m.SetIdlePower(*p.IdlePower)
						}
					}
				}
			}
			inst.syncMu.Lock()
			inst.syncJSON = string(payload)
			inst.syncMu.Unlock()
			inst.syncSeq.Add(1)
		},
	}, func(flowID uint32, addr proto.Address, payload []byte) {
		inst.udpMu.RLock()
		entry, ok := inst.udpFlows[flowID]
		var q []byte
		if ok && entry.isDNS && len(entry.lastQuery) >= 12 {
			q = entry.lastQuery
		}
		inst.udpMu.RUnlock()

		if ok && entry.conn != nil {
			if len(q) > 0 {
				inst.dnsCache.Put(q, payload)
			}
			_, _ = entry.conn.Write(payload)
		}
	})
	if err != nil {
		cleanupStart()
		return err
	}
	mgrPtr.Store(mgr)
	inst.mgr = mgr

	// Network dial runs WITHOUT holding instMu so StopVPN() can cancel instantly and UI polling never blocks!
	if err := mgr.Start(dialCtx); err != nil {
		cleanupStart()
		return fmt.Errorf("connect failed: %w", err)
	}
	dialCancel()

	// Check if StopVPN() was called while we were connecting
	instMu.Lock()
	if !starting || startGen != myGen {
		instMu.Unlock()
		_ = mgr.Close()
		return errors.New("connection cancelled")
	}
	instMu.Unlock()

	// Build low-latency, high-BDP gVisor TCP/IP stack (CUBIC + SACK + NoDelay + 4MB/8MB windows)
	linkEP := channel.New(4096, uint32(mtu), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	cc := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc)
	delay := tcpip.TCPDelayEnabled(false)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &delay)
	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 64 * 1024, Default: 2 << 20, Max: 8 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)
	sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 64 * 1024, Default: 2 << 20, Max: 8 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)

	if err := s.CreateNIC(nicID, linkEP); err != nil {
		cleanupStart()
		_ = mgr.Close()
		return fmt.Errorf("create NIC failed: %v", err)
	}
	_ = s.SetPromiscuousMode(nicID, true)
	_ = s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	// Forward all TCP connections with TCP_NODELAY + 0-RTT OpenStream + 64 KB pooled buffers
	tcpFwd := tcp.NewForwarder(s, 4<<20, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		// Instant local TCP RST for Android Private DNS ("Automatic") port-853 probe on virtual DNS IP
		// so Android falls back to fast tunnel UDP:53 in 0.01ms instead of waiting for a DoT timeout!
		if id.LocalPort == 853 && id.LocalAddress.String() == "198.18.0.1" {
			r.Complete(true)
			return
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		ep.SocketOptions().SetDelayOption(false) // Disable 40ms local Nagle delay!
		r.Complete(false)
		localConn := gonet.NewTCPConn(&wq, ep)
		go func() {
			defer localConn.Close()
			st, err := mgr.OpenStream(context.Background(), id.LocalAddress.String(), id.LocalPort)
			if err != nil {
				return
			}
			defer st.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				bufPtr := session.CopyBufPool.Get().(*[]byte)
				defer session.CopyBufPool.Put(bufPtr)
				_, _ = io.CopyBuffer(st, localConn, *bufPtr)
				_ = st.CloseWrite()
			}()
			go func() {
				defer wg.Done()
				bufPtr := session.CopyBufPool.Get().(*[]byte)
				defer session.CopyBufPool.Put(bufPtr)
				_, _ = io.CopyBuffer(localConn, st, *bufPtr)
				_ = localConn.CloseWrite()
			}()
			wg.Wait()
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// Forward UDP datagrams: 0.1ms local cache of AdGuard DNS answers, 4s DNS TTL, 65s QUIC TTL, live QUIC mode enforcement
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		isDNS := id.LocalPort == 53

		if !isDNS {
			qm, _ := inst.quicMode.Load().(string)
			if qm == "dns_only" || (qm == "force_tcp" && id.LocalPort == 443) {
				return false
			}
			inst.udpMu.RLock()
			count := len(inst.udpFlows)
			inst.udpMu.RUnlock()
			if count >= maxUDPFlows {
				return false
			}
		}

		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		localUDP := gonet.NewUDPConn(&wq, ep)
		flowID := inst.nextFlow.Add(1)
		entry := &udpFlowEntry{conn: localUDP, isDNS: isDNS}
		inst.udpMu.Lock()
		inst.udpFlows[flowID] = entry
		inst.udpMu.Unlock()

		idleTTL := udpIdleTTL
		if isDNS {
			idleTTL = dnsIdleTTL
		}

		go func() {
			bufPtr := udpBufPool.Get().(*[]byte)
			buf := *bufPtr
			defer func() {
				udpBufPool.Put(bufPtr)
				inst.udpMu.Lock()
				delete(inst.udpFlows, flowID)
				inst.udpMu.Unlock()
				_ = localUDP.Close()
			}()
			dstHost := id.LocalAddress.String()
			dstPort := id.LocalPort
			for {
				_ = localUDP.SetReadDeadline(time.Now().Add(idleTTL))
				n, err := localUDP.Read(buf)
				if err != nil {
					return
				}
				pkt := buf[:n]
				if isDNS {
					// Answer AAAA locally in 0.1ms (Railway is IPv4-only)
					if adns.IsAAAAQuery(pkt) {
						if empty := adns.BuildEmptyNoError(pkt); empty != nil {
							_, _ = localUDP.Write(empty)
						}
						continue
					}
					// Serve cached AdGuard DNS answers locally in 0.1ms (zero Singapore round-trip!)
					if cached, ok := inst.dnsCache.Get(pkt); ok {
						_, _ = localUDP.Write(cached)
						continue
					}
					qCopy := append([]byte(nil), pkt...)
					inst.udpMu.Lock()
					entry.lastQuery = qCopy
					inst.udpMu.Unlock()
				}
				if !isDNS {
					qm, _ := inst.quicMode.Load().(string)
					if qm == "dns_only" || (qm == "force_tcp" && dstPort == 443) {
						return
					}
				}
				_ = mgr.SendUDP(flowID, dstHost, dstPort, pkt)
			}
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	instMu.Lock()
	if !starting || startGen != myGen {
		instMu.Unlock()
		linkEP.Close()
		s.Close()
		_ = mgr.Close()
		return errors.New("connection cancelled")
	}
	tunFile := os.NewFile(uintptr(tunFd), "aether-tun")
	if tunFile == nil {
		starting = false
		startCancel = nil
		instMu.Unlock()
		linkEP.Close()
		s.Close()
		_ = mgr.Close()
		return errors.New("failed to adopt TUN fd")
	}
	ctx, cancel := context.WithCancel(context.Background())

	inst.mgr = mgr
	inst.tunFile = tunFile
	inst.ipStack = s
	inst.linkEP = linkEP
	inst.cancel = cancel

	active = inst
	starting = false
	startCancel = nil
	instMu.Unlock()

	// Pump packets: Android TUN -> gVisor
	go func() {
		buf := make([]byte, mtu+128)
		for {
			n, err := tunFile.Read(buf)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("[aether-mobile] tun read ended: %v", err)
				}
				return
			}
			if n < 1 {
				continue
			}
			var protoNum tcpip.NetworkProtocolNumber
			switch buf[0] >> 4 {
			case 4:
				protoNum = ipv4.ProtocolNumber
			case 6:
				protoNum = ipv6.ProtocolNumber
			default:
				continue
			}
			v := buffer.NewViewWithData(buf[:n])
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithView(v),
			})
			linkEP.InjectInbound(protoNum, pkt)
			pkt.DecRef()
		}
	}()

	// Pump packets: gVisor -> Android TUN
	go func() {
		for {
			pkt := linkEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			_, _ = tunFile.Write(view.AsSlice())
			view.Release()
			pkt.DecRef()
		}
	}()

	return nil
}

// CancelConnect immediately cancels an in-progress StartVPN dial without touching an already active tunnel.
func CancelConnect() {
	instMu.Lock()
	cancelDial := startCancel
	if starting {
		starting = false
		startGen++
		startCancel = nil
	}
	instMu.Unlock()
	if cancelDial != nil {
		cancelDial()
	}
}

// StopVPN tears down the active tunnel (or immediately cancels an in-progress connect) and closes TUN.
func StopVPN() error {
	instMu.Lock()
	inst := active
	active = nil
	starting = false
	startGen++
	cancelDial := startCancel
	startCancel = nil
	instMu.Unlock()

	if cancelDial != nil {
		cancelDial()
	}
	if inst == nil {
		return nil
	}
	inst.cancel()
	inst.linkEP.Close()
	inst.ipStack.Close()
	_ = inst.tunFile.Close()
	return inst.mgr.Close()
}

// IsRunning returns true if the VPN tunnel is active.
func IsRunning() bool {
	instMu.Lock()
	defer instMu.Unlock()
	return active != nil
}

// OnNetworkChanged notifies the tunnel core when Android switches between Wi-Fi and 5G/LTE.
func OnNetworkChanged() {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst != nil && inst.mgr != nil {
		inst.mgr.TriggerRoaming()
	}
}

// GetStatsJSON returns live session statistics as JSON for the Android UI.
func GetStatsJSON() string {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil {
		return `{"active_carriers":0,"active_streams":0,"tx_bytes":0,"rx_bytes":0,"rtt_ms":0,"endpoint":"disconnected"}`
	}
	b, _ := json.Marshal(inst.mgr.Stats())
	return string(b)
}

// GetSyncedConfigSeq returns a monotonically increasing sequence number whenever the server pushes a config update.
func GetSyncedConfigSeq() int64 {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil {
		return 0
	}
	return inst.syncSeq.Load()
}

// GetSyncedConfigJSON returns the latest JSON config pushed from the Railway server over the encrypted tunnel.
func GetSyncedConfigJSON() string {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil {
		return ""
	}
	inst.syncMu.RLock()
	defer inst.syncMu.RUnlock()
	return inst.syncJSON
}

// PushConfigJSON sends client settings over the encrypted tunnel to Railway so the server updates immediately.
func PushConfigJSON(configJSON string) error {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil || inst.mgr == nil {
		return errors.New("vpn is not running")
	}
	var p struct {
		PaddingMode   string `json:"padding_mode"`
		WindowProfile string `json:"window_profile"`
		ChaffMode     string `json:"chaff_mode"`
		QUICMode      string `json:"quic_mode"`
		DNSPreset     string `json:"dns_preset"`
		CustomDNS     string `json:"custom_dns"`
		IdlePower     *bool  `json:"idle_power"`
		AutoSync      *bool  `json:"auto_sync"`
	}
	if err := json.Unmarshal([]byte(configJSON), &p); err == nil {
		if p.PaddingMode != "" {
			inst.mgr.SetPaddingMode(p.PaddingMode)
		}
		if p.WindowProfile != "" {
			inst.mgr.SetWindowProfile(p.WindowProfile)
		}
		if p.ChaffMode != "" {
			inst.mgr.SetChaffMode(p.ChaffMode)
		}
		if p.QUICMode != "" {
			inst.quicMode.Store(p.QUICMode)
		}
		if p.DNSPreset != "" || p.CustomDNS != "" {
			inst.dnsCache.Flush()
		}
		if p.IdlePower != nil {
			inst.mgr.SetIdlePower(*p.IdlePower)
		}
		if p.AutoSync != nil {
			inst.autoSync.Store(*p.AutoSync)
		}
	}
	return inst.mgr.SendConfigSync([]byte(configJSON))
}

// PingEndpoint probes an endpoint's /health URL and returns RTT in milliseconds (or -1 on error).
func PingEndpoint(rawURL string) int64 {
	return PingEndpointWithIP(rawURL, "", "")
}

// PingEndpointWithIP probes an endpoint's /health URL using an optional ResolveIP (e.g. CF Clean IP)
// and optional custom TLS SNI hostname, returning RTT in milliseconds (or -1 on error).
func PingEndpointWithIP(rawURL, resolveIP, sniHost string) int64 {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return -1
	}
	low := strings.ToLower(u)
	switch {
	case strings.HasPrefix(low, "wss://"):
		u = "https://" + u[6:]
	case strings.HasPrefix(low, "ws://"):
		u = "http://" + u[5:]
	case !strings.Contains(u, "://"):
		u = "https://" + u
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return -1
	}
	healthURL := parsed.Scheme + "://" + parsed.Host + "/health"
	dialHost := parsed.Hostname()
	dialPort := parsed.Port()
	if dialPort == "" {
		if parsed.Scheme == "http" {
			dialPort = "80"
		} else {
			dialPort = "443"
		}
	}
	sni := strings.TrimSpace(sniHost)
	if sni == "" {
		sni = dialHost
	}
	targetIP := strings.TrimSpace(resolveIP)

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3500 * time.Millisecond}
			if targetIP != "" {
				return d.DialContext(ctx, "tcp4", net.JoinHostPort(targetIP, dialPort))
			}
			return d.DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()

	hc := &http.Client{Timeout: 4500 * time.Millisecond, Transport: tr}
	req, err := http.NewRequest(http.MethodGet, healthURL, nil)
	if err != nil {
		return -1
	}
	req.Host = parsed.Host
	t0 := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return -1
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return -1
	}
	return time.Since(t0).Milliseconds()
}

var cfCleanCandidates = []string{
	"104.16.132.229",
	"104.16.133.229",
	"104.16.51.111",
	"104.17.2.81",
	"104.17.3.81",
	"104.18.2.161",
	"104.18.3.161",
	"104.18.26.120",
	"104.18.27.120",
	"104.21.16.1",
	"104.21.48.1",
	"104.21.64.1",
	"172.67.130.1",
	"172.67.160.1",
	"172.67.182.1",
	"162.159.135.42",
	"162.159.136.42",
	"162.159.137.42",
	"188.114.96.3",
	"198.41.200.13",
}

type cfScanResult struct {
	IP    string `json:"ip"`
	RTTMs int64  `json:"rtt_ms"`
}

// ScanCloudflareIPs probes 20 diverse Cloudflare Anycast IPs concurrently with real TLS SNI +
// HTTP /health verification against the user's Cloudflare Worker host (e.g. "sync.novv.tech"),
// returning a JSON array sorted from fastest to slowest: [{"ip":"...","rtt_ms":42}, ...].
func ScanCloudflareIPs(hostOrURL string) string {
	host := strings.TrimSpace(hostOrURL)
	if host == "" {
		host = "sync.novv.tech"
	}
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	} else if slash := strings.IndexByte(host, '/'); slash > 0 {
		host = host[:slash]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	probeURL := "https://" + host + "/health"

	var (
		mu      sync.Mutex
		results = make([]cfScanResult, 0, len(cfCleanCandidates))
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 8)
	)
	for _, candidate := range cfCleanCandidates {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rtt := PingEndpointWithIP(probeURL, ip, host)
			if rtt >= 0 {
				mu.Lock()
				results = append(results, cfScanResult{IP: ip, RTTMs: rtt})
				mu.Unlock()
			}
		}(candidate)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].RTTMs < results[j].RTTMs
	})
	if len(results) > 8 {
		results = results[:8]
	}
	b, _ := json.Marshal(results)
	return string(b)
}

var _ net.Conn
