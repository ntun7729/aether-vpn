package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/url"
	"strconv"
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

	"github.com/aether-vpn/aether/core/adblock"
	"github.com/aether-vpn/aether/core/carrier"
	adns "github.com/aether-vpn/aether/core/dns"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/routing"
	"github.com/aether-vpn/aether/core/session"
)

const (
	tunNicID        tcpip.NICID = 1
	maxUDPFlows                 = 1024
	maxPendingTxIDs             = 64
	dnsIdleTTL                  = 4 * time.Second
	udpIdleTTL                  = 65 * time.Second
)

type tunDevice interface {
	ReadPacket(dst []byte) (int, error)
	WritePacket(pkt []byte) error
	Close() error
}

type tunUDPFlow struct {
	conn           *gonet.UDPConn
	isDNS          bool
	pendingQueries map[uint16][]byte // keyed by DNS 16-bit TxID to prevent pipelined cache poisoning
}

var tunUDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 8192)
		return &b
	},
}

// TunBridge connects a Wintun (or other L3 TUN) device to AetherVPN's session.ClientManager
// via a CUBIC+SACK gVisor netstack with FakeIP zero-latency DNS, local AdBlock, split-routing,
// HTTPS/SVCB suppression, TCP SYN MSS clamping, and DoT/QUIC policy controls.
type TunBridge struct {
	dev           tunDevice
	mgr           *session.ClientManager
	bindIface     string
	ipStack       *stack.Stack
	linkEP        *channel.Endpoint
	dnsCache      *adns.UDPCache
	fakeIP        *adns.FakeIPPool
	bypassHosts   map[string]struct{}
	ctx           context.Context
	cancel        context.CancelFunc
	udpMu         sync.RWMutex
	udpFlows      map[uint32]*tunUDPFlow
	nextFlow      atomic.Uint32
	quicMode      atomic.Value
	filterAAAA    atomic.Bool
	fakeIPEnabled atomic.Bool
	blockDoT      atomic.Bool
	blocker       atomic.Pointer[adblock.Blocker]
	router        atomic.Pointer[routing.Router]
	tunDNSQueries atomic.Uint64
	closeOnce     sync.Once
}

func StartTunBridge(dev tunDevice, mtu int, mgr *session.ClientManager, cfg DesktopConfig, bindIface string) (*TunBridge, error) {
	if mtu <= 0 {
		mtu = 1420
	}
	if mtu < 1280 {
		mtu = 1280
	}
	if mtu > 1500 {
		mtu = 1500
	}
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

	if err := s.CreateNIC(tunNicID, linkEP); err != nil {
		linkEP.Close()
		s.Close()
		return nil, fmt.Errorf("create gvisor NIC: %v", err)
	}
	_ = s.SetPromiscuousMode(tunNicID, true)
	_ = s.SetSpoofing(tunNicID, true)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunNicID},
		{Destination: header.IPv6EmptySubnet, NIC: tunNicID},
	})

	bypassHosts := make(map[string]struct{}, len(cfg.Endpoints)*4+len(carrier.DefaultECHDomains)+4)
	addBypassHost := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || net.ParseIP(strings.Trim(h, "[]")) != nil {
			return
		}
		if hostOnly, _, err := net.SplitHostPort(h); err == nil && hostOnly != "" {
			h = strings.ToLower(strings.TrimSuffix(hostOnly, "."))
		}
		if h != "" && h != "auto" && net.ParseIP(strings.Trim(h, "[]")) == nil {
			bypassHosts[h] = struct{}{}
		}
	}
	for _, ep := range cfg.Endpoints {
		if raw := strings.TrimSpace(ep.URL); raw != "" {
			if u, perr := url.Parse(raw); perr == nil && u.Hostname() != "" {
				addBypassHost(u.Hostname())
			}
		}
		addBypassHost(ep.SNIHost)
		addBypassHost(ep.HostHeader)
		if cleanHost, _ := carrier.NormalizeCleanTarget(ep.ResolveIP); cleanHost != "" {
			addBypassHost(cleanHost)
		}
	}
	addBypassHost(cfg.SNIHost)
	addBypassHost(cfg.HostHeader)
	addBypassHost(cfg.ECHDomain)
	for _, echDom := range carrier.DefaultECHDomains {
		addBypassHost(echDom)
	}
	if customDNS := strings.TrimSpace(cfg.CustomDNS); customDNS != "" {
		if strings.Contains(customDNS, "://") {
			if u, perr := url.Parse(customDNS); perr == nil && u.Hostname() != "" {
				addBypassHost(u.Hostname())
			}
		} else {
			addBypassHost(customDNS)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	tb := &TunBridge{
		dev:         dev,
		mgr:         mgr,
		bindIface:   bindIface,
		ipStack:     s,
		linkEP:      linkEP,
		dnsCache:    adns.NewUDPCache(60 * time.Second),
		fakeIP:      adns.NewFakeIPPool(),
		bypassHosts: bypassHosts,
		ctx:         ctx,
		cancel:      cancel,
		udpFlows:    make(map[uint32]*tunUDPFlow),
	}
	qm := cfg.QUICMode
	if qm == "" {
		qm = "full"
	}
	tb.quicMode.Store(qm)
	tb.filterAAAA.Store(cfg.FilterAAAA)
	tb.fakeIPEnabled.Store(cfg.FakeIP)
	tb.blockDoT.Store(cfg.BlockDoT)
	tb.blocker.Store(buildBlocker(cfg))
	tb.router.Store(buildRouter(cfg))

	evalRoute := func(host string) routing.Action {
		if rtr := tb.router.Load(); rtr != nil {
			if act := rtr.Match(host, ""); act != routing.ActionDefault {
				return act
			}
		}
		if blk := tb.blocker.Load(); blk != nil && blk.IsBlocked(host) {
			return routing.ActionBlock
		}
		return routing.ActionDefault
	}

	tcpFwd := tcp.NewForwarder(s, 4<<20, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		if id.LocalPort == 853 && tb.blockDoT.Load() {
			r.Complete(true)
			return
		}
		dstHost := id.LocalAddress.String()
		if dstHost == "198.18.0.1" {
			if id.LocalPort == 53 {
				dstHost = "1.1.1.1"
			} else {
				r.Complete(true)
				return
			}
		} else if realDom, ok := tb.fakeIP.LookupDomain(dstHost); ok {
			dstHost = realDom
		} else if adns.IsFakeIP(dstHost) {
			// Stale FakeIP from a prior session: immediate TCP RST forces instant re-resolve.
			r.Complete(true)
			return
		}

		routeAct := evalRoute(dstHost)
		if routeAct == routing.ActionBlock {
			r.Complete(true)
			return
		}

		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		ep.SocketOptions().SetDelayOption(false)
		r.Complete(false)
		localConn := gonet.NewTCPConn(&wq, ep)
		go func() {
			defer localConn.Close()
			openCtx, openCancel := context.WithTimeout(tb.ctx, 15*time.Second)
			var remote net.Conn
			var dialErr error
			if routeAct == routing.ActionDirect {
				d := &net.Dialer{Timeout: 8 * time.Second}
				if tb.bindIface != "" {
					carrier.BindDialerInterface(d, tb.bindIface)
				}
				remote, dialErr = d.DialContext(openCtx, "tcp", net.JoinHostPort(dstHost, strconv.Itoa(int(id.LocalPort))))
			} else {
				remote, dialErr = mgr.OpenStream(openCtx, dstHost, id.LocalPort)
			}
			openCancel()
			if dialErr != nil {
				return
			}
			defer remote.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				bufPtr := session.CopyBufPool.Get().(*[]byte)
				defer session.CopyBufPool.Put(bufPtr)
				_, _ = io.CopyBuffer(remote, localConn, *bufPtr)
				if cw, ok := remote.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				bufPtr := session.CopyBufPool.Get().(*[]byte)
				defer session.CopyBufPool.Put(bufPtr)
				_, _ = io.CopyBuffer(localConn, remote, *bufPtr)
				_ = localConn.CloseWrite()
			}()
			wg.Wait()
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		isDNS := id.LocalPort == 53
		dstHost := id.LocalAddress.String()
		routeAct := routing.ActionDefault
		if !isDNS {
			if dstHost == "198.18.0.1" {
				return false
			}
			if id.LocalPort == 853 && tb.blockDoT.Load() {
				return false
			}
			if realDom, ok := tb.fakeIP.LookupDomain(dstHost); ok {
				dstHost = realDom
			} else if adns.IsFakeIP(dstHost) {
				// Stale FakeIP UDP packet: drop immediately.
				return false
			}
			routeAct = evalRoute(dstHost)
			if routeAct == routing.ActionBlock {
				return false
			}
			qm, _ := tb.quicMode.Load().(string)
			if qm == "dns_only" || (qm == "force_tcp" && id.LocalPort == 443) {
				return false
			}
			tb.udpMu.RLock()
			cnt := len(tb.udpFlows)
			tb.udpMu.RUnlock()
			if cnt >= maxUDPFlows {
				return false
			}
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		localUDP := gonet.NewUDPConn(&wq, ep)
		if !isDNS && routeAct == routing.ActionDirect {
			go func() {
				defer localUDP.Close()
				d := &net.Dialer{Timeout: 5 * time.Second}
				if tb.bindIface != "" {
					carrier.BindDialerInterface(d, tb.bindIface)
				}
				directUDP, derr := d.DialContext(tb.ctx, "udp", net.JoinHostPort(dstHost, strconv.Itoa(int(id.LocalPort))))
				if derr != nil {
					return
				}
				defer directUDP.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					bPtr := tunUDPBufPool.Get().(*[]byte)
					defer tunUDPBufPool.Put(bPtr)
					b := *bPtr
					for {
						_ = localUDP.SetReadDeadline(time.Now().Add(udpIdleTTL))
						n, rerr := localUDP.Read(b)
						if rerr != nil {
							_ = directUDP.Close()
							return
						}
						if _, werr := directUDP.Write(b[:n]); werr != nil {
							return
						}
					}
				}()
				go func() {
					defer wg.Done()
					bPtr := tunUDPBufPool.Get().(*[]byte)
					defer tunUDPBufPool.Put(bPtr)
					b := *bPtr
					for {
						_ = directUDP.SetReadDeadline(time.Now().Add(udpIdleTTL))
						n, rerr := directUDP.Read(b)
						if rerr != nil {
							_ = localUDP.Close()
							return
						}
						if _, werr := localUDP.Write(b[:n]); werr != nil {
							return
						}
					}
				}()
				wg.Wait()
			}()
			return true
		}

		flowID := tb.nextFlow.Add(1) & 0x7FFFFFFF
		if flowID == 0 {
			flowID = 1
		}
		entry := &tunUDPFlow{conn: localUDP, isDNS: isDNS}
		if isDNS {
			entry.pendingQueries = make(map[uint16][]byte, 4)
		}
		tb.udpMu.Lock()
		tb.udpFlows[flowID] = entry
		tb.udpMu.Unlock()

		idleTTL := udpIdleTTL
		if isDNS {
			idleTTL = dnsIdleTTL
		}

		go func() {
			bufPtr := tunUDPBufPool.Get().(*[]byte)
			buf := *bufPtr
			defer func() {
				tunUDPBufPool.Put(bufPtr)
				tb.udpMu.Lock()
				delete(tb.udpFlows, flowID)
				tb.udpMu.Unlock()
				_ = localUDP.Close()
			}()
			dstPort := id.LocalPort
			for {
				_ = localUDP.SetReadDeadline(time.Now().Add(idleTTL))
				n, err := localUDP.Read(buf)
				if err != nil {
					return
				}
				pkt := buf[:n]
				if !isDNS {
					qm, _ := tb.quicMode.Load().(string)
					if qm == "dns_only" || (qm == "force_tcp" && dstPort == 443) {
						continue
					}
				}
				if isDNS {
					tb.tunDNSQueries.Add(1)
					// 0ms local Split-Route Block & AdBlock check BEFORE FakeIP allocation!
					if qname, ok := adblock.ExtractDNSQueryName(pkt); ok {
						blocked := false
						if rtr := tb.router.Load(); rtr != nil && rtr.MatchDomain(qname) == routing.ActionBlock {
							blocked = true
						}
						if !blocked {
							if blk := tb.blocker.Load(); blk != nil && blk.IsBlocked(qname) {
								blocked = true
							}
						}
						if blocked {
							if nx := adblock.BuildNXDomain(pkt); nx != nil {
								_, _ = localUDP.Write(nx)
							}
							continue
						}
					}
					// Suppress HTTPS/SVCB (QTYPE=64/65) locally when FakeIP or AAAA filtering is enabled
					// so browsers never stall on extra RTT or bypass FakeIP via ipv4hint/ipv6hint.
					if (tb.fakeIPEnabled.Load() || tb.filterAAAA.Load()) && adns.IsHTTPSOrSVCBQuery(pkt) {
						if empty := adns.BuildEmptyNoError(pkt); empty != nil {
							_, _ = localUDP.Write(empty)
						}
						continue
					}
					if tb.filterAAAA.Load() && adns.IsAAAAQuery(pkt) {
						if empty := adns.BuildEmptyNoError(pkt); empty != nil {
							_, _ = localUDP.Write(empty)
						}
						continue
					}
					if tb.fakeIPEnabled.Load() {
						if dom, ok := adns.ParseAQuery(pkt); ok {
							normDom := strings.ToLower(strings.TrimSuffix(dom, "."))
							if _, exempt := tb.bypassHosts[normDom]; !exempt {
								if fakeAddr := tb.fakeIP.Allocate(dom); fakeAddr != nil {
									if resp := adns.BuildAResponse(pkt, fakeAddr, 15); resp != nil {
										_, _ = localUDP.Write(resp)
										continue
									}
								}
							}
						}
					}
					if cached, ok := tb.dnsCache.Get(pkt); ok {
						_, _ = localUDP.Write(cached)
						continue
					}
					if len(pkt) >= 12 {
						txID := binary.BigEndian.Uint16(pkt[0:2])
						qCopy := append([]byte(nil), pkt...)
						tb.udpMu.Lock()
						if len(entry.pendingQueries) >= maxPendingTxIDs {
							clear(entry.pendingQueries)
						}
						entry.pendingQueries[txID] = qCopy
						tb.udpMu.Unlock()
					}
				}
				_ = mgr.SendUDP(flowID, dstHost, dstPort, pkt)
			}
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	maxMSS4 := mtu - 40
	maxMSS6 := mtu - 60

	// Pump: Wintun -> gVisor (with RFC 1624 TCP SYN MSS clamping to prevent PMTU blackholes)
	go func() {
		buf := make([]byte, mtu+128)
		for {
			n, err := dev.ReadPacket(buf)
			if err != nil {
				return
			}
			if n < 1 {
				continue
			}
			pktSlice := buf[:n]
			var protoNum tcpip.NetworkProtocolNumber
			switch pktSlice[0] >> 4 {
			case 4:
				protoNum = ipv4.ProtocolNumber
				clampIPv4TCPMSS(pktSlice, maxMSS4)
			case 6:
				protoNum = ipv6.ProtocolNumber
				clampIPv6TCPMSS(pktSlice, maxMSS6)
			default:
				continue
			}
			v := buffer.NewViewWithData(pktSlice)
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithView(v),
			})
			linkEP.InjectInbound(protoNum, pkt)
			pkt.DecRef()
		}
	}()

	// Pump: gVisor -> Wintun
	go func() {
		for {
			pkt := linkEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			_ = dev.WritePacket(view.AsSlice())
			view.Release()
			pkt.DecRef()
		}
	}()

	return tb, nil
}

func (tb *TunBridge) SetLiveOptions(cfg DesktopConfig) {
	if tb == nil {
		return
	}
	prevFilter := tb.filterAAAA.Swap(cfg.FilterAAAA)
	tb.fakeIPEnabled.Store(cfg.FakeIP)
	tb.blockDoT.Store(cfg.BlockDoT)
	if cfg.QUICMode != "" {
		tb.quicMode.Store(cfg.QUICMode)
	}
	tb.blocker.Store(buildBlocker(cfg))
	tb.router.Store(buildRouter(cfg))
	if prevFilter != cfg.FilterAAAA || tb.dnsCache != nil {
		tb.dnsCache.Flush()
	}
}

func (tb *TunBridge) DNSQueriesCount() uint64 {
	if tb == nil {
		return 0
	}
	return tb.tunDNSQueries.Load()
}

func (tb *TunBridge) OnRemoteUDP(flowID uint32, _ proto.Address, payload []byte) {
	if tb == nil {
		return
	}
	var conn *gonet.UDPConn
	var q []byte
	tb.udpMu.Lock()
	if entry, ok := tb.udpFlows[flowID]; ok {
		conn = entry.conn
		if entry.isDNS && len(payload) >= 12 && entry.pendingQueries != nil {
			txID := binary.BigEndian.Uint16(payload[0:2])
			if orig, found := entry.pendingQueries[txID]; found {
				q = orig
				delete(entry.pendingQueries, txID)
			}
		}
	}
	tb.udpMu.Unlock()
	if conn != nil {
		if len(q) > 0 {
			tb.dnsCache.Put(q, payload)
		}
		_, _ = conn.Write(payload)
	}
}

func (tb *TunBridge) FakeIPStats() (bool, int) {
	if tb == nil {
		return false, 0
	}
	return tb.fakeIPEnabled.Load(), tb.fakeIP.Size()
}

func (tb *TunBridge) Close() {
	if tb == nil {
		return
	}
	tb.closeOnce.Do(func() {
		tb.cancel()
		tb.linkEP.Close()
		tb.ipStack.Close()
		_ = tb.dev.Close()
	})
}

// clampTCPMSSInSlice clamps TCP SYN MSS option to maxMSS with RFC 1624 incremental checksum update.
func clampTCPMSSInSlice(tcpHdr []byte, maxMSS int) {
	if len(tcpHdr) < 24 || maxMSS < 536 || maxMSS > 65535 {
		return
	}
	if tcpHdr[13]&0x02 == 0 {
		return
	}
	dataOff := int(tcpHdr[12]>>4) * 4
	if dataOff <= 20 || dataOff > len(tcpHdr) {
		return
	}
	i := 20
	for i < dataOff {
		kind := tcpHdr[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= dataOff {
			break
		}
		optLen := int(tcpHdr[i+1])
		if optLen < 2 || i+optLen > dataOff {
			break
		}
		if kind == 2 && optLen == 4 {
			oldMSS := binary.BigEndian.Uint16(tcpHdr[i+2 : i+4])
			if int(oldMSS) > maxMSS {
				newMSS := uint16(maxMSS)
				binary.BigEndian.PutUint16(tcpHdr[i+2:i+4], newMSS)
				oldWord, newWord := oldMSS, newMSS
				if (i+2)&1 != 0 {
					oldWord = bits.RotateLeft16(oldMSS, 8)
					newWord = bits.RotateLeft16(newMSS, 8)
				}
				csum := ^binary.BigEndian.Uint16(tcpHdr[16:18])
				sum := uint32(csum) + uint32(^oldWord) + uint32(newWord)
				for sum>>16 != 0 {
					sum = (sum & 0xFFFF) + (sum >> 16)
				}
				binary.BigEndian.PutUint16(tcpHdr[16:18], ^uint16(sum))
			}
			return
		}
		i += optLen
	}
}

func clampIPv4TCPMSS(pkt []byte, maxMSS int) {
	if len(pkt) < 44 || pkt[9] != 6 {
		return
	}
	if (binary.BigEndian.Uint16(pkt[6:8]) & 0x1FFF) != 0 {
		return
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || ihl+24 > len(pkt) {
		return
	}
	clampTCPMSSInSlice(pkt[ihl:], maxMSS)
}

func clampIPv6TCPMSS(pkt []byte, maxMSS int) {
	if len(pkt) < 64 {
		return
	}
	nextHdr := pkt[6]
	off := 40
	for hops := 0; hops < 8 && nextHdr != 6; hops++ {
		switch nextHdr {
		case 0, 43, 60:
			if off+2 > len(pkt) {
				return
			}
			extLen := (int(pkt[off+1]) + 1) * 8
			if off+extLen > len(pkt) {
				return
			}
			nextHdr = pkt[off]
			off += extLen
		case 44:
			if off+8 > len(pkt) {
				return
			}
			if (binary.BigEndian.Uint16(pkt[off+2:off+4]) & 0xFFF8) != 0 {
				return
			}
			nextHdr = pkt[off]
			off += 8
		default:
			return
		}
	}
	if nextHdr != 6 || off+24 > len(pkt) {
		return
	}
	clampTCPMSSInSlice(pkt[off:], maxMSS)
}
