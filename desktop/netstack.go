package main

import (
	"context"
	"fmt"
	"io"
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

	adns "github.com/aether-vpn/aether/core/dns"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/session"
)

const (
	tunNicID    tcpip.NICID = 1
	maxUDPFlows             = 1024
	dnsIdleTTL              = 4 * time.Second
	udpIdleTTL              = 65 * time.Second
)

type tunDevice interface {
	ReadPacket(dst []byte) (int, error)
	WritePacket(pkt []byte) error
	Close() error
}

type tunUDPFlow struct {
	conn      *gonet.UDPConn
	isDNS     bool
	lastQuery []byte
}

var tunUDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 8192)
		return &b
	},
}

// TunBridge connects a Wintun (or other L3 TUN) device to AetherVPN's session.ClientManager
// via a CUBIC+SACK gVisor netstack with FakeIP zero-latency DNS and AdGuard UDP DNS caching.
type TunBridge struct {
	dev           tunDevice
	mgr           *session.ClientManager
	ipStack       *stack.Stack
	linkEP        *channel.Endpoint
	dnsCache      *adns.UDPCache
	fakeIP        *adns.FakeIPPool
	cancel        context.CancelFunc
	udpMu         sync.RWMutex
	udpFlows      map[uint32]*tunUDPFlow
	nextFlow      atomic.Uint32
	quicMode      atomic.Value
	filterAAAA    atomic.Bool
	fakeIPEnabled atomic.Bool
	closeOnce     sync.Once
}

func StartTunBridge(dev tunDevice, mtu int, mgr *session.ClientManager, cfg DesktopConfig) (*TunBridge, error) {
	if mtu <= 0 {
		mtu = 1420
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

	ctx, cancel := context.WithCancel(context.Background())
	tb := &TunBridge{
		dev:      dev,
		mgr:      mgr,
		ipStack:  s,
		linkEP:   linkEP,
		dnsCache: adns.NewUDPCache(60 * time.Second),
		fakeIP:   adns.NewFakeIPPool(),
		cancel:   cancel,
		udpFlows: make(map[uint32]*tunUDPFlow),
	}
	qm := cfg.QUICMode
	if qm == "" {
		qm = "full"
	}
	tb.quicMode.Store(qm)
	tb.filterAAAA.Store(cfg.FilterAAAA)
	tb.fakeIPEnabled.Store(cfg.FakeIP)

	tcpFwd := tcp.NewForwarder(s, 4<<20, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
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
		ep.SocketOptions().SetDelayOption(false)
		r.Complete(false)
		localConn := gonet.NewTCPConn(&wq, ep)
		go func() {
			defer localConn.Close()
			dstHost := id.LocalAddress.String()
			if realDom, ok := tb.fakeIP.LookupDomain(dstHost); ok {
				dstHost = realDom
			}
			st, err := mgr.OpenStream(context.Background(), dstHost, id.LocalPort)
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

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		isDNS := id.LocalPort == 53
		if !isDNS {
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
		flowID := tb.nextFlow.Add(1) & 0x7FFFFFFF
		if flowID == 0 {
			flowID = 1
		}
		entry := &tunUDPFlow{conn: localUDP, isDNS: isDNS}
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
			dstHost := id.LocalAddress.String()
			if !isDNS {
				if realDom, ok := tb.fakeIP.LookupDomain(dstHost); ok {
					dstHost = realDom
				}
			}
			dstPort := id.LocalPort
			for {
				_ = localUDP.SetReadDeadline(time.Now().Add(idleTTL))
				n, err := localUDP.Read(buf)
				if err != nil {
					return
				}
				pkt := buf[:n]
				if isDNS {
					if tb.filterAAAA.Load() && adns.IsAAAAQuery(pkt) {
						if empty := adns.BuildEmptyNoError(pkt); empty != nil {
							_, _ = localUDP.Write(empty)
						}
						continue
					}
					if tb.fakeIPEnabled.Load() {
						if dom, ok := adns.ParseAQuery(pkt); ok {
							if fakeAddr := tb.fakeIP.Allocate(dom); fakeAddr != nil {
								if resp := adns.BuildAResponse(pkt, fakeAddr, 15); resp != nil {
									_, _ = localUDP.Write(resp)
									continue
								}
							}
						}
					}
					if cached, ok := tb.dnsCache.Get(pkt); ok {
						_, _ = localUDP.Write(cached)
						continue
					}
					qCopy := append([]byte(nil), pkt...)
					tb.udpMu.Lock()
					entry.lastQuery = qCopy
					tb.udpMu.Unlock()
				}
				_ = mgr.SendUDP(flowID, dstHost, dstPort, pkt)
			}
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	// Pump: Wintun -> gVisor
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

func (tb *TunBridge) OnRemoteUDP(flowID uint32, _ proto.Address, payload []byte) {
	if tb == nil {
		return
	}
	tb.udpMu.RLock()
	entry, ok := tb.udpFlows[flowID]
	var q []byte
	if ok && entry.isDNS && len(entry.lastQuery) >= 12 {
		q = entry.lastQuery
	}
	tb.udpMu.RUnlock()
	if ok && entry.conn != nil {
		if len(q) > 0 {
			tb.dnsCache.Put(q, payload)
		}
		_, _ = entry.conn.Write(payload)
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
