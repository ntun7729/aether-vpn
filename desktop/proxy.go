package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aether-vpn/aether/core/adblock"
	"github.com/aether-vpn/aether/core/carrier"
	"github.com/aether-vpn/aether/core/proto"
	"github.com/aether-vpn/aether/core/routing"
	"github.com/aether-vpn/aether/core/session"
)

var errBlockedByPolicy = errors.New("blocked by local routing/adblock policy")

type udpAssociation struct {
	flowID     uint32
	clientAddr atomic.Pointer[net.UDPAddr]
	udpConn    *net.UDPConn
}

// LocalProxy runs a hybrid SOCKS5 (TCP + UDP ASSOCIATE) + HTTP CONNECT proxy on 127.0.0.1
// with local Domain/CIDR Split-Routing (BLOCK > PROXY > DIRECT > DEFAULT) and 0ms AdBlock.
type LocalProxy struct {
	mgr       *session.ClientManager
	bindIface string
	ln        net.Listener
	blocker   atomic.Pointer[adblock.Blocker]
	router    atomic.Pointer[routing.Router]
	udpMu     sync.RWMutex
	udpMap    map[uint32]*udpAssociation
	nextFlow  atomic.Uint32
	closed    atomic.Bool
}

func StartLocalProxy(listenAddr string, mgr *session.ClientManager, cfg DesktopConfig, bindIface string) (*LocalProxy, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	p := &LocalProxy{
		mgr:       mgr,
		bindIface: bindIface,
		ln:        ln,
		udpMap:    make(map[uint32]*udpAssociation),
	}
	p.SetPolicy(buildBlocker(cfg), buildRouter(cfg))
	go p.acceptLoop()
	return p, nil
}

func (p *LocalProxy) SetPolicy(blk *adblock.Blocker, rtr *routing.Router) {
	if p == nil {
		return
	}
	p.blocker.Store(blk)
	p.router.Store(rtr)
}

func (p *LocalProxy) Addr() string {
	if p == nil || p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

func (p *LocalProxy) Close() error {
	if p == nil {
		return nil
	}
	p.closed.Store(true)
	p.udpMu.Lock()
	for id, assoc := range p.udpMap {
		if assoc.udpConn != nil {
			_ = assoc.udpConn.Close()
		}
		delete(p.udpMap, id)
	}
	p.udpMu.Unlock()
	if p.ln != nil {
		return p.ln.Close()
	}
	return nil
}

func (p *LocalProxy) evaluateRoute(host string) routing.Action {
	if rtr := p.router.Load(); rtr != nil {
		if act := rtr.Match(host, ""); act != routing.ActionDefault {
			return act
		}
	}
	if blk := p.blocker.Load(); blk != nil && blk.IsBlocked(host) {
		return routing.ActionBlock
	}
	return routing.ActionDefault
}

func (p *LocalProxy) openTarget(ctx context.Context, host string, port uint16) (net.Conn, error) {
	act := p.evaluateRoute(host)
	if act == routing.ActionBlock {
		return nil, errBlockedByPolicy
	}
	if act == routing.ActionDirect {
		d := &net.Dialer{Timeout: 8 * time.Second}
		if p.bindIface != "" {
			carrier.BindDialerInterface(d, p.bindIface)
		}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
	if p.mgr == nil {
		return nil, errors.New("tunnel manager not connected")
	}
	return p.mgr.OpenStream(ctx, host, port)
}

func (p *LocalProxy) acceptLoop() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if p.closed.Load() {
				return
			}
			continue
		}
		go p.handleConn(conn)
	}
}

func (p *LocalProxy) OnRemoteUDP(flowID uint32, addr proto.Address, payload []byte) {
	p.udpMu.RLock()
	assoc, ok := p.udpMap[flowID]
	p.udpMu.RUnlock()
	if !ok {
		return
	}
	clientAddr := assoc.clientAddr.Load()
	if clientAddr == nil {
		return
	}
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
	_, _ = assoc.udpConn.WriteToUDP(pkt, clientAddr)
}

func (p *LocalProxy) handleConn(conn net.Conn) {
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

func (p *LocalProxy) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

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
	case 0x01: // TCP CONNECT
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		remote, err := p.openTarget(ctx, host, port)
		cancel()
		if err != nil {
			code := byte(0x05)
			if errors.Is(err, errBlockedByPolicy) {
				code = 0x02 // Connection not allowed by ruleset (RFC 1928)
			}
			_, _ = conn.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer remote.Close()
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.SetDeadline(time.Time{})
		spliceStream(conn, br, remote)

	case 0x03: // UDP ASSOCIATE
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer udpConn.Close()

		// Offset proxy UDP flowIDs into high range (0x80000000+) so they never collide with TUN UDP flowIDs.
		flowID := 0x80000000 | p.nextFlow.Add(1)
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
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(laddr.Port >> 8), byte(laddr.Port)}
		if _, err := conn.Write(reply); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})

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
				addrCopy := *raddr
				assoc.clientAddr.Store(&addrCopy)
				dHost, dPort, hdrLen, err := parseSocksAddrBytes(buf[3:n])
				if err != nil {
					continue
				}
				if p.evaluateRoute(dHost) == routing.ActionBlock {
					continue
				}
				if p.mgr != nil {
					_ = p.mgr.SendUDP(flowID, dHost, dPort, buf[3+hdrLen:n])
				}
			}
		}()
		_, _ = io.Copy(io.Discard, br)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (p *LocalProxy) handleHTTP(conn net.Conn, br *bufio.Reader) {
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
		defaultPort := "80"
		if req.Method == http.MethodConnect {
			defaultPort = "443"
		}
		cleanHost := strings.Trim(host, "[]")
		h, portStr, err = net.SplitHostPort(net.JoinHostPort(cleanHost, defaultPort))
		if err != nil {
			return
		}
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	remote, err := p.openTarget(ctx, h, uint16(portNum))
	cancel()
	if err != nil {
		if errors.Is(err, errBlockedByPolicy) {
			_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		} else {
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}
		return
	}
	defer remote.Close()

	if req.Method == http.MethodConnect {
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		_ = conn.SetDeadline(time.Time{})
		spliceStream(conn, br, remote)
		return
	}

	// Plain HTTP proxy request: strip hop-by-hop Proxy-* headers and close after response
	// so keep-alive browsers do not reuse the single-target TCP stream for another host.
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.Close = true
	if err := req.Write(remote); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	spliceStream(conn, br, remote)
}

type closeWriter interface {
	CloseWrite() error
}

func spliceStream(local net.Conn, localReader io.Reader, remote net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(remote, localReader, *bufPtr)
		if cw, ok := remote.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		bufPtr := session.CopyBufPool.Get().(*[]byte)
		defer session.CopyBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(local, remote, *bufPtr)
		if cw, ok := local.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func readSocksAddr(r io.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case 0x01:
		buf := make([]byte, 6)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return net.IP(buf[:4]).String(), binary.BigEndian.Uint16(buf[4:6]), nil
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(lb[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return string(buf[:lb[0]]), binary.BigEndian.Uint16(buf[lb[0]:]), nil
	case 0x04:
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
