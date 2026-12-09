//go:build windows

package carrier

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsIPUnicastIF   = 31 // IP_UNICAST_IF (WinSock2, network byte order)
	windowsIPv6UnicastIF = 31 // IPV6_UNICAST_IF (WinSock2, host byte order)
)

func bindWindowsIfIndex(fd uintptr, network string, ifIdx uint32) error {
	// WinSock IP_UNICAST_IF expects the 32-bit interface index in network byte order (big-endian).
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], ifIdx)
	val4 := *(*int32)(unsafe.Pointer(&buf[0]))

	if strings.HasSuffix(network, "6") {
		err6 := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windowsIPv6UnicastIF, int(ifIdx))
		// Dual-stack tcp6/udp6 sockets on Windows may also carry IPv4-mapped destinations: bind IPv4 best-effort.
		_ = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windowsIPUnicastIF, int(val4))
		return err6
	}
	err4 := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windowsIPUnicastIF, int(val4))
	if network == "udp" || network == "tcp" {
		// Dual-stack socket: best-effort bind IPv6 too.
		_ = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windowsIPv6UnicastIF, int(ifIdx))
	}
	return err4
}

func tuneUDPSocketBuffers(uc *net.UDPConn) *net.UDPConn {
	if uc == nil {
		return nil
	}
	for _, sz := range []int{7 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024} {
		if uc.SetReadBuffer(sz) == nil {
			break
		}
	}
	for _, sz := range []int{7 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024} {
		if uc.SetWriteBuffer(sz) == nil {
			break
		}
	}
	return uc
}

func setDialerInterface(d *net.Dialer, iface string) {
	if iface == "" {
		return
	}
	idx, err := strconv.ParseUint(iface, 10, 32)
	if err != nil || idx == 0 {
		return
	}
	ifIdx := uint32(idx)
	d.Control = func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = bindWindowsIfIndex(fd, network, ifIdx)
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func listenUDPInterface(iface string) (*net.UDPConn, error) {
	if iface == "" {
		if uc, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0}); err == nil {
			return tuneUDPSocketBuffers(uc), nil
		}
		uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		return tuneUDPSocketBuffers(uc), err
	}
	idx, err := strconv.ParseUint(iface, 10, 32)
	if err != nil || idx == 0 {
		return nil, fmt.Errorf("aether/carrier: invalid Windows interface index %q", iface)
	}
	ifIdx := uint32(idx)
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = bindWindowsIfIndex(fd, network, ifIdx)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	var lastErr error
	for _, pair := range [][2]string{{"udp", ":0"}, {"udp4", "0.0.0.0:0"}} {
		pc, err := lc.ListenPacket(context.Background(), pair[0], pair[1])
		if err != nil {
			lastErr = err
			continue
		}
		if uc, ok := pc.(*net.UDPConn); ok {
			return tuneUDPSocketBuffers(uc), nil
		}
		_ = pc.Close()
	}
	return nil, fmt.Errorf("aether/carrier: failed to bind Windows UDP socket to ifIdx %d: %w", ifIdx, lastErr)
}
