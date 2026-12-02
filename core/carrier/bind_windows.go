//go:build windows

package carrier

import (
	"context"
	"encoding/binary"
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
	if strings.HasSuffix(network, "6") {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windowsIPv6UnicastIF, int(ifIdx))
	}
	// WinSock IP_UNICAST_IF expects the 32-bit interface index in network byte order (big-endian).
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], ifIdx)
	val := *(*int32)(unsafe.Pointer(&buf[0]))
	err4 := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windowsIPUnicastIF, int(val))
	if network == "udp" || network == "tcp" {
		// Dual-stack socket: best-effort bind IPv6 too.
		_ = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windowsIPv6UnicastIF, int(ifIdx))
	}
	return err4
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
			return uc, nil
		}
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	}
	idx, err := strconv.ParseUint(iface, 10, 32)
	if err != nil || idx == 0 {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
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
	for _, pair := range [][2]string{{"udp", ":0"}, {"udp4", "0.0.0.0:0"}} {
		pc, err := lc.ListenPacket(context.Background(), pair[0], pair[1])
		if err != nil {
			continue
		}
		if uc, ok := pc.(*net.UDPConn); ok {
			return uc, nil
		}
		_ = pc.Close()
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}
