//go:build windows

package carrier

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsIPUnicastIF = 31 // IP_UNICAST_IF (WinSock2)

func bindWindowsIfIndex(fd uintptr, ifIdx uint32) error {
	// WinSock IP_UNICAST_IF expects the 32-bit interface index in network byte order (big-endian).
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], ifIdx)
	val := *(*int32)(unsafe.Pointer(&buf[0]))
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windowsIPUnicastIF, int(val))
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
			sockErr = bindWindowsIfIndex(fd, ifIdx)
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func listenUDPInterface(iface string) (*net.UDPConn, error) {
	if iface == "" {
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
				sockErr = bindWindowsIfIndex(fd, ifIdx)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	}
	return uc, nil
}
