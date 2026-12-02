//go:build linux

package carrier

import (
	"context"
	"net"
	"syscall"
)

func setDialerInterface(d *net.Dialer, iface string) {
	if iface == "" {
		return
	}
	d.Control = func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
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
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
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
