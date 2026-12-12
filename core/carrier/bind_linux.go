//go:build linux

package carrier

import (
	"context"
	"fmt"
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

func tuneUDPSocketBuffers(uc *net.UDPConn) *net.UDPConn {
	if uc == nil {
		return nil
	}
	// Raise kernel UDP receive/send buffers so QUIC/H3 bursts don't overflow Linux's 212KB default rmem!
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
	// Read back kernel-granted SO_RCVBUF / SO_SNDBUF for local diagnostics (Android/Linux may clamp silently).
	if raw, err := uc.SyscallConn(); err == nil {
		var rcv, snd int
		_ = raw.Control(func(fd uintptr) {
			if v, gerr := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF); gerr == nil {
				rcv = v
			}
			if v, gerr := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF); gerr == nil {
				snd = v
			}
		})
		recordEffectiveUDPBuffers(rcv, snd)
	}
	return uc
}

func listenUDPInterface(iface string) (*net.UDPConn, error) {
	if iface == "" {
		if uc, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0}); err == nil {
			return tuneUDPSocketBuffers(uc), nil
		}
		uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		return tuneUDPSocketBuffers(uc), err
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
	return nil, fmt.Errorf("aether/carrier: failed to bind UDP socket to interface %q: %w", iface, lastErr)
}
