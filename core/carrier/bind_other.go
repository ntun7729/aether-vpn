//go:build !linux && !windows

package carrier

import "net"

func setDialerInterface(d *net.Dialer, iface string) {}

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

func listenUDPInterface(iface string) (*net.UDPConn, error) {
	if uc, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0}); err == nil {
		return tuneUDPSocketBuffers(uc), nil
	}
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	return tuneUDPSocketBuffers(uc), err
}
