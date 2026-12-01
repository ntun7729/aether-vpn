//go:build !linux && !windows

package carrier

import "net"

func setDialerInterface(d *net.Dialer, iface string) {}

func listenUDPInterface(iface string) (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}
