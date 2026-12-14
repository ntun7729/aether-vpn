//go:build !linux

package main

import "net"

func listenServerTCP(addr string) (net.Listener, error) {
	resetTCPLowatStatus(false, 0)
	return net.Listen("tcp", addr)
}
