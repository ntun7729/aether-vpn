//go:build !linux

package main

import "net"

func listenServerTCP(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}
