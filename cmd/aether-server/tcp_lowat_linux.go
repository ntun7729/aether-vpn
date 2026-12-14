//go:build linux

package main

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	linuxTCPNotsentLowat    = 25        // TCP_NOTSENT_LOWAT on Linux
	defaultTCPNotsentLowatB = 128 * 1024 // 128 KiB unsent buffer cap (preserves full cwnd/BDP while letting HTTP/2 RST_STREAM take effect promptly)
)

func configuredTCPNotsentLowatBytes() int {
	raw := strings.TrimSpace(os.Getenv("TCP_NOTSENT_LOWAT_KB"))
	if raw == "" {
		return defaultTCPNotsentLowatB
	}
	kb, err := strconv.Atoi(raw)
	if err != nil {
		return defaultTCPNotsentLowatB
	}
	if kb <= 0 {
		return 0 // explicitly disabled
	}
	if kb < 16 {
		kb = 16
	}
	if kb > 1024 {
		kb = 1024
	}
	return kb * 1024
}

func listenServerTCP(addr string) (net.Listener, error) {
	lowatBytes := configuredTCPNotsentLowatBytes()
	if lowatBytes <= 0 {
		return net.Listen("tcp", addr)
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				// Cap ONLY the unsent kernel TCP send buffer (not cwnd / in-flight BDP) so
				// HTTP/2 RST_STREAM cancels aborted downloads immediately without trapping
				// megabytes of dead bytes in sk_write_queue ahead of replacement seeks or RPCs.
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPNotsentLowat, lowatBytes)
			})
			_ = sockErr // best-effort on kernels without TCP_NOTSENT_LOWAT
			return nil
		},
	}
	return lc.Listen(context.Background(), "tcp", addr)
}
