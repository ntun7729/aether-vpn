//go:build linux

package main

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
)

const (
	linuxTCPNotsentLowat    = 25 // TCP_NOTSENT_LOWAT on Linux
	defaultTCPNotsentLowatB = 0  // Disabled by default until validated across clean and lossy profiles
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

type lowatStatusListener struct {
	net.Listener
	accepts atomic.Uint64
}

func (l *lowatStatusListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	n := l.accepts.Add(1)
	if n <= 16 || n%64 == 0 {
		if tc, ok := c.(*net.TCPConn); ok {
			if raw, rerr := tc.SyscallConn(); rerr == nil {
				var val int
				var gerr error
				if cerr := raw.Control(func(fd uintptr) {
					val, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPNotsentLowat)
				}); cerr == nil && gerr == nil {
					recordTCPLowatSample(val)
				}
			}
		}
	}
	return c, nil
}

func listenServerTCP(addr string) (net.Listener, error) {
	lowatBytes := configuredTCPNotsentLowatBytes()
	resetTCPLowatStatus(true, lowatBytes)
	if lowatBytes <= 0 {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return &lowatStatusListener{Listener: ln}, nil
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if cerr := c.Control(func(fd uintptr) {
				// Cap ONLY the unsent kernel TCP send buffer (not cwnd / in-flight BDP) so
				// HTTP/2 RST_STREAM cancels aborted downloads immediately without trapping
				// megabytes of dead bytes in sk_write_queue ahead of replacement seeks or RPCs.
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPNotsentLowat, lowatBytes)
			}); cerr != nil {
				recordTCPLowatSetError(cerr)
			} else if sockErr != nil {
				recordTCPLowatSetError(sockErr) // best-effort on kernels without TCP_NOTSENT_LOWAT
			}
			return nil
		},
	}
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &lowatStatusListener{Listener: ln}, nil
}
