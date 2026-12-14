//go:build linux

package main

import (
	"net"
	"syscall"
	"testing"
)

func TestListenServerTCPNotsentLowat(t *testing.T) {
	readLowat := func(t *testing.T, conn net.Conn) int {
		t.Helper()
		tc, ok := conn.(*net.TCPConn)
		if !ok {
			t.Fatalf("expected *net.TCPConn, got %T", conn)
		}
		raw, err := tc.SyscallConn()
		if err != nil {
			t.Fatalf("SyscallConn: %v", err)
		}
		var val int
		var gerr error
		if err := raw.Control(func(fd uintptr) {
			val, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPNotsentLowat)
		}); err != nil {
			t.Fatalf("Control: %v", err)
		}
		if gerr != nil {
			t.Fatalf("GetsockoptInt(TCP_NOTSENT_LOWAT): %v", gerr)
		}
		return val
	}

	t.Run("default_128KiB", func(t *testing.T) {
		t.Setenv("TCP_NOTSENT_LOWAT_KB", "")
		ln, err := listenServerTCP("127.0.0.1:0")
		if err != nil {
			t.Fatalf("listenServerTCP: %v", err)
		}
		defer ln.Close()
		accepted := make(chan net.Conn, 1)
		go func() {
			c, aerr := ln.Accept()
			if aerr == nil {
				accepted <- c
			}
		}()
		cli, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer cli.Close()
		srv := <-accepted
		defer srv.Close()
		if got := readLowat(t, srv); got != defaultTCPNotsentLowatB {
			t.Fatalf("TCP_NOTSENT_LOWAT=%d want %d", got, defaultTCPNotsentLowatB)
		}
	})

	t.Run("custom_192KiB", func(t *testing.T) {
		t.Setenv("TCP_NOTSENT_LOWAT_KB", "192")
		if got := configuredTCPNotsentLowatBytes(); got != 192*1024 {
			t.Fatalf("configuredTCPNotsentLowatBytes=%d want %d", got, 192*1024)
		}
	})

	t.Run("disabled_zero", func(t *testing.T) {
		t.Setenv("TCP_NOTSENT_LOWAT_KB", "0")
		if got := configuredTCPNotsentLowatBytes(); got != 0 {
			t.Fatalf("configuredTCPNotsentLowatBytes=%d want 0", got)
		}
	})
}
