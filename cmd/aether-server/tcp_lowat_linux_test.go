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

	dialOnce := func(t *testing.T, ln net.Listener) (net.Conn, net.Conn) {
		t.Helper()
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
		srv := <-accepted
		return cli, srv
	}

	t.Run("default_disabled", func(t *testing.T) {
		t.Setenv("TCP_NOTSENT_LOWAT_KB", "")
		if got := configuredTCPNotsentLowatBytes(); got != 0 {
			t.Fatalf("default configuredTCPNotsentLowatBytes=%d want 0", got)
		}
		ln, err := listenServerTCP("127.0.0.1:0")
		if err != nil {
			t.Fatalf("listenServerTCP: %v", err)
		}
		defer ln.Close()
		cli, srv := dialOnce(t, ln)
		defer cli.Close()
		defer srv.Close()

		st := GetTCPLowatStatus()
		if !st.Supported || st.ConfiguredBytes != 0 || st.SampledConns < 1 || st.SetErrors != 0 {
			t.Fatalf("unexpected default TCPLowatStatus: %+v", st)
		}
	})

	t.Run("opt_in_128KiB_and_status", func(t *testing.T) {
		t.Setenv("TCP_NOTSENT_LOWAT_KB", "128")
		ln, err := listenServerTCP("127.0.0.1:0")
		if err != nil {
			t.Fatalf("listenServerTCP: %v", err)
		}
		defer ln.Close()
		cli, srv := dialOnce(t, ln)
		defer cli.Close()
		defer srv.Close()

		if got := readLowat(t, srv); got != 128*1024 {
			t.Fatalf("TCP_NOTSENT_LOWAT=%d want %d", got, 128*1024)
		}
		st := GetTCPLowatStatus()
		if !st.Supported || st.ConfiguredBytes != 128*1024 || st.EffectiveBytes != 128*1024 || st.SampledConns < 1 || st.SetErrors != 0 {
			t.Fatalf("unexpected 128KiB TCPLowatStatus: %+v", st)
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
