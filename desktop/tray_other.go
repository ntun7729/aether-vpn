//go:build !windows

package main

import (
	"errors"
	"os"
	"os/signal"
	"syscall"
)

func IsAdmin() bool { return os.Geteuid() == 0 }

func RelaunchElevated(_ string) error {
	return errors.New("UAC elevation is only supported on Windows")
}

func acquireSingleInstanceMutex(_ bool) (uintptr, bool) { return 0, false }
func releaseSingleInstanceMutex(_ uintptr)              {}

type TrayController struct {
	done chan struct{}
}

func newTrayController(_, _ func(), _ func(string), _, _ func()) *TrayController {
	return &TrayController{done: make(chan struct{})}
}

func (t *TrayController) UpdateState(_, _ bool, _, _ string) {}

func (t *TrayController) Stop() {
	select {
	case <-t.done:
	default:
		close(t.done)
	}
}

func (t *TrayController) Run() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sig:
	case <-t.done:
	}
}
