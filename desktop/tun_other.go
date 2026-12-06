//go:build !windows

package main

import "errors"

type physicalRoute struct {
	Gateway string
	IfIndex uint32
}

func isTUNSupported() bool { return false }

func RecoverTUNIfDirty() {}

func preTUNDetect() (string, *physicalRoute, error) {
	return "", nil, errors.New("Windows Wintun TUN mode is only available on Windows")
}

func openPlatformTUN(_ *physicalRoute, _ []string, _ int, _ func(string, ...any)) (tunDevice, int, error) {
	return nil, 0, errors.New("Windows Wintun TUN mode is only available on Windows")
}
