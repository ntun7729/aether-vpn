//go:build !windows

package main

func RecoverSysProxyIfDirty()            {}
func EnableSystemProxy(addr string) error { return nil }
func DisableSystemProxy() error          { return nil }
func SetStartWithWindows(_ bool) error   { return nil }
