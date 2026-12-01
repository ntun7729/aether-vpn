//go:build !windows

package main

import "log"

func openAppWindow(url string) {
	log.Printf("[aether-desktop] UI ready at %s", url)
}
