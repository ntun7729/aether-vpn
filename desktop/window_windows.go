//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const swRestore = 9

var (
	procEnumWindows      = modUser32.NewProc("EnumWindows")
	procIsWindowVisible  = modUser32.NewProc("IsWindowVisible")
	procGetWindowTextW   = modUser32.NewProc("GetWindowTextW")
	procGetClassNameW    = modUser32.NewProc("GetClassNameW")
	procShowWindow       = modUser32.NewProc("ShowWindow")
)

// focusExistingAppWindow attempts to find and bring an existing AetherVPN Edge/Chrome window to the foreground.
func focusExistingAppWindow() bool {
	var found uintptr
	cb := syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		var titleBuf [128]uint16
		n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&titleBuf[0])), uintptr(len(titleBuf)))
		if n == 0 {
			return 1
		}
		title := windows.UTF16ToString(titleBuf[:n])
		if !strings.HasPrefix(title, "AetherVPN") {
			return 1
		}
		var clsBuf [64]uint16
		cn, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&clsBuf[0])), uintptr(len(clsBuf)))
		if cn > 0 && windows.UTF16ToString(clsBuf[:cn]) == "AetherVPNTrayWindowClass" {
			return 1
		}
		found = hwnd
		return 0
	})
	_, _, _ = procEnumWindows.Call(cb, 0)
	if found != 0 {
		_, _, _ = procShowWindow.Call(found, swRestore)
		_, _, _ = procSetForegroundWindow.Call(found)
		return true
	}
	return false
}

// openAppWindow focuses an existing AetherVPN window or launches a sleek chromeless native app window
// using Edge/Chrome --app mode (no address bar, no browser tabs, dedicated lightweight profile).
func openAppWindow(url string) {
	if focusExistingAppWindow() {
		return
	}

	profileDir := filepath.Join(appDataDir(), "ui-profile")
	_ = os.MkdirAll(profileDir, 0755)

	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
	}

	for _, bin := range candidates {
		if bin == "" {
			continue
		}
		if _, err := os.Stat(bin); err == nil {
			cmd := exec.Command(
				bin,
				"--app="+url,
				"--user-data-dir="+profileDir,
				"--window-size=470,820",
				"--disable-extensions",
				"--no-first-run",
				"--no-default-browser-check",
			)
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			if err := cmd.Start(); err == nil {
				return
			}
		}
	}

	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}
