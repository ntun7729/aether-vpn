package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func uiURLFilePath() string {
	return filepath.Join(appDataDir(), "ui.url")
}

func main() {
	forceTUN := flag.Bool("tun", false, "Start with Full TUN (Wintun) routing mode selected")
	autoConn := flag.Bool("autoconnect", false, "Automatically connect VPN on launch")
	minimized := flag.Bool("minimized", false, "Start minimized to the system tray")
	waitElevate := flag.Bool("wait-elevate", false, "Wait up to 5s for previous un-elevated instance to exit")
	bindIface := flag.String("iface", "", "Optional interface override (e.g. eth0 on Linux)")
	flag.Parse()

	// Single-instance check: if AetherVPN is already running in the tray, focus/open its window and exit.
	mutexHandle, alreadyRunning := acquireSingleInstanceMutex(*waitElevate)
	if alreadyRunning {
		if raw, err := os.ReadFile(uiURLFilePath()); err == nil {
			if u := strings.TrimSpace(string(raw)); u != "" {
				openAppWindow(u)
			}
		}
		return
	}
	defer releaseSingleInstanceMutex(mutexHandle)

	// Crash recovery: restore Windows System Proxy and stale Wintun routes / NRPT if a prior run ended abruptly.
	RecoverSysProxyIfDirty()
	RecoverTUNIfDirty()

	cfg := loadDesktopConfig()
	if *forceTUN {
		cfg.RoutingMode = "tun"
		_ = saveDesktopConfig(cfg)
	}
	if *bindIface != "" {
		cfg.BindInterface = *bindIface
	}

	engine := NewDesktopEngine(cfg)

	var quitOnce sync.Once
	var tray *TrayController
	var uiSrv *UIServer

	doQuit := func() {
		quitOnce.Do(func() {
			engine.Disconnect()
			_ = DisableSystemProxy()
			if uiSrv != nil {
				uiSrv.Close()
			}
			_ = os.Remove(uiURLFilePath())
			if tray != nil {
				tray.Stop()
			}
		})
	}

	var err error
	uiSrv, err = StartUIServer(engine, doQuit)
	if err != nil {
		return
	}
	_ = os.WriteFile(uiURLFilePath(), []byte(uiSrv.URL()), 0600)

	tray = newTrayController(
		func() { openAppWindow(uiSrv.URL()) },
		func() { engine.ToggleConnect() },
		func(mode string) {
			c := engine.Config()
			if mode == "tun" && !IsAdmin() {
				c.RoutingMode = "tun"
				_ = engine.SaveConfig(c)
				engine.Disconnect()
				if RelaunchElevated("--tun --autoconnect --wait-elevate") == nil {
					time.Sleep(300 * time.Millisecond)
					doQuit()
				}
				return
			}
			wasConn := engine.Snapshot().Status == "connected"
			c.RoutingMode = mode
			_ = engine.SaveConfig(c)
			if wasConn {
				engine.Disconnect()
				_ = engine.Connect()
			}
		},
		func() { engine.TriggerRoaming() },
		doQuit,
	)

	engine.OnStateChange(func(connected, connecting bool, mode, tip string) {
		tray.UpdateState(connected, connecting, mode, tip)
	})

	if !*minimized {
		go func() {
			time.Sleep(150 * time.Millisecond)
			openAppWindow(uiSrv.URL())
		}()
	}

	if *autoConn || cfg.AutoConnect {
		go func() {
			time.Sleep(350 * time.Millisecond)
			_ = engine.Connect()
		}()
	}

	// Blocks on Windows Win32 tray message loop (or SIGINT/SIGTERM on Linux/macOS)
	tray.Run()
	doQuit()
}
