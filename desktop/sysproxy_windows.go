//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	wininetOptionSettingsChanged = 39
	wininetOptionRefresh         = 37
	defaultProxyBypass           = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)

var (
	modWininet          = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptW = modWininet.NewProc("InternetSetOptionW")
)

type savedProxyState struct {
	Active        bool   `json:"active"`
	ProxyEnable   uint32 `json:"proxy_enable"`
	ProxyServer   string `json:"proxy_server"`
	ProxyOverride string `json:"proxy_override"`
	HasServer     bool   `json:"has_server"`
	HasOverride   bool   `json:"has_override"`
}

var (
	sysProxyMu     sync.Mutex
	sysProxyActive bool
	sysProxyBackup *savedProxyState
)

func proxyBackupPath() string {
	return filepath.Join(appDataDir(), "sysproxy_backup.json")
}

func notifyWinINet() {
	_, _, _ = procInternetSetOptW.Call(0, wininetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptW.Call(0, wininetOptionRefresh, 0, 0)
}

func readCurrentSysProxy() (*savedProxyState, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()

	st := &savedProxyState{Active: true}
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		st.ProxyEnable = uint32(v)
	}
	if s, _, err := k.GetStringValue("ProxyServer"); err == nil {
		st.ProxyServer = s
		st.HasServer = true
	}
	if s, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		st.ProxyOverride = s
		st.HasOverride = true
	}
	return st, nil
}

func applySavedSysProxy(st *savedProxyState) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", st.ProxyEnable); err != nil {
		return err
	}
	if st.HasServer {
		_ = k.SetStringValue("ProxyServer", st.ProxyServer)
	} else {
		_ = k.DeleteValue("ProxyServer")
	}
	if st.HasOverride {
		_ = k.SetStringValue("ProxyOverride", st.ProxyOverride)
	} else {
		_ = k.DeleteValue("ProxyOverride")
	}
	notifyWinINet()
	return nil
}

// RecoverSysProxyIfDirty restores the Windows system proxy if a previous run terminated unexpectedly.
func RecoverSysProxyIfDirty() {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()
	raw, err := os.ReadFile(proxyBackupPath())
	if err != nil {
		return
	}
	var st savedProxyState
	if json.Unmarshal(raw, &st) == nil && st.Active {
		_ = applySavedSysProxy(&st)
	}
	_ = os.Remove(proxyBackupPath())
}

// EnableSystemProxy configures Windows Internet Settings to route traffic through addr (e.g. "127.0.0.1:10809").
func EnableSystemProxy(addr string) error {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()

	if !sysProxyActive {
		backup, err := readCurrentSysProxy()
		if err != nil {
			return fmt.Errorf("read internet settings: %w", err)
		}
		sysProxyBackup = backup
		if raw, err := json.Marshal(backup); err == nil {
			_ = os.WriteFile(proxyBackupPath(), raw, 0600)
		}
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open internet settings: %w", err)
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", addr); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyOverride", defaultProxyBypass); err != nil {
		return err
	}
	notifyWinINet()
	sysProxyActive = true
	return nil
}

// DisableSystemProxy restores the user's original Windows Internet Settings cleanly.
func DisableSystemProxy() error {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()

	if !sysProxyActive {
		return nil
	}
	var err error
	if sysProxyBackup != nil {
		err = applySavedSysProxy(sysProxyBackup)
	} else {
		err = applySavedSysProxy(&savedProxyState{ProxyEnable: 0})
	}
	sysProxyActive = false
	sysProxyBackup = nil
	_ = os.Remove(proxyBackupPath())
	return err
}

// SetStartWithWindows registers or removes AetherVPN from HKCU\Software\Microsoft\Windows\CurrentVersion\Run.
func SetStartWithWindows(enable bool) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enable {
		err = k.DeleteValue("AetherVPN")
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue("AetherVPN", fmt.Sprintf(`"%s" --minimized`, exe))
}
