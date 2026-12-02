//go:build windows

package main

import (
	"encoding/binary"
	"math"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmNull           = 0x0000
	wmDestroy        = 0x0002
	wmEndSession     = 0x0016
	wmPowerBroadcast = 0x0218
	wmUser           = 0x0400
	wmTrayIcon       = wmUser + 42
	wmUpdateTray     = wmUser + 43
	wmQuitApp        = wmUser + 44
	wmLButtonUp      = 0x0202
	wmRButtonUp      = 0x0205
	wmContextMenu    = 0x007B

	pbtAPMResumeSuspend   = 0x0007
	pbtAPMResumeAutomatic = 0x0012

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	mfGrayed    = 0x00000001
	mfChecked   = 0x00000008

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmReturnCmd   = 0x0100
	swShowNormal   = 1

	cmdOpenUI     = 1001
	cmdToggleConn = 1002
	cmdModeProxy  = 1003
	cmdModeTUN    = 1004
	cmdQuit       = 1005
)

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modShell32  = windows.NewLazySystemDLL("shell32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW    = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW     = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW      = modUser32.NewProc("DefWindowProcW")
	procGetMessageW         = modUser32.NewProc("GetMessageW")
	procTranslateMessage    = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW    = modUser32.NewProc("DispatchMessageW")
	procPostMessageW        = modUser32.NewProc("PostMessageW")
	procPostQuitMessage     = modUser32.NewProc("PostQuitMessage")
	procDestroyWindow       = modUser32.NewProc("DestroyWindow")
	procCreatePopupMenu     = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW         = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu      = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu         = modUser32.NewProc("DestroyMenu")
	procGetCursorPos        = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
	procCreateIconFromResEx = modUser32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon         = modUser32.NewProc("DestroyIcon")
	procRegisterWindowMsgW  = modUser32.NewProc("RegisterWindowMessageW")

	procShellNotifyIconW = modShell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW    = modShell32.NewProc("ShellExecuteW")
	procGetModuleHandleW = modKernel32.NewProc("GetModuleHandleW")
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winPoint struct {
	X, Y int32
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

// IsAdmin returns true if the current process is elevated (Administrator) on Windows.
func IsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// RelaunchElevated prompts Windows UAC and relaunches the current executable with the provided arguments.
func RelaunchElevated(args string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(args)
	r, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		0,
		swShowNormal,
	)
	if r <= 32 {
		return callErr
	}
	return nil
}

// acquireSingleInstanceMutex returns (handle, alreadyRunning).
// If waitForPrevious is true (during UAC elevation handoff), it polls up to 5 seconds for the previous instance to exit.
func acquireSingleInstanceMutex(waitForPrevious bool) (uintptr, bool) {
	name, _ := windows.UTF16PtrFromString("Local\\AetherVPNDesktopSingleInstance")
	deadline := time.Now()
	if waitForPrevious {
		deadline = deadline.Add(5 * time.Second)
	}
	for {
		h, err := windows.CreateMutex(nil, false, name)
		if err == windows.ERROR_ALREADY_EXISTS {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
			if waitForPrevious && time.Now().Before(deadline) {
				time.Sleep(150 * time.Millisecond)
				continue
			}
			return 0, true
		}
		return uintptr(h), false
	}
}

func releaseSingleInstanceMutex(h uintptr) {
	if h != 0 {
		_ = windows.CloseHandle(windows.Handle(h))
	}
}

// makeShieldIcon builds a crisp 32x32 32-bit ARGB shield icon in memory (zero external .ico file).
func makeShieldIcon(r, g, b byte) uintptr {
	const sz = 32
	dib := make([]byte, 40+sz*sz*4+sz*4)
	binary.LittleEndian.PutUint32(dib[0:4], 40)
	binary.LittleEndian.PutUint32(dib[4:8], sz)
	binary.LittleEndian.PutUint32(dib[8:12], sz*2)
	binary.LittleEndian.PutUint16(dib[12:14], 1)
	binary.LittleEndian.PutUint16(dib[14:16], 32)

	for y := 0; y < sz; y++ {
		fy := float64(sz-1-y)/float64(sz-1)*2.0 - 1.0
		for x := 0; x < sz; x++ {
			fx := float64(x)/float64(sz-1)*2.0 - 1.0
			ax := math.Abs(fx)

			inShield := false
			if fy >= -0.86 && fy <= 0.88 {
				var halfW float64
				if fy < 0.05 {
					halfW = 0.78 - math.Max(0, (-0.70-fy))*0.35
				} else {
					t := (fy - 0.05) / 0.83
					halfW = 0.78 * (1.0 - t*t)
				}
				if ax <= halfW {
					inShield = true
				}
			}

			off := 40 + (y*sz+x)*4
			if inShield {
				distCenter := math.Hypot(fx, fy*0.9)
				shade := 1.0 - distCenter*0.22
				if shade < 0.65 {
					shade = 0.65
				}
				pr := byte(math.Min(255, float64(r)*shade))
				pg := byte(math.Min(255, float64(g)*shade))
				pb := byte(math.Min(255, float64(b)*shade))

				isGlyph := false
				if fy >= -0.42 && fy <= 0.36 {
					slopeX := (fy + 0.42) * 0.48
					if math.Abs(ax-slopeX) < 0.13 {
						isGlyph = true
					}
					if fy >= 0.02 && fy <= 0.14 && ax <= slopeX {
						isGlyph = true
					}
				}
				if isGlyph {
					pr, pg, pb = 255, 255, 255
				}
				dib[off+0] = pb
				dib[off+1] = pg
				dib[off+2] = pr
				dib[off+3] = 255
			} else {
				dib[off+3] = 0
			}
		}
	}

	h, _, _ := procCreateIconFromResEx.Call(
		uintptr(unsafe.Pointer(&dib[0])),
		uintptr(len(dib)),
		1,
		0x00030000,
		sz, sz, 0,
	)
	return h
}

type TrayController struct {
	mu              sync.Mutex
	hwnd            uintptr
	iconOff         uintptr
	iconBusy        uintptr
	iconOn          uintptr
	taskbarMsg      uint32
	connected       bool
	connecting      bool
	routingMode     string
	tooltip         string
	lastOpenClick   time.Time
	onOpen          func()
	onToggleConnect func()
	onSwitchMode    func(string)
	onResume        func()
	onQuit          func()
}

var globalTray *TrayController

func newTrayController(onOpen, onToggle func(), onSwitchMode func(string), onResume, onQuit func()) *TrayController {
	return &TrayController{
		tooltip:         "AetherVPN v" + desktopVersion + " — Disconnected",
		routingMode:     "proxy",
		onOpen:          onOpen,
		onToggleConnect: onToggle,
		onSwitchMode:    onSwitchMode,
		onResume:        onResume,
		onQuit:          onQuit,
	}
}

func (t *TrayController) UpdateState(connected, connecting bool, routingMode, tooltip string) {
	t.mu.Lock()
	t.connected = connected
	t.connecting = connecting
	t.routingMode = routingMode
	t.tooltip = tooltip
	hwnd := t.hwnd
	t.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmUpdateTray, 0, 0)
	}
}

func (t *TrayController) Stop() {
	t.mu.Lock()
	hwnd := t.hwnd
	t.mu.Unlock()
	if hwnd != 0 {
		// Post custom message so DestroyWindow executes safely on the owning message-loop thread.
		_, _, _ = procPostMessageW.Call(hwnd, wmQuitApp, 0, 0)
	}
}

func (t *TrayController) applyIcon(action uint32) {
	t.mu.Lock()
	hwnd := t.hwnd
	tip := t.tooltip
	icon := t.iconOff
	if t.connected {
		icon = t.iconOn
	} else if t.connecting {
		icon = t.iconBusy
	}
	t.mu.Unlock()
	if hwnd == 0 {
		return
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTrayIcon
	nid.HIcon = icon
	u16, _ := windows.UTF16FromString(tip)
	copy(nid.SzTip[:len(nid.SzTip)-1], u16)
	_, _, _ = procShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(&nid)))
}

func (t *TrayController) showContextMenu(hwnd uintptr) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	t.mu.Lock()
	conn := t.connected
	busy := t.connecting
	mode := t.routingMode
	tip := t.tooltip
	t.mu.Unlock()

	appendItem := func(flags uintptr, id uintptr, text string) {
		var p *uint16
		if text != "" {
			p, _ = windows.UTF16PtrFromString(text)
		}
		_, _, _ = procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(p)))
	}

	appendItem(mfString|mfGrayed, 0, tip)
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, cmdOpenUI, "Open AetherVPN")
	switch {
	case conn:
		appendItem(mfString, cmdToggleConn, "Disconnect")
	case busy:
		appendItem(mfString, cmdToggleConn, "Cancel Connect")
	default:
		appendItem(mfString, cmdToggleConn, "Connect")
	}
	appendItem(mfSeparator, 0, "")
	proxyFlags := uintptr(mfString)
	tunFlags := uintptr(mfString)
	if mode == "tun" {
		tunFlags |= mfChecked
	} else {
		proxyFlags |= mfChecked
	}
	appendItem(proxyFlags, cmdModeProxy, "System Proxy Mode")
	tunLabel := "Full TUN Mode (Wintun)"
	if !IsAdmin() {
		tunLabel += " [Admin]"
	}
	appendItem(tunFlags, cmdModeTUN, tunLabel)
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, cmdQuit, "Quit AetherVPN")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmRightButton|tpmBottomAlign|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	// Per MSDN PRB Q135788: post WM_NULL after TrackPopupMenu so menu dismisses cleanly on outside click.
	_, _, _ = procPostMessageW.Call(hwnd, wmNull, 0, 0)
	switch cmd {
	case cmdOpenUI:
		go t.onOpen()
	case cmdToggleConn:
		go t.onToggleConnect()
	case cmdModeProxy:
		go t.onSwitchMode("proxy")
	case cmdModeTUN:
		go t.onSwitchMode("tun")
	case cmdQuit:
		go t.onQuit()
	}
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	t := globalTray
	if t != nil {
		if msg == t.taskbarMsg && t.taskbarMsg != 0 {
			t.applyIcon(nimAdd)
			return 0
		}
		switch msg {
		case wmUpdateTray:
			t.applyIcon(nimModify)
			return 0
		case wmQuitApp:
			_, _, _ = procDestroyWindow.Call(hwnd)
			return 0
		case wmEndSession:
			// Windows shutdown or logoff: synchronously clean up proxy, TUN routes, and NRPT.
			if wParam != 0 && t.onQuit != nil {
				t.onQuit()
			}
			return 0
		case wmPowerBroadcast:
			if (wParam == pbtAPMResumeAutomatic || wParam == pbtAPMResumeSuspend) && t.onResume != nil {
				go t.onResume()
			}
			return 1
		case wmTrayIcon:
			ev := uint32(lParam & 0xFFFF)
			switch ev {
			case wmLButtonUp:
				t.mu.Lock()
				now := time.Now()
				shouldOpen := now.Sub(t.lastOpenClick) > 500*time.Millisecond
				if shouldOpen {
					t.lastOpenClick = now
				}
				t.mu.Unlock()
				if shouldOpen {
					go t.onOpen()
				}
			case wmRButtonUp, wmContextMenu:
				t.showContextMenu(hwnd)
			}
			return 0
		case wmDestroy:
			var nid notifyIconDataW
			nid.CbSize = uint32(unsafe.Sizeof(nid))
			nid.HWnd = hwnd
			nid.UID = 1
			_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

// Run blocks on the Windows Win32 tray message loop until Stop() is called.
func (t *TrayController) Run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	globalTray = t
	t.iconOff = makeShieldIcon(100, 116, 139) // Slate
	t.iconBusy = makeShieldIcon(245, 158, 11) // Amber
	t.iconOn = makeShieldIcon(16, 185, 129)   // Emerald
	defer func() {
		_, _, _ = procDestroyIcon.Call(t.iconOff)
		_, _, _ = procDestroyIcon.Call(t.iconBusy)
		_, _, _ = procDestroyIcon.Call(t.iconOn)
	}()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := windows.UTF16PtrFromString("AetherVPNTrayWindowClass")
	tbName, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(tbName)))
	t.taskbarMsg = uint32(tbMsg)

	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   syscall.NewCallback(trayWndProc),
		HInstance:     hInst,
		LpszClassName: clsName,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	winTitle, _ := windows.UTF16PtrFromString("AetherVPN")
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(winTitle)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}
	t.mu.Lock()
	t.hwnd = hwnd
	t.mu.Unlock()

	t.applyIcon(nimAdd)

	var m winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
