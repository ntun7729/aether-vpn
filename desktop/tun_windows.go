//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	wintunAdapterName  = "AetherVPN"
	wintunTunnelType   = "AetherVPN"
	wintunLocalIP      = "10.233.0.2"
	wintunGatewayIP    = "10.233.0.1"
	wintunLocalIPv6    = "fd00:ae7e::2/126"
	wintunGatewayIPv6  = "fd00:ae7e::1"
	wintunDNSIP        = "198.18.0.1"
	wintunRingCapacity = 0x400000 // 4 MiB ring buffer for zero-drop throughput
	wintunMTU          = 1420

	nrptRegPath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\AetherVPN`
)

var (
	modIPHlpAPI      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute = modIPHlpAPI.NewProc("GetBestRoute")

	wintunLoadOnce sync.Once
	wintunLoadErr  error
	wintunDLL      *windows.LazyDLL

	procWintunCreateAdapter        *windows.LazyProc
	procWintunOpenAdapter          *windows.LazyProc
	procWintunCloseAdapter         *windows.LazyProc
	procWintunStartSession         *windows.LazyProc
	procWintunEndSession           *windows.LazyProc
	procWintunGetReadWaitEvent     *windows.LazyProc
	procWintunReceivePacket        *windows.LazyProc
	procWintunReleaseReceivePacket *windows.LazyProc
	procWintunAllocateSendPacket   *windows.LazyProc
	procWintunSendPacket           *windows.LazyProc
)

// Fixed deterministic GUID for the AetherVPN Wintun adapter so Windows reuses the same clean interface.
var aetherAdapterGUID = windows.GUID{
	Data1: 0xAE74E801,
	Data2: 0x6100,
	Data3: 0x4A2E,
	Data4: [8]byte{0x9F, 0x3B, 0x11, 0xA0, 0xE7, 0x20, 0x26, 0x01},
}

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type physicalRoute struct {
	Gateway string
	IfIndex uint32
}

type savedTUNState struct {
	Active    bool     `json:"active"`
	BypassIPs []string `json:"bypass_ips"`
}

func tunBackupPath() string {
	return filepath.Join(appDataDir(), "tun_backup.json")
}

func installNRPTRule(dnsIP string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetDWordValue("Version", 2); err != nil {
		return err
	}
	if err := k.SetStringsValue("Name", []string{"."}); err != nil {
		return err
	}
	// ConfigOptions = 0x8 (Generic DNS servers enabled)
	if err := k.SetDWordValue("ConfigOptions", 8); err != nil {
		return err
	}
	if err := k.SetStringValue("GenericDNSServers", dnsIP); err != nil {
		return err
	}
	if err := k.SetStringValue("Comment", "AetherVPN DNS Leak Protection"); err != nil {
		return err
	}
	return nil
}

func removeNRPTRule() {
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, nrptRegPath)
}

func cleanupTUNRoutesAndDNS(bypassIPs []string) {
	_, _ = runHiddenCmd("route", "delete", "0.0.0.0", "mask", "128.0.0.0", wintunGatewayIP)
	_, _ = runHiddenCmd("route", "delete", "128.0.0.0", "mask", "128.0.0.0", wintunGatewayIP)
	_, _ = runHiddenCmd("route", "delete", "198.18.0.0", "mask", "255.254.0.0", wintunGatewayIP)
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "delete", "route", "::/1", wintunAdapterName)
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "delete", "route", "8000::/1", wintunAdapterName)
	seen := make(map[string]struct{})
	for _, ip := range bypassIPs {
		if parsed := net.ParseIP(strings.TrimSpace(ip)).To4(); parsed != nil {
			s := parsed.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				_, _ = runHiddenCmd("route", "delete", s, "mask", "255.255.255.255")
			}
		}
	}
	removeNRPTRule()
	_, _ = runHiddenCmd("ipconfig", "/flushdns")
}

// RecoverTUNIfDirty cleans up stale Wintun routes and NRPT DNS rules if a previous elevated run crashed.
func RecoverTUNIfDirty() {
	raw, err := os.ReadFile(tunBackupPath())
	if err != nil {
		return
	}
	var st savedTUNState
	if json.Unmarshal(raw, &st) == nil && st.Active {
		if IsAdmin() {
			cleanupTUNRoutesAndDNS(st.BypassIPs)
			_ = os.Remove(tunBackupPath())
		}
		return
	}
	_ = os.Remove(tunBackupPath())
}

func detectPhysicalRoute() (*physicalRoute, error) {
	// Query best route to 1.1.1.1 (0x01010101)
	var row mibIPForwardRow
	dst := uint32(0x01010101)
	r1, _, _ := procGetBestRoute.Call(uintptr(dst), 0, uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return nil, fmt.Errorf("GetBestRoute failed (code %d)", r1)
	}
	var gwBytes [4]byte
	binary.LittleEndian.PutUint32(gwBytes[:], row.ForwardNextHop)
	gw := net.IPv4(gwBytes[0], gwBytes[1], gwBytes[2], gwBytes[3]).String()
	return &physicalRoute{
		Gateway: gw,
		IfIndex: row.ForwardIfIndex,
	}, nil
}

func ensureWintunLoaded() error {
	wintunLoadOnce.Do(func() {
		dir := appDataDir()
		dllPath := filepath.Join(dir, "wintun.dll")
		needWrite := true
		if existing, err := os.ReadFile(dllPath); err == nil && len(existing) == len(embeddedWintunDLL) {
			if sha256.Sum256(existing) == sha256.Sum256(embeddedWintunDLL) {
				needWrite = false
			}
		}
		if needWrite {
			if err := os.WriteFile(dllPath, embeddedWintunDLL, 0644); err != nil {
				wintunLoadErr = fmt.Errorf("extract wintun.dll: %w", err)
				return
			}
		}
		wintunDLL = windows.NewLazyDLL(dllPath)
		if err := wintunDLL.Load(); err != nil {
			wintunLoadErr = fmt.Errorf("load wintun.dll: %w", err)
			return
		}
		procWintunCreateAdapter = wintunDLL.NewProc("WintunCreateAdapter")
		procWintunOpenAdapter = wintunDLL.NewProc("WintunOpenAdapter")
		procWintunCloseAdapter = wintunDLL.NewProc("WintunCloseAdapter")
		procWintunStartSession = wintunDLL.NewProc("WintunStartSession")
		procWintunEndSession = wintunDLL.NewProc("WintunEndSession")
		procWintunGetReadWaitEvent = wintunDLL.NewProc("WintunGetReadWaitEvent")
		procWintunReceivePacket = wintunDLL.NewProc("WintunReceivePacket")
		procWintunReleaseReceivePacket = wintunDLL.NewProc("WintunReleaseReceivePacket")
		procWintunAllocateSendPacket = wintunDLL.NewProc("WintunAllocateSendPacket")
		procWintunSendPacket = wintunDLL.NewProc("WintunSendPacket")
	})
	return wintunLoadErr
}

func runHiddenCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

type windowsTunDevice struct {
	sessMu      sync.RWMutex // Guards d.session against Use-After-Free during concurrent Close()
	adapter     uintptr
	session     uintptr
	readEvent   windows.Handle
	closeEvent  windows.Handle
	closed      atomic.Bool
	closeOnce   sync.Once
	tunIfIndex  int
	mtu         int
	origRoute   *physicalRoute
	bypassIPs   []string
	routesAdded bool
	logf        func(string, ...any)
}

func isTUNSupported() bool { return true }

// preTUNDetect inspects the active physical NIC before connecting so carriers can pin sockets via IP_UNICAST_IF.
func preTUNDetect() (bindIface string, phys *physicalRoute, err error) {
	if !IsAdmin() {
		return "", nil, errors.New("Full TUN mode requires Administrator privileges — click 'Restart as Admin'")
	}
	phys, err = detectPhysicalRoute()
	if err != nil {
		return "", nil, fmt.Errorf("detect active network interface: %w", err)
	}
	return strconv.FormatUint(uint64(phys.IfIndex), 10), phys, nil
}

func openPlatformTUN(phys *physicalRoute, bypassIPs []string, mtu int, logf func(string, ...any)) (tunDevice, int, error) {
	if err := ensureWintunLoaded(); err != nil {
		return nil, 0, err
	}
	if mtu <= 0 {
		mtu = wintunMTU
	}
	if mtu < 1280 {
		mtu = 1280
	}
	if mtu > 1500 {
		mtu = 1500
	}

	namePtr, _ := windows.UTF16PtrFromString(wintunAdapterName)
	typePtr, _ := windows.UTF16PtrFromString(wintunTunnelType)

	adapter, _, callErr := procWintunCreateAdapter.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(typePtr)),
		uintptr(unsafe.Pointer(&aetherAdapterGUID)),
	)
	if adapter == 0 {
		adapter, _, _ = procWintunOpenAdapter.Call(uintptr(unsafe.Pointer(namePtr)))
		if adapter == 0 {
			return nil, 0, fmt.Errorf("WintunCreateAdapter failed (ensure Administrator): %v", callErr)
		}
	}

	sess, _, sessErr := procWintunStartSession.Call(adapter, uintptr(wintunRingCapacity))
	if sess == 0 {
		_, _, _ = procWintunCloseAdapter.Call(adapter)
		return nil, 0, fmt.Errorf("WintunStartSession failed: %v", sessErr)
	}

	readEv, _, _ := procWintunGetReadWaitEvent.Call(sess)
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_, _, _ = procWintunEndSession.Call(sess)
		_, _, _ = procWintunCloseAdapter.Call(adapter)
		return nil, 0, err
	}

	dev := &windowsTunDevice{
		adapter:    adapter,
		session:    sess,
		readEvent:  windows.Handle(readEv),
		closeEvent: closeEv,
		mtu:        mtu,
		origRoute:  phys,
		bypassIPs:  bypassIPs,
		logf:       logf,
	}

	if err := dev.configureWindowsNetwork(); err != nil {
		_ = dev.Close()
		return nil, 0, err
	}
	return dev, dev.mtu, nil
}

func (d *windowsTunDevice) configureWindowsNetwork() error {
	var tunIf *net.Interface
	for i := 0; i < 25; i++ {
		if iface, err := net.InterfaceByName(wintunAdapterName); err == nil && iface.Index > 0 {
			tunIf = iface
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if tunIf == nil {
		return errors.New("Wintun interface did not appear in Windows network stack")
	}
	d.tunIfIndex = tunIf.Index

	if out, err := runHiddenCmd("netsh", "interface", "ip", "set", "address", "name="+wintunAdapterName, "static", wintunLocalIP, "255.255.255.0", "none"); err != nil {
		return fmt.Errorf("netsh set address failed: %v (%s)", err, out)
	}
	if out, err := runHiddenCmd("netsh", "interface", "ip", "set", "dns", "name="+wintunAdapterName, "static", wintunDNSIP, "validate=no"); err != nil {
		d.logf("TUN DNS warning: %v (%s)", err, out)
	}
	_, _ = runHiddenCmd("netsh", "interface", "ipv4", "set", "subinterface", wintunAdapterName, "mtu="+strconv.Itoa(d.mtu), "store=active")
	_, _ = runHiddenCmd("netsh", "interface", "ipv4", "set", "interface", wintunAdapterName, "metric=1")

	// Capture IPv6 on Wintun too so dual-stack Windows apps cannot bypass TUN via IPv6.
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "set", "address", "interface="+wintunAdapterName, "address="+wintunLocalIPv6, "store=active")
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "set", "subinterface", wintunAdapterName, "mtu="+strconv.Itoa(d.mtu), "store=active")

	// Persist crash-recovery marker BEFORE modifying routing table / NRPT.
	if raw, err := json.Marshal(savedTUNState{Active: true, BypassIPs: d.bypassIPs}); err == nil {
		_ = os.WriteFile(tunBackupPath(), raw, 0600)
	}
	d.routesAdded = true

	// Add /32 physical bypass routes for VPN server IPs BEFORE adding default TUN routes.
	if d.origRoute != nil && d.origRoute.Gateway != "" && d.origRoute.Gateway != "0.0.0.0" {
		origIf := strconv.FormatUint(uint64(d.origRoute.IfIndex), 10)
		seen := make(map[string]struct{})
		for _, ip := range d.bypassIPs {
			parsed := net.ParseIP(strings.TrimSpace(ip)).To4()
			if parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() {
				continue
			}
			s := parsed.String()
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			_, _ = runHiddenCmd("route", "add", s, "mask", "255.255.255.255", d.origRoute.Gateway, "metric", "1", "if", origIf)
		}
	}

	tunIfStr := strconv.Itoa(d.tunIfIndex)
	// Route FakeIP + Virtual DNS (198.18.0.0/15) + full IPv4 (0.0.0.0/1 + 128.0.0.0/1) through Wintun.
	_, _ = runHiddenCmd("route", "add", "198.18.0.0", "mask", "255.254.0.0", wintunGatewayIP, "metric", "1", "if", tunIfStr)
	if out, err := runHiddenCmd("route", "add", "0.0.0.0", "mask", "128.0.0.0", wintunGatewayIP, "metric", "5", "if", tunIfStr); err != nil {
		return fmt.Errorf("route add 0.0.0.0/1 failed: %v (%s)", err, out)
	}
	if out, err := runHiddenCmd("route", "add", "128.0.0.0", "mask", "128.0.0.0", wintunGatewayIP, "metric", "5", "if", tunIfStr); err != nil {
		return fmt.Errorf("route add 128.0.0.0/1 failed: %v (%s)", err, out)
	}
	// Route full IPv6 (::/1 + 8000::/1) through Wintun to prevent IPv6 leaks.
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "add", "route", "::/1", wintunAdapterName, wintunGatewayIPv6, "metric=1", "store=active")
	_, _ = runHiddenCmd("netsh", "interface", "ipv6", "add", "route", "8000::/1", wintunAdapterName, wintunGatewayIPv6, "metric=1", "store=active")

	// Install Windows NRPT catch-all rule so Windows Smart Multi-Homed Name Resolution (SMHNR) cannot leak DNS to physical NIC.
	if err := installNRPTRule(wintunDNSIP); err != nil {
		d.logf("NRPT DNS policy warning: %v", err)
	}
	_, _ = runHiddenCmd("ipconfig", "/flushdns")
	d.logf("Wintun TUN active (%s + IPv6 + NRPT, MTU %d, if=%d, physIf=%d)", wintunLocalIP, d.mtu, d.tunIfIndex, d.origRoute.IfIndex)
	return nil
}

func nativeBytesSlice(addr uintptr, n int) []byte {
	var p *byte
	*(*uintptr)(unsafe.Pointer(&p)) = addr
	return unsafe.Slice(p, n)
}

func (d *windowsTunDevice) ReadPacket(dst []byte) (int, error) {
	handles := [2]windows.Handle{d.readEvent, d.closeEvent}
	for {
		if d.closed.Load() {
			return 0, net.ErrClosed
		}
		d.sessMu.RLock()
		sess := d.session
		if sess == 0 || d.closed.Load() {
			d.sessMu.RUnlock()
			return 0, net.ErrClosed
		}
		var pktSize uint32
		ptr, _, callErr := procWintunReceivePacket.Call(sess, uintptr(unsafe.Pointer(&pktSize)))
		if ptr != 0 {
			n := int(pktSize)
			if n > len(dst) {
				n = len(dst)
			}
			src := nativeBytesSlice(ptr, n)
			copy(dst[:n], src)
			_, _, _ = procWintunReleaseReceivePacket.Call(sess, ptr)
			d.sessMu.RUnlock()
			return n, nil
		}
		d.sessMu.RUnlock()

		if callErr != windows.ERROR_NO_MORE_ITEMS {
			if d.closed.Load() {
				return 0, net.ErrClosed
			}
			return 0, fmt.Errorf("WintunReceivePacket: %w", callErr)
		}
		ev, err := windows.WaitForMultipleObjects(handles[:], false, windows.INFINITE)
		if err != nil || ev == windows.WAIT_OBJECT_0+1 {
			return 0, net.ErrClosed
		}
	}
}

func (d *windowsTunDevice) WritePacket(pkt []byte) error {
	if d.closed.Load() || len(pkt) == 0 {
		return net.ErrClosed
	}
	d.sessMu.RLock()
	defer d.sessMu.RUnlock()
	sess := d.session
	if sess == 0 || d.closed.Load() {
		return net.ErrClosed
	}
	ptr, _, callErr := procWintunAllocateSendPacket.Call(sess, uintptr(uint32(len(pkt))))
	if ptr == 0 {
		if callErr == windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
		return fmt.Errorf("WintunAllocateSendPacket: %w", callErr)
	}
	dst := nativeBytesSlice(ptr, len(pkt))
	copy(dst, pkt)
	_, _, _ = procWintunSendPacket.Call(sess, ptr)
	return nil
}

func (d *windowsTunDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		_ = windows.SetEvent(d.closeEvent)

		if d.routesAdded {
			cleanupTUNRoutesAndDNS(d.bypassIPs)
			_ = os.Remove(tunBackupPath())
		}
		// Exclusive lock guarantees no ReadPacket/WritePacket is touching d.session before WintunEndSession.
		d.sessMu.Lock()
		if d.session != 0 {
			_, _, _ = procWintunEndSession.Call(d.session)
			d.session = 0
		}
		if d.adapter != 0 {
			_, _, _ = procWintunCloseAdapter.Call(d.adapter)
			d.adapter = 0
		}
		d.sessMu.Unlock()
		_ = windows.CloseHandle(d.closeEvent)
	})
	return nil
}
