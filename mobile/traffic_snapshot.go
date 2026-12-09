package aethermobile

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/aether-vpn/aether/core/carrier"
)

// AppUidResolver is implemented in Kotlin (AetherVpnService.kt) on Android 10+ (API 29+)
// using ConnectivityManager.getConnectionOwnerUid() to attribute flows to friendly app names.
type AppUidResolver interface {
	ResolveApp(ipProto int64, srcIP string, srcPort int64, dstIP string, dstPort int64) string
}

var (
	appResolverMu sync.RWMutex
	appResolver   AppUidResolver
)

// RegisterAppResolver binds Android's optional API 29+ UID->App resolver.
func RegisterAppResolver(r AppUidResolver) {
	appResolverMu.Lock()
	appResolver = r
	appResolverMu.Unlock()
}

func resolveAppLabel(ipProto int, srcIP string, srcPort int, dstIP string, dstPort int) string {
	appResolverMu.RLock()
	r := appResolver
	appResolverMu.RUnlock()
	if r == nil {
		return ""
	}
	lbl := strings.TrimSpace(r.ResolveApp(int64(ipProto), srcIP, int64(srcPort), dstIP, int64(dstPort)))
	if len(lbl) > 48 {
		lbl = lbl[:48]
	}
	return lbl
}

// SetNetworkProfile notifies the shared Clean-IP & protocol brain about the active Android
// network signature (e.g. "wifi:..." or "cell:...") so each network remembers its fastest IP.
func SetNetworkProfile(profile string) {
	carrier.SetActiveNetworkProfile(profile)
}

// ConfigureCacheDir points the Per-Network Clean-IP Brain at Android's private filesDir.
func ConfigureCacheDir(dir string) {
	d := strings.TrimSpace(dir)
	if d == "" {
		return
	}
	carrier.ConfigureNetworkBrainStore(filepath.Join(d, "aether_net_brain.json"))
}

const maxTrafficAggEntries = 250

type trafficAggEntry struct {
	App        string `json:"app"`
	Domain     string `json:"domain"`
	Action     string `json:"action"` // PROXY | DIRECT | BLOCK | ADBLOCK
	Proto      string `json:"proto"`  // TCP | UDP | DNS
	Hits       uint64 `json:"hits"`
	TxBytes    uint64 `json:"tx_bytes"`
	RxBytes    uint64 `json:"rx_bytes"`
	LastSeenMs int64  `json:"last_seen_ms"`
}

type trafficSnapshot struct {
	mu           sync.Mutex
	entries      map[string]*trafficAggEntry
	blockedCount atomic.Uint64
}

func newTrafficSnapshot() *trafficSnapshot {
	return &trafficSnapshot{
		entries: make(map[string]*trafficAggEntry, 64),
	}
}

func (ts *trafficSnapshot) Record(app, domain, action, proto string, txBytes, rxBytes uint64) {
	if ts == nil {
		return
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if dom == "" {
		return
	}
	if app == "" {
		app = "System"
	}
	if action == "BLOCK" || action == "ADBLOCK" {
		ts.blockedCount.Add(1)
	}
	key := app + "|" + dom + "|" + action
	nowMs := time.Now().UnixMilli()

	ts.mu.Lock()
	if e, ok := ts.entries[key]; ok {
		e.Hits++
		e.TxBytes += txBytes
		e.RxBytes += rxBytes
		e.LastSeenMs = nowMs
		if e.Proto == "" {
			e.Proto = proto
		}
		ts.mu.Unlock()
		return
	}
	if len(ts.entries) >= maxTrafficAggEntries {
		// Evict least-recently-seen entry to keep memory strictly bounded.
		var oldestKey string
		var oldestTs int64 = ^int64(0) >> 1
		for k, v := range ts.entries {
			if v.LastSeenMs < oldestTs {
				oldestTs = v.LastSeenMs
				oldestKey = k
			}
		}
		if oldestKey != "" {
			delete(ts.entries, oldestKey)
		}
	}
	ts.entries[key] = &trafficAggEntry{
		App:        app,
		Domain:     dom,
		Action:     action,
		Proto:      proto,
		Hits:       1,
		TxBytes:    txBytes,
		RxBytes:    rxBytes,
		LastSeenMs: nowMs,
	}
	ts.mu.Unlock()
}

func (ts *trafficSnapshot) AddBytes(app, domain, action string, txDelta, rxDelta uint64) {
	if ts == nil || (txDelta == 0 && rxDelta == 0) {
		return
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if dom == "" {
		return
	}
	if app == "" {
		app = "System"
	}
	key := app + "|" + dom + "|" + action
	ts.mu.Lock()
	if e, ok := ts.entries[key]; ok {
		e.TxBytes += txDelta
		e.RxBytes += rxDelta
		e.LastSeenMs = time.Now().UnixMilli()
	}
	ts.mu.Unlock()
}

func (ts *trafficSnapshot) Clear() {
	if ts == nil {
		return
	}
	ts.mu.Lock()
	clear(ts.entries)
	ts.mu.Unlock()
}

func (ts *trafficSnapshot) BlockedTotal() uint64 {
	if ts == nil {
		return 0
	}
	return ts.blockedCount.Load()
}

func (ts *trafficSnapshot) MarshalJSONString() string {
	if ts == nil {
		return `{"blocked_total":0,"entries":[]}`
	}
	ts.mu.Lock()
	list := make([]trafficAggEntry, 0, len(ts.entries))
	for _, e := range ts.entries {
		list = append(list, *e)
	}
	ts.mu.Unlock()

	sort.Slice(list, func(i, j int) bool {
		if list[i].LastSeenMs != list[j].LastSeenMs {
			return list[i].LastSeenMs > list[j].LastSeenMs
		}
		return list[i].Hits > list[j].Hits
	})

	payload := struct {
		BlockedTotal uint64            `json:"blocked_total"`
		Entries      []trafficAggEntry `json:"entries"`
	}{
		BlockedTotal: ts.blockedCount.Load(),
		Entries:      list,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return `{"blocked_total":0,"entries":[]}`
	}
	return string(b)
}

// GetTrafficSnapshotJSON returns a calm, deduplicated App/Domain snapshot (zero scrolling feed!).
func GetTrafficSnapshotJSON() string {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst == nil || inst.trafficSnap == nil {
		return `{"blocked_total":0,"entries":[]}`
	}
	return inst.trafficSnap.MarshalJSONString()
}

// ClearTrafficSnapshot resets the aggregated traffic snapshot entries.
func ClearTrafficSnapshot() {
	instMu.Lock()
	inst := active
	instMu.Unlock()
	if inst != nil && inst.trafficSnap != nil {
		inst.trafficSnap.Clear()
	}
}

// injectFullConeUDPv4 injects a raw IPv4/UDP packet directly into the Android TUN gVisor channel
// so unsolicited Full-Cone NAT replies from alternate peers (STUN/P2P/games/VoIP) reach the client socket!
func injectFullConeUDPv4(linkEP *channel.Endpoint, srcIPStr string, srcPort uint16, dstIPStr string, dstPort uint16, payload []byte) bool {
	if linkEP == nil || len(payload) > 65000 {
		return false
	}
	srcAddr, err1 := netip.ParseAddr(srcIPStr)
	dstAddr, err2 := netip.ParseAddr(dstIPStr)
	if err1 != nil || err2 != nil || !srcAddr.Is4() || !dstAddr.Is4() {
		return false
	}
	s4 := srcAddr.As4()
	d4 := dstAddr.As4()

	udpLen := header.UDPMinimumSize + len(payload)
	totLen := header.IPv4MinimumSize + udpLen
	raw := make([]byte, totLen)

	// IPv4 header (20 bytes)
	raw[0] = 0x45
	binary.BigEndian.PutUint16(raw[2:4], uint16(totLen))
	raw[8] = 64 // TTL
	raw[9] = byte(header.UDPProtocolNumber)
	copy(raw[12:16], s4[:])
	copy(raw[16:20], d4[:])
	ipHdr := header.IPv4(raw[:header.IPv4MinimumSize])
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())

	// UDP header (8 bytes) + payload
	udpSlice := raw[header.IPv4MinimumSize:]
	binary.BigEndian.PutUint16(udpSlice[0:2], srcPort)
	binary.BigEndian.PutUint16(udpSlice[2:4], dstPort)
	binary.BigEndian.PutUint16(udpSlice[4:6], uint16(udpLen))
	copy(udpSlice[header.UDPMinimumSize:], payload)

	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ipHdr.SourceAddress(), ipHdr.DestinationAddress(), uint16(udpLen))
	xsum = checksum.Checksum(udpSlice, xsum)
	if xsum == 0xffff {
		xsum = 0
	}
	binary.BigEndian.PutUint16(udpSlice[6:8], ^xsum)

	v := buffer.NewViewWithData(raw)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithView(v),
	})
	linkEP.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
	return true
}
