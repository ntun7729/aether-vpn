package carrier

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxBrainProfiles = 16
	maxBrainHosts    = 32
	maxBrainIPs      = 12
	brainStaleTTL    = 7 * 24 * time.Hour
)

type ipScore struct {
	IP          string `json:"ip"`
	EWMAms      int64  `json:"ewma_ms"`
	Successes   int    `json:"ok"`
	Failures    int    `json:"fail"`
	LastSuccess int64  `json:"last_ok"`
	LastFailure int64  `json:"last_fail"`
}

type transportScore struct {
	Transport   string `json:"transport"`
	EWMAms      int64  `json:"ewma_ms"`
	Successes   int    `json:"ok"`
	Failures    int    `json:"fail"`
	LastSuccess int64  `json:"last_ok"`
}

type hostBrain struct {
	IPs          map[string]*ipScore        `json:"ips,omitempty"`
	Transports   map[string]*transportScore `json:"transports,omitempty"`
	PreferBonded bool                       `json:"prefer_bonded,omitempty"`
	UpdatedAt    int64                      `json:"updated_at"`
}

type networkBrainFile struct {
	Version  int                              `json:"version"`
	Profiles map[string]map[string]*hostBrain `json:"profiles"`
}

var (
	brainMu        sync.RWMutex
	brainSaveMu    sync.Mutex
	activeNetProf  = "default"
	brainProfiles  = make(map[string]map[string]*hostBrain)
	brainStorePath string
	brainDirty     bool
	brainLastSave  time.Time
)

// SetActiveNetworkProfile updates the active OS network profile key (e.g. "wifi:abc" or "cell:xyz").
// When switching networks, clears temporary dead-IP penalties from the previous network so
// an IP blocked on one ISP is never falsely penalized on another interface.
func SetActiveNetworkProfile(profile string) {
	norm := normalizeNetProfile(profile)
	brainMu.Lock()
	changed := norm != activeNetProf
	activeNetProf = norm
	brainMu.Unlock()

	if changed {
		// Clear transient dead-IP cooldowns from the prior interface (e.g. Wi-Fi -> 5G).
		deadIPMu.Lock()
		clear(deadIPUntil)
		deadIPMu.Unlock()
	}
}

// ActiveNetworkProfile returns the current network profile key.
func ActiveNetworkProfile() string {
	brainMu.RLock()
	p := activeNetProf
	brainMu.RUnlock()
	return p
}

func normalizeNetProfile(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "default"
	}
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// ConfigureNetworkBrainStore sets an optional JSON persistence path (e.g. Android filesDir/net_brain.json)
// and loads any saved per-network IP & transport history.
func ConfigureNetworkBrainStore(path string) {
	p := strings.TrimSpace(path)
	brainMu.Lock()
	brainStorePath = p
	brainMu.Unlock()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return
	}
	var nf networkBrainFile
	if err := json.Unmarshal(raw, &nf); err != nil || len(nf.Profiles) == 0 {
		return
	}
	cutoff := time.Now().Add(-brainStaleTTL).UnixMilli()
	brainMu.Lock()
	for prof, hosts := range nf.Profiles {
		if len(brainProfiles) >= maxBrainProfiles {
			break
		}
		cleanHosts := make(map[string]*hostBrain, len(hosts))
		for h, hb := range hosts {
			if hb == nil || hb.UpdatedAt < cutoff {
				continue
			}
			cleanHosts[h] = hb
		}
		if len(cleanHosts) > 0 {
			brainProfiles[prof] = cleanHosts
		}
	}
	brainMu.Unlock()
}

// RecordNetworkIPOutcome records a dial success/failure and latency for (activeNetwork, host, ip).
// Shared across Spectra, Quanta, Strata, Phantom, Vortex, Helix, H3, and WS!
func RecordNetworkIPOutcome(host, ipOrAddr string, rttMs int64, ok bool) {
	ip := extractIPString(ipOrAddr)
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ip == "" || h == "" || isLocalOrNonPublicHost(h) {
		return
	}
	nowMs := time.Now().UnixMilli()

	brainMu.Lock()
	hb := getOrCreateHostBrainLocked(activeNetProf, h, nowMs)
	if hb.IPs == nil {
		hb.IPs = make(map[string]*ipScore, 4)
	}
	sc, exists := hb.IPs[ip]
	if !exists {
		if len(hb.IPs) >= maxBrainIPs {
			evictWorstIPLocked(hb)
		}
		sc = &ipScore{IP: ip}
		hb.IPs[ip] = sc
	}
	if ok {
		sc.Successes++
		if sc.Failures > 0 {
			sc.Failures--
		}
		sc.LastSuccess = nowMs
		if rttMs > 0 {
			if sc.EWMAms == 0 {
				sc.EWMAms = rttMs
			} else {
				sc.EWMAms = (sc.EWMAms*3 + rttMs) / 4
			}
		}
	} else {
		sc.Failures++
		sc.LastFailure = nowMs
	}
	hb.UpdatedAt = nowMs
	brainDirty = true
	shouldSave := brainStorePath != "" && time.Since(brainLastSave) > 15*time.Second
	brainMu.Unlock()

	if shouldSave {
		go FlushNetworkBrain()
	}
}

// RecordNetworkTransportOutcome records which protocol/transport succeeded or failed on the active network.
func RecordNetworkTransportOutcome(host, transport string, rttMs int64, ok bool) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	tr := strings.ToLower(strings.TrimSpace(transport))
	if h == "" || tr == "" || isLocalOrNonPublicHost(h) {
		return
	}
	nowMs := time.Now().UnixMilli()

	brainMu.Lock()
	hb := getOrCreateHostBrainLocked(activeNetProf, h, nowMs)
	if hb.Transports == nil {
		hb.Transports = make(map[string]*transportScore, 4)
	}
	ts, exists := hb.Transports[tr]
	if !exists {
		ts = &transportScore{Transport: tr}
		hb.Transports[tr] = ts
	}
	if ok {
		ts.Successes++
		if ts.Failures > 0 {
			ts.Failures--
		}
		ts.LastSuccess = nowMs
		if rttMs > 0 {
			if ts.EWMAms == 0 {
				ts.EWMAms = rttMs
			} else {
				ts.EWMAms = (ts.EWMAms*3 + rttMs) / 4
			}
		}
	} else {
		ts.Failures++
	}
	hb.UpdatedAt = nowMs
	brainDirty = true
	shouldSave := brainStorePath != "" && time.Since(brainLastSave) > 15*time.Second
	brainMu.Unlock()

	if shouldSave {
		go FlushNetworkBrain()
	}
}

func cleanBrainHostKey(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s, "]") {
		s = s[:i]
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// PreferBondedForNetwork reports whether the active network profile previously exhibited mobile jitter/loss
// where 4-lane bonded PHANTOM beats 1:1 Zero-Mux Spectra by 3x-4x.
func PreferBondedForNetwork(rawURL string) bool {
	h := cleanBrainHostKey(rawURL)
	if h == "" || isLocalOrNonPublicHost(h) {
		return false
	}
	brainMu.RLock()
	defer brainMu.RUnlock()
	if hosts := brainProfiles[activeNetProf]; hosts != nil {
		if hb := hosts[h]; hb != nil {
			return hb.PreferBonded
		}
	}
	return false
}

// RecordNetworkBondedPreference records per-network whether auto-mode should start on 4-lane bonded
// PHANTOM (lossy/jittery Wi-Fi/4G) vs 1:1 Zero-Mux Spectra (clean low-loss fiber).
func RecordNetworkBondedPreference(rawURL string, preferBonded bool) {
	h := cleanBrainHostKey(rawURL)
	if h == "" || isLocalOrNonPublicHost(h) {
		return
	}
	nowMs := time.Now().UnixMilli()
	brainMu.Lock()
	hb := getOrCreateHostBrainLocked(activeNetProf, h, nowMs)
	if hb.PreferBonded == preferBonded {
		brainMu.Unlock()
		return
	}
	hb.PreferBonded = preferBonded
	hb.UpdatedAt = nowMs
	brainDirty = true
	shouldSave := brainStorePath != "" && time.Since(brainLastSave) > 15*time.Second
	brainMu.Unlock()
	if shouldSave {
		go FlushNetworkBrain()
	}
}

// RankIPsForNetwork orders candidate IPs for host using the active network's learned RTT & reliability scores
// while preserving original order for unseen IPs.
func RankIPsForNetwork(host string, ips []string) []string {
	if len(ips) <= 1 {
		return ips
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return ips
	}
	now := time.Now()
	nowMs := now.UnixMilli()

	brainMu.RLock()
	var ipMap map[string]*ipScore
	if hosts := brainProfiles[activeNetProf]; hosts != nil {
		if hb := hosts[h]; hb != nil && len(hb.IPs) > 0 {
			ipMap = make(map[string]*ipScore, len(hb.IPs))
			for k, v := range hb.IPs {
				cp := *v
				ipMap[k] = &cp
			}
		}
	}
	brainMu.RUnlock()

	if len(ipMap) == 0 {
		return ips
	}

	type scored struct {
		ip    string
		rank  int64 // lower is better
		order int
	}
	items := make([]scored, len(ips))
	for i, ip := range ips {
		rank := int64(500) // neutral default for unseen IP
		if isIPPenalized(ip, now) {
			rank += 10000
		}
		if sc, ok := ipMap[ip]; ok {
			// Healthy recently-succeeded IP with low EWMA RTT wins immediately.
			rtt := sc.EWMAms
			if rtt <= 0 {
				rtt = 180
			}
			penalty := int64(sc.Failures) * 400
			if sc.LastFailure > sc.LastSuccess && nowMs-sc.LastFailure < 5*60*1000 {
				penalty += 2000
			}
			bonus := int64(0)
			if sc.Successes > 0 && sc.LastSuccess >= sc.LastFailure {
				bonus = -250
			}
			rank = rtt + penalty + bonus
		}
		items[i] = scored{ip: ip, rank: rank, order: i}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].rank != items[j].rank {
			return items[i].rank < items[j].rank
		}
		return items[i].order < items[j].order
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.ip
	}
	return out
}

// KnownBrainIPsForHost returns learned healthy IPs for (activeNetwork, host) sorted fastest-first.
func KnownBrainIPsForHost(host string) []string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return nil
	}
	now := time.Now()
	brainMu.RLock()
	var cands []*ipScore
	if hosts := brainProfiles[activeNetProf]; hosts != nil {
		if hb := hosts[h]; hb != nil && len(hb.IPs) > 0 {
			for _, sc := range hb.IPs {
				if sc == nil || sc.IP == "" || isIPPenalized(sc.IP, now) {
					continue
				}
				if sc.Successes > 0 && sc.LastSuccess >= sc.LastFailure {
					cp := *sc
					cands = append(cands, &cp)
				}
			}
		}
	}
	brainMu.RUnlock()
	sort.Slice(cands, func(i, j int) bool {
		ri, rj := cands[i].EWMAms, cands[j].EWMAms
		if ri <= 0 {
			ri = 9999
		}
		if rj <= 0 {
			rj = 9999
		}
		return ri < rj
	})
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.IP)
	}
	return out
}

// FlushNetworkBrain persists the learned per-network cache atomically if configured.
func FlushNetworkBrain() {
	brainSaveMu.Lock()
	defer brainSaveMu.Unlock()
	brainMu.Lock()
	if !brainDirty || brainStorePath == "" {
		brainMu.Unlock()
		return
	}
	path := brainStorePath
	nf := networkBrainFile{
		Version:  1,
		Profiles: brainProfiles,
	}
	raw, err := json.Marshal(nf)
	if err == nil {
		brainDirty = false
		brainLastSave = time.Now()
	}
	brainMu.Unlock()
	if err != nil {
		return
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

func getOrCreateHostBrainLocked(prof, host string, nowMs int64) *hostBrain {
	hosts := brainProfiles[prof]
	if hosts == nil {
		if len(brainProfiles) >= maxBrainProfiles {
			for k := range brainProfiles {
				if k != prof {
					delete(brainProfiles, k)
					break
				}
			}
		}
		hosts = make(map[string]*hostBrain, 4)
		brainProfiles[prof] = hosts
	}
	hb := hosts[host]
	if hb == nil {
		if len(hosts) >= maxBrainHosts {
			var oldestK string
			var oldestTs int64 = ^int64(0) >> 1
			for k, v := range hosts {
				if v.UpdatedAt < oldestTs {
					oldestTs = v.UpdatedAt
					oldestK = k
				}
			}
			if oldestK != "" {
				delete(hosts, oldestK)
			}
		}
		hb = &hostBrain{UpdatedAt: nowMs}
		hosts[host] = hb
	}
	return hb
}

func evictWorstIPLocked(hb *hostBrain) {
	var worstK string
	var worstScore int64 = -1
	for k, v := range hb.IPs {
		s := v.EWMAms + int64(v.Failures)*1000
		if s > worstScore {
			worstScore = s
			worstK = k
		}
	}
	if worstK != "" {
		delete(hb.IPs, worstK)
	}
}
