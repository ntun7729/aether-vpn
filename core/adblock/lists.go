package adblock

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	PresetOff         = "off"
	PresetHageziLight = "hagezi_light"
	PresetHageziPro   = "hagezi_pro"
	PresetOISDSmall   = "oisd_small"
	PresetOISDBig     = "oisd_big"

	DefaultPreset      = PresetHageziLight
	MaxFilterDomains   = 350000
	MaxCustomListURLs  = 6
	MaxFilterBodyBytes = 24 << 20 // 24 MiB safety cap per remote filter list
	RefreshInterval    = 24 * time.Hour
)

// NormalizePreset canonicalizes an AdBlock preset name.
func NormalizePreset(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case PresetOff, "none", "disabled", "false":
		return PresetOff
	case PresetHageziLight, "light", "hagezi-light", "hagezi":
		return PresetHageziLight
	case PresetHageziPro, "pro", "hagezi-pro", "strict":
		return PresetHageziPro
	case PresetOISDSmall, "oisd-small", "oisd":
		return PresetOISDSmall
	case PresetOISDBig, "oisd-big", "big":
		return PresetOISDBig
	default:
		return ""
	}
}

// PresetURLs returns primary + fallback HTTPS sources for a curated filter preset.
func PresetURLs(preset string) []string {
	switch NormalizePreset(preset) {
	case PresetHageziLight:
		return []string{
			"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/light-onlydomains.txt",
			"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
		}
	case PresetHageziPro:
		return []string{
			"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt",
			"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt",
		}
	case PresetOISDSmall:
		return []string{
			"https://small.oisd.nl/domainswild2",
		}
	case PresetOISDBig:
		return []string{
			"https://big.oisd.nl/domainswild2",
		}
	default:
		return nil
	}
}

// ParseCustomURLs cleans, deduplicates, and caps user-provided filter list URLs.
func ParseCustomURLs(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == '\n' || r == '\r' || r == ';' || r == ' ' || r == '\t'
		}) {
			uStr := strings.TrimSpace(tok)
			if uStr == "" {
				continue
			}
			u, err := url.Parse(uStr)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				continue
			}
			if _, dup := seen[uStr]; dup {
				continue
			}
			seen[uStr] = struct{}{}
			out = append(out, uStr)
			if len(out) >= MaxCustomListURLs {
				return out
			}
		}
	}
	return out
}

// ParseFilterList parses standard domain lists, hosts files (0.0.0.0 / 127.0.0.1),
// wildcard lists (*.domain / .domain), and Adblock Plus / AdGuard ||domain^ rules.
func ParseFilterList(r io.Reader, maxDomains int) []string {
	if maxDomains <= 0 {
		maxDomains = MaxFilterDomains
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	seen := make(map[string]struct{}, 4096)
	out := make([]string, 0, 4096)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
			continue
		}
		// Skip ABP allow/exception rules, cosmetic filters, and regex rules.
		if strings.HasPrefix(line, "@@") || strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.HasPrefix(line, "/") {
			continue
		}
		// Strip inline comments.
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}

		// Handle hosts format: "0.0.0.0 ads.example.com" or "127.0.0.1 ads.example.com"
		if strings.HasPrefix(line, "0.0.0.0") || strings.HasPrefix(line, "127.0.0.1") || strings.HasPrefix(line, "::") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			line = fields[1]
		} else if strings.HasPrefix(line, "||") {
			// Handle ABP / AdGuard format: "||ads.example.com^" or "||ads.example.com^$third-party"
			rest := line[2:]
			if idx := strings.IndexAny(rest, "^$/"); idx >= 0 {
				// If it has a path after '/', skip (DNS/SNI blocker is domain-level)
				if rest[idx] == '/' {
					continue
				}
				rest = rest[:idx]
			}
			line = rest
		} else {
			// Strip trailing ^ or $options if present on bare domain lines.
			if idx := strings.IndexAny(line, "^$"); idx >= 0 {
				line = line[:idx]
			}
		}

		dom := normalizeDomainRule(line)
		if dom == "" || isIgnoredHostEntry(dom) {
			continue
		}
		if _, dup := seen[dom]; dup {
			continue
		}
		seen[dom] = struct{}{}
		out = append(out, dom)
		if len(out) >= maxDomains {
			break
		}
	}
	return out
}

func isIgnoredHostEntry(dom string) bool {
	switch dom {
	case "localhost", "localhost.localdomain", "local", "broadcasthost",
		"ip6-localhost", "ip6-loopback", "ip6-allnodes", "ip6-allrouters",
		"0.0.0.0", "127.0.0.1":
		return true
	default:
		return false
	}
}

// BlockedDomainCount represents one top-blocked domain in server stats.
type BlockedDomainCount struct {
	Domain string `json:"domain"`
	Count  uint64 `json:"count"`
}

// ListStats exposes calm server-side AdBlock telemetry.
type ListStats struct {
	Preset        string               `json:"preset"`
	DomainCount   int                  `json:"domain_count"`
	BlockedTotal  uint64               `json:"blocked_total"`
	LastUpdatedAt int64                `json:"last_updated_at"`
	Refreshing    bool                 `json:"refreshing"`
	LastError     string               `json:"last_error,omitempty"`
	TopBlocked    []BlockedDomainCount `json:"top_blocked,omitempty"`
}

// ListManager maintains an auto-updating server-side Blocker backed by HaGeZi / OISD / custom lists.
// Android clients never download or hold these multi-MB lists in mobile RAM.
type ListManager struct {
	client      *http.Client
	validateURL func(ctx context.Context, rawURL string) error

	current atomic.Pointer[Blocker]

	mu            sync.RWMutex
	preset        string
	customURLs    []string
	extraBlock    []string
	allow         []string
	legacyEnabled bool
	cachedSource  string // cache key of preset+customURLs that produced cachedDomains
	cachedDomains []string
	lastUpdatedAt int64
	lastError     string
	refreshing    bool
	refreshCh     chan struct{}

	blockedTotal atomic.Uint64
	topMu        sync.Mutex
	topCounts    map[string]uint64
}

// NewListManager constructs a server-side ListManager with immediate embedded fallback
// and non-blocking background remote list refresh.
func NewListManager(client *http.Client, validateURL func(ctx context.Context, rawURL string) error) *ListManager {
	if client == nil {
		client = &http.Client{Timeout: 25 * time.Second}
	}
	lm := &ListManager{
		client:      client,
		validateURL: validateURL,
		preset:      DefaultPreset,
		refreshCh:   make(chan struct{}, 1),
		topCounts:   make(map[string]uint64, 128),
	}
	lm.current.Store(NewWithLists(true, nil, nil, nil))
	return lm
}

// Blocker returns the current lock-free Blocker snapshot.
func (m *ListManager) Blocker() *Blocker {
	if m == nil {
		return nil
	}
	return m.current.Load()
}

// Configure updates preset, custom filter URLs, custom rules, and triggers async fetch if sources changed.
func (m *ListManager) Configure(preset string, customURLs, extraBlock, allow []string, legacySNI bool) {
	if m == nil {
		return
	}
	normPreset := NormalizePreset(preset)
	if normPreset == "" {
		if legacySNI {
			normPreset = DefaultPreset
		} else {
			normPreset = PresetOff
		}
	}
	cleanURLs := ParseCustomURLs(customURLs)
	srcKey := sourceCacheKey(normPreset, cleanURLs)

	m.mu.Lock()
	m.preset = normPreset
	m.customURLs = cleanURLs
	m.extraBlock = append([]string(nil), extraBlock...)
	m.allow = append([]string(nil), allow...)
	m.legacyEnabled = legacySNI || normPreset != PresetOff

	var reuseDomains []string
	needsFetch := false
	if normPreset != PresetOff || len(cleanURLs) > 0 {
		if m.cachedSource == srcKey && len(m.cachedDomains) > 0 {
			reuseDomains = m.cachedDomains
		} else {
			m.cachedSource = ""
			m.cachedDomains = nil
			needsFetch = true
		}
	} else {
		m.cachedSource = ""
		m.cachedDomains = nil
		m.lastError = ""
	}
	enableDefaults := m.legacyEnabled
	b := NewWithLists(enableDefaults, m.extraBlock, m.allow, reuseDomains)
	m.current.Store(b)
	m.mu.Unlock()

	if needsFetch {
		select {
		case m.refreshCh <- struct{}{}:
		default:
		}
	}
}

// Start runs the background initial fetch + 24h periodic refresh loop until stopCh closes.
func (m *ListManager) Start(stopCh <-chan struct{}) {
	if m == nil {
		return
	}
	go func() {
		// Short initial delay so HTTP server & /health bind instantaneously.
		initTimer := time.NewTimer(1200 * time.Millisecond)
		defer initTimer.Stop()
		select {
		case <-stopCh:
			return
		case <-initTimer.C:
			m.refreshBackground(stopCh)
		case <-m.refreshCh:
			m.refreshBackground(stopCh)
		}

		ticker := time.NewTicker(RefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				m.refreshBackground(stopCh)
			case <-m.refreshCh:
				m.refreshBackground(stopCh)
			}
		}
	}()
}

func (m *ListManager) refreshBackground(stopCh <-chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	_ = m.RefreshNow(ctx)
}

// TriggerRefresh queues a serialized background filter-list refresh on Start()'s loop
// using a detached context tied to server shutdown (never an HTTP request context).
func (m *ListManager) TriggerRefresh() {
	if m == nil {
		return
	}
	select {
	case m.refreshCh <- struct{}{}:
	default:
	}
}

// RefreshNow fetches active preset + custom URLs and atomically swaps the live Blocker.
func (m *ListManager) RefreshNow(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	preset := m.preset
	customURLs := append([]string(nil), m.customURLs...)
	srcKey := sourceCacheKey(preset, customURLs)
	if preset == PresetOff && len(customURLs) == 0 {
		m.refreshing = false
		m.lastError = ""
		m.mu.Unlock()
		return nil
	}
	if m.refreshing {
		m.mu.Unlock()
		return nil
	}
	m.refreshing = true
	m.mu.Unlock()

	retrigger := false
	defer func() {
		m.mu.Lock()
		m.refreshing = false
		m.mu.Unlock()
		if retrigger {
			m.TriggerRefresh()
		}
	}()

	combined := make([]string, 0, 8192)
	seen := make(map[string]struct{}, 8192)
	var firstErr error

	addDomains := func(items []string) {
		for _, d := range items {
			if len(combined) >= MaxFilterDomains {
				return
			}
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			combined = append(combined, d)
		}
	}

	// Fetch preset (try primary, fall back to mirror on failure)
	if urls := PresetURLs(preset); len(urls) > 0 {
		var presetErr error
		fetched := false
		for _, u := range urls {
			doms, err := m.fetchOne(ctx, u, false)
			if err == nil && len(doms) > 0 {
				addDomains(doms)
				fetched = true
				break
			}
			if err != nil {
				presetErr = err
			}
		}
		if !fetched && presetErr != nil {
			firstErr = presetErr
		}
	}

	// Fetch custom user URLs (strictly SSRF-validated!)
	for _, u := range customURLs {
		doms, err := m.fetchOne(ctx, u, true)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		addDomains(doms)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// Discard stale result if user switched presets while we were fetching, and re-queue a fresh fetch!
	if sourceCacheKey(m.preset, m.customURLs) != srcKey {
		retrigger = true
		return nil
	}
	if len(combined) > 0 {
		m.cachedSource = srcKey
		m.cachedDomains = combined
		m.lastUpdatedAt = time.Now().UnixMilli()
		m.lastError = ""
		m.current.Store(NewWithLists(m.legacyEnabled, m.extraBlock, m.allow, combined))
		return nil
	}
	if firstErr != nil {
		m.lastError = firstErr.Error()
	}
	return firstErr
}

func (m *ListManager) fetchOne(ctx context.Context, rawURL string, enforceSSRF bool) ([]string, error) {
	if enforceSSRF && m.validateURL != nil {
		if err := m.validateURL(ctx, rawURL); err != nil {
			return nil, fmt.Errorf("blocked filter url: %w", err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "AetherVPN-FilterSync/18.0")
	req.Header.Set("Accept", "text/plain, */*")

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	doms := ParseFilterList(io.LimitReader(resp.Body, MaxFilterBodyBytes), MaxFilterDomains)
	if len(doms) == 0 {
		return nil, errors.New("empty filter list")
	}
	return doms, nil
}

// RecordBlocked increments the server-side blocked counter and bounded top-domain map.
func (m *ListManager) RecordBlocked(domain string) {
	if m == nil {
		return
	}
	m.blockedTotal.Add(1)
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" {
		return
	}
	m.topMu.Lock()
	if len(m.topCounts) >= 256 {
		if _, exists := m.topCounts[d]; !exists {
			// Evict lowest-count entry to keep map strictly bounded.
			var minK string
			var minV uint64 = ^uint64(0)
			for k, v := range m.topCounts {
				if v < minV {
					minV = v
					minK = k
				}
			}
			if minK != "" {
				delete(m.topCounts, minK)
			}
		}
	}
	m.topCounts[d]++
	m.topMu.Unlock()
}

// Stats returns a calm summary snapshot of server AdBlock status.
func (m *ListManager) Stats() ListStats {
	if m == nil {
		return ListStats{Preset: PresetOff}
	}
	m.mu.RLock()
	st := ListStats{
		Preset:        m.preset,
		LastUpdatedAt: m.lastUpdatedAt,
		Refreshing:    m.refreshing,
		LastError:     m.lastError,
	}
	m.mu.RUnlock()
	if b := m.current.Load(); b != nil {
		st.DomainCount = b.DomainCount()
	}
	st.BlockedTotal = m.blockedTotal.Load()

	m.topMu.Lock()
	if len(m.topCounts) > 0 {
		items := make([]BlockedDomainCount, 0, len(m.topCounts))
		for k, v := range m.topCounts {
			items = append(items, BlockedDomainCount{Domain: k, Count: v})
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].Count == items[j].Count {
				return items[i].Domain < items[j].Domain
			}
			return items[i].Count > items[j].Count
		})
		if len(items) > 10 {
			items = items[:10]
		}
		st.TopBlocked = items
	}
	m.topMu.Unlock()
	return st
}

func sourceCacheKey(preset string, customURLs []string) string {
	if len(customURLs) == 0 {
		return preset
	}
	return preset + "|" + strings.Join(customURLs, ",")
}
