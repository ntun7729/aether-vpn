package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/aether-vpn/aether/core/adblock"
	"github.com/aether-vpn/aether/core/carrier"
	acrypto "github.com/aether-vpn/aether/core/crypto"
	"github.com/aether-vpn/aether/core/routing"
)

const desktopVersion = "14.0.0"

// defaultPSK can be optionally injected at local build time via -ldflags "-X main.defaultPSK=..." (never committed to git).
var defaultPSK = ""

// flexStringList unmarshals either a JSON string array or a comma/newline-separated string.
type flexStringList []string

func (f *flexStringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil {
			return err
		}
		*f = arr
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if strings.TrimSpace(s) == "" {
		*f = nil
		return nil
	}
	*f = routing.ParseRuleList([]string{s})
	return nil
}

// DesktopConfig stores all user preferences persisted in %LOCALAPPDATA%\AetherVPN\config.json.
type DesktopConfig struct {
	RoutingMode       string             `json:"routing_mode"` // "proxy" (default, zero admin) | "tun" (Wintun full device)
	ProxyPort         int                `json:"proxy_port"`   // Default 10809 (SOCKS5 + HTTP CONNECT)
	AutoSystemProxy   bool               `json:"auto_system_proxy"`
	AutoConnect       bool               `json:"auto_connect"`
	StartWithWindows  bool               `json:"start_with_windows"`
	AutoSync          bool               `json:"auto_sync"`
	ConfigUpdatedAt   int64              `json:"config_updated_at"`
	ProtocolProfile   string             `json:"protocol_profile"`
	DNSPreset         string             `json:"dns_preset"`
	CustomDNS         string             `json:"custom_dns"`
	AdblockSNI        bool               `json:"adblock_sni"`
	AdblockBlock      []string           `json:"adblock_block,omitempty"`
	AdblockAllow      []string           `json:"adblock_allow,omitempty"`
	PSK               string             `json:"psk"`
	ActiveNodeIdx     int                `json:"active_node_idx"`
	Transport         string             `json:"transport"`
	Carriers          int                `json:"carriers"`
	Cipher            string             `json:"cipher"`
	ECHEnabled        bool               `json:"ech_enabled"`
	ECHDomain         string             `json:"ech_domain"`
	PQEnabled         bool               `json:"pq_enabled"`
	PQLevel           string             `json:"pq_level"` // "768" | "1024" | "off"
	RecordSplit       bool               `json:"record_split"`
	WireMask          bool               `json:"wire_mask"`
	MorphMode         string             `json:"morph_mode"`     // "off" | "https" | "video" | "phantom"
	RedundantCtrl     bool               `json:"redundant_ctrl"` // Mirror tiny control/DNS frames across 2 fast carriers
	FECMode           string             `json:"fec_mode"`       // "auto" | "always" | "off"
	TOTPPaths         bool               `json:"totp_paths"`
	ZeroRTT           bool               `json:"zero_rtt"`
	AsymmetricSwarm   bool               `json:"asymmetric_swarm"`
	SNIHost           string             `json:"sni_host,omitempty"`
	HostHeader        string             `json:"host_header,omitempty"`
	FakeIP            bool               `json:"fake_ip"`
	FilterAAAA        bool               `json:"filter_aaaa"`
	BlockDoT          bool               `json:"block_dot"`
	QUICMode          string             `json:"quic_mode"`
	Fingerprint       string             `json:"fingerprint"`
	FragmentMode      string             `json:"fragment_mode"`
	FragDelayMs       int                `json:"frag_delay_ms"`
	UAProfile         string             `json:"ua_profile"`
	CustomReferer     string             `json:"custom_referer"`
	ALPNMode          string             `json:"alpn_mode"`
	PaddingMode       string             `json:"padding_mode"`
	WindowProfile     string             `json:"window_profile"`
	StripedMode       string             `json:"striped_mode"`
	CustomPath        string             `json:"custom_path"`
	ChaffMode         string             `json:"chaff_mode"`
	RotatePaths       bool               `json:"rotate_paths"`
	ConnRotateSec     int                `json:"conn_rotate_sec"`
	PingIntervalSec   int                `json:"ping_interval_sec"`
	RekeyIntervalMin  int                `json:"rekey_interval_min"`
	DialTimeoutSec    int                `json:"dial_timeout_sec"`
	AutoReturnPrimary bool               `json:"auto_return_primary"`
	SessionTTLSec     int                `json:"session_ttl_sec"`
	DecoyURL          string             `json:"decoy_url"`
	IdlePower         bool               `json:"idle_power"`
	BindInterface     string             `json:"bind_interface,omitempty"`
	DirectDomains     []string           `json:"direct_domains,omitempty"`
	ProxyDomains      []string           `json:"proxy_domains,omitempty"`
	BlockDomains      []string           `json:"block_domains,omitempty"`
	DirectCIDRs       []string           `json:"direct_cidrs,omitempty"`
	ProxyCIDRs        []string           `json:"proxy_cidrs,omitempty"`
	BlockCIDRs        []string           `json:"block_cidrs,omitempty"`
	Endpoints         []carrier.Endpoint `json:"endpoints"`
}

func appDataDir() string {
	var base string
	if runtime.GOOS == "windows" {
		base = os.Getenv("LOCALAPPDATA")
		if base == "" {
			if home, err := os.UserHomeDir(); err == nil {
				base = filepath.Join(home, "AppData", "Local")
			}
		}
	} else {
		if cfg, err := os.UserConfigDir(); err == nil {
			base = cfg
		}
	}
	if base == "" {
		base = "."
	}
	dir := filepath.Join(base, "AetherVPN")
	_ = os.MkdirAll(dir, 0755)
	return dir
}

func configFilePath() string {
	return filepath.Join(appDataDir(), "config.json")
}

func defaultDesktopConfig() DesktopConfig {
	return DesktopConfig{
		RoutingMode:       "proxy",
		ProxyPort:         10809,
		AutoSystemProxy:   true,
		AutoConnect:       false,
		StartWithWindows:  false,
		AutoSync:          true,
		ProtocolProfile:   "prism",
		DNSPreset:         "adguard",
		CustomDNS:         "",
		AdblockSNI:        false,
		PSK:               defaultPSK,
		ActiveNodeIdx:     0,
		Transport:         "auto",
		Carriers:          4,
		Cipher:            "xchacha20-poly1305",
		ECHEnabled:        false,
		ECHDomain:         "auto",
		PQEnabled:         true,
		PQLevel:           "768",
		RecordSplit:       false,
		WireMask:          false,
		MorphMode:         "off",
		RedundantCtrl:     false,
		FECMode:           "auto",
		TOTPPaths:         false,
		ZeroRTT:           true,
		AsymmetricSwarm:   true,
		FakeIP:            true,
		FilterAAAA:        true,
		BlockDoT:          true,
		QUICMode:          "full",
		Fingerprint:       "chrome",
		FragmentMode:      "off",
		FragDelayMs:       0,
		UAProfile:         "auto",
		CustomReferer:     "",
		ALPNMode:          "auto",
		PaddingMode:       "balanced",
		WindowProfile:     "auto",
		StripedMode:       "smart",
		CustomPath:        "/ws/sync",
		ChaffMode:         "off",
		RotatePaths:       false,
		ConnRotateSec:     0,
		PingIntervalSec:   15,
		RekeyIntervalMin:  10,
		DialTimeoutSec:    8,
		AutoReturnPrimary: true,
		SessionTTLSec:     90,
		DecoyURL:          "",
		IdlePower:         false,
		// Zero hardcoded server endpoints: users add or import their own servers freely.
		Endpoints: []carrier.Endpoint{},
	}
}

func isValidEndpointURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "wss", "ws", "https", "http":
		return true
	default:
		return false
	}
}

func normalizeConfig(cfg *DesktopConfig) {
	if cfg.RoutingMode != "tun" {
		cfg.RoutingMode = "proxy"
	}
	if cfg.ProxyPort < 1024 || cfg.ProxyPort > 65535 {
		cfg.ProxyPort = 10809
	}
	if cfg.Carriers < 1 || cfg.Carriers > 8 {
		cfg.Carriers = 4
	}
	cfg.Transport = carrier.NormalizeTransport(cfg.Transport)
	switch strings.ToLower(strings.TrimSpace(cfg.ProtocolProfile)) {
	case "prism", "phantom", "mux", "fast", "ghost", "custom":
		cfg.ProtocolProfile = strings.ToLower(strings.TrimSpace(cfg.ProtocolProfile))
	default:
		cfg.ProtocolProfile = "prism"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.DNSPreset)) {
	case "adguard", "cloudflare", "google", "adguard_doh", "cloudflare_doh", "quad9_doh", "adguard_doq", "custom":
		cfg.DNSPreset = strings.ToLower(strings.TrimSpace(cfg.DNSPreset))
	default:
		cfg.DNSPreset = "adguard"
	}
	cfg.CustomDNS = strings.TrimSpace(cfg.CustomDNS)
	if cfg.DNSPreset != "custom" {
		cfg.CustomDNS = ""
	}
	cfg.PSK = strings.TrimSpace(cfg.PSK)
	cfg.CustomReferer = strings.TrimSpace(cfg.CustomReferer)
	cfg.DecoyURL = strings.TrimSpace(cfg.DecoyURL)
	cfg.SNIHost = strings.TrimSpace(cfg.SNIHost)
	cfg.HostHeader = strings.TrimSpace(cfg.HostHeader)
	cp := strings.TrimSpace(cfg.CustomPath)
	if cp == "" || cp == "/health" {
		cp = "/ws/sync"
	} else {
		if !strings.HasPrefix(cp, "/") {
			cp = "/" + cp
		}
		cp = strings.TrimSuffix(cp, "/")
		if cp == "" || cp == "/health" {
			cp = "/ws/sync"
		}
	}
	cfg.CustomPath = cp
	if cfg.SessionTTLSec < 30 || cfg.SessionTTLSec > 600 {
		cfg.SessionTTLSec = 90
	}
	if cfg.FragDelayMs < 0 {
		cfg.FragDelayMs = 0
	}
	if cfg.FragDelayMs > 100 {
		cfg.FragDelayMs = 100
	}
	switch cfg.Cipher {
	case "xchacha20-poly1305", "aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "none":
	default:
		cfg.Cipher = "xchacha20-poly1305"
	}
	// Keep PQLevel and PQEnabled cleanly synchronized.
	pqRaw := strings.ToLower(strings.TrimSpace(cfg.PQLevel))
	if pqRaw == "" {
		if cfg.PQEnabled {
			cfg.PQLevel = "768"
		} else {
			cfg.PQLevel = "off"
		}
	} else if pqRaw == "off" || pqRaw == "none" || pqRaw == "false" || !cfg.PQEnabled {
		cfg.PQLevel = "off"
		cfg.PQEnabled = false
	} else {
		cfg.PQLevel = acrypto.NormalizePQLevel(pqRaw, true)
		cfg.PQEnabled = cfg.PQLevel != "off"
	}
	if cfg.ECHDomain == "" {
		cfg.ECHDomain = "auto"
	}
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = "chrome"
	}
	if cfg.FragmentMode == "" {
		cfg.FragmentMode = "off"
	}
	if cfg.UAProfile == "" {
		cfg.UAProfile = "auto"
	}
	if cfg.ALPNMode == "" {
		cfg.ALPNMode = "auto"
	}
	if cfg.PaddingMode == "" {
		cfg.PaddingMode = "balanced"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.MorphMode)) {
	case "off", "https", "video", "phantom":
		cfg.MorphMode = strings.ToLower(strings.TrimSpace(cfg.MorphMode))
	default:
		cfg.MorphMode = "off"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.FECMode)) {
	case "auto", "always", "off":
		cfg.FECMode = strings.ToLower(strings.TrimSpace(cfg.FECMode))
	default:
		cfg.FECMode = "auto"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.WindowProfile)) {
	case "auto", "max", "balanced", "gaming":
		cfg.WindowProfile = strings.ToLower(strings.TrimSpace(cfg.WindowProfile))
	default:
		cfg.WindowProfile = "auto"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.StripedMode)) {
	case "smart", "auto":
		cfg.StripedMode = "smart"
	case "pinned", "striped":
		cfg.StripedMode = strings.ToLower(strings.TrimSpace(cfg.StripedMode))
	default:
		cfg.StripedMode = "smart"
	}
	if cfg.QUICMode == "" {
		cfg.QUICMode = "full"
	}
	if cfg.ChaffMode == "" {
		cfg.ChaffMode = "off"
	}
	if cfg.PingIntervalSec <= 0 {
		cfg.PingIntervalSec = 15
	}
	if cfg.DialTimeoutSec <= 0 {
		cfg.DialTimeoutSec = 8
	}

	cfg.AdblockBlock = adblock.ParseDomainList(cfg.AdblockBlock)
	cfg.AdblockAllow = adblock.ParseDomainList(cfg.AdblockAllow)
	cfg.DirectDomains = routing.ParseRuleList(cfg.DirectDomains)
	cfg.ProxyDomains = routing.ParseRuleList(cfg.ProxyDomains)
	cfg.BlockDomains = routing.ParseRuleList(cfg.BlockDomains)
	cfg.DirectCIDRs = routing.ParseRuleList(cfg.DirectCIDRs)
	cfg.ProxyCIDRs = routing.ParseRuleList(cfg.ProxyCIDRs)
	cfg.BlockCIDRs = routing.ParseRuleList(cfg.BlockCIDRs)

	// Preserve empty endpoint list faithfully — NEVER resurrect hardcoded servers.
	if cfg.Endpoints == nil {
		cfg.Endpoints = []carrier.Endpoint{}
	}
	for i := range cfg.Endpoints {
		cfg.Endpoints[i].Name = strings.TrimSpace(cfg.Endpoints[i].Name)
		cfg.Endpoints[i].URL = strings.TrimSpace(cfg.Endpoints[i].URL)
		cfg.Endpoints[i].ResolveIP = strings.TrimSpace(cfg.Endpoints[i].ResolveIP)
		cfg.Endpoints[i].SNIHost = strings.TrimSpace(cfg.Endpoints[i].SNIHost)
		cfg.Endpoints[i].HostHeader = strings.TrimSpace(cfg.Endpoints[i].HostHeader)
		tr := strings.ToLower(strings.TrimSpace(cfg.Endpoints[i].Transport))
		if tr != "" {
			tr = carrier.NormalizeTransport(tr)
		}
		cfg.Endpoints[i].Transport = tr
		cfg.Endpoints[i].Fingerprint = strings.ToLower(strings.TrimSpace(cfg.Endpoints[i].Fingerprint))
		cfg.Endpoints[i].CustomPath = strings.TrimSpace(cfg.Endpoints[i].CustomPath)
		cfg.Endpoints[i].Priority = i
	}
	if len(cfg.Endpoints) == 0 || cfg.ActiveNodeIdx < 0 || cfg.ActiveNodeIdx >= len(cfg.Endpoints) {
		cfg.ActiveNodeIdx = 0
	}
}

func buildBlocker(cfg DesktopConfig) *adblock.Blocker {
	if !cfg.AdblockSNI && len(cfg.AdblockBlock) == 0 {
		return nil
	}
	return adblock.NewWithRules(cfg.AdblockSNI, cfg.AdblockBlock, cfg.AdblockAllow)
}

func buildRouter(cfg DesktopConfig) *routing.Router {
	return routing.New(routing.Config{
		DirectDomains: cfg.DirectDomains,
		ProxyDomains:  cfg.ProxyDomains,
		BlockDomains:  cfg.BlockDomains,
		DirectCIDRs:   cfg.DirectCIDRs,
		ProxyCIDRs:    cfg.ProxyCIDRs,
		BlockCIDRs:    cfg.BlockCIDRs,
	})
}

func tunMTUForConfig(cfg DesktopConfig) int {
	tr := carrier.NormalizeTransport(cfg.Transport)
	if cfg.ActiveNodeIdx >= 0 && cfg.ActiveNodeIdx < len(cfg.Endpoints) {
		if nodeTr := strings.TrimSpace(cfg.Endpoints[cfg.ActiveNodeIdx].Transport); nodeTr != "" {
			tr = carrier.NormalizeTransport(nodeTr)
		}
	}
	switch tr {
	case "auto", "prism", "phantom", "h3":
		return 1360
	default:
		return 1420
	}
}

func loadDesktopConfig() DesktopConfig {
	cfg := defaultDesktopConfig()
	raw, err := os.ReadFile(configFilePath())
	if err == nil {
		_ = json.Unmarshal(raw, &cfg)
	}
	normalizeConfig(&cfg)
	return cfg
}

func saveDesktopConfig(cfg DesktopConfig) error {
	normalizeConfig(&cfg)
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configFilePath(), raw, 0600)
}

// buildOrderedEndpoints applies active global settings onto the user's endpoint list
// while preserving explicit per-node overrides (Transport, Fingerprint, CustomPath, ResolveIP, SNI, HostHeader).
// ActiveNodeIdx is placed first as priority 0 and remaining nodes as automatic failovers.
func buildOrderedEndpoints(cfg DesktopConfig, bindIface string) []carrier.Endpoint {
	out := make([]carrier.Endpoint, 0, len(cfg.Endpoints))
	addEP := func(idx, prio int) {
		ep := cfg.Endpoints[idx]
		if !isValidEndpointURL(ep.URL) {
			return
		}
		if strings.TrimSpace(ep.Transport) == "" {
			ep.Transport = carrier.NormalizeTransport(cfg.Transport)
		} else {
			ep.Transport = carrier.NormalizeTransport(ep.Transport)
		}
		ep.PSK = cfg.PSK
		ep.RecordSplit = cfg.RecordSplit
		ep.WireMask = cfg.WireMask
		if strings.TrimSpace(ep.SNIHost) == "" && cfg.SNIHost != "" {
			ep.SNIHost = cfg.SNIHost
		}
		if strings.TrimSpace(ep.HostHeader) == "" && cfg.HostHeader != "" {
			ep.HostHeader = cfg.HostHeader
		}
		// Respect global ECH toggle cleanly so disabling ECH in UI truly disables it.
		ep.ECHEnabled = cfg.ECHEnabled
		if cfg.ECHDomain != "" {
			ep.ECHDomain = cfg.ECHDomain
		}
		if strings.TrimSpace(ep.Fingerprint) == "" {
			ep.Fingerprint = cfg.Fingerprint
		}
		ep.FragmentMode = cfg.FragmentMode
		ep.FragDelayMs = cfg.FragDelayMs
		ep.UAProfile = cfg.UAProfile
		if strings.TrimSpace(ep.CustomReferer) == "" && cfg.CustomReferer != "" {
			ep.CustomReferer = cfg.CustomReferer
		}
		ep.ALPNMode = cfg.ALPNMode
		if strings.TrimSpace(ep.CustomPath) == "" && cfg.CustomPath != "" && cfg.CustomPath != "/ws/sync" {
			ep.CustomPath = cfg.CustomPath
		}
		ep.Priority = prio
		if bindIface != "" {
			ep.BindInterface = bindIface
		} else if cfg.BindInterface != "" {
			ep.BindInterface = cfg.BindInterface
		}
		out = append(out, ep)
	}
	if cfg.ActiveNodeIdx >= 0 && cfg.ActiveNodeIdx < len(cfg.Endpoints) {
		addEP(cfg.ActiveNodeIdx, 0)
	}
	prio := 1
	for i := range cfg.Endpoints {
		if i == cfg.ActiveNodeIdx {
			continue
		}
		addEP(i, prio)
		prio++
	}
	return out
}

func (cfg DesktopConfig) toSyncPatchMap() map[string]any {
	m := map[string]any{
		"protocol_profile":    cfg.ProtocolProfile,
		"dns_preset":          cfg.DNSPreset,
		"block_dot":           cfg.BlockDoT,
		"adblock_sni":         cfg.AdblockSNI,
		"adblock_block":       cfg.AdblockBlock,
		"adblock_allow":       cfg.AdblockAllow,
		"filter_aaaa":         cfg.FilterAAAA,
		"cipher":              cfg.Cipher,
		"transport":           cfg.Transport,
		"ech_enabled":         cfg.ECHEnabled,
		"ech_domain":          cfg.ECHDomain,
		"pq_enabled":          cfg.PQEnabled,
		"pq_level":            cfg.PQLevel,
		"record_split":        cfg.RecordSplit,
		"wire_mask":           cfg.WireMask,
		"morph_mode":          cfg.MorphMode,
		"redundant_ctrl":      cfg.RedundantCtrl,
		"fec_mode":            cfg.FECMode,
		"totp_paths":          cfg.TOTPPaths,
		"zero_rtt":            cfg.ZeroRTT,
		"asymmetric_swarm":    cfg.AsymmetricSwarm,
		"sni_host":            cfg.SNIHost,
		"host_header":         cfg.HostHeader,
		"fake_ip":             cfg.FakeIP,
		"fingerprint":         cfg.Fingerprint,
		"padding_mode":        cfg.PaddingMode,
		"fragment_mode":       cfg.FragmentMode,
		"frag_delay_ms":       cfg.FragDelayMs,
		"ua_profile":          cfg.UAProfile,
		"custom_referer":      cfg.CustomReferer,
		"alpn_mode":           cfg.ALPNMode,
		"quic_mode":           cfg.QUICMode,
		"window_profile":      cfg.WindowProfile,
		"striped_mode":        cfg.StripedMode,
		"custom_path":         cfg.CustomPath,
		"rotate_paths":        cfg.RotatePaths,
		"chaff_mode":          cfg.ChaffMode,
		"conn_rotate_sec":     cfg.ConnRotateSec,
		"ping_interval_sec":   cfg.PingIntervalSec,
		"rekey_interval_min":  cfg.RekeyIntervalMin,
		"dial_timeout_sec":    cfg.DialTimeoutSec,
		"auto_return_primary": cfg.AutoReturnPrimary,
		"session_ttl_sec":     cfg.SessionTTLSec,
		"idle_power":          cfg.IdlePower,
		"carriers":            cfg.Carriers,
	}
	if cfg.DNSPreset == "custom" && strings.TrimSpace(cfg.CustomDNS) != "" {
		m["custom_dns"] = strings.TrimSpace(cfg.CustomDNS)
	} else {
		m["custom_dns"] = ""
	}
	return m
}

// exportAetherURI generates a 1-tap shareable aether:// URI compatible with Android v14.0 & Railway dashboard.
func exportAetherURI(cfg DesktopConfig) string {
	type sharePayload struct {
		PSK               string             `json:"psk"`
		ProtocolProfile   string             `json:"protocol_profile"`
		DNSPreset         string             `json:"dns_preset"`
		CustomDNS         string             `json:"custom_dns,omitempty"`
		AdblockSNI        bool               `json:"adblock_sni"`
		AdblockBlock      []string           `json:"adblock_block,omitempty"`
		AdblockAllow      []string           `json:"adblock_allow,omitempty"`
		Carriers          int                `json:"carriers"`
		Cipher            string             `json:"cipher"`
		Transport         string             `json:"transport"`
		ECHEnabled        bool               `json:"ech_enabled"`
		ECHDomain         string             `json:"ech_domain"`
		PQEnabled         bool               `json:"pq_enabled"`
		PQLevel           string             `json:"pq_level"`
		RecordSplit       bool               `json:"record_split"`
		WireMask          bool               `json:"wire_mask"`
		MorphMode         string             `json:"morph_mode"`
		RedundantCtrl     bool               `json:"redundant_ctrl"`
		FECMode           string             `json:"fec_mode"`
		TOTPPaths         bool               `json:"totp_paths"`
		ZeroRTT           bool               `json:"zero_rtt"`
		AsymmetricSwarm   bool               `json:"asymmetric_swarm"`
		SNIHost           string             `json:"sni_host,omitempty"`
		HostHeader        string             `json:"host_header,omitempty"`
		FakeIP            bool               `json:"fake_ip"`
		FilterAAAA        bool               `json:"filter_aaaa"`
		BlockDoT          bool               `json:"block_dot"`
		ALPNMode          string             `json:"alpn_mode"`
		Fingerprint       string             `json:"fingerprint"`
		FragmentMode      string             `json:"fragment_mode"`
		FragDelayMs       int                `json:"frag_delay_ms"`
		UAProfile         string             `json:"ua_profile"`
		CustomReferer     string             `json:"custom_referer,omitempty"`
		PaddingMode       string             `json:"padding_mode"`
		WindowProfile     string             `json:"window_profile"`
		StripedMode       string             `json:"striped_mode"`
		CustomPath        string             `json:"custom_path,omitempty"`
		ChaffMode         string             `json:"chaff_mode"`
		RotatePaths       bool               `json:"rotate_paths"`
		ConnRotateSec     int                `json:"conn_rotate_sec"`
		PingIntervalSec   int                `json:"ping_interval_sec"`
		RekeyIntervalMin  int                `json:"rekey_interval_min"`
		DialTimeoutSec    int                `json:"dial_timeout_sec"`
		AutoReturnPrimary bool               `json:"auto_return_primary"`
		IdlePower         bool               `json:"idle_power"`
		QUICMode          string             `json:"quic_mode"`
		DirectDomains     []string           `json:"direct_domains,omitempty"`
		ProxyDomains      []string           `json:"proxy_domains,omitempty"`
		BlockDomains      []string           `json:"block_domains,omitempty"`
		DirectCIDRs       []string           `json:"direct_cidrs,omitempty"`
		ProxyCIDRs        []string           `json:"proxy_cidrs,omitempty"`
		BlockCIDRs        []string           `json:"block_cidrs,omitempty"`
		PrimaryURL        string             `json:"primary_url,omitempty"`
		FallbackURL       string             `json:"fallback_url,omitempty"`
		Endpoints         []carrier.Endpoint `json:"endpoints"`
	}
	// Preserve clean per-node fields in export rather than baking global defaults into every node.
	eps := make([]carrier.Endpoint, 0, len(cfg.Endpoints))
	addRaw := func(idx, prio int) {
		ep := cfg.Endpoints[idx]
		if !isValidEndpointURL(ep.URL) {
			return
		}
		ep.Priority = prio
		eps = append(eps, ep)
	}
	if cfg.ActiveNodeIdx >= 0 && cfg.ActiveNodeIdx < len(cfg.Endpoints) {
		addRaw(cfg.ActiveNodeIdx, 0)
	}
	pIdx := 1
	for i := range cfg.Endpoints {
		if i == cfg.ActiveNodeIdx {
			continue
		}
		addRaw(i, pIdx)
		pIdx++
	}
	p := sharePayload{
		PSK:               cfg.PSK,
		ProtocolProfile:   cfg.ProtocolProfile,
		DNSPreset:         cfg.DNSPreset,
		CustomDNS:         cfg.CustomDNS,
		AdblockSNI:        cfg.AdblockSNI,
		AdblockBlock:      cfg.AdblockBlock,
		AdblockAllow:      cfg.AdblockAllow,
		Carriers:          cfg.Carriers,
		Cipher:            cfg.Cipher,
		Transport:         cfg.Transport,
		ECHEnabled:        cfg.ECHEnabled,
		ECHDomain:         cfg.ECHDomain,
		PQEnabled:         cfg.PQEnabled,
		PQLevel:           cfg.PQLevel,
		RecordSplit:       cfg.RecordSplit,
		WireMask:          cfg.WireMask,
		MorphMode:         cfg.MorphMode,
		RedundantCtrl:     cfg.RedundantCtrl,
		FECMode:           cfg.FECMode,
		TOTPPaths:         cfg.TOTPPaths,
		ZeroRTT:           cfg.ZeroRTT,
		AsymmetricSwarm:   cfg.AsymmetricSwarm,
		SNIHost:           cfg.SNIHost,
		HostHeader:        cfg.HostHeader,
		FakeIP:            cfg.FakeIP,
		FilterAAAA:        cfg.FilterAAAA,
		BlockDoT:          cfg.BlockDoT,
		ALPNMode:          cfg.ALPNMode,
		Fingerprint:       cfg.Fingerprint,
		FragmentMode:      cfg.FragmentMode,
		FragDelayMs:       cfg.FragDelayMs,
		UAProfile:         cfg.UAProfile,
		CustomReferer:     cfg.CustomReferer,
		PaddingMode:       cfg.PaddingMode,
		WindowProfile:     cfg.WindowProfile,
		StripedMode:       cfg.StripedMode,
		CustomPath:        cfg.CustomPath,
		ChaffMode:         cfg.ChaffMode,
		RotatePaths:       cfg.RotatePaths,
		ConnRotateSec:     cfg.ConnRotateSec,
		PingIntervalSec:   cfg.PingIntervalSec,
		RekeyIntervalMin:  cfg.RekeyIntervalMin,
		DialTimeoutSec:    cfg.DialTimeoutSec,
		AutoReturnPrimary: cfg.AutoReturnPrimary,
		IdlePower:         cfg.IdlePower,
		QUICMode:          cfg.QUICMode,
		DirectDomains:     cfg.DirectDomains,
		ProxyDomains:      cfg.ProxyDomains,
		BlockDomains:      cfg.BlockDomains,
		DirectCIDRs:       cfg.DirectCIDRs,
		ProxyCIDRs:        cfg.ProxyCIDRs,
		BlockCIDRs:        cfg.BlockCIDRs,
		Endpoints:         eps,
	}
	if len(eps) > 0 {
		p.PrimaryURL = eps[0].URL
	}
	if len(eps) > 1 {
		p.FallbackURL = eps[1].URL
	}
	b, _ := json.Marshal(p)
	return "aether://" + base64.RawURLEncoding.EncodeToString(b)
}

// importAetherURI parses an aether:// URI (from Android, Desktop, or Railway Dashboard) into DesktopConfig.
func importAetherURI(uri string, base DesktopConfig) (DesktopConfig, error) {
	s := strings.TrimSpace(uri)
	if !strings.HasPrefix(s, "aether://") {
		return base, errors.New("URI must start with aether://")
	}
	encoded := strings.TrimPrefix(s, "aether://")
	if idx := strings.IndexByte(encoded, '#'); idx >= 0 {
		encoded = encoded[:idx]
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(encoded)
		if err != nil {
			raw, err = base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return base, errors.New("invalid base64 in aether:// URI")
			}
		}
	}
	var payload struct {
		PSK               string             `json:"psk"`
		ProtocolProfile   string             `json:"protocol_profile"`
		DNSPreset         string             `json:"dns_preset"`
		CustomDNS         string             `json:"custom_dns"`
		AdblockSNI        *bool              `json:"adblock_sni"`
		AdblockBlock      *flexStringList    `json:"adblock_block"`
		AdblockAllow      *flexStringList    `json:"adblock_allow"`
		Carriers          int                `json:"carriers"`
		Cipher            string             `json:"cipher"`
		Transport         string             `json:"transport"`
		ECHEnabled        *bool              `json:"ech_enabled"`
		ECHDomain         string             `json:"ech_domain"`
		PQEnabled         *bool              `json:"pq_enabled"`
		PQLevel           string             `json:"pq_level"`
		RecordSplit       *bool              `json:"record_split"`
		WireMask          *bool              `json:"wire_mask"`
		MorphMode         string             `json:"morph_mode"`
		RedundantCtrl     *bool              `json:"redundant_ctrl"`
		FECMode           string             `json:"fec_mode"`
		TOTPPaths         *bool              `json:"totp_paths"`
		ZeroRTT           *bool              `json:"zero_rtt"`
		AsymmetricSwarm   *bool              `json:"asymmetric_swarm"`
		FakeIP            *bool              `json:"fake_ip"`
		FilterAAAA        *bool              `json:"filter_aaaa"`
		BlockDoT          *bool              `json:"block_dot"`
		ALPNMode          string             `json:"alpn_mode"`
		Fingerprint       string             `json:"fingerprint"`
		FragmentMode      string             `json:"fragment_mode"`
		FragDelayMs       *int               `json:"frag_delay_ms"`
		UAProfile         string             `json:"ua_profile"`
		CustomReferer     string             `json:"custom_referer"`
		PaddingMode       string             `json:"padding_mode"`
		WindowProfile     string             `json:"window_profile"`
		StripedMode       string             `json:"striped_mode"`
		CustomPath        string             `json:"custom_path"`
		ChaffMode         string             `json:"chaff_mode"`
		RotatePaths       *bool              `json:"rotate_paths"`
		ConnRotateSec     *int               `json:"conn_rotate_sec"`
		PingIntervalSec   *int               `json:"ping_interval_sec"`
		RekeyIntervalMin  *int               `json:"rekey_interval_min"`
		DialTimeoutSec    *int               `json:"dial_timeout_sec"`
		AutoReturnPrimary *bool              `json:"auto_return_primary"`
		IdlePower         *bool              `json:"idle_power"`
		QUICMode          string             `json:"quic_mode"`
		CFCleanIP         string             `json:"cf_clean_ip"`
		SNIHost           string             `json:"sni_host"`
		HostHeader        string             `json:"host_header"`
		DirectDomains     *flexStringList    `json:"direct_domains"`
		ProxyDomains      *flexStringList    `json:"proxy_domains"`
		BlockDomains      *flexStringList    `json:"block_domains"`
		DirectCIDRs       *flexStringList    `json:"direct_cidrs"`
		ProxyCIDRs        *flexStringList    `json:"proxy_cidrs"`
		BlockCIDRs        *flexStringList    `json:"block_cidrs"`
		PrimaryURL        string             `json:"primary_url"`
		FallbackURL       string             `json:"fallback_url"`
		Endpoints         []carrier.Endpoint `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return base, err
	}
	if payload.PSK != "" {
		base.PSK = strings.TrimSpace(payload.PSK)
	}
	if payload.ProtocolProfile != "" {
		base.ProtocolProfile = payload.ProtocolProfile
	}
	if payload.DNSPreset != "" {
		base.DNSPreset = payload.DNSPreset
	}
	if payload.CustomDNS != "" {
		base.CustomDNS = strings.TrimSpace(payload.CustomDNS)
	}
	if payload.AdblockSNI != nil {
		base.AdblockSNI = *payload.AdblockSNI
	}
	if payload.AdblockBlock != nil {
		base.AdblockBlock = []string(*payload.AdblockBlock)
	}
	if payload.AdblockAllow != nil {
		base.AdblockAllow = []string(*payload.AdblockAllow)
	}
	if payload.Carriers >= 1 && payload.Carriers <= 8 {
		base.Carriers = payload.Carriers
	}
	if payload.Cipher != "" {
		base.Cipher = payload.Cipher
	}
	if payload.Transport != "" {
		base.Transport = payload.Transport
	}
	if payload.ECHEnabled != nil {
		base.ECHEnabled = *payload.ECHEnabled
	}
	if payload.ECHDomain != "" {
		base.ECHDomain = payload.ECHDomain
	}
	if payload.PQLevel != "" {
		normLvl := acrypto.NormalizePQLevel(payload.PQLevel, true)
		base.PQLevel = normLvl
		base.PQEnabled = normLvl != "off"
	} else if payload.PQEnabled != nil {
		base.PQEnabled = *payload.PQEnabled
		if *payload.PQEnabled {
			if base.PQLevel == "" || base.PQLevel == "off" {
				base.PQLevel = "768"
			}
		} else {
			base.PQLevel = "off"
		}
	}
	if payload.RecordSplit != nil {
		base.RecordSplit = *payload.RecordSplit
	}
	if payload.WireMask != nil {
		base.WireMask = *payload.WireMask
	}
	if payload.MorphMode != "" {
		base.MorphMode = payload.MorphMode
	}
	if payload.RedundantCtrl != nil {
		base.RedundantCtrl = *payload.RedundantCtrl
	}
	if payload.FECMode != "" {
		base.FECMode = payload.FECMode
	}
	if payload.TOTPPaths != nil {
		base.TOTPPaths = *payload.TOTPPaths
	}
	if payload.ZeroRTT != nil {
		base.ZeroRTT = *payload.ZeroRTT
	}
	if payload.AsymmetricSwarm != nil {
		base.AsymmetricSwarm = *payload.AsymmetricSwarm
	}
	if payload.SNIHost != "" {
		base.SNIHost = strings.TrimSpace(payload.SNIHost)
	}
	if payload.HostHeader != "" {
		base.HostHeader = strings.TrimSpace(payload.HostHeader)
	}
	if payload.FakeIP != nil {
		base.FakeIP = *payload.FakeIP
	}
	if payload.FilterAAAA != nil {
		base.FilterAAAA = *payload.FilterAAAA
	}
	if payload.BlockDoT != nil {
		base.BlockDoT = *payload.BlockDoT
	}
	if payload.ALPNMode != "" {
		base.ALPNMode = payload.ALPNMode
	}
	if payload.Fingerprint != "" {
		base.Fingerprint = payload.Fingerprint
	}
	if payload.FragmentMode != "" {
		base.FragmentMode = payload.FragmentMode
	}
	if payload.FragDelayMs != nil {
		base.FragDelayMs = *payload.FragDelayMs
	}
	if payload.UAProfile != "" {
		base.UAProfile = payload.UAProfile
	}
	if payload.CustomReferer != "" {
		base.CustomReferer = payload.CustomReferer
	}
	if payload.PaddingMode != "" {
		base.PaddingMode = payload.PaddingMode
	}
	if payload.WindowProfile != "" {
		base.WindowProfile = payload.WindowProfile
	}
	if payload.StripedMode != "" {
		base.StripedMode = payload.StripedMode
	}
	if payload.CustomPath != "" {
		base.CustomPath = payload.CustomPath
	}
	if payload.ChaffMode != "" {
		base.ChaffMode = payload.ChaffMode
	}
	if payload.RotatePaths != nil {
		base.RotatePaths = *payload.RotatePaths
	}
	if payload.ConnRotateSec != nil {
		base.ConnRotateSec = *payload.ConnRotateSec
	}
	if payload.PingIntervalSec != nil {
		base.PingIntervalSec = *payload.PingIntervalSec
	}
	if payload.RekeyIntervalMin != nil {
		base.RekeyIntervalMin = *payload.RekeyIntervalMin
	}
	if payload.DialTimeoutSec != nil {
		base.DialTimeoutSec = *payload.DialTimeoutSec
	}
	if payload.AutoReturnPrimary != nil {
		base.AutoReturnPrimary = *payload.AutoReturnPrimary
	}
	if payload.IdlePower != nil {
		base.IdlePower = *payload.IdlePower
	}
	if payload.QUICMode != "" {
		base.QUICMode = payload.QUICMode
	}
	if payload.DirectDomains != nil {
		base.DirectDomains = []string(*payload.DirectDomains)
	}
	if payload.ProxyDomains != nil {
		base.ProxyDomains = []string(*payload.ProxyDomains)
	}
	if payload.BlockDomains != nil {
		base.BlockDomains = []string(*payload.BlockDomains)
	}
	if payload.DirectCIDRs != nil {
		base.DirectCIDRs = []string(*payload.DirectCIDRs)
	}
	if payload.ProxyCIDRs != nil {
		base.ProxyCIDRs = []string(*payload.ProxyCIDRs)
	}
	if payload.BlockCIDRs != nil {
		base.BlockCIDRs = []string(*payload.BlockCIDRs)
	}

	isDirectPaas := func(u string) bool {
		low := strings.ToLower(u)
		return strings.Contains(low, ".railway.app") || strings.Contains(low, ".onrender.com")
	}

	var imported []carrier.Endpoint
	for _, ep := range payload.Endpoints {
		ep.URL = strings.TrimSpace(ep.URL)
		if !isValidEndpointURL(ep.URL) {
			continue
		}
		if strings.TrimSpace(ep.Name) == "" {
			if u, err := url.Parse(ep.URL); err == nil && u.Hostname() != "" {
				ep.Name = u.Hostname()
			} else {
				ep.Name = "Imported Node"
			}
		}
		if ep.ResolveIP == "" && strings.TrimSpace(payload.CFCleanIP) != "" && !isDirectPaas(ep.URL) {
			ep.ResolveIP = strings.TrimSpace(payload.CFCleanIP)
		}
		if ep.SNIHost == "" && strings.TrimSpace(payload.SNIHost) != "" {
			ep.SNIHost = strings.TrimSpace(payload.SNIHost)
		}
		if ep.HostHeader == "" && strings.TrimSpace(payload.HostHeader) != "" {
			ep.HostHeader = strings.TrimSpace(payload.HostHeader)
		}
		imported = append(imported, ep)
	}
	// Compatibility with Android/legacy URIs that specify primary_url / fallback_url
	if len(imported) == 0 {
		if isValidEndpointURL(payload.PrimaryURL) {
			uStr := strings.TrimSpace(payload.PrimaryURL)
			name := "Primary Node"
			if u, err := url.Parse(uStr); err == nil && u.Hostname() != "" {
				name = u.Hostname()
			}
			ep := carrier.Endpoint{Name: name, URL: uStr, SNIHost: strings.TrimSpace(payload.SNIHost), HostHeader: strings.TrimSpace(payload.HostHeader), Priority: 0}
			if strings.TrimSpace(payload.CFCleanIP) != "" && !isDirectPaas(uStr) {
				ep.ResolveIP = strings.TrimSpace(payload.CFCleanIP)
			}
			imported = append(imported, ep)
		}
		if isValidEndpointURL(payload.FallbackURL) && strings.TrimSpace(payload.FallbackURL) != strings.TrimSpace(payload.PrimaryURL) {
			uStr := strings.TrimSpace(payload.FallbackURL)
			name := "Fallback Node"
			if u, err := url.Parse(uStr); err == nil && u.Hostname() != "" {
				name = u.Hostname()
			}
			ep := carrier.Endpoint{Name: name, URL: uStr, SNIHost: strings.TrimSpace(payload.SNIHost), HostHeader: strings.TrimSpace(payload.HostHeader), Priority: 1}
			if strings.TrimSpace(payload.CFCleanIP) != "" && !isDirectPaas(uStr) {
				ep.ResolveIP = strings.TrimSpace(payload.CFCleanIP)
			}
			imported = append(imported, ep)
		}
	}
	if len(imported) > 0 {
		base.Endpoints = imported
		base.ActiveNodeIdx = 0
		if payload.Transport == "" && imported[0].Transport != "" {
			base.Transport = imported[0].Transport
		}
		if payload.ECHEnabled == nil && imported[0].ECHEnabled {
			base.ECHEnabled = true
		}
	}
	normalizeConfig(&base)
	return base, nil
}
