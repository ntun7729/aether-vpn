package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/aether-vpn/aether/core/carrier"
)

const desktopVersion = "6.2.0"

// defaultPSK can be optionally injected at local build time via -ldflags "-X main.defaultPSK=..." (never committed to git).
var defaultPSK = ""

// DesktopConfig stores all user preferences persisted in %LOCALAPPDATA%\AetherVPN\config.json.
type DesktopConfig struct {
	RoutingMode       string             `json:"routing_mode"` // "proxy" (default, zero admin) | "tun" (Wintun full device)
	ProxyPort         int                `json:"proxy_port"`   // Default 10809 (SOCKS5 + HTTP CONNECT)
	AutoSystemProxy   bool               `json:"auto_system_proxy"`
	AutoConnect       bool               `json:"auto_connect"`
	PSK               string             `json:"psk"`
	ActiveNodeIdx     int                `json:"active_node_idx"`
	Transport         string             `json:"transport"`
	MediaProfile      string             `json:"media_profile"`
	Carriers          int                `json:"carriers"`
	Cipher            string             `json:"cipher"`
	ECHEnabled        bool               `json:"ech_enabled"`
	ECHDomain         string             `json:"ech_domain"`
	PQEnabled         bool               `json:"pq_enabled"`
	FakeIP            bool               `json:"fake_ip"`
	FilterAAAA        bool               `json:"filter_aaaa"`
	QUICMode          string             `json:"quic_mode"`
	Fingerprint       string             `json:"fingerprint"`
	FragmentMode      string             `json:"fragment_mode"`
	FragDelayMs       int                `json:"frag_delay_ms"`
	UAProfile         string             `json:"ua_profile"`
	ALPNMode          string             `json:"alpn_mode"`
	PaddingMode       string             `json:"padding_mode"`
	WindowProfile     string             `json:"window_profile"`
	StripedMode       string             `json:"striped_mode"`
	ChaffMode         string             `json:"chaff_mode"`
	RotatePaths       bool               `json:"rotate_paths"`
	ConnRotateSec     int                `json:"conn_rotate_sec"`
	PingIntervalSec   int                `json:"ping_interval_sec"`
	RekeyIntervalMin  int                `json:"rekey_interval_min"`
	DialTimeoutSec    int                `json:"dial_timeout_sec"`
	AutoReturnPrimary bool               `json:"auto_return_primary"`
	IdlePower         bool               `json:"idle_power"`
	BindInterface     string             `json:"bind_interface,omitempty"`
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
		PSK:               defaultPSK,
		ActiveNodeIdx:     0,
		Transport:         "auto",
		MediaProfile:      "cdn_video",
		Carriers:          4,
		Cipher:            "xchacha20-poly1305",
		ECHEnabled:        false,
		ECHDomain:         "auto",
		PQEnabled:         true,
		FakeIP:            true,
		FilterAAAA:        true,
		QUICMode:          "full",
		Fingerprint:       "chrome",
		FragmentMode:      "off",
		FragDelayMs:       0,
		UAProfile:         "auto",
		ALPNMode:          "auto",
		PaddingMode:       "balanced",
		WindowProfile:     "max",
		StripedMode:       "pinned",
		ChaffMode:         "off",
		RotatePaths:       false,
		ConnRotateSec:     0,
		PingIntervalSec:   15,
		RekeyIntervalMin:  10,
		DialTimeoutSec:    8,
		AutoReturnPrimary: true,
		IdlePower:         false,
		Endpoints: []carrier.Endpoint{
			{
				Name:     "Railway Primary",
				URL:      "wss://aether-server-production.up.railway.app/ws/sync",
				Priority: 0,
			},
			{
				Name:       "Cloudflare Edge",
				URL:        "wss://sync.novv.tech/ws/sync",
				ECHEnabled: true,
				ECHDomain:  "auto",
				Priority:   1,
			},
		},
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
	if cfg.Transport == "" {
		cfg.Transport = "auto"
	}
	if cfg.MediaProfile == "" {
		cfg.MediaProfile = "cdn_video"
	}
	if cfg.Cipher == "" {
		cfg.Cipher = "xchacha20-poly1305"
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
	if cfg.WindowProfile == "" {
		cfg.WindowProfile = "max"
	}
	if cfg.StripedMode == "" {
		cfg.StripedMode = "pinned"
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
	if len(cfg.Endpoints) == 0 {
		cfg.Endpoints = defaultDesktopConfig().Endpoints
	}
	if cfg.ActiveNodeIdx < 0 || cfg.ActiveNodeIdx >= len(cfg.Endpoints) {
		cfg.ActiveNodeIdx = 0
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

// buildOrderedEndpoints applies active global settings onto the user's endpoint list,
// placing ActiveNodeIdx first as priority 0 and remaining nodes as automatic failovers.
func buildOrderedEndpoints(cfg DesktopConfig, bindIface string) []carrier.Endpoint {
	out := make([]carrier.Endpoint, 0, len(cfg.Endpoints))
	addEP := func(idx, prio int) {
		ep := cfg.Endpoints[idx]
		ep.Transport = cfg.Transport
		ep.MediaProfile = cfg.MediaProfile
		ep.ECHEnabled = cfg.ECHEnabled || ep.ECHEnabled
		if cfg.ECHDomain != "" {
			ep.ECHDomain = cfg.ECHDomain
		}
		ep.Fingerprint = cfg.Fingerprint
		ep.FragmentMode = cfg.FragmentMode
		ep.FragDelayMs = cfg.FragDelayMs
		ep.UAProfile = cfg.UAProfile
		ep.ALPNMode = cfg.ALPNMode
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

// exportAetherURI generates a 1-tap shareable aether:// URI compatible with Android & Railway dashboard.
func exportAetherURI(cfg DesktopConfig) string {
	type sharePayload struct {
		PSK       string             `json:"psk"`
		Carriers  int                `json:"carriers"`
		Cipher    string             `json:"cipher"`
		Endpoints []carrier.Endpoint `json:"endpoints"`
	}
	eps := buildOrderedEndpoints(cfg, "")
	b, _ := json.Marshal(sharePayload{
		PSK:       cfg.PSK,
		Carriers:  cfg.Carriers,
		Cipher:    cfg.Cipher,
		Endpoints: eps,
	})
	return "aether://" + base64.RawURLEncoding.EncodeToString(b)
}

// importAetherURI parses an aether:// URI into DesktopConfig.
func importAetherURI(uri string, base DesktopConfig) (DesktopConfig, error) {
	s := strings.TrimSpace(uri)
	if !strings.HasPrefix(s, "aether://") {
		return base, errors.New("URI must start with aether://")
	}
	encoded := strings.TrimPrefix(s, "aether://")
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
		PSK          string             `json:"psk"`
		Carriers     int                `json:"carriers"`
		Cipher       string             `json:"cipher"`
		Transport    string             `json:"transport"`
		MediaProfile string             `json:"media_profile"`
		ECHEnabled   *bool              `json:"ech_enabled"`
		ECHDomain    string             `json:"ech_domain"`
		PQEnabled    *bool              `json:"pq_enabled"`
		Endpoints    []carrier.Endpoint `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return base, err
	}
	if payload.PSK != "" {
		base.PSK = payload.PSK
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
	if payload.MediaProfile != "" {
		base.MediaProfile = payload.MediaProfile
	}
	if payload.ECHEnabled != nil {
		base.ECHEnabled = *payload.ECHEnabled
	}
	if payload.ECHDomain != "" {
		base.ECHDomain = payload.ECHDomain
	}
	if payload.PQEnabled != nil {
		base.PQEnabled = *payload.PQEnabled
	}
	if len(payload.Endpoints) > 0 {
		base.Endpoints = payload.Endpoints
		base.ActiveNodeIdx = 0
		if base.Endpoints[0].Transport != "" {
			base.Transport = base.Endpoints[0].Transport
		}
		if base.Endpoints[0].MediaProfile != "" {
			base.MediaProfile = base.Endpoints[0].MediaProfile
		}
		if base.Endpoints[0].ECHEnabled {
			base.ECHEnabled = true
		}
	}
	normalizeConfig(&base)
	return base, nil
}
