package transportpolicy

import (
	"encoding/json"
	"net/url"
	"strings"
)

const (
	OuterAdaptive  = "adaptive"
	OuterPreferH3  = "prefer_h3"
	OuterRequireH3 = "require_h3"
	OuterRequireH2 = "require_h2"

	SpectraAuto   = "auto"
	SpectraEdge   = "edge"
	SpectraDirect = "direct"

	SplitPairUnverified = "unverified"
	SplitPairInvalid    = "invalid"

	ErrCodeH3Unavailable      = "h3_unavailable_for_endpoint"
	ErrCodeIncompatibleHTTP1  = "incompatible_http1"
	ErrCodeInvalidDirectSplit = "invalid_direct_split"
	ErrCodeInvalidSplitHosts  = "invalid_split_equal_hosts"

	WarnNodeOverridesProfile = "node_overrides_profile"
	WarnLegacyH3Ambiguous    = "legacy_h3_ambiguous"
	WarnUnknownOuterPolicy   = "unknown_outer_policy"
	WarnSplitInheritedMain   = "split_inherited_main"
	WarnSplitPairUnverified  = "split_pair_unverified"
)

// Input holds plain configuration values normalized by callers (Go engines or JSON adapters).
type Input struct {
	Revision          int64  `json:"revision,omitempty"`
	NetworkGeneration uint64 `json:"network_generation,omitempty"`

	ProfileTransport  string `json:"profile_transport,omitempty"`
	NodeTransport     string `json:"node_transport,omitempty"`
	SpectraMode       string `json:"spectra_mode,omitempty"`
	OuterPolicy       string `json:"outer_policy,omitempty"`
	LegacyALPNMode    string `json:"alpn_mode,omitempty"`
	URL               string `json:"url,omitempty"`
	Host              string `json:"host,omitempty"`
	ResolveIP         string `json:"resolve_ip,omitempty"`
	DomainMode        string `json:"domain_mode,omitempty"`
	UploadURL         string `json:"upload_url,omitempty"`
	DownloadURL       string `json:"download_url,omitempty"`
	IsCleartext       bool   `json:"is_cleartext,omitempty"`
	DirectTCPOnlyPaaS bool   `json:"direct_tcp_only_paas,omitempty"`
	AppUDP443Mode     string `json:"app_udp443_mode,omitempty"`
	NativeDatagrams   bool   `json:"native_datagrams,omitempty"`
	FECMode           string `json:"fec_mode,omitempty"`
	RedundantCtrl     bool   `json:"redundant_ctrl,omitempty"`
}

// Plan is the single resolved transport policy shared across startup, data, split, resume, and roaming.
type Plan struct {
	Valid             bool     `json:"valid"`
	ErrorCode         string   `json:"error_code,omitempty"`
	ErrorMessage      string   `json:"error_message,omitempty"`
	Revision          int64    `json:"revision,omitempty"`
	NetworkGeneration uint64   `json:"network_generation,omitempty"`

	Engine               string `json:"engine"`
	EngineSource         string `json:"engine_source"` // "node" | "profile" | "default"
	NodeOverridesProfile bool   `json:"node_overrides_profile,omitempty"`

	Mode         string   `json:"mode,omitempty"` // "edge" | "direct" | "auto"
	OuterPolicy  string   `json:"outer_policy"`
	AllowedOuter []string `json:"allowed_outer,omitempty"`
	AllowH3      bool     `json:"allow_h3"`
	AllowH2      bool     `json:"allow_h2"`
	RequireH3    bool     `json:"require_h3"`
	RequireH2    bool     `json:"require_h2"`

	SplitRequested    bool   `json:"split_requested,omitempty"`
	SplitActive       bool   `json:"split_active,omitempty"`
	SplitUploadHost   string `json:"split_upload_host,omitempty"`
	SplitDownloadHost string `json:"split_download_host,omitempty"`
	SplitPairStatus   string `json:"split_pair_status,omitempty"`

	AppUDP443Effective string   `json:"app_udp443_effective"`
	NativeDatagrams    bool     `json:"native_datagrams"`
	InactiveSettings   []string `json:"inactive_settings,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
}

// CandidateTryH3 returns the ordered outer transport trial sequence (true = HTTP/3, false = HTTP/2).
func (p Plan) CandidateTryH3() []bool {
	out := make([]bool, 0, len(p.AllowedOuter))
	for _, o := range p.AllowedOuter {
		switch o {
		case "h3":
			out = append(out, true)
		case "h2":
			out = append(out, false)
		}
	}
	return out
}

// AllowsH2Fallback reports whether falling back from HTTP/3 to HTTP/2 is permitted by this plan.
func (p Plan) AllowsH2Fallback() bool { return p.AllowH2 && !p.RequireH3 }

// AllowsH3Probe reports whether launching HTTP/3 dials or upgrades is permitted by this plan.
func (p Plan) AllowsH3Probe() bool { return p.AllowH3 && !p.RequireH2 }

// AcceptRevision enforces monotonic config revision publication (rejects stale or duplicate snapshots).
func AcceptRevision(current, incoming int64) bool {
	return incoming > current
}

// ResolveJSON decodes Input JSON and returns the serialized Plan JSON (for gomobile/UI preview).
func ResolveJSON(raw []byte) ([]byte, error) {
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	return json.Marshal(Resolve(in))
}

// NormalizeEngine canonicalizes transport/engine names exactly once.
func NormalizeEngine(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto"
	case "spectra", "spectra_edge", "spectra-edge":
		return "spectra"
	case "quanta":
		return "quanta"
	case "phantom", "phantom_v5":
		return "phantom"
	case "strata":
		return "strata"
	case "vortex":
		return "vortex"
	case "helix":
		return "helix"
	case "prism":
		return "prism"
	case "ws", "websocket":
		return "ws"
	case "h2", "http2":
		return "h2"
	case "h3", "http3", "quic":
		return "h3"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// NormalizeSpectraMode normalizes Spectra operating mode aliases.
func NormalizeSpectraMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "direct", "vps", "reality", "quic":
		return SpectraDirect
	case "edge", "cdn", "paas":
		return SpectraEdge
	default:
		return SpectraAuto
	}
}

// NormalizeOuterPolicy normalizes explicit outer_policy values; returns "" if unset/unknown.
func NormalizeOuterPolicy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "adaptive", "auto":
		return OuterAdaptive
	case "prefer_h3", "prefer-h3":
		return OuterPreferH3
	case "require_h3", "require-h3", "strict_h3", "h3_only":
		return OuterRequireH3
	case "require_h2", "require-h2", "strict_h2", "h2_only":
		return OuterRequireH2
	default:
		return ""
	}
}

func extractHostname(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
}

func isHTTP1Alias(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "http/1.1", "http1", "h1", "http1.1":
		return true
	default:
		return false
	}
}

func isH3Alias(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "h3", "http/3", "http3", "quic":
		return true
	default:
		return false
	}
}

func isH2Alias(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "h2", "http/2", "http2":
		return true
	default:
		return false
	}
}

// Resolve computes the single authoritative transport policy Plan from Input.
func Resolve(in Input) Plan {
	p := Plan{
		Valid:             true,
		Revision:          in.Revision,
		NetworkGeneration: in.NetworkGeneration,
		NativeDatagrams:   in.NativeDatagrams,
	}

	// 1. Engine selection with explicit per-node precedence.
	profEng := NormalizeEngine(in.ProfileTransport)
	nodeRaw := strings.TrimSpace(in.NodeTransport)
	if nodeRaw != "" {
		nodeEng := NormalizeEngine(nodeRaw)
		p.Engine = nodeEng
		p.EngineSource = "node"
		if strings.TrimSpace(in.ProfileTransport) != "" && nodeEng != profEng {
			p.NodeOverridesProfile = true
			p.Warnings = append(p.Warnings, WarnNodeOverridesProfile)
		}
	} else if strings.TrimSpace(in.ProfileTransport) != "" {
		p.Engine = profEng
		p.EngineSource = "profile"
	} else {
		p.Engine = "auto"
		p.EngineSource = "default"
	}

	// 2. App UDP/443 filtering policy (strictly decoupled from outer tunnel H3).
	qm := strings.ToLower(strings.TrimSpace(in.AppUDP443Mode))
	switch qm {
	case "dns_only":
		p.AppUDP443Effective = "dns_only"
	case "force_tcp":
		p.AppUDP443Effective = "filter_tcp"
	case "allow", "pass", "on", "full":
		p.AppUDP443Effective = "pass"
	default: // "auto" or unset
		if in.NativeDatagrams {
			p.AppUDP443Effective = "pass"
		} else {
			p.AppUDP443Effective = "filter_tcp"
		}
	}

	// 3. Inactive knobs for 1:1 HTTP stream engines (Spectra / Quanta).
	isOneToOneHTTP := p.Engine == "spectra" || p.Engine == "quanta"
	if isOneToOneHTTP {
		fec := strings.ToLower(strings.TrimSpace(in.FECMode))
		if fec != "" && fec != "off" {
			p.InactiveSettings = append(p.InactiveSettings, "fec_mode")
		}
		if in.RedundantCtrl {
			p.InactiveSettings = append(p.InactiveSettings, "redundant_ctrl")
		}
	}

	// 4. Spectra mode + Split 2-Domain validation.
	if p.Engine == "spectra" {
		mode := NormalizeSpectraMode(in.SpectraMode)
		if mode == SpectraAuto && (in.IsCleartext || in.DirectTCPOnlyPaaS || strings.TrimSpace(in.ResolveIP) != "") {
			mode = SpectraEdge
		}
		p.Mode = mode
	}

	if strings.EqualFold(strings.TrimSpace(in.DomainMode), "split") {
		p.SplitRequested = true
		if p.Engine == "spectra" && p.Mode == SpectraDirect {
			p.Valid = false
			p.SplitPairStatus = SplitPairInvalid
			p.ErrorCode = ErrCodeInvalidDirectSplit
			p.ErrorMessage = "split 2-domain mode cannot be combined with Spectra direct mode"
			return p
		}
		mainH := extractHostname(in.URL)
		if mainH == "" {
			mainH = extractHostname(in.Host)
		}
		upRaw := strings.TrimSpace(in.UploadURL)
		dnRaw := strings.TrimSpace(in.DownloadURL)
		upH := extractHostname(upRaw)
		dnH := extractHostname(dnRaw)
		inherited := false
		if upH == "" && mainH != "" {
			upH = mainH
			inherited = true
		}
		if dnH == "" && mainH != "" {
			dnH = mainH
			inherited = true
		}
		p.SplitUploadHost = upH
		p.SplitDownloadHost = dnH
		if upH == "" || dnH == "" || upH == dnH {
			p.Valid = false
			p.SplitPairStatus = SplitPairInvalid
			p.ErrorCode = ErrCodeInvalidSplitHosts
			p.ErrorMessage = "split 2-domain mode requires two distinct upload and download hostnames"
			return p
		}
		p.SplitActive = true
		p.SplitPairStatus = SplitPairUnverified
		if p.Engine == "spectra" && p.Mode == SpectraAuto {
			p.Mode = SpectraEdge
		}
		if inherited {
			p.Warnings = append(p.Warnings, WarnSplitInheritedMain)
		}
		p.Warnings = append(p.Warnings, WarnSplitPairUnverified)
	}

	// 5. Outer HTTP version policy (single decision for startup, data, split, resume, roaming, prewarm).
	explicitOuter := NormalizeOuterPolicy(in.OuterPolicy)
	if strings.TrimSpace(in.OuterPolicy) != "" && explicitOuter == "" {
		p.Warnings = append(p.Warnings, WarnUnknownOuterPolicy)
	}
	if isOneToOneHTTP && explicitOuter == "" && isHTTP1Alias(in.LegacyALPNMode) {
		p.Valid = false
		p.ErrorCode = ErrCodeIncompatibleHTTP1
		p.ErrorMessage = p.Engine + " requires HTTP/2 or HTTP/3; HTTP/1.1 is not supported (choose require_h2, adaptive, or a compatible transport)"
		return p
	}

	switch explicitOuter {
	case OuterRequireH3:
		p.OuterPolicy = OuterRequireH3
		p.RequireH3 = true
	case OuterPreferH3:
		p.OuterPolicy = OuterPreferH3
	case OuterRequireH2:
		p.OuterPolicy = OuterRequireH2
		p.RequireH2 = true
	case OuterAdaptive:
		p.OuterPolicy = OuterAdaptive
	default:
		// Map legacy alpn_mode deterministically.
		switch {
		case isH2Alias(in.LegacyALPNMode):
			p.OuterPolicy = OuterRequireH2
			p.RequireH2 = true
		case isH3Alias(in.LegacyALPNMode):
			p.OuterPolicy = OuterPreferH3
			p.Warnings = append(p.Warnings, WarnLegacyH3Ambiguous)
		default:
			p.OuterPolicy = OuterAdaptive
		}
	}

	// Intersect outer policy with endpoint capabilities (cleartext / TCP-only PaaS).
	h3Capable := !in.IsCleartext && !in.DirectTCPOnlyPaaS
	switch p.OuterPolicy {
	case OuterRequireH3:
		if !h3Capable {
			p.Valid = false
			p.ErrorCode = ErrCodeH3Unavailable
			p.ErrorMessage = "require_h3 cannot be satisfied on a cleartext or TCP-only PaaS endpoint"
			return p
		}
		p.AllowedOuter = []string{"h3"}
		p.AllowH3 = true
		p.AllowH2 = false
	case OuterRequireH2:
		p.AllowedOuter = []string{"h2"}
		p.AllowH3 = false
		p.AllowH2 = true
	default: // adaptive or prefer_h3
		if h3Capable {
			p.AllowedOuter = []string{"h3", "h2"}
			p.AllowH3 = true
			p.AllowH2 = true
		} else {
			p.AllowedOuter = []string{"h2"}
			p.AllowH3 = false
			p.AllowH2 = true
		}
	}

	return p
}
