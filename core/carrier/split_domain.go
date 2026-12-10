package carrier

import (
	"net/url"
	"strings"
)

// NormalizeDomainToURL turns a bare hostname ("up.example.com", "up.example.com:8443") or full URL
// ("https://up.example.com/ws/sync", "wss://up.example.com/ws/sync") into a clean endpoint URL,
// inheriting scheme, port (when omitted), and path from fallbackURL.
func NormalizeDomainToURL(domainOrURL, fallbackURL, defaultPath string) string {
	raw := strings.TrimSpace(domainOrURL)
	if raw == "" {
		return strings.TrimSpace(fallbackURL)
	}
	fbScheme := "wss"
	fbPath := defaultPath
	if fbPath == "" {
		fbPath = "/ws/sync"
	}
	var fbPort string
	if fb, err := url.Parse(strings.TrimSpace(fallbackURL)); err == nil && fb.Host != "" {
		if fb.Scheme != "" {
			fbScheme = fb.Scheme
		}
		if fb.Path != "" && fb.Path != "/" {
			fbPath = fb.Path
		}
		fbPort = fb.Port()
	}

	if !strings.Contains(raw, "://") {
		raw = fbScheme + "://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return strings.TrimSpace(fallbackURL)
	}
	if u.Scheme == "" {
		u.Scheme = fbScheme
	}
	if u.Port() == "" && fbPort != "" && fbPort != "443" && fbPort != "80" {
		u.Host = u.Hostname() + ":" + fbPort
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = fbPath
	}
	return u.String()
}

// ExtractHostname returns the lowercase hostname from a URL or bare domain.
func ExtractHostname(raw string) string {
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

// IsSplitDomain reports whether Split 2-Domain (Upload + Download) mode is enabled and configured
// with two distinct hostnames (or explicit upload/download URLs).
func (ep Endpoint) IsSplitDomain() bool {
	if !strings.EqualFold(strings.TrimSpace(ep.DomainMode), "split") {
		return false
	}
	upH := ExtractHostname(ep.UploadURL)
	dnH := ExtractHostname(ep.DownloadURL)
	mainH := ExtractHostname(ep.URL)
	if upH == "" {
		upH = mainH
	}
	if dnH == "" {
		dnH = mainH
	}
	return upH != "" && dnH != "" && upH != dnH
}

// EndpointForUpload returns an Endpoint copy routed to UploadURL (for Split 2-Domain upload legs).
func (ep Endpoint) EndpointForUpload() Endpoint {
	if !ep.IsSplitDomain() {
		return ep
	}
	out := ep
	mainH := ExtractHostname(ep.URL)
	out.URL = NormalizeDomainToURL(ep.UploadURL, ep.URL, ep.CustomPath)
	upH := ExtractHostname(out.URL)
	// Do not pin Main's SNI/Host onto Upload's domain unless user explicitly chose a distinct cover SNI.
	if upH != "" {
		if strings.EqualFold(strings.TrimSpace(out.SNIHost), mainH) {
			out.SNIHost = ""
		}
		if strings.EqualFold(strings.TrimSpace(out.HostHeader), mainH) {
			out.HostHeader = ""
		}
	}
	return out
}

// EndpointForDownload returns an Endpoint copy routed to DownloadURL (for Split 2-Domain download legs).
func (ep Endpoint) EndpointForDownload() Endpoint {
	if !ep.IsSplitDomain() {
		return ep
	}
	out := ep
	mainH := ExtractHostname(ep.URL)
	out.URL = NormalizeDomainToURL(ep.DownloadURL, ep.URL, ep.CustomPath)
	dnH := ExtractHostname(out.URL)
	if dnH != "" {
		if strings.EqualFold(strings.TrimSpace(out.SNIHost), mainH) {
			out.SNIHost = ""
		}
		if strings.EqualFold(strings.TrimSpace(out.HostHeader), mainH) {
			out.HostHeader = ""
		}
	}
	return out
}
