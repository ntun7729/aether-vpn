package main

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestCloudflaredManagerEncryptedTokenAndEnvFallback(t *testing.T) {
	psk := []byte("test-psk-for-cf-tunnel-encryption-2026")
	t.Setenv("CF_TUNNEL_TOKEN", "env-token-1234567890abcdef")
	t.Setenv("CF_TUNNEL_PROTOCOL", "quic")

	t.Setenv("CF_KV_ACCOUNT_ID", "")
	t.Setenv("CF_KV_NAMESPACE_ID", "")
	t.Setenv("CF_KV_API_TOKEN", "")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "aether-config.json")

	mgr := NewCloudflaredManager(psk, NewStateStore(psk, cfgPath), false, nil)
	mgr.binPath = "" // avoid spawning real cloudflared during unit test

	st := mgr.Status()
	if !st.Configured || st.Source != "env" || st.Protocol != "quic" {
		t.Fatalf("expected env source quic, got %+v", st)
	}
	if st.MaskedPreview == "" || st.MaskedPreview == "env-token-1234567890abcdef" {
		t.Fatalf("expected masked preview, got %q", st.MaskedPreview)
	}

	// Save dashboard override token -> encrypted on disk, takes precedence over env
	st2 := mgr.Apply("dash-token-xyz9876543210", "http2", false)
	if st2.Source != "dashboard" || st2.Protocol != "http2" || !st2.Persisted {
		t.Fatalf("expected persisted dashboard override, got %+v", st2)
	}

	// Reload fresh manager from disk -> must decrypt and restore dashboard override
	mgr2 := NewCloudflaredManager(psk, NewStateStore(psk, cfgPath), false, nil)
	mgr2.binPath = ""
	stReload := mgr2.Status()
	if stReload.Source != "dashboard" || stReload.Protocol != "http2" {
		t.Fatalf("expected decrypted dashboard override after reload, got %+v", stReload)
	}

	// Clear override -> reverts cleanly to env token
	stCleared := mgr2.Apply("", "", true)
	if stCleared.Source != "env" || stCleared.Protocol != "quic" {
		t.Fatalf("expected fallback to env after clear, got %+v", stCleared)
	}
}

func TestExtractCloudflaredIngressHosts(t *testing.T) {
	consoleLine := `2026-12-10T09:18:00Z INF Updated to new configuration config="{\"ingress\":[{\"hostname\":\"cdn.tfuu.tech\",\"service\":\"https://127.0.0.1:8443\"},{\"hostname\":\"up.tfuu.tech\",\"service\":\"https://127.0.0.1:8443\"},{\"hostname\":\"down.tfuu.tech\",\"service\":\"https://127.0.0.1:8443\"},{\"hostname\":\"*.wild.tfuu.tech\",\"service\":\"https://127.0.0.1:8443\"},{\"service\":\"http_status:404\"}],\"warp-routing\":{\"enabled\":false}}" version=2`
	want := []string{"cdn.tfuu.tech", "up.tfuu.tech", "down.tfuu.tech"}
	if got := extractCloudflaredIngressHosts(consoleLine); !reflect.DeepEqual(got, want) {
		t.Fatalf("consoleLine: got %v, want %v", got, want)
	}

	jsonLine := `{"level":"info","config":{"ingress":[{"hostname":"main.example.com","service":"https://127.0.0.1:8443"},{"hostname":"up.example.com","service":"https://127.0.0.1:8443"},{"service":"http_status:404"}]},"message":"Updated to new configuration"}`
	want2 := []string{"main.example.com", "up.example.com"}
	if got := extractCloudflaredIngressHosts(jsonLine); !reflect.DeepEqual(got, want2) {
		t.Fatalf("jsonLine: got %v, want %v", got, want2)
	}

	var tapped []string
	tap := &cloudflaredLogTap{
		onLine: func(l string) {
			if h := extractCloudflaredIngressHosts(l); len(h) > 0 {
				tapped = h
			}
		},
	}
	_, _ = tap.Write([]byte("noise line\n" + consoleLine + "\n"))
	if !reflect.DeepEqual(tapped, want) {
		t.Fatalf("logTap: got %v, want %v", tapped, want)
	}
}
