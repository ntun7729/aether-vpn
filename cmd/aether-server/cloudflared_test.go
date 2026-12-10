package main

import (
	"path/filepath"
	"testing"
)

func TestCloudflaredManagerEncryptedTokenAndEnvFallback(t *testing.T) {
	psk := []byte("test-psk-for-cf-tunnel-encryption-2026")
	t.Setenv("CF_TUNNEL_TOKEN", "env-token-1234567890abcdef")
	t.Setenv("CF_TUNNEL_PROTOCOL", "quic")

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "aether-config.json")

	mgr := NewCloudflaredManager(psk, cfgPath, false, nil)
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
	mgr2 := NewCloudflaredManager(psk, cfgPath, false, nil)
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
