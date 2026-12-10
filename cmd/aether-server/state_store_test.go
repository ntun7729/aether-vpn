package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestStateStoreCFKVEncryptedRoundTrip(t *testing.T) {
	var mu sync.Mutex
	kvData := make(map[string][]byte)
	const wantToken = "test-cf-kv-token-secret"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		idx := strings.LastIndex(r.URL.Path, "/values/")
		if idx < 0 {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		key := r.URL.Path[idx+len("/values/"):]
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			v, ok := kvData[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(v)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			kvData[key] = b
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true}`))
		case http.MethodDelete:
			delete(kvData, key)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	t.Setenv("CF_KV_ACCOUNT_ID", "acct123")
	t.Setenv("CF_KV_NAMESPACE_ID", "ns456")
	t.Setenv("CF_KV_API_TOKEN", wantToken)
	t.Setenv("CF_KV_API_BASE", srv.URL)
	t.Setenv("CF_KV_KEY_PREFIX", "aether-test")

	psk := []byte("super-secret-aether-psk-for-kv-e2e")
	store := NewStateStore(psk, "")
	if store.Backend() != stateBackendCFKV || !store.Persisted() {
		t.Fatalf("expected cf_kv backend, got %q persisted=%v", store.Backend(), store.Persisted())
	}

	plain := []byte(`{"domain_mode":"split","main_domain":"cdn.tfuu.tech","upload_domain":"up.tfuu.tech"}`)
	if err := store.Save("config", plain); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Verify wire data stored in Cloudflare KV is encrypted ciphertext (never contains plaintext)
	mu.Lock()
	rawStored := kvData["aether-test:config"]
	mu.Unlock()
	if len(rawStored) == 0 || bytes.Contains(rawStored, []byte("cdn.tfuu.tech")) {
		t.Fatalf("expected encrypted ciphertext in KV, got %q", string(rawStored))
	}

	// Load with correct PSK succeeds
	got, err := store.Load("config")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: got %q want %q", string(got), string(plain))
	}

	// Load with wrong PSK MUST fail decryption
	wrongStore := NewStateStore([]byte("wrong-psk"), "")
	if _, err := wrongStore.Load("config"); err == nil {
		t.Fatalf("expected decryption error with wrong PSK")
	}

	// Delete removes entry cleanly
	if err := store.Delete("config"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := store.Load("config"); err != os.ErrNotExist {
		t.Fatalf("expected ErrNotExist after delete, got %v", err)
	}
}

func TestStateStoreDiskFallback(t *testing.T) {
	t.Setenv("CF_KV_ACCOUNT_ID", "")
	t.Setenv("CF_KV_NAMESPACE_ID", "")
	t.Setenv("CF_KV_API_TOKEN", "")

	dir := t.TempDir()
	store := NewStateStore([]byte("psk"), filepath.Join(dir, "aether-config.json"))
	if store.Backend() != stateBackendDisk {
		t.Fatalf("expected disk backend, got %q", store.Backend())
	}
	data := []byte(`{"ok":true}`)
	if err := store.Save("config", data); err != nil {
		t.Fatalf("disk Save failed: %v", err)
	}
	got, err := store.Load("config")
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("disk Load failed: got=%q err=%v", string(got), err)
	}
}
