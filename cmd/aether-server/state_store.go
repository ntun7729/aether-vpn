package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	stateBackendCFKV = "cf_kv"
	stateBackendDisk = "disk"
	stateBackendNone = "none"
)

type encryptedKVEnvelope struct {
	Version    int    `json:"v"`
	Ciphertext string `json:"ct"`
	UpdatedAt  int64  `json:"updated_at"`
}

// StateStore persists server settings and encrypted tunnel overrides in either:
//  1. Cloudflare Workers KV (E2E encrypted with HKDF(AETHER_PSK) + XChaCha20-Poly1305),
//  2. Local disk fallback (STATE_PATH / /data for self-hosted VPS), or
//  3. Memory-only ("none") when neither is configured.
type StateStore struct {
	backend     string
	psk         []byte
	accountID   string
	namespaceID string
	apiToken    string
	keyPrefix   string
	apiBase     string
	httpClient  *http.Client

	configPath string
	diskDir    string
	mu         sync.Mutex
}

func NewStateStore(psk []byte, configStatePath string) *StateStore {
	s := &StateStore{
		backend: stateBackendNone,
		psk:     append([]byte(nil), psk...),
	}
	acct := strings.TrimSpace(os.Getenv("CF_KV_ACCOUNT_ID"))
	ns := strings.TrimSpace(os.Getenv("CF_KV_NAMESPACE_ID"))
	tok := strings.TrimSpace(os.Getenv("CF_KV_API_TOKEN"))
	if acct != "" && ns != "" && tok != "" {
		prefix := strings.TrimSpace(os.Getenv("CF_KV_KEY_PREFIX"))
		if prefix == "" {
			prefix = "aether"
		}
		apiBase := strings.TrimRight(strings.TrimSpace(os.Getenv("CF_KV_API_BASE")), "/")
		if apiBase == "" {
			apiBase = "https://api.cloudflare.com/client/v4"
		}
		s.backend = stateBackendCFKV
		s.accountID = acct
		s.namespaceID = ns
		s.apiToken = tok
		s.keyPrefix = prefix
		s.apiBase = apiBase
		s.httpClient = &http.Client{Timeout: 6 * time.Second}
		return s
	}
	if strings.TrimSpace(configStatePath) != "" {
		s.backend = stateBackendDisk
		s.configPath = configStatePath
		s.diskDir = filepath.Dir(configStatePath)
	}
	return s
}

func (s *StateStore) Backend() string {
	if s == nil {
		return stateBackendNone
	}
	return s.backend
}

func (s *StateStore) Persisted() bool {
	return s != nil && s.backend != stateBackendNone
}

func (s *StateStore) deriveKVKey() ([]byte, error) {
	return hkdf.Key(sha256.New, s.psk, []byte("aether-state-kv-salt-v1"), "aether-kv-state-v1", chacha20poly1305.KeySize)
}

func (s *StateStore) sealKV(fullKey string, plaintext []byte) ([]byte, error) {
	key, err := s.deriveKVKey()
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nonce, nonce, plaintext, []byte(fullKey))
	return json.Marshal(encryptedKVEnvelope{
		Version:    1,
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
		UpdatedAt:  time.Now().Unix(),
	})
}

func (s *StateStore) openKV(fullKey string, payload []byte) ([]byte, error) {
	var env encryptedKVEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return nil, err
	}
	if env.Ciphertext == "" {
		return nil, errors.New("empty kv ciphertext")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Ciphertext))
	if err != nil {
		return nil, err
	}
	key, err := s.deriveKVKey()
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(raw) <= ns {
		return nil, errors.New("kv ciphertext too short")
	}
	return aead.Open(nil, raw[:ns], raw[ns:], []byte(fullKey))
}

func (s *StateStore) kvURL(fullKey string) string {
	return fmt.Sprintf("%s/accounts/%s/storage/kv/namespaces/%s/values/%s",
		s.apiBase,
		url.PathEscape(s.accountID),
		url.PathEscape(s.namespaceID),
		url.PathEscape(fullKey),
	)
}

func (s *StateStore) fullKVKey(key string) string {
	return s.keyPrefix + ":" + strings.TrimSpace(key)
}

func (s *StateStore) diskPathFor(key string) string {
	if key == "config" {
		return s.configPath
	}
	if s.diskDir == "" {
		return ""
	}
	return filepath.Join(s.diskDir, "aether-"+key+".enc")
}

func (s *StateStore) Load(key string) ([]byte, error) {
	if s == nil || s.backend == stateBackendNone {
		return nil, os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.backend == stateBackendCFKV {
		fk := s.fullKVKey(key)
		req, err := http.NewRequest(http.MethodGet, s.kvURL(fk), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+s.apiToken)
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, os.ErrNotExist
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("cf kv get status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, err
		}
		if len(body) == 0 {
			return nil, os.ErrNotExist
		}
		return s.openKV(fk, body)
	}

	p := s.diskPathFor(key)
	if p == "" {
		return nil, os.ErrNotExist
	}
	return os.ReadFile(p)
}

func (s *StateStore) Save(key string, plaintext []byte) error {
	if s == nil || s.backend == stateBackendNone {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.backend == stateBackendCFKV {
		fk := s.fullKVKey(key)
		wire, err := s.sealKV(fk, plaintext)
		if err != nil {
			return err
		}
		req, err := http.NewRequest(http.MethodPut, s.kvURL(fk), bytes.NewReader(wire))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+s.apiToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("cf kv put status %d", resp.StatusCode)
		}
		return nil
	}

	p := s.diskPathFor(key)
	if p == "" {
		return nil
	}
	dir := filepath.Dir(p)
	if dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	tmpPath := p + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(plaintext)
	serr := f.Sync()
	cerr := f.Close()
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(tmpPath)
		if werr != nil {
			return werr
		}
		if serr != nil {
			return serr
		}
		return cerr
	}
	return os.Rename(tmpPath, p)
}

func (s *StateStore) Delete(key string) error {
	if s == nil || s.backend == stateBackendNone {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.backend == stateBackendCFKV {
		fk := s.fullKVKey(key)
		req, err := http.NewRequest(http.MethodDelete, s.kvURL(fk), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+s.apiToken)
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
			return nil
		}
		return fmt.Errorf("cf kv delete status %d", resp.StatusCode)
	}

	p := s.diskPathFor(key)
	if p == "" {
		return nil
	}
	err := os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
