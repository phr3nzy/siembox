package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// EnvelopePrefix identifies version-1 AES-256-GCM encrypted secrets stored in SQLite.
const EnvelopePrefix = "enc:v1:"

const (
	keyLenBytes   = 32
	masterKeyFile = "master.key"
)

// Vault provides AES-256-GCM authenticated encryption for persisted integration tokens,
// storage credentials, and webhook secrets, with transparent legacy plaintext passthrough.
type Vault struct {
	aead      cipher.AEAD
	keySource string
}

// NewVault initializes a Vault from envKey (32-byte hex or base64) when provided,
// or loads/auto-generates a 0600 <dataDir>/master.key file for zero-config single-binary startup.
func NewVault(envKey, dataDir string) (*Vault, error) {
	var (
		key       []byte
		keySource string
		err       error
	)

	if trimmed := strings.TrimSpace(envKey); trimmed != "" {
		key, err = decodeMasterKey(trimmed)
		if err != nil {
			return nil, fmt.Errorf("crypto: invalid SIEMBOX_ENCRYPTION_KEY: %w", err)
		}
		keySource = "env"
	} else {
		dir := strings.TrimSpace(dataDir)
		if dir == "" {
			return nil, errors.New("crypto: dataDir is required when encryption key is not provided")
		}
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("crypto: mkdir %s: %w", dir, err)
		}
		keyPath := filepath.Join(dir, masterKeyFile)
		key, err = loadOrCreateKeyFile(keyPath)
		if err != nil {
			return nil, err
		}
		keySource = keyPath
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: aes-gcm: %w", err)
	}
	return &Vault{
		aead:      aead,
		keySource: keySource,
	}, nil
}

// KeySource returns "env" or the filesystem path of the loaded/generated master key.
func (v *Vault) KeySource() string {
	if v == nil {
		return ""
	}
	return v.keySource
}

// IsEncrypted reports whether raw carries the versioned AES-256-GCM envelope prefix.
func IsEncrypted(raw string) bool {
	return strings.HasPrefix(raw, EnvelopePrefix)
}

// Encrypt seals plaintext into an authenticated "enc:v1:<base64(nonce||ciphertext)>" envelope.
// Empty strings pass through unchanged so unset secret fields stay empty.
func (v *Vault) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if v == nil || v.aead == nil {
		return "", errors.New("crypto: vault is not initialized")
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("crypto: generate nonce: %w", err)
	}
	sealed := v.aead.Seal(nonce, nonce, []byte(plain), nil)
	return EnvelopePrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens an "enc:v1:..." envelope and returns the authenticated plaintext.
// Values without the envelope prefix are returned unchanged for backward compatibility
// with pre-v2.0.0 plaintext rows.
func (v *Vault) Decrypt(raw string) (string, error) {
	if raw == "" || !strings.HasPrefix(raw, EnvelopePrefix) {
		return raw, nil
	}
	if v == nil || v.aead == nil {
		return "", errors.New("crypto: vault is not initialized")
	}
	encoded := strings.TrimPrefix(raw, EnvelopePrefix)
	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("crypto: decode envelope base64: %w", err)
	}
	nonceSize := v.aead.NonceSize()
	if len(payload) < nonceSize+v.aead.Overhead() {
		return "", errors.New("crypto: encrypted envelope is truncated")
	}
	nonce := payload[:nonceSize]
	ciphertext := payload[nonceSize:]
	plain, err := v.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("crypto: decrypt envelope failed: %w", err)
	}
	return string(plain), nil
}

func loadOrCreateKeyFile(keyPath string) ([]byte, error) {
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		if len(raw) == keyLenBytes {
			return raw, nil
		}
		key, decErr := decodeMasterKey(strings.TrimSpace(string(raw)))
		if decErr != nil {
			return nil, fmt.Errorf("crypto: parse keyfile %s: %w", keyPath, decErr)
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("crypto: read keyfile %s: %w", keyPath, err)
	}

	key := make([]byte, keyLenBytes)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("crypto: generate master key: %w", err)
	}
	encoded := hex.EncodeToString(key) + "\n"

	tmp, err := os.CreateTemp(filepath.Dir(keyPath), ".tmp-master-key-*")
	if err != nil {
		return nil, fmt.Errorf("crypto: create temp keyfile: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return nil, fmt.Errorf("crypto: chmod temp keyfile: %w", err)
	}
	if _, err := tmp.WriteString(encoded); err != nil {
		cleanup()
		return nil, fmt.Errorf("crypto: write temp keyfile: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return nil, fmt.Errorf("crypto: sync temp keyfile: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("crypto: close temp keyfile: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("crypto: chmod keyfile: %w", err)
	}
	// Prefer atomic hardlink so a concurrent startup race never overwrites a newly created master.key.
	if err := os.Link(tmpName, keyPath); err == nil {
		_ = os.Remove(tmpName)
		return key, nil
	} else if os.IsExist(err) {
		_ = os.Remove(tmpName)
		existing, rErr := os.ReadFile(keyPath)
		if rErr != nil {
			return nil, fmt.Errorf("crypto: read existing keyfile %s after race: %w", keyPath, rErr)
		}
		return decodeMasterKey(strings.TrimSpace(string(existing)))
	}
	if err := os.Rename(tmpName, keyPath); err != nil {
		_ = os.Remove(tmpName)
		if existing, rErr := os.ReadFile(keyPath); rErr == nil {
			return decodeMasterKey(strings.TrimSpace(string(existing)))
		}
		return nil, fmt.Errorf("crypto: rename keyfile to %s: %w", keyPath, err)
	}
	return key, nil
}

func decodeMasterKey(raw string) ([]byte, error) {
	if len(raw) == keyLenBytes*2 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == keyLenBytes {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == keyLenBytes {
			return b, nil
		}
	}
	return nil, errors.New("expected 32-byte key encoded as 64-char hex or base64")
}
