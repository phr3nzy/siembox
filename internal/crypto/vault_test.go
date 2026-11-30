package crypto_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/phr3nzy/siembox/internal/crypto"
)

func TestVaultAutoKeyfileAndLegacyPlaintextPassthrough(t *testing.T) {
	dataDir := t.TempDir()

	// 1. Auto-generate <dataDir>/master.key with 0600 permissions on first startup.
	v1, err := crypto.NewVault("", dataDir)
	if err != nil {
		t.Fatalf("NewVault auto-gen: %v", err)
	}
	keyPath := filepath.Join(dataDir, "master.key")
	st, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("expected master.key created at %s: %v", keyPath, err)
	}
	if perms := st.Mode().Perm(); perms != 0o600 {
		t.Fatalf("expected master.key perms 0600, got %04o", perms)
	}

	// 2. Encrypt produces randomized enc:v1: envelopes.
	secret := "whsec_live_super_secret_token_42"
	ct1, err := v1.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt #1: %v", err)
	}
	ct2, err := v1.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt #2: %v", err)
	}
	if !strings.HasPrefix(ct1, crypto.EnvelopePrefix) || !crypto.IsEncrypted(ct1) {
		t.Fatalf("expected enc:v1: prefix, got %q", ct1)
	}
	if ct1 == ct2 {
		t.Fatalf("expected distinct random nonces across encryptions")
	}

	// 3. Reloading Vault from the same dataDir decrypts previously sealed secrets.
	v2, err := crypto.NewVault("", dataDir)
	if err != nil {
		t.Fatalf("NewVault reload: %v", err)
	}
	got, err := v2.Decrypt(ct1)
	if err != nil || got != secret {
		t.Fatalf("Decrypt after reload got %q (err=%v), want %q", got, err, secret)
	}

	// 4. Legacy pre-v2.0.0 plaintext rows pass through transparently.
	legacyPlain := "https://hooks.slack.com/services/T000/B000/legacy-plaintext"
	pass, err := v2.Decrypt(legacyPlain)
	if err != nil || pass != legacyPlain {
		t.Fatalf("legacy plaintext passthrough got %q (err=%v), want %q", pass, err, legacyPlain)
	}
	if empty, err := v2.Encrypt(""); err != nil || empty != "" {
		t.Fatalf("expected empty encrypt passthrough, got %q (err=%v)", empty, err)
	}
	if empty, err := v2.Decrypt(""); err != nil || empty != "" {
		t.Fatalf("expected empty decrypt passthrough, got %q (err=%v)", empty, err)
	}

	// 5. Tampered ciphertext, truncated envelope, or wrong key must fail loudly.
	tampered := ct1[:len(ct1)-2] + "AA"
	if tampered == ct1 {
		tampered = ct1[:len(ct1)-2] + "BB"
	}
	if _, err := v2.Decrypt(tampered); err == nil {
		t.Fatalf("expected authentication error on tampered ciphertext")
	}
	if _, err := v2.Decrypt(crypto.EnvelopePrefix + "AAAA"); err == nil {
		t.Fatalf("expected error on truncated envelope")
	}
	if _, err := v2.Decrypt(crypto.EnvelopePrefix + "!!!not-base64!!!"); err == nil {
		t.Fatalf("expected error on malformed base64")
	}

	// 6. Explicit env keys (hex and base64) work without disk, and wrong key rejects decrypt.
	rawKey := make([]byte, 32)
	if _, err := rand.Read(rawKey); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	vHex, err := crypto.NewVault(hex.EncodeToString(rawKey), "")
	if err != nil {
		t.Fatalf("NewVault hex: %v", err)
	}
	vB64, err := crypto.NewVault(base64.StdEncoding.EncodeToString(rawKey), "")
	if err != nil {
		t.Fatalf("NewVault base64: %v", err)
	}
	ctEnv, err := vHex.Encrypt("r2-secret-key")
	if err != nil {
		t.Fatalf("vHex.Encrypt: %v", err)
	}
	if dec, err := vB64.Decrypt(ctEnv); err != nil || dec != "r2-secret-key" {
		t.Fatalf("vB64.Decrypt got %q (err=%v)", dec, err)
	}
	if _, err := v2.Decrypt(ctEnv); err == nil {
		t.Fatalf("expected wrong-key decrypt to fail")
	}
	if _, err := crypto.NewVault("too-short", ""); err == nil {
		t.Fatalf("expected invalid env key to fail")
	}
}
