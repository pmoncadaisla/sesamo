// Package sesamo is the client side of the integration API: it turns an
// integration key into decrypted vaults. All cryptography happens here; the
// server only ever sees ciphertext and the derived auth credential.
package sesamo

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/masorange/maspassword/internal/integrationkey"
)

// HKDF labels. web/integrations.js, IntegrationKey.swift and IntegrationKey.kt
// use the same ones: changing them invalidates every key ever issued.
const (
	infoAuth = "sesamo:integration-key:auth:v1"
	infoEnc  = "sesamo:integration-key:enc:v1"
	keyBytes = 32
)

var ErrInvalidKey = errors.New(`invalid integration key: expected "ssk_..." as shown when it was created`)

// Key is a parsed integration key split into its two halves.
type Key struct {
	ID uuid.UUID
	// Credential authenticates against the server.
	Credential string
	enc        []byte
}

// ParseKey derives both halves from the "ssk_<uuid>_<secret>" the user holds.
func ParseKey(secret string) (*Key, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(secret), integrationkey.SecretPrefix)
	if !ok || len(rest) < 38 || rest[36] != '_' {
		return nil, ErrInvalidKey
	}
	id, err := uuid.Parse(rest[:36])
	if err != nil {
		return nil, ErrInvalidKey
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest[37:])
	if err != nil || len(raw) != keyBytes {
		return nil, ErrInvalidKey
	}
	auth, err := hkdf.Key(sha256.New, raw, nil, infoAuth, keyBytes)
	if err != nil {
		return nil, fmt.Errorf("deriving auth half: %w", err)
	}
	enc, err := hkdf.Key(sha256.New, raw, nil, infoEnc, keyBytes)
	if err != nil {
		return nil, fmt.Errorf("deriving encryption half: %w", err)
	}
	return &Key{
		ID:         id,
		Credential: integrationkey.AuthPrefix + id.String() + "_" + base64.RawURLEncoding.EncodeToString(auth),
		enc:        enc,
	}, nil
}

// AuthHash is what the server stores to verify Credential.
func (k *Key) AuthHash() string { return integrationkey.Hash(k.Credential) }

// WrapVaultKey wraps a raw vault key for this integration key.
func (k *Key) WrapVaultKey(vaultKey []byte) (string, error) {
	return Encrypt(k.enc, []byte(base64.StdEncoding.EncodeToString(vaultKey)))
}

// UnwrapVaultKey reverses WrapVaultKey.
func (k *Key) UnwrapVaultKey(wrapped string) ([]byte, error) {
	b64, err := Decrypt(k.enc, wrapped)
	if err != nil {
		return nil, fmt.Errorf("unwrapping vault key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(b64))
	if err != nil || len(raw) != keyBytes {
		return nil, errors.New("unwrapping vault key: malformed key")
	}
	return raw, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt returns base64(iv || AES-256-GCM ciphertext), the format of encrypt()
// in web/crypto.js.
func Encrypt(key, plaintext []byte) (string, error) {
	aead, err := gcm(key)
	if err != nil {
		return "", err
	}
	iv := make([]byte, aead.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(aead.Seal(iv, iv, plaintext, nil)), nil
}

// Decrypt reverses Encrypt.
func Decrypt(key []byte, encoded string) ([]byte, error) {
	aead, err := gcm(key)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) < aead.NonceSize() {
		return nil, errors.New("malformed ciphertext")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	return plain, nil
}
