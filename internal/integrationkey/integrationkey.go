// Package integrationkey parses and verifies the credentials integrations
// (CLI, REST gateway, MCP server) present to the API.
//
// The user holds one secret, "ssk_<uuid>_<base64url(32 bytes)>". Clients derive
// two independent halves from it with HKDF-SHA256:
//
//   - the auth half, sent to the server as "ssa_<uuid>_<base64url(32 bytes)>".
//     The server stores only hex(SHA-256(...)) of it;
//   - the encryption half, which unwraps the granted vault keys and never
//     leaves the client.
//
// The server therefore authenticates a key and knows which vaults it covers,
// and still cannot decrypt anything. A full "ssk_" secret arriving here is a
// client mistake and is refused, so nobody builds on top of leaking it.
package integrationkey

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	"github.com/google/uuid"
)

const (
	// SecretPrefix marks the full secret the user keeps. Never valid on the wire.
	SecretPrefix = "ssk_"
	// AuthPrefix marks the derived credential sent to the server.
	AuthPrefix = "ssa_"

	// encodedLen is len(base64url(32 bytes)) without padding.
	encodedLen = 43
)

// Hash returns hex(SHA-256(auth credential)), the only form ever persisted.
func Hash(credential string) string {
	sum := sha256.Sum256([]byte(credential))
	return hex.EncodeToString(sum[:])
}

// ValidHash reports whether h looks like the output of Hash.
func ValidHash(h string) bool {
	if len(h) != sha256.Size*2 || strings.ToLower(h) != h {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

// HashEqual compares two hashes in constant time.
func HashEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ParseID extracts the key id from an auth credential. The split is positional
// because the base64url part may itself contain underscores.
func ParseID(credential string) (uuid.UUID, bool) {
	rest, ok := strings.CutPrefix(credential, AuthPrefix)
	if !ok || len(rest) != 36+1+encodedLen || rest[36] != '_' {
		return uuid.Nil, false
	}
	id, err := uuid.Parse(rest[:36])
	return id, err == nil
}
