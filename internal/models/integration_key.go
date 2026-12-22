package models

import (
	"time"

	"github.com/google/uuid"
)

// Access levels of an integration key.
const (
	IntegrationAccessRead  = "read"
	IntegrationAccessWrite = "write"
)

// IntegrationKey lets a machine read (or write) a fixed set of vaults. Only the
// hash of the derived auth credential is stored; see internal/integrationkey.
type IntegrationKey struct {
	ID         uuid.UUID  `db:"id"`
	UserID     uuid.UUID  `db:"user_id"`
	Name       string     `db:"name"`
	AuthHash   string     `db:"auth_hash"`
	Access     string     `db:"access"`
	CreatedAt  time.Time  `db:"created_at"`
	ExpiresAt  *time.Time `db:"expires_at"`
	LastUsedAt *time.Time `db:"last_used_at"`
	RevokedAt  *time.Time `db:"revoked_at"`
}

// IntegrationGrant is one vault an integration key can open: the vault key
// wrapped under the half of the integration key the server never sees.
type IntegrationGrant struct {
	KeyID             uuid.UUID `db:"key_id"`
	VaultID           uuid.UUID `db:"vault_id"`
	NameEncrypted     string    `db:"name_encrypted"`
	EncryptedVaultKey string    `db:"encrypted_vault_key"`
}
