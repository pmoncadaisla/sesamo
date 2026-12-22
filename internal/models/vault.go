package models

import (
	"time"

	"github.com/google/uuid"
)

type Vault struct {
	ID            uuid.UUID  `db:"id" json:"id"`
	OwnerID       uuid.UUID  `db:"owner_id" json:"owner_id"`
	NameEncrypted string     `db:"name_encrypted" json:"name_encrypted"`
	TeamID        *uuid.UUID `db:"team_id" json:"team_id"`
	// HasOwnKey marks a personal vault encrypted under its own key (wrapped for
	// the owner in vault_keys, like team vaults) instead of the owner's
	// master-derived key. Computed; only vault listings fill it in.
	HasOwnKey bool      `db:"has_own_key" json:"has_own_key"`
	CreatedAt time.Time `db:"created_at" json:"created_at"`
	UpdatedAt time.Time `db:"updated_at" json:"updated_at"`
}
