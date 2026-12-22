package dto

import "time"

// CreateIntegrationKeyRequest is the body of POST /api/integration-keys. The
// client generates the id and the secret, so the plaintext key never reaches
// the server: it gets the hash of the auth half and the vault keys already
// wrapped under the encryption half.
type CreateIntegrationKeyRequest struct {
	ID        string                 `json:"id" binding:"required"`
	Name      string                 `json:"name" binding:"required"`
	AuthHash  string                 `json:"auth_hash" binding:"required"`
	Access    string                 `json:"access" binding:"required"`
	ExpiresAt *time.Time             `json:"expires_at"`
	Vaults    []IntegrationVaultItem `json:"vaults" binding:"required"`
}

type IntegrationVaultItem struct {
	VaultID           string `json:"vault_id" binding:"required"`
	EncryptedVaultKey string `json:"encrypted_vault_key" binding:"required"`
}

// IntegrationKeyResponse is one key in GET /api/integration-keys.
type IntegrationKeyResponse struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Access     string     `json:"access"`
	VaultIDs   []string   `json:"vault_ids"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

// IntegrationSelfResponse is GET /api/v1/me: what the calling key is and the
// vaults it opens right now.
type IntegrationSelfResponse struct {
	ID        string                `json:"id"`
	Name      string                `json:"name"`
	Access    string                `json:"access"`
	ExpiresAt *time.Time            `json:"expires_at"`
	Vaults    []IntegrationVaultKey `json:"vaults"`
}

type IntegrationVaultKey struct {
	ID                string `json:"id"`
	NameEncrypted     string `json:"name_encrypted"`
	EncryptedVaultKey string `json:"encrypted_vault_key"`
}

// VaultRekey carries every ciphertext of a personal vault. GET returns it as
// stored; POST sends it back re-encrypted under the vault's new own key,
// together with that key wrapped for the owner (RSA).
type VaultRekey struct {
	EncryptedVaultKey string              `json:"encrypted_vault_key,omitempty"`
	NameEncrypted     string              `json:"name_encrypted" binding:"required"`
	Items             []VaultRekeyItem    `json:"items"`
	History           []VaultRekeyHistory `json:"history"`
}

type VaultRekeyItem struct {
	ID            string `json:"id" db:"id"`
	Version       int    `json:"version" db:"version"`
	DataEncrypted string `json:"data_encrypted" db:"data_encrypted"`
}

type VaultRekeyHistory struct {
	ID            string `json:"id" db:"id"`
	DataEncrypted string `json:"data_encrypted" db:"data_encrypted"`
}
