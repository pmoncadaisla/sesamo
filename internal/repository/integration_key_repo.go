package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
	"github.com/masorange/maspassword/internal/models"
)

var (
	ErrIntegrationKeyNotFound = errors.New("integration key not found")
	ErrIntegrationKeyExists   = errors.New("integration key id already in use")
	// ErrVaultNotGrantable: the user cannot open the vault, or it does not exist.
	ErrVaultNotGrantable = errors.New("vault not accessible")
	// ErrVaultNeedsOwnKey: a personal vault still under the master-derived key.
	ErrVaultNeedsOwnKey = errors.New("vault has no key of its own")
)

// vaultOpenableBy is the condition under which user $user may open vault v
// today. It is evaluated on every integration request, so a key stops working
// for a team vault as soon as its creator leaves the team.
const vaultOpenableBy = `(
	v.owner_id = %[1]s
	OR (
		EXISTS (SELECT 1 FROM vault_keys vk WHERE vk.vault_id = v.id AND vk.user_id = %[1]s)
		AND ` + inTeamOfVault + `
	)
)`

type IntegrationKeyRepository interface {
	// Create stores the key and its grants atomically, checking that the user
	// can open every vault and that each one has a key of its own.
	Create(ctx context.Context, key *models.IntegrationKey, grants []models.IntegrationGrant) error
	GetByID(ctx context.Context, id uuid.UUID) (*models.IntegrationKey, error)
	ListByUser(ctx context.Context, userID uuid.UUID) ([]models.IntegrationKey, error)
	// GrantedVaultIDs maps each key of the user to the vaults it was granted.
	GrantedVaultIDs(ctx context.Context, userID uuid.UUID) (map[uuid.UUID][]uuid.UUID, error)
	// ActiveGrants lists the vaults the key can open right now.
	ActiveGrants(ctx context.Context, keyID uuid.UUID) ([]models.IntegrationGrant, error)
	// CanOpen reports whether the key can open the vault right now.
	CanOpen(ctx context.Context, keyID, vaultID uuid.UUID) (bool, error)
	// Revoke is owner-scoped and idempotent. It also deletes the wrapped keys.
	Revoke(ctx context.Context, id, userID uuid.UUID) error
	TouchLastUsed(ctx context.Context, id uuid.UUID) error
}

type integrationKeyRepo struct {
	db *sqlx.DB
}

func NewIntegrationKeyRepository(db *sqlx.DB) IntegrationKeyRepository {
	return &integrationKeyRepo{db: db}
}

func (r *integrationKeyRepo) Create(ctx context.Context, key *models.IntegrationKey, grants []models.IntegrationGrant) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning integration key transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck — no-op after Commit

	err = tx.QueryRowContext(ctx, `
		INSERT INTO integration_keys (id, user_id, name, auth_hash, access, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at`,
		key.ID, key.UserID, key.Name, key.AuthHash, key.Access, key.ExpiresAt).Scan(&key.CreatedAt)
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return ErrIntegrationKeyExists
	}
	if err != nil {
		return fmt.Errorf("creating integration key: %w", err)
	}

	for _, g := range grants {
		var ownKey bool
		err := tx.QueryRowContext(ctx, `
			SELECT v.team_id IS NOT NULL OR `+personalOwnKey+` FROM vaults v
			 WHERE v.id = $1 AND `+fmt.Sprintf(vaultOpenableBy, "$2")+` FOR SHARE OF v`,
			g.VaultID, key.UserID).Scan(&ownKey)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrVaultNotGrantable
		}
		if err != nil {
			return fmt.Errorf("checking vault access: %w", err)
		}
		if !ownKey {
			return ErrVaultNeedsOwnKey
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO integration_key_vaults (key_id, vault_id, encrypted_vault_key) VALUES ($1, $2, $3)`,
			key.ID, g.VaultID, g.EncryptedVaultKey); err != nil {
			return fmt.Errorf("granting vault: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing integration key: %w", err)
	}
	return nil
}

func (r *integrationKeyRepo) GetByID(ctx context.Context, id uuid.UUID) (*models.IntegrationKey, error) {
	var k models.IntegrationKey
	err := r.db.GetContext(ctx, &k, "SELECT * FROM integration_keys WHERE id = $1", id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIntegrationKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("getting integration key: %w", err)
	}
	return &k, nil
}

func (r *integrationKeyRepo) ListByUser(ctx context.Context, userID uuid.UUID) ([]models.IntegrationKey, error) {
	keys := []models.IntegrationKey{}
	if err := r.db.SelectContext(ctx, &keys,
		"SELECT * FROM integration_keys WHERE user_id = $1 ORDER BY created_at DESC", userID); err != nil {
		return nil, fmt.Errorf("listing integration keys: %w", err)
	}
	return keys, nil
}

func (r *integrationKeyRepo) GrantedVaultIDs(ctx context.Context, userID uuid.UUID) (map[uuid.UUID][]uuid.UUID, error) {
	var rows []struct {
		KeyID   uuid.UUID `db:"key_id"`
		VaultID uuid.UUID `db:"vault_id"`
	}
	if err := r.db.SelectContext(ctx, &rows, `
		SELECT g.key_id, g.vault_id FROM integration_key_vaults g
		  JOIN integration_keys k ON k.id = g.key_id
		 WHERE k.user_id = $1`, userID); err != nil {
		return nil, fmt.Errorf("listing integration key vaults: %w", err)
	}
	out := make(map[uuid.UUID][]uuid.UUID)
	for _, row := range rows {
		out[row.KeyID] = append(out[row.KeyID], row.VaultID)
	}
	return out, nil
}

func (r *integrationKeyRepo) ActiveGrants(ctx context.Context, keyID uuid.UUID) ([]models.IntegrationGrant, error) {
	grants := []models.IntegrationGrant{}
	if err := r.db.SelectContext(ctx, &grants, `
		SELECT g.key_id, g.vault_id, v.name_encrypted, g.encrypted_vault_key
		  FROM integration_key_vaults g
		  JOIN integration_keys k ON k.id = g.key_id
		  JOIN vaults v ON v.id = g.vault_id
		 WHERE g.key_id = $1 AND `+fmt.Sprintf(vaultOpenableBy, "k.user_id")+`
		 ORDER BY v.created_at`, keyID); err != nil {
		return nil, fmt.Errorf("listing integration grants: %w", err)
	}
	return grants, nil
}

func (r *integrationKeyRepo) CanOpen(ctx context.Context, keyID, vaultID uuid.UUID) (bool, error) {
	var ok bool
	if err := r.db.GetContext(ctx, &ok, `
		SELECT EXISTS (
			SELECT 1 FROM integration_key_vaults g
			  JOIN integration_keys k ON k.id = g.key_id
			  JOIN vaults v ON v.id = g.vault_id
			 WHERE g.key_id = $1 AND g.vault_id = $2 AND `+fmt.Sprintf(vaultOpenableBy, "k.user_id")+`)`,
		keyID, vaultID); err != nil {
		return false, fmt.Errorf("checking integration grant: %w", err)
	}
	return ok, nil
}

func (r *integrationKeyRepo) Revoke(ctx context.Context, id, userID uuid.UUID) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning revoke transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck — no-op after Commit

	res, err := tx.ExecContext(ctx, `
		UPDATE integration_keys SET revoked_at = COALESCE(revoked_at, now())
		 WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return fmt.Errorf("revoking integration key: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrIntegrationKeyNotFound
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM integration_key_vaults WHERE key_id = $1", id); err != nil {
		return fmt.Errorf("deleting integration key grants: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing revoke: %w", err)
	}
	return nil
}

func (r *integrationKeyRepo) TouchLastUsed(ctx context.Context, id uuid.UUID) error {
	if _, err := r.db.ExecContext(ctx, "UPDATE integration_keys SET last_used_at = now() WHERE id = $1", id); err != nil {
		return fmt.Errorf("updating integration key last_used_at: %w", err)
	}
	return nil
}
