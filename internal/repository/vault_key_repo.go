package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/masorange/maspassword/internal/models"
)

var ErrVaultKeyNotFound = errors.New("vault key not found")

// inTeamOfVault: user $user belongs to a team that has vault v.
const inTeamOfVault = `EXISTS (
	SELECT 1 FROM team_members tm
	 WHERE tm.user_id = %[1]s
	   AND (tm.team_id = v.team_id
	        OR tm.team_id IN (SELECT vt.team_id FROM vault_teams vt WHERE vt.vault_id = v.id)))`

// vaultKeyUsable: a vault key held by user $user still counts for vault v. In a
// team vault it stops counting when its holder leaves the team.
const vaultKeyUsable = `(
	v.owner_id = %[1]s
	OR (v.team_id IS NULL AND NOT EXISTS (SELECT 1 FROM vault_teams vt WHERE vt.vault_id = v.id))
	OR ` + inTeamOfVault + `)`

type VaultKeyRepository interface {
	Create(ctx context.Context, vk *models.VaultKey) error
	CreateBatch(ctx context.Context, vaultKeys []models.VaultKey) error
	// GetByVaultAndUser returns the user's key while it still gives access.
	GetByVaultAndUser(ctx context.Context, vaultID, userID uuid.UUID) (*models.VaultKey, error)
	DeleteByVaultAndUser(ctx context.Context, vaultID, userID uuid.UUID) error
	ListByVault(ctx context.Context, vaultID uuid.UUID) ([]models.VaultKey, error)
}

type vaultKeyRepo struct {
	db *sqlx.DB
}

func NewVaultKeyRepository(db *sqlx.DB) VaultKeyRepository {
	return &vaultKeyRepo{db: db}
}

func (r *vaultKeyRepo) Create(ctx context.Context, vk *models.VaultKey) error {
	query := `INSERT INTO vault_keys (vault_id, user_id, encrypted_vault_key)
	           VALUES ($1, $2, $3)
	           RETURNING id, created_at`
	err := r.db.QueryRowContext(ctx, query, vk.VaultID, vk.UserID, vk.EncryptedVaultKey).
		Scan(&vk.ID, &vk.CreatedAt)
	if err != nil {
		return fmt.Errorf("creating vault key: %w", err)
	}
	return nil
}

func (r *vaultKeyRepo) CreateBatch(ctx context.Context, vaultKeys []models.VaultKey) error {
	for i := range vaultKeys {
		if err := r.Create(ctx, &vaultKeys[i]); err != nil {
			return err
		}
	}
	return nil
}

func (r *vaultKeyRepo) GetByVaultAndUser(ctx context.Context, vaultID, userID uuid.UUID) (*models.VaultKey, error) {
	var vk models.VaultKey
	err := r.db.GetContext(ctx, &vk, `
		SELECT vk.* FROM vault_keys vk JOIN vaults v ON v.id = vk.vault_id
		 WHERE vk.vault_id = $1 AND vk.user_id = $2 AND `+fmt.Sprintf(vaultKeyUsable, "$2"), vaultID, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrVaultKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("getting vault key: %w", err)
	}
	return &vk, nil
}

func (r *vaultKeyRepo) DeleteByVaultAndUser(ctx context.Context, vaultID, userID uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM vault_keys WHERE vault_id = $1 AND user_id = $2", vaultID, userID)
	if err != nil {
		return fmt.Errorf("deleting vault key: %w", err)
	}
	return nil
}

func (r *vaultKeyRepo) ListByVault(ctx context.Context, vaultID uuid.UUID) ([]models.VaultKey, error) {
	var vks []models.VaultKey
	err := r.db.SelectContext(ctx, &vks, "SELECT * FROM vault_keys WHERE vault_id = $1 ORDER BY created_at ASC", vaultID)
	if err != nil {
		return nil, fmt.Errorf("listing vault keys: %w", err)
	}
	return vks, nil
}
