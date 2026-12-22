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
	"github.com/masorange/maspassword/pkg/dto"
)

var (
	// ErrVaultNotRekeyable: not a personal vault of this user.
	ErrVaultNotRekeyable = errors.New("not a personal vault of this user")
	// ErrVaultAlreadyRekeyed: the vault has its own key already.
	ErrVaultAlreadyRekeyed = errors.New("vault already has its own key")
)

// VaultRekeyRepository moves a personal vault from the owner's master-derived
// key to a key of its own. The client does all the cryptography; the server
// swaps every ciphertext in one transaction, or none.
type VaultRekeyRepository interface {
	Snapshot(ctx context.Context, userID, vaultID uuid.UUID) (*dto.VaultRekey, error)
	// Apply fails with ErrVersionConflict when the vault changed since the
	// snapshot, so an edit made meanwhile is never overwritten.
	Apply(ctx context.Context, userID, vaultID uuid.UUID, req dto.VaultRekey) error
}

type vaultRekeyRepo struct {
	db *sqlx.DB
}

func NewVaultRekeyRepository(db *sqlx.DB) VaultRekeyRepository {
	return &vaultRekeyRepo{db: db}
}

func (r *vaultRekeyRepo) Snapshot(ctx context.Context, userID, vaultID uuid.UUID) (*dto.VaultRekey, error) {
	tx, err := r.db.BeginTxx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("beginning rekey snapshot: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck — read only
	return loadRekey(ctx, tx, userID, vaultID, false)
}

// loadRekey reads the current ciphertexts, locking them when lock is set.
func loadRekey(ctx context.Context, tx *sqlx.Tx, userID, vaultID uuid.UUID, lock bool) (*dto.VaultRekey, error) {
	forUpdate, forUpdateOfH := "", ""
	if lock {
		forUpdate, forUpdateOfH = " FOR UPDATE", " FOR UPDATE OF h"
	}

	var vault models.Vault
	err := tx.GetContext(ctx, &vault, "SELECT * FROM vaults WHERE id = $1"+forUpdate, vaultID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrVaultNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("loading vault: %w", err)
	}
	if vault.OwnerID != userID || vault.TeamID != nil {
		return nil, ErrVaultNotRekeyable
	}
	var ownKey bool
	if err := tx.GetContext(ctx, &ownKey, "SELECT "+personalOwnKey+" FROM vaults v WHERE v.id = $1", vaultID); err != nil {
		return nil, fmt.Errorf("checking vault key: %w", err)
	}
	if ownKey {
		return nil, ErrVaultAlreadyRekeyed
	}

	out := &dto.VaultRekey{
		NameEncrypted: vault.NameEncrypted,
		Items:         []dto.VaultRekeyItem{},
		History:       []dto.VaultRekeyHistory{},
	}
	if err := tx.SelectContext(ctx, &out.Items,
		"SELECT id, version, data_encrypted FROM items WHERE vault_id = $1 ORDER BY id"+forUpdate, vaultID); err != nil {
		return nil, fmt.Errorf("loading items: %w", err)
	}
	if err := tx.SelectContext(ctx, &out.History, `
		SELECT h.id, h.data_encrypted FROM item_history h
		  JOIN items i ON i.id = h.item_id
		 WHERE i.vault_id = $1 ORDER BY h.id`+forUpdateOfH, vaultID); err != nil {
		return nil, fmt.Errorf("loading item history: %w", err)
	}
	return out, nil
}

func (r *vaultRekeyRepo) Apply(ctx context.Context, userID, vaultID uuid.UUID, req dto.VaultRekey) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning rekey: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck — no-op after Commit

	current, err := loadRekey(ctx, tx, userID, vaultID, true)
	if err != nil {
		return err
	}

	// The request must cover exactly what is stored, at the same versions. A
	// missing row would stay under the old key and become unreadable.
	versions := make(map[string]int, len(current.Items))
	for _, it := range current.Items {
		versions[it.ID] = it.Version
	}
	itemIDs, itemData := make([]string, 0, len(req.Items)), make([]string, 0, len(req.Items))
	for _, it := range req.Items {
		if v, ok := versions[it.ID]; !ok || v != it.Version || it.DataEncrypted == "" {
			return ErrVersionConflict
		}
		delete(versions, it.ID)
		itemIDs, itemData = append(itemIDs, it.ID), append(itemData, it.DataEncrypted)
	}
	pending := make(map[string]bool, len(current.History))
	for _, h := range current.History {
		pending[h.ID] = true
	}
	histIDs, histData := make([]string, 0, len(req.History)), make([]string, 0, len(req.History))
	for _, h := range req.History {
		if !pending[h.ID] || h.DataEncrypted == "" {
			return ErrVersionConflict
		}
		delete(pending, h.ID)
		histIDs, histData = append(histIDs, h.ID), append(histData, h.DataEncrypted)
	}
	if len(versions) != 0 || len(pending) != 0 {
		return ErrVersionConflict
	}

	// Bumping the version makes any client still holding the old key fail its
	// next update with a conflict instead of writing under the wrong key.
	if _, err := tx.ExecContext(ctx, `
		UPDATE items i SET data_encrypted = n.data, version = i.version + 1
		  FROM unnest($1::uuid[], $2::text[]) AS n(id, data) WHERE i.id = n.id`,
		pq.Array(itemIDs), pq.Array(itemData)); err != nil {
		return fmt.Errorf("rewriting items: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE item_history h SET data_encrypted = n.data
		  FROM unnest($1::uuid[], $2::text[]) AS n(id, data) WHERE h.id = n.id`,
		pq.Array(histIDs), pq.Array(histData)); err != nil {
		return fmt.Errorf("rewriting item history: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO vault_keys (vault_id, user_id, encrypted_vault_key) VALUES ($1, $2, $3)`,
		vaultID, userID, req.EncryptedVaultKey); err != nil {
		return fmt.Errorf("storing vault key: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		"UPDATE vaults SET name_encrypted = $1, updated_at = now() WHERE id = $2",
		req.NameEncrypted, vaultID); err != nil {
		return fmt.Errorf("updating vault: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing rekey: %w", err)
	}
	return nil
}
