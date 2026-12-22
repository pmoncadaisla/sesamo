package repository

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
)

// ResetSummary counts what a reset destroyed, for the audit trail and the
// confirmation the client shows.
type ResetSummary struct {
	VaultsDeleted   int64 `json:"vaults_deleted"`
	PasskeysDeleted int64 `json:"passkeys_deleted"`
	DevicesRevoked  int64 `json:"devices_revoked"`
}

// AccountResetRepository wipes everything that depended on a forgotten master
// password, in one transaction. Under zero-knowledge the server never held the
// key, so this is the only thing it can do: discard what is unrecoverable and
// leave the account ready for a fresh setup-encryption.
type AccountResetRepository interface {
	// ResetAccount:
	//   - deletes the user's vaults that nobody else can open (no other user
	//     holds a vault key) — items, history, share links go with them;
	//   - deletes every vault key wrapped for the user (they were encrypted to
	//     the old RSA public key). Team vaults stay: a team admin re-shares
	//     them to the new public key through the pending-vault-keys flow;
	//   - deletes login passkeys (they wrap the old encryption key) and
	//     revokes device tokens;
	//   - clears SRP credentials, keypair and recovery blob, so the account is
	//     back to the "encryption not set up" state.
	// Team memberships, teams and the display name survive.
	ResetAccount(ctx context.Context, userID uuid.UUID) (*ResetSummary, error)
}

type accountResetRepo struct {
	db *sqlx.DB
}

func NewAccountResetRepository(db *sqlx.DB) AccountResetRepository {
	return &accountResetRepo{db: db}
}

func (r *accountResetRepo) ResetAccount(ctx context.Context, userID uuid.UUID) (*ResetSummary, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("beginning reset transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck — no-op after Commit

	// Lock the row so two concurrent resets (or a reset racing a setup) serialize.
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT true FROM users WHERE id = $1 FOR UPDATE", userID).Scan(&exists); err != nil {
		return nil, ErrUserNotFound
	}

	summary := &ResetSummary{}

	// Vaults owned by the user that no other user can open. Cascades take
	// items, item_history, vault_keys, vault_teams and share_links.
	res, err := tx.ExecContext(ctx, `
		DELETE FROM vaults v
		 WHERE v.owner_id = $1
		   AND NOT EXISTS (
		         SELECT 1 FROM vault_keys vk
		          WHERE vk.vault_id = v.id AND vk.user_id <> $1)`, userID)
	if err != nil {
		return nil, fmt.Errorf("deleting unrecoverable vaults: %w", err)
	}
	summary.VaultsDeleted, _ = res.RowsAffected()

	if _, err := tx.ExecContext(ctx, "DELETE FROM vault_keys WHERE user_id = $1", userID); err != nil {
		return nil, fmt.Errorf("deleting vault keys: %w", err)
	}

	res, err = tx.ExecContext(ctx, "DELETE FROM user_passkeys WHERE user_id = $1", userID)
	if err != nil {
		return nil, fmt.Errorf("deleting passkeys: %w", err)
	}
	summary.PasskeysDeleted, _ = res.RowsAffected()

	res, err = tx.ExecContext(ctx, "UPDATE device_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", userID)
	if err != nil {
		return nil, fmt.Errorf("revoking device tokens: %w", err)
	}
	summary.DevicesRevoked, _ = res.RowsAffected()

	// Integration keys hold wrapped vault keys: drop the grants, keep the rows
	// (revoked) so the user can still see what existed.
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM integration_key_vaults
		 WHERE key_id IN (SELECT id FROM integration_keys WHERE user_id = $1)`, userID); err != nil {
		return nil, fmt.Errorf("deleting integration key grants: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE integration_keys SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", userID); err != nil {
		return nil, fmt.Errorf("revoking integration keys: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE users
		   SET srp_salt = NULL, srp_verifier = NULL,
		       public_key = NULL, encrypted_private_key = NULL,
		       recovery_encrypted_private_key = NULL,
		       updated_at = now()
		 WHERE id = $1`, userID); err != nil {
		return nil, fmt.Errorf("clearing credentials: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing reset: %w", err)
	}
	return summary, nil
}
