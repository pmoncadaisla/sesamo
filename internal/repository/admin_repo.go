package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/masorange/maspassword/internal/models"
)

var ErrResetRequestNotFound = errors.New("reset request not found")

// AdminUserRow is one line of the admin user list. Counts are metadata the
// server already has; no content is involved.
type AdminUserRow struct {
	ID              uuid.UUID  `db:"id" json:"id"`
	Email           string     `db:"email" json:"email"`
	KeyEmail        string     `db:"key_email" json:"-"` // see models.User.Email
	DisplayName     string     `db:"display_name" json:"display_name"`
	CreatedAt       time.Time  `db:"created_at" json:"created_at"`
	EncryptionSetup bool       `db:"encryption_setup" json:"encryption_setup"`
	TeamCount       int        `db:"team_count" json:"team_count"`
	VaultCount      int        `db:"vault_count" json:"vault_count"`
	PasskeyCount    int        `db:"passkey_count" json:"passkey_count"`
	DeviceCount     int        `db:"device_count" json:"device_count"`
	LastActivityAt  *time.Time `db:"last_activity_at" json:"last_activity_at"`
	PendingResetAt  *time.Time `db:"pending_reset_at" json:"pending_reset_at"`
	IsAdmin         bool       `json:"is_admin"` // filled by the handler from ADMIN_EMAILS
}

// MonthCount is one bucket of a per-month series (Month = first day, UTC).
type MonthCount struct {
	Month time.Time `db:"month" json:"month"`
	Count int       `db:"count" json:"count"`
}

// AnalyticsSnapshot is what the server can count without reading anything it
// cannot read anyway: rows, not contents.
type AnalyticsSnapshot struct {
	UsersTotal       int `db:"users_total" json:"users_total"`
	UsersSetUp       int `db:"users_set_up" json:"users_set_up"`
	UsersActive30d   int `db:"users_active_30d" json:"users_active_30d"`
	VaultsPersonal   int `db:"vaults_personal" json:"vaults_personal"`
	VaultsTeam       int `db:"vaults_team" json:"vaults_team"`
	ItemsTotal       int `db:"items_total" json:"items_total"`
	ItemsUpdated30d  int `db:"items_updated_30d" json:"items_updated_30d"`
	TeamsTotal       int `db:"teams_total" json:"teams_total"`
	PasskeysTotal    int `db:"passkeys_total" json:"passkeys_total"`
	DevicesActive    int `db:"devices_active" json:"devices_active"`
	ShareLinksActive int `db:"share_links_active" json:"share_links_active"`

	SignupsByMonth []MonthCount `json:"signups_by_month"`
	ItemsByMonth   []MonthCount `json:"items_by_month"`
}

// AdminRepository backs the admin panel: user directory, usage counters and
// the pending reset requests an admin sends out.
type AdminRepository interface {
	ListUsers(ctx context.Context) ([]AdminUserRow, error)
	Analytics(ctx context.Context) (*AnalyticsSnapshot, error)

	// CreateResetRequest stores a new request and cancels any other open one
	// for the same user, so exactly one link is valid at a time.
	CreateResetRequest(ctx context.Context, req *models.AccountResetRequest) error
	GetResetRequestByHash(ctx context.Context, tokenHash string) (*models.AccountResetRequest, error)
	MarkResetRequestUsed(ctx context.Context, id uuid.UUID) error
}

type adminRepo struct {
	db *sqlx.DB
}

func NewAdminRepository(db *sqlx.DB) AdminRepository {
	return &adminRepo{db: db}
}

func (r *adminRepo) ListUsers(ctx context.Context) ([]AdminUserRow, error) {
	var rows []AdminUserRow
	query := `
		SELECT u.id, COALESCE(l.email, u.email) AS email, u.email AS key_email, u.display_name, u.created_at,
		       (u.public_key IS NOT NULL AND u.encrypted_private_key IS NOT NULL) AS encryption_setup,
		       (SELECT count(*) FROM team_members tm WHERE tm.user_id = u.id)               AS team_count,
		       (SELECT count(*) FROM vaults v WHERE v.owner_id = u.id)                       AS vault_count,
		       (SELECT count(*) FROM user_passkeys p WHERE p.user_id = u.id)                 AS passkey_count,
		       (SELECT count(*) FROM device_tokens d WHERE d.user_id = u.id AND d.revoked_at IS NULL) AS device_count,
		       (SELECT max(i.updated_at) FROM items i WHERE i.updated_by = u.id)             AS last_activity_at,
		       (SELECT max(rr.created_at) FROM account_reset_requests rr
		         WHERE rr.user_id = u.id AND rr.used_at IS NULL AND rr.cancelled_at IS NULL
		           AND rr.expires_at > now())                                                AS pending_reset_at
		  FROM users u
		  LEFT JOIN user_login_emails l ON l.user_id = u.id
		 ORDER BY u.created_at ASC`
	if err := r.db.SelectContext(ctx, &rows, query); err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	return rows, nil
}

func (r *adminRepo) Analytics(ctx context.Context) (*AnalyticsSnapshot, error) {
	var snap AnalyticsSnapshot
	totals := `
		SELECT
		  (SELECT count(*) FROM users)                                                              AS users_total,
		  (SELECT count(*) FROM users WHERE public_key IS NOT NULL AND encrypted_private_key IS NOT NULL) AS users_set_up,
		  (SELECT count(DISTINCT updated_by) FROM items WHERE updated_by IS NOT NULL AND updated_at > now() - interval '30 days') AS users_active_30d,
		  (SELECT count(*) FROM vaults WHERE team_id IS NULL)                                      AS vaults_personal,
		  (SELECT count(*) FROM vaults WHERE team_id IS NOT NULL)                                  AS vaults_team,
		  (SELECT count(*) FROM items)                                                              AS items_total,
		  (SELECT count(*) FROM items WHERE updated_at > now() - interval '30 days')                AS items_updated_30d,
		  (SELECT count(*) FROM teams)                                                              AS teams_total,
		  (SELECT count(*) FROM user_passkeys)                                                      AS passkeys_total,
		  (SELECT count(*) FROM device_tokens WHERE revoked_at IS NULL)                             AS devices_active,
		  (SELECT count(*) FROM share_links WHERE redeemed_at IS NULL AND expires_at > now())        AS share_links_active`
	if err := r.db.GetContext(ctx, &snap, totals); err != nil {
		return nil, fmt.Errorf("counting analytics totals: %w", err)
	}

	byMonth := func(table string) ([]MonthCount, error) {
		var out []MonthCount
		q := fmt.Sprintf(`
			SELECT date_trunc('month', created_at) AS month, count(*) AS count
			  FROM %s
			 WHERE created_at >= date_trunc('month', now()) - interval '11 months'
			 GROUP BY 1 ORDER BY 1`, table)
		if err := r.db.SelectContext(ctx, &out, q); err != nil {
			return nil, fmt.Errorf("counting %s by month: %w", table, err)
		}
		return fillMonths(out, time.Now().UTC(), 12), nil
	}
	var err error
	if snap.SignupsByMonth, err = byMonth("users"); err != nil {
		return nil, err
	}
	if snap.ItemsByMonth, err = byMonth("items"); err != nil {
		return nil, err
	}
	return &snap, nil
}

// fillMonths returns exactly `months` buckets ending at the current month,
// zero-filling the ones the query did not return so the chart axis is regular.
func fillMonths(got []MonthCount, now time.Time, months int) []MonthCount {
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -(months - 1), 0)
	byKey := make(map[string]int, len(got))
	for _, g := range got {
		byKey[g.Month.UTC().Format("2006-01")] = g.Count
	}
	out := make([]MonthCount, 0, months)
	for i := 0; i < months; i++ {
		m := first.AddDate(0, i, 0)
		out = append(out, MonthCount{Month: m, Count: byKey[m.Format("2006-01")]})
	}
	return out
}

func (r *adminRepo) CreateResetRequest(ctx context.Context, req *models.AccountResetRequest) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning reset-request transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.ExecContext(ctx, `
		UPDATE account_reset_requests SET cancelled_at = now()
		 WHERE user_id = $1 AND used_at IS NULL AND cancelled_at IS NULL`, req.UserID); err != nil {
		return fmt.Errorf("cancelling previous reset requests: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO account_reset_requests (user_id, requested_by, token_hash, expires_at)
		VALUES ($1, $2, $3, $4) RETURNING id, created_at`,
		req.UserID, req.RequestedBy, req.TokenHash, req.ExpiresAt).Scan(&req.ID, &req.CreatedAt); err != nil {
		return fmt.Errorf("creating reset request: %w", err)
	}
	return tx.Commit()
}

func (r *adminRepo) GetResetRequestByHash(ctx context.Context, tokenHash string) (*models.AccountResetRequest, error) {
	var req models.AccountResetRequest
	err := r.db.GetContext(ctx, &req, `SELECT * FROM account_reset_requests WHERE token_hash = $1`, tokenHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrResetRequestNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("getting reset request: %w", err)
	}
	return &req, nil
}

func (r *adminRepo) MarkResetRequestUsed(ctx context.Context, id uuid.UUID) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE account_reset_requests SET used_at = now()
		 WHERE id = $1 AND used_at IS NULL AND cancelled_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("marking reset request used: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrResetRequestNotFound
	}
	return nil
}
