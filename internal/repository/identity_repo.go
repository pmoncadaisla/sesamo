package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/masorange/maspassword/internal/models"
)

// ErrIdentityConflict: the email belongs to an account already tied to someone
// else at the same identity provider.
var ErrIdentityConflict = errors.New("the account is tied to another identity")

// Identity is who an identity provider says is signing in.
type Identity struct {
	Issuer  string
	Subject string
	Email   string
}

// SignIn tells what resolving an identity did.
type SignIn struct {
	User *models.User
	// Created: this call created the account.
	Created bool
	// Linked: this call tied the identity to the account.
	Linked bool
	// PreviousEmail is set when the provider reports a new address for a known
	// identity and the account now carries it.
	PreviousEmail string
}

// ResolveIdentity finds the account of an identity: by its subject first, and
// by email only the first time, tying the two from then on. With allowCreate
// off, an unknown identity with an unknown email gets ErrUserNotFound.
func (r *userRepo) ResolveIdentity(ctx context.Context, id Identity, allowCreate bool) (*SignIn, error) {
	if id.Issuer == "" || id.Subject == "" || id.Email == "" {
		return nil, fmt.Errorf("incomplete identity")
	}
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("beginning sign-in: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck — no-op after Commit

	// Two first sign-ins of the same person at once must not race each other.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", strings.ToLower(id.Email)); err != nil {
		return nil, fmt.Errorf("locking sign-in: %w", err)
	}

	res := &SignIn{}
	var userID uuid.UUID
	err = tx.GetContext(ctx, &userID, "SELECT user_id FROM user_identities WHERE issuer = $1 AND subject = $2", id.Issuer, id.Subject)
	switch {
	case err == nil:
		user, err := getUserByID(ctx, tx, userID)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(user.CurrentEmail(), id.Email) {
			res.PreviousEmail = user.CurrentEmail()
			if err := setLoginEmail(ctx, tx, user, id.Email); err != nil {
				return nil, err
			}
		}
	case errors.Is(err, sql.ErrNoRows):
		user, err := getUserByEmail(ctx, tx, id.Email)
		if errors.Is(err, ErrUserNotFound) {
			if !allowCreate {
				return nil, ErrUserNotFound
			}
			user = &models.User{Email: id.Email}
			if err := tx.QueryRowxContext(ctx, "INSERT INTO users (email) VALUES ($1) RETURNING id", id.Email).Scan(&user.ID); err != nil {
				return nil, fmt.Errorf("creating user: %w", err)
			}
			res.Created = true
		} else if err != nil {
			return nil, err
		}
		tied, err := tx.ExecContext(ctx, `
			INSERT INTO user_identities (issuer, subject, user_id) VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING`, id.Issuer, id.Subject, user.ID)
		if err != nil {
			return nil, fmt.Errorf("storing identity: %w", err)
		}
		if n, _ := tied.RowsAffected(); n == 0 {
			return nil, ErrIdentityConflict
		}
		userID, res.Linked = user.ID, true
	default:
		return nil, fmt.Errorf("looking up identity: %w", err)
	}

	if res.User, err = getUserByID(ctx, tx, userID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("committing sign-in: %w", err)
	}
	return res, nil
}

// setLoginEmail records the address the provider now reports for user. The
// provider is the authority on who holds it today, so an older record of the
// same address on another account gives way.
func setLoginEmail(ctx context.Context, tx *sqlx.Tx, user *models.User, email string) error {
	email = strings.ToLower(email)
	if _, err := tx.ExecContext(ctx, "DELETE FROM user_login_emails WHERE user_id = $1 OR email = $2", user.ID, email); err != nil {
		return fmt.Errorf("clearing login email: %w", err)
	}
	if strings.EqualFold(user.Email, email) {
		return nil // back to the original address
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO user_login_emails (user_id, email) VALUES ($1, $2)", user.ID, email); err != nil {
		return fmt.Errorf("storing login email: %w", err)
	}
	return nil
}
