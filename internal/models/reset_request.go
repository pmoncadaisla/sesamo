package models

import (
	"time"

	"github.com/google/uuid"
)

// AccountResetRequest is a pending admin-initiated reset: the admin asked, the
// user has to confirm from the emailed link. TokenHash is the SHA-256 of the
// link token; the token itself is only ever in the email.
type AccountResetRequest struct {
	ID          uuid.UUID  `db:"id"`
	UserID      uuid.UUID  `db:"user_id"`
	RequestedBy *uuid.UUID `db:"requested_by"`
	TokenHash   string     `db:"token_hash"`
	CreatedAt   time.Time  `db:"created_at"`
	ExpiresAt   time.Time  `db:"expires_at"`
	UsedAt      *time.Time `db:"used_at"`
	CancelledAt *time.Time `db:"cancelled_at"`
}

// Open reports whether the request can still be confirmed.
func (r *AccountResetRequest) Open(now time.Time) bool {
	return r.UsedAt == nil && r.CancelledAt == nil && now.Before(r.ExpiresAt)
}
