package dto

import "time"

// ResetOwnAccountRequest confirms a self-service reset: the email must match
// the session's account.
type ResetOwnAccountRequest struct {
	ConfirmEmail string `json:"confirm_email" binding:"required,email"`
}

// ResetAccountResponse reports what the reset destroyed. Shared vaults are
// untouched: a team admin re-shares them to the new keypair.
type ResetAccountResponse struct {
	Email           string `json:"email"`
	VaultsDeleted   int64  `json:"vaults_deleted"`
	PasskeysDeleted int64  `json:"passkeys_deleted"`
	DevicesRevoked  int64  `json:"devices_revoked"`
}

// ResetRequestResponse is returned to the admin who mailed a reset link and,
// by the public link lookup, to the user about to confirm it.
type ResetRequestResponse struct {
	Email       string    `json:"email"`
	RequestedBy string    `json:"requested_by"`
	ExpiresAt   time.Time `json:"expires_at"`
}
