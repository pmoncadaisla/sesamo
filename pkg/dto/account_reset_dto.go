package dto

// ResetOwnAccountRequest confirms a self-service reset: the email must match
// the session's account.
type ResetOwnAccountRequest struct {
	ConfirmEmail string `json:"confirm_email" binding:"required,email"`
}

// AdminResetAccountRequest names the account an administrator resets.
type AdminResetAccountRequest struct {
	Email string `json:"email" binding:"required,email"`
}

// ResetAccountResponse reports what the reset destroyed. Shared vaults are
// untouched: a team admin re-shares them to the new keypair.
type ResetAccountResponse struct {
	Email           string `json:"email"`
	VaultsDeleted   int64  `json:"vaults_deleted"`
	PasskeysDeleted int64  `json:"passkeys_deleted"`
	DevicesRevoked  int64  `json:"devices_revoked"`
}
