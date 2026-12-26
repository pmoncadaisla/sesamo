package models

import (
	"time"

	"github.com/google/uuid"
)

type User struct {
	ID uuid.UUID `db:"id" json:"id"`
	// Email salts everything clients derive from the master password and the
	// recovery key. It must never change once the account has keys.
	Email string `db:"email" json:"email"`
	// LoginEmail is the current address when it changed at the identity
	// provider after the account was set up (user_login_emails). Nil: Email is
	// still current.
	LoginEmail                  *string   `db:"login_email" json:"-"`
	DisplayName                 string    `db:"display_name" json:"display_name"`
	SRPSalt                     *string   `db:"srp_salt" json:"-"`
	SRPVerifier                 *string   `db:"srp_verifier" json:"-"`
	PublicKey                   *string   `db:"public_key" json:"-"`
	EncryptedPrivateKey         *string   `db:"encrypted_private_key" json:"-"`
	RecoveryEncryptedPrivateKey *string   `db:"recovery_encrypted_private_key" json:"-"`
	CreatedAt                   time.Time `db:"created_at" json:"created_at"`
	UpdatedAt                   time.Time `db:"updated_at" json:"updated_at"`
}

// CurrentEmail is the address to show and to write to. Never derive keys from
// it: that is what Email is for.
func (u *User) CurrentEmail() string {
	if u.LoginEmail != nil && *u.LoginEmail != "" {
		return *u.LoginEmail
	}
	return u.Email
}
