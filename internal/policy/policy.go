// Package policy answers instance-wide access questions the admin panel can
// change at runtime (as opposed to env-var toggles fixed at deploy time).
package policy

import (
	"context"
	"log"

	"github.com/masorange/maspassword/internal/repository"
)

// Policy is safe to use as a nil pointer: every method then answers with the
// permissive default, so tests and callers without settings wiring need no
// special casing.
type Policy struct {
	requireInvitation func(ctx context.Context) bool
}

// New builds a Policy backed by the app_settings table.
func New(settings repository.SettingsRepository) *Policy {
	return &Policy{requireInvitation: func(ctx context.Context) bool {
		if settings == nil {
			return false
		}
		v, err := settings.Get(ctx, repository.SettingKeyRequireInvitation)
		if err != nil {
			// Fail open on a read error: locking every sign-in out because the
			// settings table hiccuped would be worse than one unexpected signup.
			log.Printf("reading require_invitation: %v", err)
			return false
		}
		return v == "true"
	}}
}

// Fixed returns a Policy with a constant answer (tests, or deployments that
// hard-code the mode).
func Fixed(requireInvitation bool) *Policy {
	return &Policy{requireInvitation: func(context.Context) bool { return requireInvitation }}
}

// RequireInvitation reports whether only pre-created accounts may sign in:
// an unknown email arriving through SSO, IAP or SRP signup is turned away
// instead of getting an account on the spot. Accounts come into existence
// only through an admin invitation or a team invitation.
func (p *Policy) RequireInvitation(ctx context.Context) bool {
	if p == nil || p.requireInvitation == nil {
		return false
	}
	return p.requireInvitation(ctx)
}
