package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/masorange/maspassword/internal/mailer"
	"github.com/masorange/maspassword/internal/models"
	"github.com/masorange/maspassword/internal/repository"
)

var ErrResetUserNotFound = errors.New("user not found")
var ErrResetNothingToReset = errors.New("account has no encryption set up")

// ResetResult is what the handler returns to the client.
type ResetResult struct {
	TargetID    uuid.UUID
	TargetEmail string
	Summary     repository.ResetSummary
}

// AccountResetService resets an account whose master password (and recovery
// key) is lost. The server cannot recover anything: personal vaults are
// destroyed, shared vaults survive and get re-shared by a team admin. Both
// entry points end in the same wipe; they differ only in who is allowed to
// trigger it and how the notifications are worded.
type AccountResetService interface {
	// ResetOwn is the self-service path: the caller resets their own account
	// from an authenticated (SSO/IAP) session.
	ResetOwn(ctx context.Context, userID uuid.UUID) (*ResetResult, error)
	// ResetByAdmin resets the account behind email on behalf of adminID. The
	// caller must already have passed the admin gate.
	ResetByAdmin(ctx context.Context, adminID uuid.UUID, email string) (*ResetResult, error)
}

type accountResetService struct {
	resetRepo repository.AccountResetRepository
	userRepo  repository.UserRepository
	teamRepo  repository.TeamRepository
	mailer    *mailer.Mailer
}

// NewAccountResetService builds the service. The mailer may be nil or
// disabled; notifications then become logging no-ops.
func NewAccountResetService(
	resetRepo repository.AccountResetRepository,
	userRepo repository.UserRepository,
	teamRepo repository.TeamRepository,
	m *mailer.Mailer,
) AccountResetService {
	return &accountResetService{resetRepo: resetRepo, userRepo: userRepo, teamRepo: teamRepo, mailer: m}
}

func (s *accountResetService) ResetOwn(ctx context.Context, userID uuid.UUID) (*ResetResult, error) {
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, ErrResetUserNotFound
	}
	return s.reset(ctx, user, "")
}

func (s *accountResetService) ResetByAdmin(ctx context.Context, adminID uuid.UUID, email string) (*ResetResult, error) {
	user, err := s.userRepo.GetByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		return nil, ErrResetUserNotFound
	}
	actor := ""
	if admin, err := s.userRepo.GetByID(ctx, adminID); err == nil {
		actor = displayOrEmail(admin.DisplayName, admin.Email)
	}
	return s.reset(ctx, user, actor)
}

func (s *accountResetService) reset(ctx context.Context, user *models.User, actor string) (*ResetResult, error) {
	// A placeholder account (invited, never set up) has nothing to reset; the
	// user simply goes through setup. Refusing keeps the admin UI honest.
	if user.EncryptedPrivateKey == nil && user.PublicKey == nil && user.SRPVerifier == nil {
		return nil, ErrResetNothingToReset
	}

	summary, err := s.resetRepo.ResetAccount(ctx, user.ID)
	if err != nil {
		if errors.Is(err, repository.ErrUserNotFound) {
			return nil, ErrResetUserNotFound
		}
		return nil, fmt.Errorf("resetting account: %w", err)
	}

	s.notify(user, actor)

	return &ResetResult{TargetID: user.ID, TargetEmail: user.Email, Summary: *summary}, nil
}

// notify emails the reset user and the admins of every team they belong to.
// Runs in a goroutine; errors are only logged, never surfaced.
func (s *accountResetService) notify(user *models.User, actor string) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("panic in account-reset notification: %v", r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := s.mailer.SendAccountReset(ctx, user.Email, actor); err != nil {
			log.Printf("sending account-reset email to %s: %v", user.Email, err)
		}

		if s.teamRepo == nil {
			return
		}
		teams, err := s.teamRepo.ListByUser(ctx, user.ID)
		if err != nil {
			log.Printf("account reset: listing teams of %s: %v", user.Email, err)
			return
		}
		memberName := displayOrEmail(user.DisplayName, user.Email)
		for _, team := range teams {
			members, err := s.teamRepo.ListMembers(ctx, team.ID)
			if err != nil {
				log.Printf("account reset: listing members of %s: %v", team.Name, err)
				continue
			}
			for _, m := range members {
				if m.Role != "admin" || m.UserID == user.ID {
					continue
				}
				if err := s.mailer.SendAdminsAccountReset(ctx, m.Email, team.Name, memberName, actor); err != nil {
					log.Printf("sending account-reset notice to %s: %v", m.Email, err)
				}
			}
		}
	}()
}
