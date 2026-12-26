package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
var ErrResetRequestInvalid = errors.New("reset link is invalid or expired")

// ResetLinkTTL is how long an admin-issued reset link stays valid.
const ResetLinkTTL = 24 * time.Hour

// ResetResult is what the handler returns to the client.
type ResetResult struct {
	TargetID    uuid.UUID
	TargetEmail string
	Summary     repository.ResetSummary
}

// ResetRequestInfo describes a pending reset link to whoever opens it.
type ResetRequestInfo struct {
	Email       string
	RequestedBy string
	ExpiresAt   time.Time
}

// AccountResetService resets an account whose master password (and recovery
// key) is lost. The server cannot recover anything: personal vaults are
// destroyed, shared vaults survive and get re-shared by a team admin.
//
// Two paths end in the same wipe, and in both the account owner is the one
// who pulls the trigger: from their own SSO/IAP session (ResetOwn), or from a
// one-time link an admin mailed them (RequestReset -> ConfirmReset).
type AccountResetService interface {
	ResetOwn(ctx context.Context, userID uuid.UUID) (*ResetResult, error)
	// RequestReset mails targetID a confirmation link on behalf of adminID.
	// Nothing is deleted until the user follows it.
	RequestReset(ctx context.Context, adminID, targetID uuid.UUID) (*ResetRequestInfo, error)
	// GetResetRequest describes the link so the confirmation page can show
	// whose account it resets and who asked.
	GetResetRequest(ctx context.Context, token string) (*ResetRequestInfo, error)
	// ConfirmReset executes the reset the link authorizes and burns the link.
	ConfirmReset(ctx context.Context, token string) (*ResetResult, error)
}

type accountResetService struct {
	resetRepo  repository.AccountResetRepository
	adminRepo  repository.AdminRepository
	userRepo   repository.UserRepository
	teamRepo   repository.TeamRepository
	mailer     *mailer.Mailer
	appBaseURL string
	now        func() time.Time
}

// NewAccountResetService builds the service. The mailer may be nil or
// disabled; notifications then become logging no-ops (but a reset link that
// cannot be mailed is still an error: without the email the flow is dead).
func NewAccountResetService(
	resetRepo repository.AccountResetRepository,
	adminRepo repository.AdminRepository,
	userRepo repository.UserRepository,
	teamRepo repository.TeamRepository,
	m *mailer.Mailer,
	appBaseURL string,
) AccountResetService {
	return &accountResetService{
		resetRepo: resetRepo, adminRepo: adminRepo, userRepo: userRepo, teamRepo: teamRepo,
		mailer: m, appBaseURL: strings.TrimRight(appBaseURL, "/"), now: time.Now,
	}
}

func (s *accountResetService) ResetOwn(ctx context.Context, userID uuid.UUID) (*ResetResult, error) {
	user, err := s.userRepo.GetByID(ctx, userID)
	if err != nil {
		return nil, ErrResetUserNotFound
	}
	return s.reset(ctx, user, "")
}

func (s *accountResetService) RequestReset(ctx context.Context, adminID, targetID uuid.UUID) (*ResetRequestInfo, error) {
	user, err := s.userRepo.GetByID(ctx, targetID)
	if err != nil {
		return nil, ErrResetUserNotFound
	}
	if !hasEncryption(user) {
		return nil, ErrResetNothingToReset
	}
	actor := "un administrador"
	if admin, err := s.userRepo.GetByID(ctx, adminID); err == nil {
		actor = displayOrEmail(admin.DisplayName, admin.CurrentEmail())
	}

	token, hash, err := newResetToken()
	if err != nil {
		return nil, err
	}
	req := &models.AccountResetRequest{
		UserID:      user.ID,
		RequestedBy: &adminID,
		TokenHash:   hash,
		ExpiresAt:   s.now().Add(ResetLinkTTL),
	}
	if err := s.adminRepo.CreateResetRequest(ctx, req); err != nil {
		return nil, fmt.Errorf("storing reset request: %w", err)
	}

	link := s.appBaseURL + "/app#/reset/" + token
	if err := s.mailer.SendResetRequest(ctx, user.CurrentEmail(), actor, link, int(ResetLinkTTL.Hours())); err != nil {
		return nil, fmt.Errorf("sending reset link: %w", err)
	}
	return &ResetRequestInfo{Email: user.CurrentEmail(), RequestedBy: actor, ExpiresAt: req.ExpiresAt}, nil
}

func (s *accountResetService) GetResetRequest(ctx context.Context, token string) (*ResetRequestInfo, error) {
	req, user, err := s.openRequest(ctx, token)
	if err != nil {
		return nil, err
	}
	return &ResetRequestInfo{Email: user.CurrentEmail(), RequestedBy: s.requesterName(ctx, req), ExpiresAt: req.ExpiresAt}, nil
}

func (s *accountResetService) ConfirmReset(ctx context.Context, token string) (*ResetResult, error) {
	req, user, err := s.openRequest(ctx, token)
	if err != nil {
		return nil, err
	}
	// Burn the link first: a reset must never run twice off one email.
	if err := s.adminRepo.MarkResetRequestUsed(ctx, req.ID); err != nil {
		return nil, ErrResetRequestInvalid
	}
	return s.reset(ctx, user, s.requesterName(ctx, req))
}

// openRequest resolves a link token to its open request and account. Every
// failure collapses into ErrResetRequestInvalid: the endpoint is public.
func (s *accountResetService) openRequest(ctx context.Context, token string) (*models.AccountResetRequest, *models.User, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, nil, ErrResetRequestInvalid
	}
	req, err := s.adminRepo.GetResetRequestByHash(ctx, hashResetToken(token))
	if err != nil || !req.Open(s.now()) {
		return nil, nil, ErrResetRequestInvalid
	}
	user, err := s.userRepo.GetByID(ctx, req.UserID)
	if err != nil {
		return nil, nil, ErrResetRequestInvalid
	}
	return req, user, nil
}

func (s *accountResetService) requesterName(ctx context.Context, req *models.AccountResetRequest) string {
	if req.RequestedBy == nil {
		return "un administrador"
	}
	admin, err := s.userRepo.GetByID(ctx, *req.RequestedBy)
	if err != nil {
		return "un administrador"
	}
	return displayOrEmail(admin.DisplayName, admin.CurrentEmail())
}

func (s *accountResetService) reset(ctx context.Context, user *models.User, actor string) (*ResetResult, error) {
	// A placeholder account (invited, never set up) has nothing to reset; the
	// user simply goes through setup.
	if !hasEncryption(user) {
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

	return &ResetResult{TargetID: user.ID, TargetEmail: user.CurrentEmail(), Summary: *summary}, nil
}

func hasEncryption(u *models.User) bool {
	return u.EncryptedPrivateKey != nil || u.PublicKey != nil || u.SRPVerifier != nil
}

// newResetToken returns a 256-bit URL-safe token and its stored hash.
func newResetToken() (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generating reset token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, hashResetToken(token), nil
}

func hashResetToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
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

		if err := s.mailer.SendAccountReset(ctx, user.CurrentEmail(), actor); err != nil {
			log.Printf("sending account-reset email to %s: %v", user.CurrentEmail(), err)
		}

		if s.teamRepo == nil {
			return
		}
		teams, err := s.teamRepo.ListByUser(ctx, user.ID)
		if err != nil {
			log.Printf("account reset: listing teams of %s: %v", user.CurrentEmail(), err)
			return
		}
		memberName := displayOrEmail(user.DisplayName, user.CurrentEmail())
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
