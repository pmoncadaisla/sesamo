package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/masorange/maspassword/internal/models"
	"github.com/masorange/maspassword/internal/repository"
)

// resetUserRepo is a UserRepository stub keyed by id and email.
type resetUserRepo struct {
	stubUserRepo
	users map[uuid.UUID]*models.User
}

func (r *resetUserRepo) GetByID(_ context.Context, id uuid.UUID) (*models.User, error) {
	if u, ok := r.users[id]; ok {
		return u, nil
	}
	return nil, repository.ErrUserNotFound
}

func (r *resetUserRepo) GetByEmail(_ context.Context, email string) (*models.User, error) {
	for _, u := range r.users {
		if u.Email == email {
			return u, nil
		}
	}
	return nil, repository.ErrUserNotFound
}

type fakeResetRepo struct {
	calledFor []uuid.UUID
	err       error
}

func (f *fakeResetRepo) ResetAccount(_ context.Context, id uuid.UUID) (*repository.ResetSummary, error) {
	f.calledFor = append(f.calledFor, id)
	if f.err != nil {
		return nil, f.err
	}
	return &repository.ResetSummary{VaultsDeleted: 2, PasskeysDeleted: 1, DevicesRevoked: 3}, nil
}

func str(s string) *string { return &s }

func setUpUser(email string) *models.User {
	return &models.User{
		ID: uuid.New(), Email: email, DisplayName: "Ana",
		SRPSalt: str("salt"), SRPVerifier: str("verifier"),
		PublicKey: str("pub"), EncryptedPrivateKey: str("enc"), RecoveryEncryptedPrivateKey: str("rec"),
	}
}

func newResetService(users ...*models.User) (*accountResetService, *fakeResetRepo) {
	repo := &resetUserRepo{users: map[uuid.UUID]*models.User{}}
	for _, u := range users {
		repo.users[u.ID] = u
	}
	reset := &fakeResetRepo{}
	// nil teamRepo and nil mailer: notifications must be no-ops, not panics.
	return &accountResetService{resetRepo: reset, userRepo: repo, teamRepo: nil, mailer: nil, now: time.Now}, reset
}

func TestResetOwn_WipesTheSessionUser(t *testing.T) {
	ana := setUpUser("ana@example.com")
	s, reset := newResetService(ana)

	res, err := s.ResetOwn(context.Background(), ana.ID)
	if err != nil {
		t.Fatalf("ResetOwn: %v", err)
	}
	if len(reset.calledFor) != 1 || reset.calledFor[0] != ana.ID {
		t.Fatalf("reset repo called for %v, want [%s]", reset.calledFor, ana.ID)
	}
	if res.TargetEmail != ana.Email || res.Summary.VaultsDeleted != 2 || res.Summary.DevicesRevoked != 3 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestResetOwn_UnknownUser(t *testing.T) {
	s, reset := newResetService()
	if _, err := s.ResetOwn(context.Background(), uuid.New()); !errors.Is(err, ErrResetUserNotFound) {
		t.Fatalf("err = %v, want ErrResetUserNotFound", err)
	}
	if len(reset.calledFor) != 0 {
		t.Fatal("reset repo must not be called for an unknown user")
	}
}

func TestReset_RefusesPlaceholderAccount(t *testing.T) {
	// Invited but never set up: nothing to wipe, the user just goes through setup.
	ghost := &models.User{ID: uuid.New(), Email: "ghost@example.com"}
	s, reset := newResetService(ghost)

	if _, err := s.ResetOwn(context.Background(), ghost.ID); !errors.Is(err, ErrResetNothingToReset) {
		t.Fatalf("err = %v, want ErrResetNothingToReset", err)
	}
	if len(reset.calledFor) != 0 {
		t.Fatal("reset repo must not be called for a placeholder account")
	}
}

// fakeAdminRepo stores reset requests in memory.
type fakeAdminRepo struct {
	requests []*models.AccountResetRequest
}

func (f *fakeAdminRepo) ListUsers(context.Context) ([]repository.AdminUserRow, error) {
	return nil, nil
}
func (f *fakeAdminRepo) Analytics(context.Context) (*repository.AnalyticsSnapshot, error) {
	return nil, nil
}
func (f *fakeAdminRepo) CreateResetRequest(_ context.Context, req *models.AccountResetRequest) error {
	for _, r := range f.requests {
		if r.UserID == req.UserID && r.UsedAt == nil && r.CancelledAt == nil {
			now := time.Now()
			r.CancelledAt = &now
		}
	}
	req.ID = uuid.New()
	req.CreatedAt = time.Now()
	f.requests = append(f.requests, req)
	return nil
}
func (f *fakeAdminRepo) GetResetRequestByHash(_ context.Context, hash string) (*models.AccountResetRequest, error) {
	for _, r := range f.requests {
		if r.TokenHash == hash {
			return r, nil
		}
	}
	return nil, repository.ErrResetRequestNotFound
}
func (f *fakeAdminRepo) MarkResetRequestUsed(_ context.Context, id uuid.UUID) error {
	for _, r := range f.requests {
		if r.ID == id && r.UsedAt == nil && r.CancelledAt == nil {
			now := time.Now()
			r.UsedAt = &now
			return nil
		}
	}
	return repository.ErrResetRequestNotFound
}

func TestRequestReset_StoresHashedLinkAndNotDeleting(t *testing.T) {
	ana := setUpUser("ana@example.com")
	admin := setUpUser("admin@example.com")
	s, reset := newResetService(ana, admin)
	adminRepo := &fakeAdminRepo{}
	s.adminRepo = adminRepo
	s.appBaseURL = "https://app.test/"

	info, err := s.RequestReset(context.Background(), admin.ID, ana.ID)
	if err != nil {
		t.Fatalf("RequestReset: %v", err)
	}
	if info.Email != ana.Email || info.RequestedBy != "Ana" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if len(reset.calledFor) != 0 {
		t.Fatal("requesting a reset must not delete anything")
	}
	if len(adminRepo.requests) != 1 || adminRepo.requests[0].UserID != ana.ID || *adminRepo.requests[0].RequestedBy != admin.ID {
		t.Fatalf("stored request = %+v", adminRepo.requests)
	}
	if len(adminRepo.requests[0].TokenHash) != 64 {
		t.Fatalf("token hash must be hex SHA-256, got %q", adminRepo.requests[0].TokenHash)
	}
	if got := adminRepo.requests[0].ExpiresAt.Sub(time.Now()); got < 23*time.Hour || got > 25*time.Hour {
		t.Fatalf("expiry %v, want ~24h", got)
	}

	// A second request supersedes the first.
	if _, err := s.RequestReset(context.Background(), admin.ID, ana.ID); err != nil {
		t.Fatal(err)
	}
	if adminRepo.requests[0].CancelledAt == nil {
		t.Fatal("previous request must be cancelled")
	}
}

func TestRequestReset_Refusals(t *testing.T) {
	admin := setUpUser("admin@example.com")
	ghost := &models.User{ID: uuid.New(), Email: "ghost@example.com"}
	s, reset := newResetService(admin, ghost)
	s.adminRepo = &fakeAdminRepo{}

	if _, err := s.RequestReset(context.Background(), admin.ID, uuid.New()); !errors.Is(err, ErrResetUserNotFound) {
		t.Errorf("unknown target err = %v", err)
	}
	if _, err := s.RequestReset(context.Background(), admin.ID, ghost.ID); !errors.Is(err, ErrResetNothingToReset) {
		t.Errorf("placeholder target err = %v", err)
	}
	if len(reset.calledFor) != 0 {
		t.Fatal("nothing may be deleted")
	}
}

// seedLink stores an open request for user and returns its plaintext token.
func seedLink(t *testing.T, repo *fakeAdminRepo, user, admin uuid.UUID, expires time.Time) string {
	t.Helper()
	token, hash, err := newResetToken()
	if err != nil {
		t.Fatal(err)
	}
	req := &models.AccountResetRequest{UserID: user, RequestedBy: &admin, TokenHash: hash, ExpiresAt: expires}
	if err := repo.CreateResetRequest(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	return token
}

func TestConfirmReset_ExecutesOnceAndNamesRequester(t *testing.T) {
	ana := setUpUser("ana@example.com")
	admin := setUpUser("admin@example.com")
	admin.DisplayName = "Root Admin"
	s, reset := newResetService(ana, admin)
	adminRepo := &fakeAdminRepo{}
	s.adminRepo = adminRepo
	token := seedLink(t, adminRepo, ana.ID, admin.ID, time.Now().Add(time.Hour))

	info, err := s.GetResetRequest(context.Background(), token)
	if err != nil {
		t.Fatalf("GetResetRequest: %v", err)
	}
	if info.Email != ana.Email || info.RequestedBy != "Root Admin" {
		t.Fatalf("info = %+v", info)
	}
	if len(reset.calledFor) != 0 {
		t.Fatal("looking up a link must not reset")
	}

	res, err := s.ConfirmReset(context.Background(), token)
	if err != nil {
		t.Fatalf("ConfirmReset: %v", err)
	}
	if res.TargetID != ana.ID || len(reset.calledFor) != 1 || reset.calledFor[0] != ana.ID {
		t.Fatalf("reset called for %v", reset.calledFor)
	}

	// The link is burnt: a second confirm (or lookup) fails and resets nothing.
	if _, err := s.ConfirmReset(context.Background(), token); !errors.Is(err, ErrResetRequestInvalid) {
		t.Fatalf("second confirm err = %v", err)
	}
	if _, err := s.GetResetRequest(context.Background(), token); !errors.Is(err, ErrResetRequestInvalid) {
		t.Fatalf("lookup after use err = %v", err)
	}
	if len(reset.calledFor) != 1 {
		t.Fatal("a link must never reset twice")
	}
}

func TestConfirmReset_RejectsBadExpiredAndCancelledLinks(t *testing.T) {
	ana := setUpUser("ana@example.com")
	admin := setUpUser("admin@example.com")
	s, reset := newResetService(ana, admin)
	adminRepo := &fakeAdminRepo{}
	s.adminRepo = adminRepo

	expired := seedLink(t, adminRepo, ana.ID, admin.ID, time.Now().Add(-time.Minute))
	superseded := seedLink(t, adminRepo, ana.ID, admin.ID, time.Now().Add(time.Hour)) // cancelled by the next one
	_ = seedLink(t, adminRepo, ana.ID, admin.ID, time.Now().Add(time.Hour))

	for name, tok := range map[string]string{"empty": "", "garbage": "nope", "expired": expired, "superseded": superseded} {
		if _, err := s.ConfirmReset(context.Background(), tok); !errors.Is(err, ErrResetRequestInvalid) {
			t.Errorf("%s link err = %v, want ErrResetRequestInvalid", name, err)
		}
	}
	if len(reset.calledFor) != 0 {
		t.Fatal("no invalid link may reset")
	}
}

func TestReset_RepoErrorIsSurfaced(t *testing.T) {
	ana := setUpUser("ana@example.com")
	s, reset := newResetService(ana)
	reset.err = errors.New("db down")
	if _, err := s.ResetOwn(context.Background(), ana.ID); err == nil {
		t.Fatal("expected repo error to surface")
	}
}
