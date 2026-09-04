package service

import (
	"context"
	"errors"
	"testing"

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
	return &accountResetService{resetRepo: reset, userRepo: repo, teamRepo: nil, mailer: nil}, reset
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
	if _, err := s.ResetByAdmin(context.Background(), uuid.New(), ghost.Email); !errors.Is(err, ErrResetNothingToReset) {
		t.Fatalf("admin err = %v, want ErrResetNothingToReset", err)
	}
	if len(reset.calledFor) != 0 {
		t.Fatal("reset repo must not be called for a placeholder account")
	}
}

func TestResetByAdmin_ResolvesEmailCaseInsensitively(t *testing.T) {
	ana := setUpUser("ana@example.com")
	admin := setUpUser("admin@example.com")
	s, reset := newResetService(ana, admin)

	res, err := s.ResetByAdmin(context.Background(), admin.ID, "  Ana@Example.com ")
	if err != nil {
		t.Fatalf("ResetByAdmin: %v", err)
	}
	if res.TargetID != ana.ID {
		t.Fatalf("reset target %s, want %s", res.TargetID, ana.ID)
	}
	if len(reset.calledFor) != 1 || reset.calledFor[0] != ana.ID {
		t.Fatalf("reset repo called for %v, want [%s]", reset.calledFor, ana.ID)
	}
	// The admin's own account is untouched.
	for _, id := range reset.calledFor {
		if id == admin.ID {
			t.Fatal("admin account must not be reset")
		}
	}
}

func TestResetByAdmin_UnknownEmail(t *testing.T) {
	admin := setUpUser("admin@example.com")
	s, reset := newResetService(admin)
	if _, err := s.ResetByAdmin(context.Background(), admin.ID, "nobody@example.com"); !errors.Is(err, ErrResetUserNotFound) {
		t.Fatalf("err = %v, want ErrResetUserNotFound", err)
	}
	if len(reset.calledFor) != 0 {
		t.Fatal("reset repo must not be called for an unknown email")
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
