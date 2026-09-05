package service

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/masorange/maspassword/internal/models"
	"github.com/masorange/maspassword/internal/policy"
	"github.com/masorange/maspassword/pkg/dto"
)

// creatingUserRepo records Create calls on top of the lookup stub.
type creatingUserRepo struct {
	resetUserRepo
	created []string
}

func (r *creatingUserRepo) Create(_ context.Context, u *models.User) error {
	u.ID = uuid.New()
	r.users[u.ID] = u
	r.created = append(r.created, u.Email)
	return nil
}

func (r *creatingUserRepo) UpdateSRPCredentials(_ context.Context, id uuid.UUID, salt, verifier string) error {
	if u, ok := r.users[id]; ok {
		u.SRPSalt, u.SRPVerifier = &salt, &verifier
	}
	return nil
}

func TestSignup_InvitationOnly(t *testing.T) {
	repo := &creatingUserRepo{resetUserRepo: resetUserRepo{users: map[uuid.UUID]*models.User{}}}
	invited := &models.User{ID: uuid.New(), Email: "invited@example.com"} // placeholder: no SRP yet
	repo.users[invited.ID] = invited
	s := &authService{userRepo: repo, policy: policy.Fixed(true)}

	// A brand-new email is refused and nothing is created.
	_, err := s.Signup(context.Background(), dto.SignupRequest{Email: "stranger@example.com", SRPSalt: "s", SRPVerifier: "v"})
	if !errors.Is(err, ErrInvitationRequired) {
		t.Fatalf("err = %v, want ErrInvitationRequired", err)
	}
	if len(repo.created) != 0 {
		t.Fatal("no account may be created for an uninvited email")
	}

	// An invited placeholder completes its signup as before.
	resp, err := s.Signup(context.Background(), dto.SignupRequest{Email: "invited@example.com", SRPSalt: "s", SRPVerifier: "v"})
	if err != nil || resp.ID != invited.ID.String() {
		t.Fatalf("invited signup: resp=%+v err=%v", resp, err)
	}
	if invited.SRPVerifier == nil || *invited.SRPVerifier != "v" {
		t.Fatal("placeholder must receive the SRP credentials")
	}

	// Open registration (nil policy) still creates accounts.
	open := &authService{userRepo: repo}
	if _, err := open.Signup(context.Background(), dto.SignupRequest{Email: "new@example.com", SRPSalt: "s", SRPVerifier: "v"}); err != nil {
		t.Fatalf("open signup: %v", err)
	}
	if len(repo.created) != 1 || repo.created[0] != "new@example.com" {
		t.Fatalf("created = %v", repo.created)
	}
}
