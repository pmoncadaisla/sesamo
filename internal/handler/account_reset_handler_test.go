package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/masorange/maspassword/internal/audit"
	"github.com/masorange/maspassword/internal/middleware"
	"github.com/masorange/maspassword/internal/models"
	"github.com/masorange/maspassword/internal/repository"
	"github.com/masorange/maspassword/internal/service"
)

type fakeResetService struct {
	ownCalls   []uuid.UUID
	adminCalls []string
	err        error
}

func (f *fakeResetService) ResetOwn(_ context.Context, id uuid.UUID) (*service.ResetResult, error) {
	f.ownCalls = append(f.ownCalls, id)
	if f.err != nil {
		return nil, f.err
	}
	return &service.ResetResult{TargetID: id, TargetEmail: "ana@example.com", Summary: repository.ResetSummary{VaultsDeleted: 1}}, nil
}

func (f *fakeResetService) ResetByAdmin(_ context.Context, _ uuid.UUID, email string) (*service.ResetResult, error) {
	f.adminCalls = append(f.adminCalls, email)
	if f.err != nil {
		return nil, f.err
	}
	return &service.ResetResult{TargetID: uuid.MustParse("11111111-1111-1111-1111-111111111111"), TargetEmail: email}, nil
}

// resetTestEngine authenticates every request as ana (with the given auth
// method) and captures the gin context keys the handler sets.
func resetTestEngine(svc service.AccountResetService, users *fakeUserRepo, anaID uuid.UUID, authMethod string, captured *map[string]any) *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(middleware.UserIDKey, anaID)
		if authMethod != "" {
			c.Set(middleware.AuthMethodKey, authMethod)
		}
		c.Next()
		if captured != nil {
			*captured = map[string]any{}
			for k, v := range c.Keys {
				(*captured)[k] = v
			}
		}
	})
	h := NewAccountResetHandler(svc, users)
	r.POST("/api/auth/reset-account", h.ResetOwn)
	r.POST("/api/admin/users/reset", h.ResetByAdmin)
	return r
}

func postJSON(r *gin.Engine, path string, body any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestResetOwn_RequiresMatchingEmail(t *testing.T) {
	ana := &models.User{ID: uuid.New(), Email: "ana@example.com"}
	users := &fakeUserRepo{users: map[string]*models.User{ana.Email: ana}}
	svc := &fakeResetService{}
	r := resetTestEngine(svc, users, ana.ID, "sso", nil)

	w := postJSON(r, "/api/auth/reset-account", map[string]string{"confirm_email": "other@example.com"})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatching email = %d, want 400", w.Code)
	}
	if len(svc.ownCalls) != 0 {
		t.Fatal("service must not be called on a confirm mismatch")
	}

	w = postJSON(r, "/api/auth/reset-account", map[string]string{"confirm_email": "ANA@example.com"})
	if w.Code != http.StatusOK {
		t.Fatalf("matching email (case-insensitive) = %d (%s), want 200", w.Code, w.Body.String())
	}
	if len(svc.ownCalls) != 1 || svc.ownCalls[0] != ana.ID {
		t.Fatalf("service called for %v, want [%s]", svc.ownCalls, ana.ID)
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["vaults_deleted"] != float64(1) || resp["email"] != "ana@example.com" {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
}

func TestResetOwn_RefusesDeviceTokens(t *testing.T) {
	ana := &models.User{ID: uuid.New(), Email: "ana@example.com"}
	users := &fakeUserRepo{users: map[string]*models.User{ana.Email: ana}}
	svc := &fakeResetService{}
	r := resetTestEngine(svc, users, ana.ID, "device", nil)

	w := postJSON(r, "/api/auth/reset-account", map[string]string{"confirm_email": ana.Email})
	if w.Code != http.StatusForbidden {
		t.Fatalf("device-token reset = %d, want 403", w.Code)
	}
	if len(svc.ownCalls) != 0 {
		t.Fatal("a device token must never reach the reset service")
	}
}

func TestResetByAdmin_NamesTargetForAudit(t *testing.T) {
	admin := &models.User{ID: uuid.New(), Email: "admin@example.com"}
	users := &fakeUserRepo{users: map[string]*models.User{admin.Email: admin}}
	svc := &fakeResetService{}
	var keys map[string]any
	r := resetTestEngine(svc, users, admin.ID, "sso", &keys)

	w := postJSON(r, "/api/admin/users/reset", map[string]string{"email": "Ana@Example.com"})
	if w.Code != http.StatusOK {
		t.Fatalf("admin reset = %d (%s), want 200", w.Code, w.Body.String())
	}
	if keys[audit.FieldPrefix+"target_email"] != "ana@example.com" {
		t.Fatalf("target_email audit field = %v, want normalized email", keys[audit.FieldPrefix+"target_email"])
	}
	if keys[audit.FieldPrefix+"target_user_id"] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("target_user_id audit field = %v", keys[audit.FieldPrefix+"target_user_id"])
	}
}

func TestResetByAdmin_ErrorMapping(t *testing.T) {
	admin := &models.User{ID: uuid.New(), Email: "admin@example.com"}
	users := &fakeUserRepo{users: map[string]*models.User{admin.Email: admin}}

	cases := []struct {
		err  error
		want int
	}{
		{service.ErrResetUserNotFound, http.StatusNotFound},
		{service.ErrResetNothingToReset, http.StatusConflict},
	}
	for _, tc := range cases {
		svc := &fakeResetService{err: tc.err}
		r := resetTestEngine(svc, users, admin.ID, "sso", nil)
		w := postJSON(r, "/api/admin/users/reset", map[string]string{"email": "ana@example.com"})
		if w.Code != tc.want {
			t.Errorf("err %v -> %d, want %d", tc.err, w.Code, tc.want)
		}
	}

	w := postJSON(resetTestEngine(&fakeResetService{}, users, admin.ID, "sso", nil), "/api/admin/users/reset", map[string]string{"email": "not-an-email"})
	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid email = %d, want 400", w.Code)
	}
}
