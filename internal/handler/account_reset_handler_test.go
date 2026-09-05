package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/masorange/maspassword/internal/audit"
	"github.com/masorange/maspassword/internal/middleware"
	"github.com/masorange/maspassword/internal/models"
	"github.com/masorange/maspassword/internal/repository"
	"github.com/masorange/maspassword/internal/service"
)

type fakeResetService struct {
	ownCalls     []uuid.UUID
	requestCalls []uuid.UUID
	confirmCalls []string
	confirmedID  uuid.UUID
	err          error
}

func (f *fakeResetService) ResetOwn(_ context.Context, id uuid.UUID) (*service.ResetResult, error) {
	f.ownCalls = append(f.ownCalls, id)
	if f.err != nil {
		return nil, f.err
	}
	return &service.ResetResult{TargetID: id, TargetEmail: "ana@example.com", Summary: repository.ResetSummary{VaultsDeleted: 1}}, nil
}

func (f *fakeResetService) RequestReset(_ context.Context, _ uuid.UUID, target uuid.UUID) (*service.ResetRequestInfo, error) {
	f.requestCalls = append(f.requestCalls, target)
	if f.err != nil {
		return nil, f.err
	}
	return &service.ResetRequestInfo{Email: "ana@example.com", RequestedBy: "Root Admin", ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *fakeResetService) GetResetRequest(_ context.Context, token string) (*service.ResetRequestInfo, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &service.ResetRequestInfo{Email: "ana@example.com", RequestedBy: "Root Admin", ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *fakeResetService) ConfirmReset(_ context.Context, token string) (*service.ResetResult, error) {
	f.confirmCalls = append(f.confirmCalls, token)
	if f.err != nil {
		return nil, f.err
	}
	f.confirmedID = uuid.New()
	return &service.ResetResult{TargetID: f.confirmedID, TargetEmail: "ana@example.com"}, nil
}

// resetTestEngine authenticates every request as ana (with the given auth
// method) and captures the gin context keys the handler sets.
func resetTestEngine(svc service.AccountResetService, users *fakeUserRepo, anaID uuid.UUID, authMethod string, captured *map[string]any) *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if anaID != uuid.Nil {
			c.Set(middleware.UserIDKey, anaID)
		}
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
	r.POST("/api/admin/users/:userId/reset-request", h.RequestReset)
	r.GET("/auth/reset/:token", h.GetResetRequest)
	r.POST("/auth/reset/:token/confirm", h.ConfirmReset)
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

func TestRequestReset_NamesTargetForAudit(t *testing.T) {
	admin := &models.User{ID: uuid.New(), Email: "admin@example.com"}
	users := &fakeUserRepo{users: map[string]*models.User{admin.Email: admin}}
	svc := &fakeResetService{}
	var keys map[string]any
	r := resetTestEngine(svc, users, admin.ID, "sso", &keys)
	target := uuid.New()

	w := postJSON(r, "/api/admin/users/"+target.String()+"/reset-request", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("request reset = %d (%s), want 200", w.Code, w.Body.String())
	}
	if len(svc.requestCalls) != 1 || svc.requestCalls[0] != target {
		t.Fatalf("service called for %v, want [%s]", svc.requestCalls, target)
	}
	if keys[audit.FieldPrefix+"target_email"] != "ana@example.com" {
		t.Fatalf("target_email audit field = %v", keys[audit.FieldPrefix+"target_email"])
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["email"] != "ana@example.com" || resp["requested_by"] != "Root Admin" {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}

	w = postJSON(r, "/api/admin/users/not-a-uuid/reset-request", nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid id = %d, want 400", w.Code)
	}
}

func TestConfirmReset_PublicLinkSetsActor(t *testing.T) {
	users := &fakeUserRepo{users: map[string]*models.User{}}
	svc := &fakeResetService{}
	var keys map[string]any
	r := resetTestEngine(svc, users, uuid.Nil, "", &keys)

	w := postJSON(r, "/auth/reset/tok123/confirm", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("confirm = %d (%s), want 200", w.Code, w.Body.String())
	}
	if len(svc.confirmCalls) != 1 || svc.confirmCalls[0] != "tok123" {
		t.Fatalf("service called with %v", svc.confirmCalls)
	}
	if keys[middleware.UserIDKey] != svc.confirmedID {
		t.Fatalf("user_id must be set for the audit trail, got %v", keys[middleware.UserIDKey])
	}
	if keys[audit.FieldPrefix+"target_email"] != "ana@example.com" {
		t.Fatalf("target_email = %v", keys[audit.FieldPrefix+"target_email"])
	}

	svc.err = service.ErrResetRequestInvalid
	w = postJSON(r, "/auth/reset/bad/confirm", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("invalid link = %d, want 404", w.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/auth/reset/bad", nil)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("invalid link lookup = %d, want 404", w.Code)
	}
}

func TestRequestReset_ErrorMapping(t *testing.T) {
	admin := &models.User{ID: uuid.New(), Email: "admin@example.com"}
	users := &fakeUserRepo{users: map[string]*models.User{admin.Email: admin}}

	cases := []struct {
		err  error
		want int
	}{
		{service.ErrResetUserNotFound, http.StatusNotFound},
		{service.ErrResetNothingToReset, http.StatusConflict},
		{errors.New("mail down"), http.StatusInternalServerError},
	}
	for _, tc := range cases {
		svc := &fakeResetService{err: tc.err}
		r := resetTestEngine(svc, users, admin.ID, "sso", nil)
		w := postJSON(r, "/api/admin/users/"+uuid.New().String()+"/reset-request", nil)
		if w.Code != tc.want {
			t.Errorf("err %v -> %d, want %d", tc.err, w.Code, tc.want)
		}
	}
}
