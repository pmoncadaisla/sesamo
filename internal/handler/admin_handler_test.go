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
)

func TestAdminInvite(t *testing.T) {
	admin := &models.User{ID: uuid.New(), Email: "admin@example.com", DisplayName: "Root Admin"}
	users := &fakeUserRepo{users: map[string]*models.User{admin.Email: admin}}
	h := NewAdminHandler(nil, users, nil, nil) // nil mailer: sending is a logged no-op

	var keys map[string]any
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(middleware.UserIDKey, admin.ID)
		c.Next()
		keys = map[string]any{}
		for k, v := range c.Keys {
			keys[k] = v
		}
	})
	r.POST("/api/admin/users/invite", h.Invite)
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/admin/users/invite", bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	w := post(`{"email":"Nueva@Example.com"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("invite = %d (%s), want 201", w.Code, w.Body.String())
	}
	var resp map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["email"] != "nueva@example.com" || resp["id"] == "" {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
	u, err := users.GetByEmail(context.Background(), "nueva@example.com")
	if err != nil || u.SRPVerifier != nil || u.PublicKey != nil {
		t.Fatalf("invited account must exist as an empty placeholder: %+v err=%v", u, err)
	}
	if keys[audit.FieldPrefix+"target_email"] != "nueva@example.com" || keys[audit.FieldPrefix+"target_user_id"] != u.ID.String() {
		t.Fatalf("audit fields = %v", keys)
	}

	if w = post(`{"email":"nueva@example.com"}`); w.Code != http.StatusConflict {
		t.Fatalf("second invite = %d, want 409", w.Code)
	}
	if w = post(`{"email":"not-an-email"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid email = %d, want 400", w.Code)
	}
}
