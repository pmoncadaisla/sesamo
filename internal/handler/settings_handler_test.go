package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/masorange/maspassword/internal/repository"
)

// fakeSettingsRepo is an in-memory repository.SettingsRepository.
type fakeSettingsRepo struct {
	values map[string]string
	getErr error
	putErr error
}

func newFakeSettingsRepo() *fakeSettingsRepo {
	return &fakeSettingsRepo{values: map[string]string{}}
}

func (f *fakeSettingsRepo) Get(_ context.Context, key string) (string, error) {
	if f.getErr != nil {
		return "", f.getErr
	}
	return f.values[key], nil
}

func (f *fakeSettingsRepo) Upsert(_ context.Context, key, value string) error {
	if f.putErr != nil {
		return f.putErr
	}
	f.values[key] = value
	return nil
}

func TestThemeValidation(t *testing.T) {
	valid := []string{"light", "orange"}
	invalid := []string{"", "dark", "LIGHT", "Orange", "blue", " light"}

	for _, v := range valid {
		if !IsValidTheme(v) {
			t.Errorf("IsValidTheme(%q) = false, want true", v)
		}
		if got := NormalizeTheme(v); got != v {
			t.Errorf("NormalizeTheme(%q) = %q, want %q", v, got, v)
		}
	}
	for _, v := range invalid {
		if IsValidTheme(v) {
			t.Errorf("IsValidTheme(%q) = true, want false", v)
		}
		if got := NormalizeTheme(v); got != ThemeOrange {
			t.Errorf("NormalizeTheme(%q) = %q, want %q", v, got, ThemeOrange)
		}
	}
}

func TestDefaultTheme(t *testing.T) {
	repo := newFakeSettingsRepo()
	h := NewSettingsHandler(repo)

	if got := h.DefaultTheme(context.Background()); got != "orange" {
		t.Errorf("unset default theme = %q, want orange (brand)", got)
	}

	repo.values[repository.SettingKeyDefaultTheme] = "light"
	if got := h.DefaultTheme(context.Background()); got != "light" {
		t.Errorf("default theme = %q, want light (explicit opt-out)", got)
	}

	repo.values[repository.SettingKeyDefaultTheme] = "bogus"
	if got := h.DefaultTheme(context.Background()); got != "orange" {
		t.Errorf("bogus stored theme = %q, want orange", got)
	}

	repo.getErr = errors.New("db down")
	if got := h.DefaultTheme(context.Background()); got != "orange" {
		t.Errorf("errored read = %q, want orange (degrade gracefully)", got)
	}
}

func settingsTestRouter(repo repository.SettingsRepository) *gin.Engine {
	h := NewSettingsHandler(repo)
	r := gin.New()
	r.GET("/api/admin/settings", h.GetSettings)
	r.PUT("/api/admin/settings", h.UpdateSettings)
	return r
}

func TestGetSettings_DefaultsToOrange(t *testing.T) {
	r := settingsTestRouter(newFakeSettingsRepo())

	req := httptest.NewRequest(http.MethodGet, "/api/admin/settings", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body["default_theme"] != "orange" {
		t.Errorf("default_theme = %q, want orange", body["default_theme"])
	}
	if body["require_invitation"] != false {
		t.Errorf("require_invitation = %v, want false by default", body["require_invitation"])
	}
}

func TestUpdateSettings_UpsertsAndEchoes(t *testing.T) {
	repo := newFakeSettingsRepo()
	r := settingsTestRouter(repo)

	req := httptest.NewRequest(http.MethodPut, "/api/admin/settings",
		bytes.NewReader([]byte(`{"default_theme":"orange"}`)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body["default_theme"] != "orange" {
		t.Errorf("echoed default_theme = %q, want orange", body["default_theme"])
	}
	if repo.values[repository.SettingKeyDefaultTheme] != "orange" {
		t.Errorf("stored value = %q, want orange", repo.values[repository.SettingKeyDefaultTheme])
	}
}

func TestUpdateSettings_RejectsInvalidTheme(t *testing.T) {
	repo := newFakeSettingsRepo()
	r := settingsTestRouter(repo)

	for _, payload := range []string{
		`{"default_theme":"dark"}`,
		`{"default_theme":""}`,
		`{}`,
		`not json`,
	} {
		req := httptest.NewRequest(http.MethodPut, "/api/admin/settings",
			bytes.NewReader([]byte(payload)))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		if w.Code != http.StatusBadRequest {
			t.Errorf("payload %s: expected 400, got %d", payload, w.Code)
		}
	}
	if len(repo.values) != 0 {
		t.Errorf("invalid payloads must not write settings, got %v", repo.values)
	}
}

func TestUpdateSettings_RepoErrorIs500(t *testing.T) {
	repo := newFakeSettingsRepo()
	repo.putErr = errors.New("db down")
	r := settingsTestRouter(repo)

	req := httptest.NewRequest(http.MethodPut, "/api/admin/settings",
		bytes.NewReader([]byte(`{"default_theme":"light"}`)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
}

func TestUpdateSettings_RequireInvitation(t *testing.T) {
	repo := newFakeSettingsRepo()
	r := settingsTestRouter(repo)

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/admin/settings", bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	w := put(`{"require_invitation":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body["require_invitation"] != true || body["default_theme"] != "orange" {
		t.Fatalf("response must echo the full settings, got %v", body)
	}
	if repo.values[repository.SettingKeyRequireInvitation] != "true" {
		t.Fatalf("stored = %q, want true", repo.values[repository.SettingKeyRequireInvitation])
	}

	// Theme-only update leaves the switch alone.
	w = put(`{"default_theme":"light"}`)
	if w.Code != http.StatusOK || repo.values[repository.SettingKeyRequireInvitation] != "true" {
		t.Fatalf("theme update must not touch require_invitation (%d, %q)", w.Code, repo.values[repository.SettingKeyRequireInvitation])
	}

	w = put(`{"require_invitation":false}`)
	if w.Code != http.StatusOK || repo.values[repository.SettingKeyRequireInvitation] != "false" {
		t.Fatalf("switch off failed (%d, %q)", w.Code, repo.values[repository.SettingKeyRequireInvitation])
	}

	if w = put(`{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("empty body = %d, want 400", w.Code)
	}

	// GET reflects it, and the Policy accessor reads the same value.
	repo.values[repository.SettingKeyRequireInvitation] = "true"
	h := NewSettingsHandler(repo)
	if !h.RequireInvitation(context.Background()) || !h.Policy().RequireInvitation(context.Background()) {
		t.Fatal("RequireInvitation must read true from the repo")
	}
	repo.getErr = errors.New("db down")
	if h.RequireInvitation(context.Background()) {
		t.Fatal("a read error must fail open (false)")
	}
	if NewSettingsHandler(nil).Policy() != nil {
		t.Fatal("nil repo must yield a nil (permissive) policy")
	}
}
