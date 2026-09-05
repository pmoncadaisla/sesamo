package handler

import (
	"context"
	"log"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/masorange/maspassword/internal/policy"
	"github.com/masorange/maspassword/internal/repository"
	"github.com/masorange/maspassword/pkg/dto"
)

// Themes selectable as the instance-wide default. "orange" is the Orange
// Design System skin — the Sésamo brand look and the fallback; "light" is
// the built-in look, kept as an explicit opt-out.
const (
	ThemeLight  = "light"
	ThemeOrange = "orange"
)

// IsValidTheme reports whether v is a selectable theme name.
func IsValidTheme(v string) bool {
	return v == ThemeLight || v == ThemeOrange
}

// NormalizeTheme maps any stored/unknown value to a valid theme, defaulting
// to "orange" (the brand look).
func NormalizeTheme(v string) string {
	if IsValidTheme(v) {
		return v
	}
	return ThemeOrange
}

// SettingsHandler serves the admin-only global settings endpoints and the
// public default-theme lookup used by /auth/mode.
type SettingsHandler struct {
	repo repository.SettingsRepository
}

func NewSettingsHandler(repo repository.SettingsRepository) *SettingsHandler {
	return &SettingsHandler{repo: repo}
}

// Policy exposes the runtime access policy backed by these settings. A nil
// handler or repo yields a nil (permissive) policy.
func (h *SettingsHandler) Policy() *policy.Policy {
	if h == nil || h.repo == nil {
		return nil
	}
	return policy.New(h.repo)
}

// DefaultTheme reads the instance-wide default theme, normalized to a valid
// value. Read errors degrade to "orange" (the endpoint stays available even
// if the settings table is briefly unreachable).
func (h *SettingsHandler) DefaultTheme(ctx context.Context) string {
	if h == nil || h.repo == nil {
		return ThemeOrange
	}
	value, err := h.repo.Get(ctx, repository.SettingKeyDefaultTheme)
	if err != nil {
		log.Printf("reading default theme: %v", err)
		return ThemeOrange
	}
	return NormalizeTheme(value)
}

// RequireInvitation reads the invitation-only switch. Read errors degrade to
// false (open), matching policy.New.
func (h *SettingsHandler) RequireInvitation(ctx context.Context) bool {
	if h == nil || h.repo == nil {
		return false
	}
	value, err := h.repo.Get(ctx, repository.SettingKeyRequireInvitation)
	if err != nil {
		log.Printf("reading require_invitation: %v", err)
		return false
	}
	return value == "true"
}

func (h *SettingsHandler) current(ctx context.Context) dto.GlobalSettingsResponse {
	return dto.GlobalSettingsResponse{
		DefaultTheme:      h.DefaultTheme(ctx),
		RequireInvitation: h.RequireInvitation(ctx),
	}
}

// GetSettings handles GET /api/admin/settings.
func (h *SettingsHandler) GetSettings(c *gin.Context) {
	c.JSON(http.StatusOK, h.current(c.Request.Context()))
}

// UpdateSettings handles PUT /api/admin/settings. Fields absent from the
// body are left untouched; the response is the full settings after the write.
func (h *SettingsHandler) UpdateSettings(c *gin.Context) {
	var req dto.UpdateGlobalSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "VALIDATION_ERROR", "message": err.Error()}})
		return
	}
	if req.DefaultTheme == nil && req.RequireInvitation == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "VALIDATION_ERROR", "message": "no settings to update"}})
		return
	}
	if req.DefaultTheme != nil && !IsValidTheme(*req.DefaultTheme) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "VALIDATION_ERROR", "message": "default_theme must be 'light' or 'orange'"}})
		return
	}

	ctx := c.Request.Context()
	if req.DefaultTheme != nil {
		if err := h.repo.Upsert(ctx, repository.SettingKeyDefaultTheme, *req.DefaultTheme); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "INTERNAL_ERROR", "message": "internal error"}})
			return
		}
	}
	if req.RequireInvitation != nil {
		if err := h.repo.Upsert(ctx, repository.SettingKeyRequireInvitation, strconv.FormatBool(*req.RequireInvitation)); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "INTERNAL_ERROR", "message": "internal error"}})
			return
		}
	}

	c.JSON(http.StatusOK, h.current(ctx))
}
