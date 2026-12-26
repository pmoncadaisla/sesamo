package handler

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/masorange/maspassword/internal/audit"
	"github.com/masorange/maspassword/internal/config"
	"github.com/masorange/maspassword/internal/mailer"
	"github.com/masorange/maspassword/internal/middleware"
	"github.com/masorange/maspassword/internal/repository"
	"github.com/masorange/maspassword/pkg/dto"
)

// AdminHandler serves the admin panel's user directory, usage counters and
// invitations. Everything here is metadata: the server has no content to
// show even if it wanted to.
type AdminHandler struct {
	repo        repository.AdminRepository
	userRepo    repository.UserRepository
	mail        *mailer.Mailer // may be nil/disabled
	adminEmails config.AdminEmails
}

func NewAdminHandler(repo repository.AdminRepository, userRepo repository.UserRepository, mail *mailer.Mailer, adminEmails config.AdminEmails) *AdminHandler {
	return &AdminHandler{repo: repo, userRepo: userRepo, mail: mail, adminEmails: adminEmails}
}

// ListUsers handles GET /api/admin/users.
func (h *AdminHandler) ListUsers(c *gin.Context) {
	users, err := h.repo.ListUsers(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "INTERNAL_ERROR", "message": "internal error"}})
		return
	}
	for i := range users {
		users[i].IsAdmin = h.adminEmails.Contains(users[i].Email) || h.adminEmails.Contains(users[i].KeyEmail)
	}
	if users == nil {
		users = []repository.AdminUserRow{}
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

// Analytics handles GET /api/admin/analytics.
func (h *AdminHandler) Analytics(c *gin.Context) {
	snap, err := h.repo.Analytics(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "INTERNAL_ERROR", "message": "internal error"}})
		return
	}
	c.JSON(http.StatusOK, snap)
}

// Invite handles POST /api/admin/users/invite: creates the account as an
// empty placeholder (exactly what a team invitation does) and emails the
// person. On an invitation-only instance this is how someone gets in; on an
// open one it is just a heads-up email plus a pre-created row.
func (h *AdminHandler) Invite(c *gin.Context) {
	var req dto.InviteUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "VALIDATION_ERROR", "message": err.Error()}})
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	c.Set(audit.FieldPrefix+"target_email", email)

	user, created, err := h.userRepo.FindOrCreateByEmail(c.Request.Context(), email)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "INTERNAL_ERROR", "message": "internal error"}})
		return
	}
	if !created {
		c.JSON(http.StatusConflict, gin.H{"error": gin.H{"code": "ALREADY_EXISTS", "message": "that email already has an account"}})
		return
	}

	actor := "Un administrador"
	if admin, err := h.userRepo.GetByID(c.Request.Context(), middleware.GetUserID(c)); err == nil {
		if admin.DisplayName != "" {
			actor = admin.DisplayName
		} else {
			actor = admin.CurrentEmail()
		}
	}
	h.sendInvitation(email, actor)

	c.Set(audit.FieldPrefix+"target_user_id", user.ID.String())
	c.JSON(http.StatusCreated, dto.InviteUserResponse{ID: user.ID.String(), Email: user.Email})
}

// sendInvitation emails in the background; the API call never waits on or
// fails because of the mailer.
func (h *AdminHandler) sendInvitation(email, actor string) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("panic in invitation email: %v", r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := h.mail.SendInvitation(ctx, email, actor); err != nil {
			log.Printf("sending invitation to %s: %v", email, err)
		}
	}()
}
