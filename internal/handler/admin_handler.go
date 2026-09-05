package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/masorange/maspassword/internal/config"
	"github.com/masorange/maspassword/internal/repository"
)

// AdminHandler serves the admin panel's read views: the user directory and
// the usage counters. Both are metadata only — the server has no content to
// show even if it wanted to.
type AdminHandler struct {
	repo        repository.AdminRepository
	adminEmails config.AdminEmails
}

func NewAdminHandler(repo repository.AdminRepository, adminEmails config.AdminEmails) *AdminHandler {
	return &AdminHandler{repo: repo, adminEmails: adminEmails}
}

// ListUsers handles GET /api/admin/users.
func (h *AdminHandler) ListUsers(c *gin.Context) {
	users, err := h.repo.ListUsers(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "INTERNAL_ERROR", "message": "internal error"}})
		return
	}
	for i := range users {
		users[i].IsAdmin = h.adminEmails.Contains(users[i].Email)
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
