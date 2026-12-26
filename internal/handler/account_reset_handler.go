package handler

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/masorange/maspassword/internal/audit"
	"github.com/masorange/maspassword/internal/middleware"
	"github.com/masorange/maspassword/internal/repository"
	"github.com/masorange/maspassword/internal/service"
	"github.com/masorange/maspassword/pkg/dto"
)

// AccountResetHandler serves the ways out of a forgotten master password. In
// every one of them the account owner executes the reset: from their own
// session, or from a one-time link an administrator mailed them.
type AccountResetHandler struct {
	svc      service.AccountResetService
	userRepo repository.UserRepository
}

func NewAccountResetHandler(svc service.AccountResetService, userRepo repository.UserRepository) *AccountResetHandler {
	return &AccountResetHandler{svc: svc, userRepo: userRepo}
}

// ResetOwn handles POST /api/auth/reset-account. The body must repeat the
// account email so a stray click cannot wipe a vault. Device tokens are
// refused: a long-lived phone credential must not be able to destroy the
// account it was issued for — only an interactive (SSO/IAP/JWT) session can.
func (h *AccountResetHandler) ResetOwn(c *gin.Context) {
	if middleware.GetAuthMethod(c) == "device" {
		c.JSON(http.StatusForbidden, gin.H{"error": gin.H{"code": "FORBIDDEN", "message": "account reset requires an interactive session"}})
		return
	}

	var req dto.ResetOwnAccountRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "VALIDATION_ERROR", "message": err.Error()}})
		return
	}

	userID := middleware.GetUserID(c)
	user, err := h.userRepo.GetByID(c.Request.Context(), userID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "NOT_FOUND", "message": "user not found"}})
		return
	}
	confirm := strings.TrimSpace(req.ConfirmEmail)
	if !strings.EqualFold(confirm, user.CurrentEmail()) && !strings.EqualFold(confirm, user.Email) {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "CONFIRM_MISMATCH", "message": "confirm_email does not match the account"}})
		return
	}

	res, err := h.svc.ResetOwn(c.Request.Context(), userID)
	if err != nil {
		writeResetError(c, err)
		return
	}
	c.JSON(http.StatusOK, toResetResponse(res))
}

// RequestReset handles POST /api/admin/users/:userId/reset-request (behind
// AdminOnly): mails the user a confirmation link. Nothing is deleted here.
func (h *AccountResetHandler) RequestReset(c *gin.Context) {
	targetID, err := uuid.Parse(c.Param("userId"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "INVALID_ID", "message": "invalid user id"}})
		return
	}
	info, err := h.svc.RequestReset(c.Request.Context(), middleware.GetUserID(c), targetID)
	if err != nil {
		writeResetError(c, err)
		return
	}
	c.Set(audit.FieldPrefix+"target_email", info.Email)
	c.JSON(http.StatusOK, dto.ResetRequestResponse{Email: info.Email, RequestedBy: info.RequestedBy, ExpiresAt: info.ExpiresAt})
}

// GetResetRequest handles GET /auth/reset/:token (public): describes the link
// so the confirmation page can say whose account it resets and who asked.
func (h *AccountResetHandler) GetResetRequest(c *gin.Context) {
	info, err := h.svc.GetResetRequest(c.Request.Context(), c.Param("token"))
	if err != nil {
		writeResetError(c, err)
		return
	}
	c.JSON(http.StatusOK, dto.ResetRequestResponse{Email: info.Email, RequestedBy: info.RequestedBy, ExpiresAt: info.ExpiresAt})
}

// ConfirmReset handles POST /auth/reset/:token/confirm (public): the user
// executes the reset an admin requested. The token is the authorization.
func (h *AccountResetHandler) ConfirmReset(c *gin.Context) {
	res, err := h.svc.ConfirmReset(c.Request.Context(), c.Param("token"))
	if err != nil {
		writeResetError(c, err)
		return
	}
	// Public route: name the actor for the audit trail ourselves.
	c.Set(middleware.UserIDKey, res.TargetID)
	c.Set(audit.FieldPrefix+"target_email", res.TargetEmail)
	c.JSON(http.StatusOK, toResetResponse(res))
}

func writeResetError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrResetUserNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "NOT_FOUND", "message": "user not found"}})
	case errors.Is(err, service.ErrResetNothingToReset):
		c.JSON(http.StatusConflict, gin.H{"error": gin.H{"code": "NOT_SET_UP", "message": "account has no encryption set up"}})
	case errors.Is(err, service.ErrResetRequestInvalid):
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "RESET_LINK_INVALID", "message": "reset link is invalid or expired"}})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": gin.H{"code": "INTERNAL_ERROR", "message": "internal error"}})
	}
}

func toResetResponse(res *service.ResetResult) dto.ResetAccountResponse {
	return dto.ResetAccountResponse{
		Email:           res.TargetEmail,
		VaultsDeleted:   res.Summary.VaultsDeleted,
		PasskeysDeleted: res.Summary.PasskeysDeleted,
		DevicesRevoked:  res.Summary.DevicesRevoked,
	}
}
