package handler

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/masorange/maspassword/internal/audit"
	"github.com/masorange/maspassword/internal/middleware"
	"github.com/masorange/maspassword/internal/repository"
	"github.com/masorange/maspassword/internal/service"
	"github.com/masorange/maspassword/pkg/dto"
)

// AccountResetHandler serves the two ways out of a forgotten master password:
// the user resets their own account from an SSO/IAP session, or an
// administrator resets someone else's.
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
	if !strings.EqualFold(strings.TrimSpace(req.ConfirmEmail), user.Email) {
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

// ResetByAdmin handles POST /api/admin/users/reset (behind AdminOnly).
func (h *AccountResetHandler) ResetByAdmin(c *gin.Context) {
	var req dto.AdminResetAccountRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": gin.H{"code": "VALIDATION_ERROR", "message": err.Error()}})
		return
	}
	// Name the target in the audit event even when the reset fails.
	c.Set(audit.FieldPrefix+"target_email", strings.ToLower(strings.TrimSpace(req.Email)))

	res, err := h.svc.ResetByAdmin(c.Request.Context(), middleware.GetUserID(c), req.Email)
	if err != nil {
		writeResetError(c, err)
		return
	}
	c.Set(audit.FieldPrefix+"target_user_id", res.TargetID.String())
	c.JSON(http.StatusOK, toResetResponse(res))
}

func writeResetError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrResetUserNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": "NOT_FOUND", "message": "user not found"}})
	case errors.Is(err, service.ErrResetNothingToReset):
		c.JSON(http.StatusConflict, gin.H{"error": gin.H{"code": "NOT_SET_UP", "message": "account has no encryption set up"}})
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
