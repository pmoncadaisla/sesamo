package middleware

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/masorange/maspassword/internal/integrationkey"
	"github.com/masorange/maspassword/internal/models"
	"github.com/masorange/maspassword/internal/repository"
)

const integrationKeyKey = "integration_key"

// IntegrationKeyAuth authenticates the "ssa_..." credential of an integration
// key. It guards /api/v1 only and accepts nothing else, and the rest of the
// API does not accept integration keys: a leaked one cannot create keys, link
// devices or list vaults it was not granted.
func IntegrationKeyAuth(repo repository.IntegrationKeyRepository) gin.HandlerFunc {
	return func(c *gin.Context) {
		credential, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
		if ok && strings.HasPrefix(credential, integrationkey.SecretPrefix) {
			integrationUnauthorized(c, "FULL_KEY_SENT",
				"this is the full integration key, which must never be sent to the server: use the sesamo CLI, `sesamo serve` or `sesamo mcp`, and replace this key")
			return
		}
		id, valid := integrationkey.ParseID(credential)
		if !ok || !valid {
			integrationUnauthorized(c, "UNAUTHORIZED", "invalid integration key")
			return
		}

		key, err := repo.GetByID(c.Request.Context(), id)
		if err != nil && !errors.Is(err, repository.ErrIntegrationKeyNotFound) {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
				"error": gin.H{"code": "INTERNAL_ERROR", "message": "failed to verify integration key"},
			})
			return
		}
		if err != nil || !integrationkey.HashEqual(key.AuthHash, integrationkey.Hash(credential)) {
			integrationUnauthorized(c, "UNAUTHORIZED", "invalid integration key")
			return
		}
		if key.RevokedAt != nil {
			integrationUnauthorized(c, "KEY_REVOKED", "integration key revoked")
			return
		}
		if key.ExpiresAt != nil && !time.Now().Before(*key.ExpiresAt) {
			integrationUnauthorized(c, "KEY_EXPIRED", "integration key expired")
			return
		}

		c.Set(UserIDKey, key.UserID)
		c.Set(AuthMethodKey, "integration")
		c.Set(integrationKeyKey, key)
		// "audit." is audit.FieldPrefix; importing audit here would be a cycle.
		c.Set("audit.integration_key_id", key.ID.String())

		if key.LastUsedAt == nil || time.Since(*key.LastUsedAt) >= deviceTouchInterval {
			if err := repo.TouchLastUsed(c.Request.Context(), key.ID); err != nil {
				log.Printf("integration key %s: updating last_used_at: %v", key.ID, err)
			}
		}
		c.Next()
	}
}

// GetIntegrationKey returns the key that authenticated this request.
func GetIntegrationKey(c *gin.Context) *models.IntegrationKey {
	key, _ := c.Value(integrationKeyKey).(*models.IntegrationKey)
	return key
}

func integrationUnauthorized(c *gin.Context, code, msg string) {
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": gin.H{"code": code, "message": msg}})
}
