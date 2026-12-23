package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/masorange/maspassword/internal/integrationkey"
	"github.com/masorange/maspassword/internal/middleware"
	"github.com/masorange/maspassword/internal/models"
	"github.com/masorange/maspassword/internal/repository"
	"github.com/masorange/maspassword/internal/service"
	"github.com/masorange/maspassword/pkg/dto"
)

const (
	maxIntegrationNameLen = 60
	maxIntegrationVaults  = 200
)

// IntegrationHandler manages integration keys (for the signed-in user) and
// serves the /api/v1 API those keys authenticate against. Everything it sends
// or receives about items is ciphertext.
type IntegrationHandler struct {
	keys  repository.IntegrationKeyRepository
	rekey repository.VaultRekeyRepository
	items service.ItemService

	hosted    bool
	publicURL string
}

func NewIntegrationHandler(keys repository.IntegrationKeyRepository, rekey repository.VaultRekeyRepository, items service.ItemService) *IntegrationHandler {
	return &IntegrationHandler{keys: keys, rekey: rekey, items: items}
}

// EnableHostedAPI makes the router serve REST and MCP with decrypted vaults,
// published at publicURL.
func (h *IntegrationHandler) EnableHostedAPI(publicURL string) {
	h.hosted, h.publicURL = true, publicURL
}

// HostedAPI reports whether that is on, and the public URL.
func (h *IntegrationHandler) HostedAPI() (bool, string) { return h.hosted, h.publicURL }

func fail(c *gin.Context, status int, code, msg string) {
	c.JSON(status, gin.H{"error": gin.H{"code": code, "message": msg}})
}

// pathID parses a uuid route parameter, answering 400 itself when it is bad.
func pathID(c *gin.Context, param string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param(param))
	if err != nil {
		fail(c, http.StatusBadRequest, "INVALID_ID", "invalid "+param)
	}
	return id, err == nil
}

// --- Key management (user session) ---

// CreateKey handles POST /api/integration-keys.
func (h *IntegrationHandler) CreateKey(c *gin.Context) {
	var req dto.CreateIntegrationKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	id, err := uuid.Parse(req.ID)
	name := strings.TrimSpace(req.Name)
	switch {
	case err != nil:
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", "id must be a uuid")
		return
	case name == "" || utf8.RuneCountInString(name) > maxIntegrationNameLen:
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", "name must be 1-60 characters")
		return
	case !integrationkey.ValidHash(req.AuthHash):
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", "auth_hash must be a hex SHA-256")
		return
	case req.Access != models.IntegrationAccessRead && req.Access != models.IntegrationAccessWrite:
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", "access must be read or write")
		return
	case req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()):
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", "expires_at must be in the future")
		return
	case len(req.Vaults) == 0 || len(req.Vaults) > maxIntegrationVaults:
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", "select between 1 and 200 vaults")
		return
	}

	grants := make([]models.IntegrationGrant, 0, len(req.Vaults))
	vaultIDs := make([]string, 0, len(req.Vaults))
	seen := make(map[uuid.UUID]bool, len(req.Vaults))
	for _, v := range req.Vaults {
		vaultID, err := uuid.Parse(v.VaultID)
		if err != nil || seen[vaultID] || v.EncryptedVaultKey == "" {
			fail(c, http.StatusBadRequest, "VALIDATION_ERROR", "invalid or repeated vault in vaults")
			return
		}
		seen[vaultID] = true
		grants = append(grants, models.IntegrationGrant{VaultID: vaultID, EncryptedVaultKey: v.EncryptedVaultKey})
		vaultIDs = append(vaultIDs, vaultID.String())
	}

	key := &models.IntegrationKey{
		ID: id, UserID: middleware.GetUserID(c), Name: name,
		AuthHash: req.AuthHash, Access: req.Access, ExpiresAt: req.ExpiresAt,
	}
	switch err := h.keys.Create(c.Request.Context(), key, grants); {
	case errors.Is(err, repository.ErrVaultNotGrantable):
		fail(c, http.StatusForbidden, "FORBIDDEN", "access denied to one of the vaults")
	case errors.Is(err, repository.ErrVaultNeedsOwnKey):
		fail(c, http.StatusConflict, "VAULT_NEEDS_OWN_KEY", "a selected personal vault has no key of its own yet")
	case errors.Is(err, repository.ErrIntegrationKeyExists):
		fail(c, http.StatusConflict, "ALREADY_EXISTS", "integration key id already in use")
	case err != nil:
		fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to create integration key")
	default:
		c.Set("audit.integration_key_id", key.ID.String())
		c.JSON(http.StatusCreated, integrationKeyResponse(*key, vaultIDs))
	}
}

// ListKeys handles GET /api/integration-keys.
func (h *IntegrationHandler) ListKeys(c *gin.Context) {
	userID := middleware.GetUserID(c)
	keys, err := h.keys.ListByUser(c.Request.Context(), userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list integration keys")
		return
	}
	granted, err := h.keys.GrantedVaultIDs(c.Request.Context(), userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list integration keys")
		return
	}
	out := make([]dto.IntegrationKeyResponse, 0, len(keys))
	for _, k := range keys {
		vaultIDs := make([]string, 0, len(granted[k.ID]))
		for _, v := range granted[k.ID] {
			vaultIDs = append(vaultIDs, v.String())
		}
		out = append(out, integrationKeyResponse(k, vaultIDs))
	}
	c.JSON(http.StatusOK, out)
}

func integrationKeyResponse(k models.IntegrationKey, vaultIDs []string) dto.IntegrationKeyResponse {
	return dto.IntegrationKeyResponse{
		ID: k.ID.String(), Name: k.Name, Access: k.Access, VaultIDs: vaultIDs,
		CreatedAt: k.CreatedAt, ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt, RevokedAt: k.RevokedAt,
	}
}

// RevokeKey handles DELETE /api/integration-keys/:id.
func (h *IntegrationHandler) RevokeKey(c *gin.Context) {
	id, ok := pathID(c, "id")
	if !ok {
		return
	}
	switch err := h.keys.Revoke(c.Request.Context(), id, middleware.GetUserID(c)); {
	case errors.Is(err, repository.ErrIntegrationKeyNotFound):
		fail(c, http.StatusNotFound, "NOT_FOUND", "integration key not found")
	case err != nil:
		fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to revoke integration key")
	default:
		c.Status(http.StatusNoContent)
	}
}

// --- Giving a personal vault its own key (user session) ---

// RekeySnapshot handles GET /api/vaults/:id/rekey.
func (h *IntegrationHandler) RekeySnapshot(c *gin.Context) {
	vaultID, ok := pathID(c, "id")
	if !ok {
		return
	}
	snapshot, err := h.rekey.Snapshot(c.Request.Context(), middleware.GetUserID(c), vaultID)
	if err != nil {
		rekeyError(c, err)
		return
	}
	c.JSON(http.StatusOK, snapshot)
}

// RekeyApply handles POST /api/vaults/:id/rekey.
func (h *IntegrationHandler) RekeyApply(c *gin.Context) {
	vaultID, ok := pathID(c, "id")
	if !ok {
		return
	}
	var req dto.VaultRekey
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	if req.EncryptedVaultKey == "" {
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", "encrypted_vault_key is required")
		return
	}
	if err := h.rekey.Apply(c.Request.Context(), middleware.GetUserID(c), vaultID, req); err != nil {
		rekeyError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func rekeyError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, repository.ErrVaultNotFound), errors.Is(err, repository.ErrVaultNotRekeyable):
		fail(c, http.StatusForbidden, "FORBIDDEN", "access denied")
	case errors.Is(err, repository.ErrVaultAlreadyRekeyed):
		fail(c, http.StatusConflict, "VAULT_ALREADY_REKEYED", "the vault already has its own key")
	case errors.Is(err, repository.ErrVersionConflict):
		fail(c, http.StatusConflict, "VERSION_CONFLICT", "the vault changed meanwhile, try again")
	default:
		fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to rekey vault")
	}
}

// --- Integration API (/api/v1, integration key) ---

// Self handles GET /api/v1/me.
func (h *IntegrationHandler) Self(c *gin.Context) {
	key := middleware.GetIntegrationKey(c)
	grants, err := h.keys.ActiveGrants(c.Request.Context(), key.ID)
	if err != nil {
		fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list vaults")
		return
	}
	vaults := make([]dto.IntegrationVaultKey, 0, len(grants))
	for _, g := range grants {
		vaults = append(vaults, dto.IntegrationVaultKey{
			ID: g.VaultID.String(), NameEncrypted: g.NameEncrypted, EncryptedVaultKey: g.EncryptedVaultKey,
		})
	}
	c.JSON(http.StatusOK, dto.IntegrationSelfResponse{
		ID: key.ID.String(), Name: key.Name, Access: key.Access, ExpiresAt: key.ExpiresAt, Vaults: vaults,
	})
}

// grantedVault resolves :id and checks the key covers it and, for writes, that
// the key may write. It answers the request itself when it returns false.
func (h *IntegrationHandler) grantedVault(c *gin.Context, write bool) (uuid.UUID, bool) {
	vaultID, ok := pathID(c, "id")
	if !ok {
		return uuid.Nil, false
	}
	key := middleware.GetIntegrationKey(c)
	if write && key.Access != models.IntegrationAccessWrite {
		fail(c, http.StatusForbidden, "READ_ONLY_KEY", "this integration key is read-only")
		return uuid.Nil, false
	}
	open, err := h.keys.CanOpen(c.Request.Context(), key.ID, vaultID)
	if err != nil {
		fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to check vault access")
		return uuid.Nil, false
	}
	if !open {
		fail(c, http.StatusForbidden, "FORBIDDEN", "this integration key has no access to that vault")
	}
	return vaultID, open
}

// ListItems handles GET /api/v1/vaults/:id/items.
func (h *IntegrationHandler) ListItems(c *gin.Context) {
	vaultID, ok := h.grantedVault(c, false)
	if !ok {
		return
	}
	items, err := h.items.ListByVault(c.Request.Context(), middleware.GetUserID(c), vaultID)
	if err != nil {
		integrationItemError(c, err)
		return
	}
	// The API is for machines: leave out who edited what.
	out := make([]models.Item, 0, len(items))
	for _, it := range items {
		it.Item.UpdatedBy = nil
		out = append(out, it.Item)
	}
	c.JSON(http.StatusOK, out)
}

// CreateItem handles POST /api/v1/vaults/:id/items.
func (h *IntegrationHandler) CreateItem(c *gin.Context) {
	vaultID, ok := h.grantedVault(c, true)
	if !ok {
		return
	}
	var req dto.CreateItemRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	req.OwnKey = true // grants only exist for vaults with their own key
	item, err := h.items.Create(c.Request.Context(), middleware.GetUserID(c), vaultID, req)
	if err != nil {
		integrationItemError(c, err)
		return
	}
	c.JSON(http.StatusCreated, item)
}

// UpdateItem handles PUT /api/v1/vaults/:id/items/:itemId.
func (h *IntegrationHandler) UpdateItem(c *gin.Context) {
	vaultID, ok := h.grantedVault(c, true)
	if !ok {
		return
	}
	itemID, ok := pathID(c, "itemId")
	if !ok {
		return
	}
	var req dto.UpdateItemRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
		return
	}
	req.OwnKey = true
	item, err := h.items.Update(c.Request.Context(), middleware.GetUserID(c), vaultID, itemID, req)
	if err != nil {
		integrationItemError(c, err)
		return
	}
	c.JSON(http.StatusOK, item)
}

// DeleteItem handles DELETE /api/v1/vaults/:id/items/:itemId.
func (h *IntegrationHandler) DeleteItem(c *gin.Context) {
	vaultID, ok := h.grantedVault(c, true)
	if !ok {
		return
	}
	itemID, ok := pathID(c, "itemId")
	if !ok {
		return
	}
	if err := h.items.Delete(c.Request.Context(), middleware.GetUserID(c), vaultID, itemID); err != nil {
		integrationItemError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func integrationItemError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, service.ErrNotVaultOwner), errors.Is(err, repository.ErrVaultNotFound):
		fail(c, http.StatusForbidden, "FORBIDDEN", "access denied")
	case errors.Is(err, repository.ErrItemNotFound):
		fail(c, http.StatusNotFound, "NOT_FOUND", "item not found")
	case errors.Is(err, repository.ErrVersionConflict):
		fail(c, http.StatusConflict, "VERSION_CONFLICT", "the item changed meanwhile, read it again")
	default:
		fail(c, http.StatusInternalServerError, "INTERNAL_ERROR", "item operation failed")
	}
}
