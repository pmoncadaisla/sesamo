package router

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/masorange/maspassword/internal/audit"
	"github.com/masorange/maspassword/internal/config"
	"github.com/masorange/maspassword/internal/gateway"
	"github.com/masorange/maspassword/internal/handler"
	"github.com/masorange/maspassword/internal/iap"
	"github.com/masorange/maspassword/internal/middleware"
	"github.com/masorange/maspassword/internal/repository"
)

func Setup(
	authHandler *handler.AuthHandler,
	vaultHandler *handler.VaultHandler,
	itemHandler *handler.ItemHandler,
	teamHandler *handler.TeamHandler,
	userHandler *handler.UserHandler,
	shareLinkHandler *handler.ShareLinkHandler,
	settingsHandler *handler.SettingsHandler,
	deviceHandler *handler.DeviceHandler,
	ssoHandler *handler.SSOHandler,
	passkeyHandler *handler.PasskeyHandler,
	accountResetHandler *handler.AccountResetHandler,
	adminHandler *handler.AdminHandler,
	integrationHandler *handler.IntegrationHandler,
	deviceRepo repository.DeviceTokenRepository,
	integrationKeyRepo repository.IntegrationKeyRepository,
	jwtSecret string,
	corsOrigins string,
	iapEnabled bool,
	iapValidator *iap.Validator,
	userRepo repository.UserRepository,
	adminEmails config.AdminEmails,
	signupEnabled bool,
	passwordLoginEnabled bool,
	version string,
) *gin.Engine {
	r := gin.New()

	r.Use(middleware.ErrorHandler())
	r.Use(middleware.Logger())
	r.Use(middleware.CORS(corsOrigins))

	// Keep the signup/password-login toggles and the /auth/mode advertisement
	// in sync: the router is the single source of truth for both.
	authHandler.SetSignupEnabled(signupEnabled)
	authHandler.SetPasswordLoginEnabled(passwordLoginEnabled)

	// Runtime access policy (invitation-only switch from the admin panel),
	// applied to every door an unknown email could walk through.
	pol := settingsHandler.Policy()
	ssoHandler.SetPolicy(pol)
	authHandler.SetPolicy(pol)

	// Audit events resolve the acting user's email through a memoizing cache
	// so log lines are readable without joining on the users table.
	auditEmails := audit.NewEmailCache(func(ctx context.Context, id uuid.UUID) (string, error) {
		user, err := userRepo.GetByID(ctx, id)
		if err != nil {
			return "", err
		}
		return user.Email, nil
	})

	hostedAPI, publicURL := integrationHandler.HostedAPI()

	// Public routes (no JWT)
	auth := r.Group("/auth")
	auth.Use(audit.Middleware(auditEmails))
	{
		auth.POST("/signup", authHandler.Signup)
		auth.POST("/login/step1", authHandler.LoginStep1)
		auth.POST("/login/step2", authHandler.LoginStep2)
		auth.GET("/mode", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"iap_enabled":        iapEnabled,
				"sso_providers":      ssoHandler.ProviderList(),
				"native_sso":         true,
				"integration_keys":   true,
				"hosted_api":         hostedAPI,
				"signup_enabled":     signupEnabled,
				"password_login":     passwordLoginEnabled,
				"passkey_login":      true,
				"version":            version,
				"default_theme":      settingsHandler.DefaultTheme(c.Request.Context()),
				"require_invitation": settingsHandler.RequireInvitation(c.Request.Context()),
			})
		})

		// App-level SSO (OIDC authorization-code + PKCE)
		auth.GET("/sso/providers", ssoHandler.Providers)
		auth.GET("/sso/:provider/start", ssoHandler.Start)
		auth.GET("/sso/:provider/callback", ssoHandler.Callback)

		// Passkey login (WebAuthn assertion + PRF-wrapped keys)
		auth.POST("/passkey/challenge", passkeyHandler.Challenge)
		auth.POST("/passkey/login", passkeyHandler.Login)
		auth.GET("/recovery/:email", authHandler.GetRecoveryData)
		auth.POST("/recover/challenge", authHandler.RecoverChallenge)
		auth.POST("/recover", authHandler.Recover)
		// Admin-requested account reset: the user confirms from the mailed link.
		auth.GET("/reset/:token", accountResetHandler.GetResetRequest)
		auth.POST("/reset/:token/confirm", accountResetHandler.ConfirmReset)

		// One-time share links (PUBLIC: recipients have no account).
		auth.POST("/share-links/:id/redeem", shareLinkHandler.Redeem)
		auth.GET("/share-links/:id/status", shareLinkHandler.Status)
	}

	// Choose auth middleware based on IAP config
	var authMiddleware gin.HandlerFunc
	if iapValidator != nil {
		authMiddleware = middleware.DualAuthWithPolicy(jwtSecret, iapValidator, userRepo, pol)
	} else {
		authMiddleware = middleware.JWTAuth(jwtSecret)
	}
	// Device tokens (mpd_*) take priority; anything else falls through to JWT/IAP.
	authMiddleware = middleware.DeviceTokenAuth(deviceRepo, authMiddleware)

	// Integration API: only integration keys, only the vaults they were granted.
	// Ciphertext in and out; the sesamo CLI/gateway decrypts on the other side.
	v1 := r.Group("/api/v1")
	v1.Use(middleware.IntegrationKeyAuth(integrationKeyRepo))
	v1.Use(audit.Middleware(auditEmails))
	{
		v1.GET("/me", integrationHandler.Self)
		v1.GET("/vaults/:id/items", integrationHandler.ListItems)
		v1.POST("/vaults/:id/items", integrationHandler.CreateItem)
		v1.PUT("/vaults/:id/items/:itemId", integrationHandler.UpdateItem)
		v1.DELETE("/vaults/:id/items/:itemId", integrationHandler.DeleteItem)
	}

	// Protected routes
	api := r.Group("/api")
	api.Use(authMiddleware)
	api.Use(audit.Middleware(auditEmails))
	{
		// Client-observed audit events (secret viewed/copied, export, import)
		api.POST("/audit", handler.NewAuditHandler(auditEmails).Report)

		// Auth session (for IAP flow)
		api.GET("/auth/session", authHandler.GetSession)
		api.POST("/auth/setup-encryption", authHandler.SetupEncryption)
		// Forgotten master password: wipe own account back to "not set up"
		// (personal vaults are lost; team vaults get re-shared by an admin).
		api.POST("/auth/reset-account", accountResetHandler.ResetOwn)

		// Login passkeys (management; registration is attestation-free
		// because it happens over an authenticated session)
		api.GET("/auth/passkeys", passkeyHandler.List)
		api.POST("/auth/passkeys", passkeyHandler.Register)
		api.DELETE("/auth/passkeys/:id", passkeyHandler.Delete)

		// Vaults
		api.GET("/vaults", vaultHandler.List)
		api.POST("/vaults", vaultHandler.Create)
		api.DELETE("/vaults/:id", vaultHandler.Delete)
		api.GET("/vaults/:id/key", vaultHandler.GetVaultKey)
		api.POST("/vaults/:id/share", vaultHandler.ShareVault)
		api.GET("/vaults/:id/shares", vaultHandler.ListShares)
		// Give a personal vault its own key (needed before an integration can use it)
		api.GET("/vaults/:id/rekey", integrationHandler.RekeySnapshot)
		api.POST("/vaults/:id/rekey", integrationHandler.RekeyApply)

		// Items
		api.GET("/vaults/:id/items", itemHandler.List)
		api.POST("/vaults/:id/items", itemHandler.Create)
		api.PUT("/vaults/:id/items/:itemId", itemHandler.Update)
		api.DELETE("/vaults/:id/items/:itemId", itemHandler.Delete)
		api.GET("/vaults/:id/items/:itemId/history", itemHandler.History)

		// Share links (management)
		api.POST("/vaults/:id/items/:itemId/share-link", shareLinkHandler.Create)
		api.GET("/vaults/:id/items/:itemId/share-links", shareLinkHandler.List)
		api.DELETE("/share-links/:id", shareLinkHandler.Delete)

		// Teams
		api.POST("/teams", teamHandler.Create)
		api.GET("/teams", teamHandler.List)
		api.GET("/teams/:teamId", teamHandler.Get)
		api.POST("/teams/:teamId/members", teamHandler.AddMember)
		api.DELETE("/teams/:teamId/members/:userId", teamHandler.RemoveMember)
		api.PUT("/teams/:teamId/members/:userId/role", teamHandler.UpdateMemberRole)
		api.GET("/teams/:teamId/members", teamHandler.ListMembers)
		api.GET("/teams/:teamId/pending-vault-keys", teamHandler.GetPendingVaultKeys)
		api.POST("/teams/:teamId/vaults", vaultHandler.CreateTeamVault)
		api.GET("/teams/:teamId/vaults", vaultHandler.ListByTeam)

		// Users
		api.POST("/users/keys", userHandler.UploadKeys)
		api.GET("/users/:userId/public-key", userHandler.GetPublicKey)
		api.PUT("/users/me", userHandler.UpdateMe)

		// Linked mobile devices (API tokens shown once, hash at rest)
		api.POST("/devices", deviceHandler.Create)
		api.GET("/devices", deviceHandler.List)
		api.DELETE("/devices/:id", deviceHandler.Revoke)

		// Integration keys (CLI, REST gateway, MCP): per-vault, revocable
		api.POST("/integration-keys", integrationHandler.CreateKey)
		api.GET("/integration-keys", integrationHandler.ListKeys)
		api.DELETE("/integration-keys/:id", integrationHandler.RevokeKey)

		// Admin-only global settings (auth middleware + admin email check)
		admin := api.Group("/admin")
		admin.Use(middleware.AdminOnly(userRepo, adminEmails))
		{
			admin.GET("/settings", settingsHandler.GetSettings)
			admin.PUT("/settings", settingsHandler.UpdateSettings)
			admin.GET("/users", adminHandler.ListUsers)
			admin.POST("/users/invite", adminHandler.Invite)
			admin.POST("/users/:userId/reset-request", accountResetHandler.RequestReset)
			admin.GET("/analytics", adminHandler.Analytics)
		}
	}

	// Hosted REST API and MCP: `sesamo serve` inside the server.
	if hostedAPI {
		hosted := gin.WrapH(gateway.New(gateway.Options{Server: r, PublicURL: publicURL, Version: version}))
		r.Any("/v1/*path", hosted)
		r.Any("/mcp", hosted)
		r.GET("/openapi.json", hosted)
	}

	// Browsers must revalidate the app on every load. Without this they guess
	// a lifetime from Last-Modified and keep running the previous release.
	// gin applies a middleware only to routes registered after it.
	r.Use(func(c *gin.Context) {
		c.Header("Cache-Control", "no-cache")
		c.Next()
	})

	// Static files. The landing page lives at "/"; the app itself at "/app"
	// (and legacy "/index.html"). The landing's inline head script bounces
	// returning users (hash routes or mp-* localStorage) straight to /app,
	// and /landing keeps old links alive via a permanent redirect.
	r.StaticFile("/", "web/landing.html")
	r.StaticFile("/app", "web/index.html")
	r.StaticFile("/privacy", "web/privacy.html")
	r.StaticFile("/terms", "web/terms.html")
	// http.ServeFile would 301 any "/index.html" request to "/" (the landing),
	// so keep the legacy path pointing at the app with an explicit redirect.
	r.GET("/index.html", func(c *gin.Context) {
		c.Redirect(http.StatusMovedPermanently, "/app")
	})
	r.GET("/landing", func(c *gin.Context) {
		c.Redirect(http.StatusMovedPermanently, "/")
	})
	r.StaticFile("/styles.css", "web/styles.css")
	r.StaticFile("/app.js", "web/app.js")
	r.StaticFile("/admin.js", "web/admin.js")
	r.StaticFile("/crypto.js", "web/crypto.js")
	r.StaticFile("/srp.js", "web/srp.js")
	r.StaticFile("/blake2b.js", "web/blake2b.js")
	r.StaticFile("/generator.js", "web/generator.js")
	r.StaticFile("/strength.js", "web/strength.js")
	r.StaticFile("/breach.js", "web/breach.js")
	r.StaticFile("/import.js", "web/import.js")
	r.StaticFile("/i18n.js", "web/i18n.js")
	r.StaticFile("/icons.js", "web/icons.js")
	r.StaticFile("/attachments.js", "web/attachments.js")
	r.StaticFile("/fieldkinds.js", "web/fieldkinds.js")
	r.StaticFile("/fieldeditor.js", "web/fieldeditor.js")
	r.StaticFile("/sharelink.js", "web/sharelink.js")
	r.StaticFile("/duplicates.js", "web/duplicates.js")
	r.StaticFile("/onboarding.js", "web/onboarding.js")
	r.StaticFile("/qr.js", "web/qr.js")
	r.StaticFile("/integration-key.js", "web/integration-key.js")
	r.StaticFile("/integrations.js", "web/integrations.js")
	r.StaticFile("/keystore.js", "web/keystore.js")
	r.StaticFile("/export.js", "web/export.js")
	r.StaticFile("/kdbx-read.js", "web/kdbx-read.js")
	r.StaticFile("/sw.js", "web/sw.js")
	r.StaticFile("/manifest.json", "web/manifest.json")
	r.Static("/icons", "web/icons")

	// Fallback for SPA
	r.NoRoute(func(c *gin.Context) {
		c.File("web/index.html")
	})

	// Set correct MIME types
	jsPaths := map[string]bool{
		"/sw.js": true, "/app.js": true, "/crypto.js": true, "/srp.js": true,
		"/blake2b.js": true, "/generator.js": true, "/strength.js": true,
		"/breach.js": true, "/import.js": true, "/i18n.js": true,
		"/icons.js": true, "/attachments.js": true, "/sharelink.js": true,
		"/duplicates.js": true, "/onboarding.js": true, "/qr.js": true,
		"/keystore.js": true, "/export.js": true, "/kdbx-read.js": true,
		"/integration-key.js": true, "/integrations.js": true,
		"/fieldkinds.js": true, "/fieldeditor.js": true,
	}
	r.Use(func(c *gin.Context) {
		if jsPaths[c.Request.URL.Path] {
			c.Header("Content-Type", "application/javascript")
		}
		if c.Request.URL.Path == "/manifest.json" {
			c.Header("Content-Type", "application/manifest+json")
		}
		c.Next()
	})

	return r
}
