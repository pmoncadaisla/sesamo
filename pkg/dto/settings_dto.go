package dto

// GlobalSettingsResponse is the payload of GET/PUT /api/admin/settings.
type GlobalSettingsResponse struct {
	DefaultTheme      string `json:"default_theme"`
	RequireInvitation bool   `json:"require_invitation"`
}

// UpdateGlobalSettingsRequest is the body of PUT /api/admin/settings. Every
// field is optional; only the ones present are written.
type UpdateGlobalSettingsRequest struct {
	DefaultTheme      *string `json:"default_theme"`
	RequireInvitation *bool   `json:"require_invitation"`
}

// InviteUserRequest is the body of POST /api/admin/users/invite.
type InviteUserRequest struct {
	Email string `json:"email" binding:"required,email"`
}

// InviteUserResponse echoes the invited account.
type InviteUserResponse struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}
