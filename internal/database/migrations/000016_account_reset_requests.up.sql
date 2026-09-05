-- Admin-initiated account resets are not executed by the admin: they mail the
-- user a one-time link and the user confirms (and loses their personal vaults)
-- themselves. Only the SHA-256 of the link token is stored.
CREATE TABLE account_reset_requests (
    id           UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ NULL,
    cancelled_at TIMESTAMPTZ NULL
);

CREATE INDEX idx_account_reset_requests_user_id ON account_reset_requests(user_id);
