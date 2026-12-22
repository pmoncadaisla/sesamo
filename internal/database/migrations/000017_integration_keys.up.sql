CREATE TABLE integration_keys (
    id           UUID PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    auth_hash    TEXT NOT NULL,
    access       TEXT NOT NULL CHECK (access IN ('read', 'write')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    revoked_at   TIMESTAMPTZ NULL
);

CREATE INDEX idx_integration_keys_user_id ON integration_keys(user_id);

-- One row per vault the key can open: the vault key wrapped under the half of
-- the integration key the server never receives.
CREATE TABLE integration_key_vaults (
    key_id              UUID NOT NULL REFERENCES integration_keys(id) ON DELETE CASCADE,
    vault_id            UUID NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    encrypted_vault_key TEXT NOT NULL,
    PRIMARY KEY (key_id, vault_id)
);

CREATE INDEX idx_integration_key_vaults_vault_id ON integration_key_vaults(vault_id);
