-- The account an identity provider vouches for, by the provider's own
-- identifier (the OIDC "sub", which never changes nor gets reused) instead of
-- the email, which does both. Filled in as people sign in.
CREATE TABLE user_identities (
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject),
    -- One person per account: a second subject claiming the same email is
    -- someone else who was given the address.
    UNIQUE (user_id, issuer)
);
