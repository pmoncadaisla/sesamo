-- users.email is not only a contact address: clients salt the master-password
-- key, the recovery key and the SRP verifier with it, so it can never change
-- once an account has keys. When someone's address changes at the identity
-- provider, the new one goes here: it finds the account at sign-in and is what
-- people see, while users.email stays as the key-derivation identity.
--
-- A table, not a column: the previous release reads users with SELECT * and its
-- running instances would fail on a column they do not know, mid-deploy.
CREATE TABLE user_login_emails (
    user_id    UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    email      TEXT NOT NULL UNIQUE CHECK (email = lower(email)),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
