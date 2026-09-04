package repository

import (
	"context"
	"os"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	migratepg "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
)

// Integration test against a real Postgres (DATABASE_URL); skipped otherwise.
// It exercises the reset's SQL: which vaults go, which stay, and that the
// account ends up in the pending-vault-keys flow once it has a new public key.
func resetTestDB(t *testing.T) *sqlx.DB {
	t.Helper()
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set, skipping integration test")
	}
	db, err := sqlx.Connect("postgres", dbURL)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	driver, err := migratepg.WithInstance(db.DB, &migratepg.Config{})
	if err != nil {
		t.Fatalf("migration driver: %v", err)
	}
	m, err := migrate.NewWithDatabaseInstance("file://../database/migrations", "postgres", driver)
	if err != nil {
		t.Fatalf("migrator: %v", err)
	}
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("migrating: %v", err)
	}
	for _, tbl := range []string{"share_links", "vault_teams", "vault_keys", "item_history", "items", "vaults", "team_members", "teams", "user_passkeys", "device_tokens", "users"} {
		db.MustExec("DELETE FROM " + tbl)
	}
	return db
}

func insertUser(t *testing.T, db *sqlx.DB, email string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := db.QueryRow(`INSERT INTO users (email, display_name, srp_salt, srp_verifier, public_key, encrypted_private_key, recovery_encrypted_private_key)
	                    VALUES ($1, $2, 'salt', 'verifier', 'pub', 'enc', 'rec') RETURNING id`, email, email).Scan(&id)
	if err != nil {
		t.Fatalf("inserting user %s: %v", email, err)
	}
	return id
}

func insertVault(t *testing.T, db *sqlx.DB, owner uuid.UUID, team *uuid.UUID, keyHolders ...uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := db.QueryRow(`INSERT INTO vaults (owner_id, name_encrypted, team_id) VALUES ($1, 'name', $2) RETURNING id`, owner, team).Scan(&id); err != nil {
		t.Fatalf("inserting vault: %v", err)
	}
	for _, u := range keyHolders {
		db.MustExec(`INSERT INTO vault_keys (vault_id, user_id, encrypted_vault_key) VALUES ($1, $2, 'wrapped')`, id, u)
	}
	db.MustExec(`INSERT INTO items (vault_id, data_encrypted) VALUES ($1, 'cipher')`, id)
	return id
}

func count(t *testing.T, db *sqlx.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func TestResetAccount_Integration(t *testing.T) {
	db := resetTestDB(t)
	defer db.Close()
	ctx := context.Background()

	ana := insertUser(t, db, "ana@example.com")
	bob := insertUser(t, db, "bob@example.com")

	var team uuid.UUID
	if err := db.QueryRow(`INSERT INTO teams (name, owner_id) VALUES ('infra', $1) RETURNING id`, ana).Scan(&team); err != nil {
		t.Fatal(err)
	}
	db.MustExec(`INSERT INTO team_members (team_id, user_id, role) VALUES ($1, $2, 'admin'), ($1, $3, 'admin')`, team, ana, bob)

	personal := insertVault(t, db, ana, nil, ana)          // only ana can open: goes
	soloTeam := insertVault(t, db, ana, &team, ana)        // team vault nobody else holds: goes
	shared := insertVault(t, db, ana, &team, ana, bob)     // bob holds a key: stays
	bobsPersonal := insertVault(t, db, bob, nil, bob)      // untouched
	bobsShared := insertVault(t, db, bob, &team, bob, ana) // owned by bob, ana loses her key only

	db.MustExec(`INSERT INTO user_passkeys (user_id, credential_id, public_key) VALUES ($1, 'cred-ana', 'spki')`, ana)
	db.MustExec(`INSERT INTO user_passkeys (user_id, credential_id, public_key) VALUES ($1, 'cred-bob', 'spki')`, bob)
	db.MustExec(`INSERT INTO device_tokens (user_id, token_hash) VALUES ($1, 'h1'), ($2, 'h3')`, ana, bob)
	db.MustExec(`INSERT INTO device_tokens (user_id, token_hash, revoked_at) VALUES ($1, 'h2', now() - interval '1 day')`, ana)

	summary, err := NewAccountResetRepository(db).ResetAccount(ctx, ana)
	if err != nil {
		t.Fatalf("ResetAccount: %v", err)
	}
	if summary.VaultsDeleted != 2 || summary.PasskeysDeleted != 1 || summary.DevicesRevoked != 1 {
		t.Fatalf("summary = %+v, want 2 vaults, 1 passkey, 1 device", *summary)
	}

	// Vaults: the two unrecoverable ones are gone (with their items); the rest stay.
	for name, id := range map[string]uuid.UUID{"personal": personal, "soloTeam": soloTeam} {
		if n := count(t, db, `SELECT count(*) FROM vaults WHERE id = $1`, id); n != 0 {
			t.Errorf("%s vault must be deleted", name)
		}
		if n := count(t, db, `SELECT count(*) FROM items WHERE vault_id = $1`, id); n != 0 {
			t.Errorf("%s items must cascade", name)
		}
	}
	for name, id := range map[string]uuid.UUID{"shared": shared, "bobsPersonal": bobsPersonal, "bobsShared": bobsShared} {
		if n := count(t, db, `SELECT count(*) FROM vaults WHERE id = $1`, id); n != 1 {
			t.Errorf("%s vault must survive", name)
		}
		if n := count(t, db, `SELECT count(*) FROM items WHERE vault_id = $1`, id); n != 1 {
			t.Errorf("%s items must survive", name)
		}
	}

	// Keys: none left for ana, bob's intact.
	if n := count(t, db, `SELECT count(*) FROM vault_keys WHERE user_id = $1`, ana); n != 0 {
		t.Errorf("ana still holds %d vault keys", n)
	}
	if n := count(t, db, `SELECT count(*) FROM vault_keys WHERE user_id = $1`, bob); n != 3 {
		t.Errorf("bob holds %d vault keys, want 3", n)
	}

	// Passkeys and devices.
	if n := count(t, db, `SELECT count(*) FROM user_passkeys WHERE user_id = $1`, ana); n != 0 {
		t.Error("ana's passkeys must be deleted")
	}
	if n := count(t, db, `SELECT count(*) FROM user_passkeys WHERE user_id = $1`, bob); n != 1 {
		t.Error("bob's passkey must survive")
	}
	if n := count(t, db, `SELECT count(*) FROM device_tokens WHERE user_id = $1 AND revoked_at IS NULL`, ana); n != 0 {
		t.Error("ana's device tokens must all be revoked")
	}
	if n := count(t, db, `SELECT count(*) FROM device_tokens WHERE user_id = $1 AND revoked_at IS NULL`, bob); n != 1 {
		t.Error("bob's device token must survive")
	}

	// The account itself: credentials cleared, identity and memberships kept.
	var srpSalt, pub, enc, rec *string
	var displayName string
	if err := db.QueryRow(`SELECT srp_salt, public_key, encrypted_private_key, recovery_encrypted_private_key, display_name FROM users WHERE id = $1`, ana).
		Scan(&srpSalt, &pub, &enc, &rec, &displayName); err != nil {
		t.Fatal(err)
	}
	if srpSalt != nil || pub != nil || enc != nil || rec != nil {
		t.Error("credentials must be NULL after reset")
	}
	if displayName != "ana@example.com" {
		t.Error("display name must survive")
	}
	if n := count(t, db, `SELECT count(*) FROM team_members WHERE user_id = $1`, ana); n != 1 {
		t.Error("team membership must survive")
	}

	// Re-share path: with no public key ana is invisible to the pending flow;
	// once setup-encryption stores a new one, both surviving team vaults show
	// up as pending for her.
	teams := NewTeamRepository(db)
	pending, err := teams.GetMembersWithoutVaultKeys(ctx, team)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pending {
		if p.UserID == ana {
			t.Error("ana must not be pending while she has no public key")
		}
	}
	db.MustExec(`UPDATE users SET public_key = 'newpub' WHERE id = $1`, ana)
	pending, err = teams.GetMembersWithoutVaultKeys(ctx, team)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uuid.UUID]bool{}
	for _, p := range pending {
		if p.UserID == ana {
			got[p.VaultID] = true
		}
	}
	if !got[shared] || !got[bobsShared] || len(got) != 2 {
		t.Errorf("pending vaults for ana = %v, want {shared, bobsShared}", got)
	}

	// Unknown user.
	if _, err := NewAccountResetRepository(db).ResetAccount(ctx, uuid.New()); err != ErrUserNotFound {
		t.Errorf("unknown user err = %v, want ErrUserNotFound", err)
	}
}
