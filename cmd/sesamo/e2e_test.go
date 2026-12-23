package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/masorange/maspassword/internal/audit"
	"github.com/masorange/maspassword/internal/database"
	"github.com/masorange/maspassword/internal/gateway"
	"github.com/masorange/maspassword/internal/handler"
	"github.com/masorange/maspassword/internal/oidc"
	"github.com/masorange/maspassword/internal/repository"
	"github.com/masorange/maspassword/internal/router"
	"github.com/masorange/maspassword/internal/service"
	"github.com/masorange/maspassword/pkg/dto"
	"github.com/masorange/maspassword/pkg/sesamo"
)

const jwtSecret = "e2e-secret"

// world is a real server on a real database, plus the gateway in front of it.
type world struct {
	t       *testing.T
	db      *sqlx.DB
	server  *httptest.Server
	gateway *httptest.Server
	audit   *bytes.Buffer
}

func newWorld(t *testing.T) *world { return newWorldWith(t, false) }

// bothGateways runs a test against `sesamo serve` and against the same API
// mounted in the server.
func bothGateways(t *testing.T, test func(*testing.T, *world, string)) {
	t.Run("serve", func(t *testing.T) { w := newWorldWith(t, false); test(t, w, w.gateway.URL) })
	t.Run("hosted", func(t *testing.T) { w := newWorldWith(t, true); test(t, w, w.server.URL) })
}

func newWorldWith(t *testing.T, hosted bool) *world {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set, skipping e2e test")
	}
	t.Chdir("../..")
	gin.SetMode(gin.TestMode)
	db, err := database.Connect(dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}

	users := repository.NewUserRepository(db)
	vaults := repository.NewVaultRepository(db)
	items := repository.NewItemRepository(db)
	teams := repository.NewTeamRepository(db)
	vaultKeys := repository.NewVaultKeyRepository(db)
	devices := repository.NewDeviceTokenRepository(db)
	keys := repository.NewIntegrationKeyRepository(db)
	admin := repository.NewAdminRepository(db)
	itemSvc := service.NewItemService(items, vaults, vaultKeys)
	resetSvc := service.NewAccountResetService(repository.NewAccountResetRepository(db), admin, users, teams, nil, "")
	integrations := handler.NewIntegrationHandler(keys, repository.NewVaultRekeyRepository(db), itemSvc)
	if hosted {
		integrations.EnableHostedAPI("https://sesamo.test")
	}
	r := router.Setup(
		handler.NewAuthHandler(nil),
		handler.NewVaultHandler(service.NewVaultService(vaults, vaultKeys, teams)),
		handler.NewItemHandler(itemSvc),
		handler.NewTeamHandler(service.NewTeamService(teams, users, nil)),
		handler.NewUserHandler(users),
		handler.NewShareLinkHandler(nil),
		handler.NewSettingsHandler(repository.NewSettingsRepository(db)),
		handler.NewDeviceHandler(devices),
		handler.NewSSOHandler(oidc.NewRegistry(nil), jwtSecret, "", users, nil),
		handler.NewPasskeyHandler(nil, jwtSecret, ""),
		handler.NewAccountResetHandler(resetSvc, users),
		handler.NewAdminHandler(admin, users, nil, nil),
		integrations,
		devices, keys, jwtSecret, "", false, nil, users, nil, true, true, "test")

	w := &world{t: t, db: db, audit: &bytes.Buffer{}}
	audit.SetOutput(w.audit)
	t.Cleanup(func() { audit.SetOutput(os.Stdout) })
	w.server = httptest.NewServer(r)
	t.Cleanup(w.server.Close)
	w.gateway = httptest.NewServer(gateway.New(gateway.Options{Upstream: w.server.URL, Version: "test"}))
	t.Cleanup(w.gateway.Close)
	return w
}

type user struct {
	id     uuid.UUID
	jwt    string
	master []byte // stands in for the PBKDF2 key; personal vaults start under it
}

func randomKey() []byte {
	k := make([]byte, 32)
	rand.Read(k)
	return k
}

func (w *world) user() user {
	u := user{master: randomKey()}
	if err := w.db.Get(&u.id, "INSERT INTO users (email) VALUES ($1) RETURNING id", uuid.NewString()+"@e2e.test"); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { w.db.Exec("DELETE FROM users WHERE id = $1", u.id) })
	u.jwt, _ = jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": u.id.String(), "exp": time.Now().Add(time.Hour).Unix()}).SignedString([]byte(jwtSecret))
	return u
}

// call does one JSON request and fails the test on an unexpected status.
func (w *world) call(base, bearer, method, path string, in any, want int, out any) string {
	w.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, base+path, body)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	if out != nil {
		req.Header.Set("X-Sesamo-Own-Key", "1")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		w.t.Fatalf("%s %s = %d, want %d: %s", method, path, resp.StatusCode, want, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			w.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return string(raw)
}

func enc(key []byte, s string) string {
	out, err := sesamo.Encrypt(key, []byte(s))
	if err != nil {
		panic(err)
	}
	return out
}

func (w *world) personalVault(u user, name string, items ...string) string {
	w.t.Helper()
	var v struct{ ID string }
	w.call(w.server.URL, u.jwt, "POST", "/api/vaults", dto.CreateVaultRequest{NameEncrypted: enc(u.master, name)}, 201, &v)
	for _, it := range items {
		w.call(w.server.URL, u.jwt, "POST", "/api/vaults/"+v.ID+"/items", dto.CreateItemRequest{DataEncrypted: enc(u.master, it)}, 201, nil)
	}
	return v.ID
}

func rekeyed(t *testing.T, u user, snap dto.VaultRekey, vaultKey []byte) dto.VaultRekey {
	t.Helper()
	re := func(s string) string {
		plain, err := sesamo.Decrypt(u.master, s)
		if err != nil {
			t.Fatal(err)
		}
		return enc(vaultKey, string(plain))
	}
	out := dto.VaultRekey{EncryptedVaultKey: "rsa-wrapped", NameEncrypted: re(snap.NameEncrypted)}
	for _, it := range snap.Items {
		it.DataEncrypted = re(it.DataEncrypted)
		out.Items = append(out.Items, it)
	}
	for _, h := range snap.History {
		h.DataEncrypted = re(h.DataEncrypted)
		out.History = append(out.History, h)
	}
	return out
}

func (w *world) rekey(u user, vaultID string) []byte {
	w.t.Helper()
	var snap dto.VaultRekey
	w.call(w.server.URL, u.jwt, "GET", "/api/vaults/"+vaultID+"/rekey", nil, 200, &snap)
	key := randomKey()
	w.call(w.server.URL, u.jwt, "POST", "/api/vaults/"+vaultID+"/rekey", rekeyed(w.t, u, snap, key), 204, nil)
	return key
}

func newSecret() string {
	return "ssk_" + uuid.NewString() + "_" + base64.RawURLEncoding.EncodeToString(randomKey())
}

func (w *world) integrationKey(u user, access string, vaults map[string][]byte, want int) (string, *sesamo.Key) {
	w.t.Helper()
	secret := newSecret()
	k, err := sesamo.ParseKey(secret)
	if err != nil {
		w.t.Fatal(err)
	}
	req := dto.CreateIntegrationKeyRequest{ID: k.ID.String(), Name: "ci", AuthHash: k.AuthHash(), Access: access}
	for id, vk := range vaults {
		wrapped, _ := k.WrapVaultKey(vk)
		req.Vaults = append(req.Vaults, dto.IntegrationVaultItem{VaultID: id, EncryptedVaultKey: wrapped})
	}
	w.call(w.server.URL, u.jwt, "POST", "/api/integration-keys", req, want, nil)
	return secret, k
}

const login = `{"type":"login","title":"GitHub","username":"bot","password":"hunter2","url":"https://github.com","totp_secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}`

func TestRekey(t *testing.T) {
	w := newWorld(t)
	u, other := w.user(), w.user()
	id := w.personalVault(u, "Personal", login, `{"type":"note","title":"n","notes":"x"}`)
	path := "/api/vaults/" + id + "/rekey"

	// One edit, so there is history to carry over too.
	var items []struct {
		ID      string
		Version int
	}
	w.call(w.server.URL, u.jwt, "GET", "/api/vaults/"+id+"/items", nil, 200, &items)
	w.call(w.server.URL, u.jwt, "PUT", "/api/vaults/"+id+"/items/"+items[0].ID, dto.UpdateItemRequest{DataEncrypted: enc(u.master, login), Version: items[0].Version}, 200, nil)

	// Before the change nobody can grant it, and only its owner can rekey it.
	w.integrationKey(u, "read", map[string][]byte{id: u.master}, 409)
	w.call(w.server.URL, other.jwt, "GET", path, nil, 403, nil)

	var snap dto.VaultRekey
	w.call(w.server.URL, u.jwt, "GET", path, nil, 200, &snap)
	if len(snap.Items) != 2 || len(snap.History) != 1 {
		t.Fatalf("snapshot has %d items, %d history", len(snap.Items), len(snap.History))
	}
	key := randomKey()
	good := rekeyed(t, u, snap, key)

	// Anything short of the exact current content is refused and changes nothing.
	missingItem, missingHistory := good, good
	missingItem.Items, missingHistory.History = good.Items[:1], nil
	w.call(w.server.URL, u.jwt, "POST", path, missingItem, 409, nil)
	w.call(w.server.URL, u.jwt, "POST", path, missingHistory, 409, nil)
	w.call(w.server.URL, other.jwt, "POST", path, good, 403, nil)
	w.call(w.server.URL, u.jwt, "PUT", "/api/vaults/"+id+"/items/"+snap.Items[0].ID, dto.UpdateItemRequest{DataEncrypted: enc(u.master, login), Version: snap.Items[0].Version}, 200, nil)
	w.call(w.server.URL, u.jwt, "POST", path, good, 409, nil) // edited meanwhile
	var again dto.VaultRekey
	w.call(w.server.URL, u.jwt, "GET", path, nil, 200, &again)
	for _, it := range again.Items {
		if _, err := sesamo.Decrypt(u.master, it.DataEncrypted); err != nil {
			t.Fatal("a refused rekey changed an item")
		}
	}

	w.call(w.server.URL, u.jwt, "POST", path, rekeyed(t, u, again, key), 204, nil)
	w.call(w.server.URL, u.jwt, "POST", path, rekeyed(t, u, again, key), 409, nil) // only once

	// A client that still holds the old version cannot overwrite an item.
	w.call(w.server.URL, u.jwt, "PUT", "/api/vaults/"+id+"/items/"+again.Items[0].ID, dto.UpdateItemRequest{DataEncrypted: enc(u.master, login), Version: again.Items[0].Version}, 409, nil)

	// Nor add one encrypted with the key the vault no longer uses.
	w.call(w.server.URL, u.jwt, "POST", "/api/vaults/"+id+"/items", dto.CreateItemRequest{DataEncrypted: enc(u.master, login)}, 409, nil)
	w.call(w.server.URL, u.jwt, "PUT", "/api/vaults/"+id+"/items/"+again.Items[0].ID, dto.UpdateItemRequest{DataEncrypted: enc(u.master, login), Version: again.Items[0].Version + 1}, 409, nil)
	w.call(w.server.URL, u.jwt, "POST", "/api/vaults/"+id+"/items", dto.CreateItemRequest{DataEncrypted: enc(key, login), OwnKey: true}, 201, nil)

	// New clients see the flag; older ones are steered to the vault's key.
	var list []struct {
		TeamID    *string `json:"team_id"`
		HasOwnKey bool    `json:"has_own_key"`
	}
	w.call(w.server.URL, u.jwt, "GET", "/api/vaults", nil, 200, &list)
	if len(list) != 1 || !list[0].HasOwnKey || list[0].TeamID != nil {
		t.Fatalf("list for new clients = %+v", list)
	}
	if old := w.call(w.server.URL, u.jwt, "GET", "/api/vaults", nil, 200, nil); !strings.Contains(old, `"team_id":"00000000-0000-0000-0000-000000000000"`) {
		t.Fatalf("list for old clients = %s", old)
	}
	if got := w.call(w.server.URL, u.jwt, "GET", "/api/vaults/"+id+"/key", nil, 200, nil); !strings.Contains(got, "rsa-wrapped") {
		t.Fatalf("vault key = %s", got)
	}
}

func TestIntegrationKeyScope(t *testing.T) {
	w := newWorld(t)
	u, other := w.user(), w.user()
	infra := w.personalVault(u, "Infra", login)
	private := w.personalVault(u, "Private", login)
	infraKey, privateKey := w.rekey(u, infra), w.rekey(u, private)
	foreign := w.personalVault(other, "Foreign")
	foreignKey := w.rekey(other, foreign)

	w.integrationKey(u, "read", map[string][]byte{foreign: foreignKey}, 403)
	w.integrationKey(u, "admin", map[string][]byte{infra: infraKey}, 400)
	w.integrationKey(u, "read", nil, 400)

	secret, k := w.integrationKey(u, "read", map[string][]byte{infra: infraKey}, 201)
	srv := w.server.URL

	// Only the granted vault, only reading.
	var self dto.IntegrationSelfResponse
	w.call(srv, k.Credential, "GET", "/api/v1/me", nil, 200, &self)
	if len(self.Vaults) != 1 || self.Vaults[0].ID != infra {
		t.Fatalf("vaults = %+v", self.Vaults)
	}
	w.call(srv, k.Credential, "GET", "/api/v1/vaults/"+infra+"/items", nil, 200, nil)
	for _, v := range []string{private, foreign, uuid.NewString()} {
		w.call(srv, k.Credential, "GET", "/api/v1/vaults/"+v+"/items", nil, 403, nil)
	}
	w.call(srv, k.Credential, "POST", "/api/v1/vaults/"+infra+"/items", dto.CreateItemRequest{DataEncrypted: "x"}, 403, nil)

	// The rest of the API does not know integration keys, nor /api/v1 sessions.
	for _, p := range []string{"/api/vaults", "/api/auth/session", "/api/integration-keys", "/api/devices"} {
		w.call(srv, k.Credential, "GET", p, nil, 401, nil)
	}
	w.call(srv, u.jwt, "GET", "/api/v1/me", nil, 401, nil)
	if body := w.call(srv, secret, "GET", "/api/v1/me", nil, 401, nil); !strings.Contains(body, "FULL_KEY_SENT") {
		t.Fatalf("full key answered %s", body)
	}
	w.call(srv, k.Credential[:len(k.Credential)-2]+"AA", "GET", "/api/v1/me", nil, 401, nil)

	// A write key cannot reach across vaults through the item id either.
	_, wk := w.integrationKey(u, "write", map[string][]byte{infra: infraKey}, 201)
	var its []struct {
		ID      string
		Version int
	}
	w.call(srv, u.jwt, "GET", "/api/vaults/"+private+"/items", nil, 200, &its)
	w.call(srv, wk.Credential, "DELETE", "/api/v1/vaults/"+infra+"/items/"+its[0].ID, nil, 404, nil)
	w.call(srv, wk.Credential, "PUT", "/api/v1/vaults/"+infra+"/items/"+its[0].ID, dto.UpdateItemRequest{DataEncrypted: "x", Version: its[0].Version}, 404, nil)
	_ = privateKey

	// Expiry and revocation.
	w.db.MustExec("UPDATE integration_keys SET expires_at = now() - interval '1 second' WHERE id = $1", wk.ID)
	w.call(srv, wk.Credential, "GET", "/api/v1/me", nil, 401, nil)
	w.call(srv, other.jwt, "DELETE", "/api/integration-keys/"+k.ID.String(), nil, 404, nil)
	w.call(srv, k.Credential, "GET", "/api/v1/me", nil, 200, nil)
	w.call(srv, u.jwt, "DELETE", "/api/integration-keys/"+k.ID.String(), nil, 204, nil)
	w.call(srv, k.Credential, "GET", "/api/v1/me", nil, 401, nil)
	var n int
	w.db.Get(&n, "SELECT count(*) FROM integration_key_vaults WHERE key_id = $1", k.ID)
	if n != 0 {
		t.Fatal("wrapped vault keys survive the revocation")
	}

	for _, want := range []string{`"action":"integration_key.create"`, `"action":"integration.items_read"`, `"integration_key_id":"` + k.ID.String()} {
		if !strings.Contains(w.audit.String(), want) {
			t.Errorf("audit trail lacks %s", want)
		}
	}
	if strings.Contains(w.audit.String(), k.Credential) {
		t.Error("audit trail contains the credential")
	}
}

func TestLeavingTheTeamOrResettingClosesTheKey(t *testing.T) {
	w := newWorld(t)
	boss, member := w.user(), w.user()
	var team, vault string
	w.db.Get(&team, "INSERT INTO teams (name, owner_id) VALUES ('t', $1) RETURNING id", boss.id)
	w.t.Cleanup(func() {
		w.db.Exec("DELETE FROM vaults WHERE id = $1", vault)
		w.db.Exec("DELETE FROM teams WHERE id = $1", team)
	})
	w.db.MustExec("INSERT INTO team_members (team_id, user_id, role) VALUES ($1, $2, 'admin'), ($1, $3, 'member')", team, boss.id, member.id)
	vk := randomKey()
	w.db.Get(&vault, "INSERT INTO vaults (owner_id, team_id, name_encrypted) VALUES ($1, $2, $3) RETURNING id", boss.id, team, enc(vk, "Shared"))
	w.db.MustExec("INSERT INTO vault_keys (vault_id, user_id, encrypted_vault_key) VALUES ($1, $2, 'a'), ($1, $3, 'b')", vault, boss.id, member.id)

	_, k := w.integrationKey(member, "read", map[string][]byte{vault: vk}, 201)
	_, bk := w.integrationKey(boss, "read", map[string][]byte{vault: vk}, 201)
	path := "/api/v1/vaults/" + vault + "/items"
	w.call(w.server.URL, k.Credential, "GET", path, nil, 200, nil)

	w.call(w.server.URL, boss.jwt, "DELETE", "/api/teams/"+team+"/members/"+member.id.String(), nil, 200, nil)
	w.call(w.server.URL, k.Credential, "GET", path, nil, 403, nil)
	w.integrationKey(member, "read", map[string][]byte{vault: vk}, 403)

	w.call(w.server.URL, bk.Credential, "GET", path, nil, 200, nil)
	if _, err := repository.NewAccountResetRepository(w.db).ResetAccount(context.Background(), boss.id); err != nil {
		t.Fatal(err)
	}
	w.call(w.server.URL, bk.Credential, "GET", path, nil, 401, nil)
}

func TestRemovedMemberLosesTeamVaults(t *testing.T) {
	w := newWorld(t)
	boss, member, late := w.user(), w.user(), w.user()
	id := func(query string, args ...any) string {
		t.Helper()
		var out string
		if err := w.db.Get(&out, query+" RETURNING id", args...); err != nil {
			t.Fatal(err)
		}
		return out
	}
	newTeam := func() string {
		team := id("INSERT INTO teams (name, owner_id) VALUES ('t', $1)", boss.id)
		t.Cleanup(func() {
			w.db.Exec("DELETE FROM vaults WHERE team_id = $1", team)
			w.db.Exec("DELETE FROM teams WHERE id = $1", team)
		})
		w.db.MustExec("INSERT INTO team_members (team_id, user_id, role) VALUES ($1, $2, 'admin')", team, boss.id)
		return team
	}
	join := func(team string, u user) {
		w.db.MustExec("INSERT INTO team_members (team_id, user_id) VALUES ($1, $2)", team, u.id)
	}
	newVault := func(team any, owner user, holders ...user) string {
		v := id("INSERT INTO vaults (owner_id, team_id, name_encrypted) VALUES ($1, $2, 'n')", owner.id, team)
		for _, h := range holders {
			w.db.MustExec("INSERT INTO vault_keys (vault_id, user_id, encrypted_vault_key) VALUES ($1, $2, 'k')", v, h.id)
		}
		return v
	}
	opens := func(u user, v string, want bool) {
		t.Helper()
		code := map[bool]int{true: 200, false: 403}[want]
		w.call(w.server.URL, u.jwt, "GET", "/api/vaults/"+v+"/items", nil, code, nil)
		if list := w.call(w.server.URL, u.jwt, "GET", "/api/vaults", nil, 200, nil); strings.Contains(list, v) != want {
			t.Errorf("vault listed = %v, want %v", !want, want)
		}
	}

	team, other := newTeam(), newTeam()
	join(team, member)
	join(other, member)
	join(team, late)
	shared := newVault(team, boss, boss, member, late)
	created := newVault(team, member, boss, member, late)
	alone := newVault(team, member, member)
	inBoth := newVault(team, boss, boss, member)
	w.db.MustExec("INSERT INTO vault_teams (vault_id, team_id) VALUES ($1, $2)", inBoth, other)
	direct := newVault(nil, boss, boss, member)
	t.Cleanup(func() { w.db.Exec("DELETE FROM vaults WHERE id = $1", direct) })

	for _, v := range []string{shared, created, alone, inBoth, direct} {
		opens(member, v, true)
	}
	w.call(w.server.URL, boss.jwt, "DELETE", "/api/teams/"+team+"/members/"+member.id.String(), nil, 200, nil)
	opens(member, shared, false)
	opens(member, created, false)
	w.call(w.server.URL, member.jwt, "GET", "/api/vaults/"+shared+"/key", nil, 404, nil)
	opens(member, alone, true)  // nobody else could open it
	opens(member, inBoth, true) // still in the other team
	opens(member, direct, true) // not a team vault
	opens(boss, created, true)
	opens(late, created, true)
	var owner string
	w.db.Get(&owner, "SELECT owner_id FROM vaults WHERE id = $1", created)
	if owner != boss.id.String() {
		t.Errorf("the vault went to %s, want the team owner", owner)
	}

	// Back in the team, they wait for an admin to share the keys again.
	join(team, member)
	opens(member, shared, false)

	// Members removed before this fix kept the key row and the ownership.
	old := newVault(team, late, boss, late)
	w.db.MustExec("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2", team, late.id)
	opens(late, shared, false)
	fix, err := os.ReadFile("internal/database/migrations/000018_removed_members_vaults.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	w.db.MustExec(string(fix))
	opens(late, old, false)
	opens(boss, old, true)
	opens(boss, shared, true)
}

func TestGateway(t *testing.T) { bothGateways(t, testGateway) }

func testGateway(t *testing.T, w *world, gw string) {
	u := w.user()
	infra := w.personalVault(u, "Infra", login)
	key := w.rekey(u, infra)
	secret, _ := w.integrationKey(u, "write", map[string][]byte{infra: key}, 201)
	readSecret, readKey := w.integrationKey(u, "read", map[string][]byte{infra: key}, 201)

	list := w.call(gw, secret, "GET", "/v1/items?search=git", nil, 200, nil)
	if strings.Contains(list, "hunter2") || !strings.Contains(list, "GitHub") {
		t.Fatalf("list = %s", list)
	}
	var d sesamo.Detail
	w.call(gw, secret, "GET", "/v1/items/github", nil, 200, &d)
	if d.Fields["password"] != "hunter2" || d.Vault != "Infra" {
		t.Fatalf("detail = %+v", d)
	}
	w.call(gw, secret, "GET", "/v1/items/GitHub/otp", nil, 200, nil)
	if got := w.call(gw, secret, "GET", "/v1/resolve?ref=sesamo://infra/GitHub/password", nil, 200, nil); !strings.Contains(got, "hunter2") {
		t.Fatalf("resolve = %s", got)
	}
	w.call(gw, secret, "GET", "/v1/resolve?ref=sesamo://infra/GitHub", nil, 400, nil)
	w.call(gw, secret, "GET", "/v1/items/nope", nil, 404, nil)
	w.call(gw, secret, "GET", "/v1/nope", nil, 404, nil)

	// Write, and check the owner's own client can read the result.
	w.call(gw, readSecret, "POST", "/v1/vaults/Infra/items", map[string]any{"title": "x"}, 403, nil)
	w.call(gw, secret, "POST", "/v1/vaults/Infra/items", map[string]any{"title": "x", "nope": 1}, 400, nil)
	var c sesamo.Detail
	w.call(gw, secret, "POST", "/v1/vaults/Infra/items", map[string]any{"title": "DB", "fields": map[string]string{"username": "app"}, "generate_password": true}, 201, &c)
	if len(c.Fields["password"]) != 24 {
		t.Fatalf("created = %+v", c)
	}
	var p sesamo.Detail
	w.call(gw, secret, "PATCH", "/v1/items/"+c.ID, map[string]any{"fields": map[string]string{"url": "db:5432"}}, 200, &p)
	if p.Fields["password"] != c.Fields["password"] || p.Fields["url"] != "db:5432" || p.Version != c.Version+1 {
		t.Fatalf("patched = %+v", p)
	}
	var stored string
	w.db.Get(&stored, "SELECT data_encrypted FROM items WHERE id = $1", c.ID)
	if plain, err := sesamo.Decrypt(key, stored); err != nil || !strings.Contains(string(plain), `"username":"app"`) {
		t.Fatalf("stored = %s, %v", plain, err)
	}
	w.call(gw, secret, "DELETE", "/v1/items/"+c.ID, nil, 204, nil)
	w.call(gw, secret, "GET", "/v1/items/"+c.ID, nil, 404, nil)

	// No key, a malformed one, an unknown one, a revoked one.
	for _, bad := range []string{"", "ssk_x", newSecret(), readKey.Credential} {
		w.call(gw, bad, "GET", "/v1/vaults", nil, 401, nil)
		w.call(gw, bad, "POST", "/mcp", map[string]any{}, 401, nil)
	}
	w.call(w.server.URL, u.jwt, "DELETE", "/api/integration-keys/"+readKey.ID.String(), nil, 204, nil)
	w.call(gw, readSecret, "GET", "/v1/vaults", nil, 401, nil)
	var spec struct{ Paths map[string]any }
	w.call(gw, "", "GET", "/openapi.json", nil, 200, &spec)
	if len(spec.Paths) != 8 {
		t.Errorf("openapi documents %d paths", len(spec.Paths))
	}
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func TestMCPOverHTTP(t *testing.T) { bothGateways(t, testMCPOverHTTP) }

func testMCPOverHTTP(t *testing.T, w *world, gw string) {
	u := w.user()
	infra := w.personalVault(u, "Infra", login)
	key := w.rekey(u, infra)
	ctx := context.Background()

	connect := func(access string) *mcp.ClientSession {
		secret, _ := w.integrationKey(u, access, map[string][]byte{infra: key}, 201)
		s, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx,
			&mcp.StreamableClientTransport{Endpoint: gw + "/mcp", HTTPClient: &http.Client{Transport: bearer(secret)}, DisableStandaloneSSE: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	call := func(s *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
		t.Helper()
		res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			return err.Error(), true
		}
		out, _ := json.Marshal(res)
		return string(out), res.IsError
	}

	ro, rw := connect("read"), connect("write")
	tools, err := ro.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 4 {
		t.Fatalf("read tools = %v, %v", tools, err)
	}
	if tools, _ = rw.ListTools(ctx, nil); len(tools.Tools) != 6 {
		t.Fatalf("write key has %d tools", len(tools.Tools))
	}
	if out, bad := call(ro, "create_item", map[string]any{"vault": "Infra", "title": "x"}); !bad {
		t.Fatalf("read key created an item: %s", out)
	}
	if out, bad := call(ro, "search_items", map[string]any{"query": "git"}); bad || !strings.Contains(out, "GitHub") || strings.Contains(out, "hunter2") {
		t.Fatalf("search_items = %s", out)
	}
	if out, bad := call(ro, "get_item", map[string]any{"item": "GitHub"}); bad || !strings.Contains(out, "secret_fields") || strings.Contains(out, "hunter2") {
		t.Fatalf("get_item = %s", out)
	}
	if out, bad := call(ro, "get_secret", map[string]any{"item": "GitHub", "field": "password"}); bad || !strings.Contains(out, "hunter2") {
		t.Fatalf("get_secret = %s", out)
	}
	if out, bad := call(rw, "create_item", map[string]any{"vault": "Infra", "title": "DB", "fields": map[string]string{"username": "app"}, "generate_password": true}); bad || !strings.Contains(out, `"password"`) {
		t.Fatalf("create_item = %s", out)
	}
	if out, bad := call(rw, "update_item", map[string]any{"item": "DB", "fields": map[string]string{"url": "db"}}); bad || !strings.Contains(out, "app") {
		t.Fatalf("update_item = %s", out)
	}

	// Custom fields: hidden unless told otherwise, and edited one at a time.
	if out, bad := call(rw, "create_item", map[string]any{"vault": "Infra", "title": "API", "custom_fields": []map[string]any{
		{"label": "Token", "value": "tok-1"}, {"label": "Region", "value": "eu-1", "hidden": false}, {"label": "Old", "value": "old-1"},
	}}); bad || strings.Contains(out, "tok-1") || !strings.Contains(out, "eu-1") {
		t.Fatalf("create_item with custom fields = %s", out)
	}
	if out, bad := call(rw, "update_item", map[string]any{"item": "API", "custom_fields": []map[string]any{
		{"label": "region", "value": "eu-2"}, {"label": "Old", "value": ""},
	}}); bad || !strings.Contains(out, "eu-2") || strings.Contains(out, "Old") {
		t.Fatalf("update_item with custom fields = %s", out)
	}
	if out, bad := call(rw, "get_secret", map[string]any{"item": "API", "field": "Token"}); bad || !strings.Contains(out, "tok-1") {
		t.Fatalf("the field left out was lost: %s", out)
	}
	if out, bad := call(rw, "update_item", map[string]any{"item": "API", "custom_fields": []map[string]any{{"label": "password", "value": "x"}}}); !bad {
		t.Fatalf("a built-in name was accepted as custom: %s", out)
	}
}

func TestHostedAPI(t *testing.T) {
	w := newWorldWith(t, true)
	u := w.user()
	infra := w.personalVault(u, "Infra", login)
	secret, k := w.integrationKey(u, "write", map[string][]byte{infra: w.rekey(u, infra)}, 201)

	// The audit trail names the caller, not the server calling itself.
	w.audit.Reset()
	req, _ := http.NewRequest("POST", w.server.URL+"/v1/vaults/Infra/items", strings.NewReader(`{"title":"DB"}`))
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("User-Agent", "ci/1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 201 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("create = %d, %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	for _, want := range []string{"item_created", "203.0.113.7", "ci/1", k.ID.String()} {
		if !strings.Contains(w.audit.String(), want) {
			t.Errorf("audit lacks %q: %s", want, w.audit)
		}
	}
	if strings.Contains(w.audit.String(), secret) {
		t.Error("the key is in the audit trail")
	}

	// /api/v1 still refuses the full key, and the spec names the public URL.
	w.call(w.server.URL, secret, "GET", "/api/v1/me", nil, 401, nil)
	if spec := w.call(w.server.URL, "", "GET", "/openapi.json", nil, 200, nil); !strings.Contains(spec, "https://sesamo.test") {
		t.Error("openapi.json does not name the public URL")
	}
}
