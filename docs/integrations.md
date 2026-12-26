# Integrations: CLI, REST API and MCP

`sesamo` is one binary with three ways to read and write vaults from outside the apps: a command line, a REST API and an MCP server. All three use an integration key, and each key opens only the vaults you choose.

## Create a key

Open **API keys** in the web app (sidebar), the Chrome extension, or the macOS, iOS or Android settings. Choose:

- the vaults it can open,
- read only, or read and write,
- when it expires (30 days, 90 days, 1 year or never).

The key starts with `ssk_` and is shown once. Revoking it from any app takes effect on the next request.

## Command line

```bash
sesamo login                      # asks for the key; --url for your own server
sesamo items --search github
sesamo get GitHub                 # secrets hidden; --reveal shows them
sesamo read sesamo://Production/GitHub/password
sesamo otp GitHub
```

`sesamo run` replaces every `sesamo://vault/item/field` reference in the environment before it starts a command, so `.env` files hold references and no secrets:

```bash
echo 'DB_PASSWORD=sesamo://Production/Postgres/password' > .env
sesamo run --env-file .env -- ./server
```

With a write key, `FIELD=-` reads the value from stdin and keeps it out of the shell history:

```bash
sesamo create --vault Production --title Postgres username=app --generate
pbpaste | sesamo edit Postgres password=-
sesamo delete Postgres --yes
```

In CI, set `SESAMO_KEY` (and `SESAMO_URL` for your own server) instead of logging in. `sesamo login` stores the key in the user's configuration directory with mode 0600.

## REST API

```bash
sesamo serve                      # http://127.0.0.1:7373
curl -H "Authorization: Bearer $SESAMO_KEY" "http://127.0.0.1:7373/v1/items?search=github"
curl -H "Authorization: Bearer $SESAMO_KEY" "http://127.0.0.1:7373/v1/items/GitHub?vault=Production"
```

| Method | Path | |
|---|---|---|
| GET | `/v1/me` | The key and its vaults |
| GET | `/v1/vaults` | Vaults |
| GET | `/v1/items?vault=&search=` | Items, without secrets |
| GET | `/v1/items/{item}` | One item with its secrets |
| GET | `/v1/items/{item}/otp` | Current one-time code |
| GET | `/v1/resolve?ref=sesamo://...` | One field |
| POST | `/v1/vaults/{vault}/items` | Create (write key) |
| PATCH, DELETE | `/v1/items/{item}` | Change, delete (write key) |

The OpenAPI document is at `/openapi.json`. The gateway stores no key: every caller sends its own, so one gateway can serve several integrations.

The Docker image includes the binary:

```bash
docker run --rm -p 127.0.0.1:7373:7373 ghcr.io/pmoncadaisla/sesamo \
  ./sesamo serve --listen 0.0.0.0:7373 --url https://opensesamo.com
```

`sesamo serve` speaks plain HTTP and its responses carry secrets. Put TLS in front of it before exposing it beyond the local machine or a private network.

### Hosted, without installing anything

A server with `HOSTED_API=true` answers the same API on its own domain:

```bash
curl -H "Authorization: Bearer $SESAMO_KEY" "https://opensesamo.com/v1/items?search=github"
```

The server decrypts to answer. See [Security model](#security-model) before choosing it over `sesamo serve`.

### Kinds of custom field

Most kinds are also item types: an item of type `api_token` or `wifi` has `url` and `notes`, and keeps its data in custom fields, the first of that kind.

A custom field can say what it holds in `kind`: `gcp_service_account`, `aws_credentials`, `ssh_private_key`, `json`, `env`... The OpenAPI document has the list. The value is always in the format of the tool that reads it, so it can go straight to a file:

```bash
sesamo read "sesamo://Infra/Deployer/Service account" > key.json
```

A `file` or `image` field has the file name as its value and its content, in base64, in `data`, which is only for writing:

```bash
curl -X PATCH -H "Authorization: Bearer $SESAMO_KEY" http://127.0.0.1:7373/v1/items/ID \
  -d '{"custom_fields":[{"label":"Certificate","kind":"file","value":"client.p12","data":"MIIK..."}]}'
```

`sesamo read` writes the bytes of the file. REST and MCP return binary content in base64, with `"encoding": "base64"`. In REST, `custom_fields` replaces the whole list; send back the fields you want to keep.

## MCP

Hosted, with nothing to install:

```bash
claude mcp add --transport http sesamo https://opensesamo.com/mcp --header "Authorization: Bearer $SESAMO_KEY"
```

On the same machine, over stdio:

```bash
sesamo login
claude mcp add sesamo -- sesamo mcp
```

Other clients take the usual configuration:

```json
{
  "mcpServers": {
    "sesamo": { "command": "sesamo", "args": ["mcp"], "env": { "SESAMO_KEY": "ssk_..." } }
  }
}
```

`sesamo serve` also exposes MCP over streamable HTTP at `/mcp`, with the key in the `Authorization` header.

Tools: `list_vaults`, `search_items`, `get_item` (says which fields exist, without secret values) and `get_secret`. Write keys add `create_item` and `update_item`, which also add, change and remove custom fields one by one; a new custom field is hidden unless the assistant says otherwise. No tool deletes, because deletion cannot be undone; use the CLI or REST for that.

A secret returned by `get_secret` enters the model's context and reaches whoever runs that model. Give assistants a vault with only what they need.

## Security model

With the `sesamo` tool (CLI, `serve` and `mcp`) the Sésamo server never decrypts. The hosted API is the exception.

- The app generates the key. HKDF-SHA256 derives two independent halves from it: a credential that identifies it to the server, which stores only its SHA-256 hash, and an AES-256 key that wraps the keys of the chosen vaults and never leaves the client.
- `sesamo` sends only the credential, downloads ciphertext and decrypts it locally.
- On every request the server checks revocation, expiry, permission and that the key's owner can still open the vault. Leaving a team closes its vaults to the key, and resetting the account revokes all keys.
- Revoking a key stops access. It does not change passwords the integration already read; rotate those if the key leaked.

### Hosted API

`/v1` and `/mcp` on the server receive the full key in each request. The server derives the vault keys and decrypts in memory while it answers. It writes neither the key nor the content to disk or logs, and its audit events carry only metadata. Whoever controls the running server could still read what passes through, which is not possible with the `sesamo` tool.

It is off unless `HOSTED_API=true`, and it only ever affects the vaults of keys that somebody sends to it. `/api/v1` keeps refusing full keys.

### Personal vaults get their own key

Personal vaults are encrypted directly with the key derived from the master password. Sharing that key would open every personal vault, so the first time you select one, the app generates a key for that vault and re-encrypts its name, items and history with it. The server swaps everything in one transaction, or nothing if the vault changed meanwhile.

Apps older than 0.20.0 can still read a converted vault but cannot write to it: the server answers `409 STALE_VAULT_KEY`.
