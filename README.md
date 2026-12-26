# Sésamo

[![Release](https://github.com/pmoncadaisla/sesamo/actions/workflows/release.yml/badge.svg)](https://github.com/pmoncadaisla/sesamo/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/pmoncadaisla/sesamo)](https://github.com/pmoncadaisla/sesamo/releases/latest)

Sésamo (formerly MasPassword) is a zero-knowledge password manager with end-to-end encryption. The apps encrypt every item before sending it, so the server stores ciphertext that its administrators cannot read. The hosted API is the one exception, and it is off by default: see [Integrations](#integrations-cli-rest-and-mcp).

Use it at [opensesamo.com](https://opensesamo.com) or run your own server.

## Platforms

| Platform | Client | Requirements | Install |
|---|---|---|---|
| Web | Installable PWA, works offline | Any modern browser | [opensesamo.com/app](https://opensesamo.com/app) or your own server |
| Chrome, Edge | Manifest V3 extension with autofill and passkeys | Developer mode | `.zip` in [Releases](https://github.com/pmoncadaisla/sesamo/releases/latest) |
| macOS | Native app with menu bar access and system AutoFill | macOS 13+, Apple Silicon or Intel | `.dmg` in [Releases](https://github.com/pmoncadaisla/sesamo/releases/latest) |
| iPhone, iPad | Native app with system AutoFill | iOS or iPadOS 16+ | Build with Xcode and an Apple Developer account: [`ios/README.md`](ios/README.md) |
| Android | Native app with system autofill | Android 8+ | `.apk` in [Releases](https://github.com/pmoncadaisla/sesamo/releases/latest) |
| Linux, macOS, Windows | `sesamo` command line, with a local REST API and MCP server | amd64 or arm64 (Windows: amd64) | `.tar.gz` in [Releases](https://github.com/pmoncadaisla/sesamo/releases/latest) |
| REST and MCP clients | Hosted API, nothing to install | An API key | `https://opensesamo.com/v1` and `https://opensesamo.com/mcp` |
| Server | Docker image with PostgreSQL | linux/amd64 or linux/arm64 | [Docker](#server-docker) or [Google Cloud](#google-cloud-cloud-run-and-cloud-sql) |

The apps are not in the Chrome Web Store, the App Store or Google Play.

## Quick start with Docker

```bash
git clone https://github.com/pmoncadaisla/sesamo.git && cd sesamo
JWT_SECRET=$(openssl rand -hex 32) docker compose up -d
# open http://localhost:8080
```

This starts PostgreSQL and the server and applies the migrations.

## Features

- **Zero-knowledge:** items are encrypted and decrypted on the client.
- **SRP-6a login:** the master password never travels over the network.
- **Teams and shared vaults:** each vault key is encrypted separately for every member with their RSA key.
- **Several accounts at once** in the native apps and the extension, on the same server or on different ones.
- **Autofill** in Chrome, Edge, macOS, iOS and Android.
- **Item types:** login, API key, card, secure note and identity, plus every kind of field that makes sense on its own: SSH keys, cloud credentials, certificates, connection strings, Wi-Fi networks... Android and the extension show these and keep their type, but cannot create them yet.
- **Fill in from a screenshot (macOS and iOS):** paste, drop or choose a picture of the page with the key and Sésamo fills in the type, the title, the website and the fields. It is read on the device with Apple's text recognition and is not kept. Each value is shown next to its piece of the picture to compare them, with a warning when the picture cuts it off.
- **Typed fields:** 26 kinds of custom field, including files, images, JSON, SSH keys, GCP service accounts and AWS credentials. The web, macOS and iOS editors have a searchable picker and suggest a kind when you paste something they recognise. Android keeps and shows the kinds but cannot choose them yet.
- **Integrations:** CLI, REST API and MCP server with keys that only open the vaults you choose.
- **Item versions:** history, and conflict detection when two clients edit the same item.
- **Import:** 1Password (`.csv`, `.1pif`) and KeePass (`.kdbx` 3.1 and 4.x, Argon2 included). The file is decrypted locally and the items are re-encrypted with the vault key.
- **Export:** `.kdbx` (KeePass 4, encrypted with its own password), CSV or JSON, generated in the browser.
- **Move and copy between vaults:** the item is re-encrypted with the key of the destination vault.
- **Vault deletion:** the owner or a team admin confirms by typing the vault name. Items, history, keys and shares are deleted with it.
- **Anti-enumeration:** unknown emails get plausible fake answers.
- **Audit log:** one JSON line per relevant action, with metadata only. See [Audit](#audit).

## Installation

[Releases](https://github.com/pmoncadaisla/sesamo/releases) has the binaries and `SHA256SUMS.txt`; the Docker image is on GHCR. To verify a download:

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

### macOS

1. Download `Sesamo-<version>-macos-universal.dmg` and drag `Sesamo.app` to Applications.
2. The app is not signed with an Apple Developer certificate, so Gatekeeper blocks it the first time. Run `xattr -cr /Applications/Sesamo.app`.
3. Sign in with SSO, or link the app with the QR code from the web app.

More in [`macos/README.md`](macos/README.md).

### iPhone and iPad

There is no download: installing on a device needs a signature from an Apple Developer account. [`ios/README.md`](ios/README.md) explains how to build it.

### Android

1. Download `sesamo-android-<version>.apk` and install it. It is a debug build, so Android asks for permission to install from this source.
2. Choose Sésamo as the autofill service in the system settings.

More in [`android/README.md`](android/README.md).

### Chrome and Edge

1. Download `sesamo-extension-<version>.zip` and unzip it.
2. Open `chrome://extensions` (or `edge://extensions`) and turn on **Developer mode**.
3. Click **Load unpacked** and choose the unzipped folder.

More in [`extension/README.md`](extension/README.md).

### Integrations (CLI, REST and MCP)

1. Open **API keys** in any Sésamo app, choose the vaults, the permission and the expiry, and copy the `ssk_...` key. It is shown once.
2. Download `sesamo-cli-<version>-<system>.tar.gz`, put `sesamo` in your `PATH` and run `sesamo login`.
3. Use the CLI (`sesamo read sesamo://Production/GitHub/password`), the local REST API (`sesamo serve`) or MCP (`claude mcp add sesamo -- sesamo mcp`).

`sesamo` decrypts on the machine where it runs. A server with `HOSTED_API=true`, such as opensesamo.com, also answers REST at `/v1` and MCP at `/mcp`. Those requests carry the full key and the server decrypts in memory while it answers.

Full reference and security model: [`docs/integrations.md`](docs/integrations.md).

### Server (Docker)

The image covers `linux/amd64` and `linux/arm64`, so it runs on x86 servers, ARM machines (Raspberry Pi, Graviton) and Docker Desktop on a Mac. The [quick start](#quick-start-with-docker) uses the repository's `docker-compose.yml`, which takes these variables:

| Variable | Description | Default |
|----------|-------------|---------|
| `JWT_SECRET` | Secret that signs the JWTs | None, required |
| `DB_PASSWORD` | PostgreSQL password | `vault_pass` (change it) |
| `PORT` | Port published on the host | `8080` |
| `CORS_ORIGINS` | Allowed CORS origins | Empty |

With an existing database:

```bash
docker run -d --name sesamo -p 8080:8080 \
  -e DATABASE_URL='postgres://user:pass@host:5432/vault_internal?sslmode=disable' \
  -e JWT_SECRET="$(openssl rand -hex 32)" \
  ghcr.io/pmoncadaisla/sesamo:latest
```

### Production notes

- **HTTPS is required** outside `localhost`. The web client uses the Web Crypto API (`crypto.subtle`), which browsers only expose in secure contexts. Put the container behind a reverse proxy with TLS (Caddy, nginx, Traefik).
- Rotating `JWT_SECRET` ends the active sessions. It does not affect the data, which is encrypted with the users' keys.
- To back up, run `pg_dump` on the database. Vault contents are already encrypted in it.
- The image runs as a non-root user (uid 10001).

### Google Cloud (Cloud Run and Cloud SQL)

A minimal deployment with the smallest Cloud SQL instance. Cloud Run cannot pull from `ghcr.io`, so the image is copied to Artifact Registry.

```bash
PROJECT=my-project REGION=europe-southwest1
gcloud config set project $PROJECT
gcloud services enable run.googleapis.com sqladmin.googleapis.com artifactregistry.googleapis.com

# Smallest Cloud SQL instance (PostgreSQL 15)
gcloud sql instances create sesamo-db --database-version=POSTGRES_15 \
  --tier=db-f1-micro --region=$REGION
gcloud sql databases create vault_internal --instance=sesamo-db
gcloud sql users create vault_user --instance=sesamo-db --password='CHANGE-THIS'

# Copy the image from GHCR to Artifact Registry
gcloud artifacts repositories create sesamo --repository-format=docker --location=$REGION
gcloud auth configure-docker $REGION-docker.pkg.dev
docker pull --platform linux/amd64 ghcr.io/pmoncadaisla/sesamo:latest
docker tag ghcr.io/pmoncadaisla/sesamo:latest \
  $REGION-docker.pkg.dev/$PROJECT/sesamo/sesamo:latest
docker push $REGION-docker.pkg.dev/$PROJECT/sesamo/sesamo:latest

# Deploy, connecting through the Cloud SQL socket
CONN="$PROJECT:$REGION:sesamo-db"
gcloud run deploy sesamo \
  --image=$REGION-docker.pkg.dev/$PROJECT/sesamo/sesamo:latest \
  --region=$REGION \
  --add-cloudsql-instances=$CONN \
  --set-env-vars="DATABASE_URL=postgres://vault_user:CHANGE-THIS@/vault_internal?host=/cloudsql/$CONN&sslmode=disable,JWT_SECRET=$(openssl rand -hex 32)" \
  --allow-unauthenticated
```

Cloud Run provides TLS and sets `PORT`, which the server reads. For production, pass the secrets with `--set-secrets` (Secret Manager) and restrict access: `scripts/deploy-gcp.sh` automates this deployment with Cloud Run's native IAP, which limits it to the organisation's Google accounts.

### Publishing a release

```bash
git tag vX.Y.Z && git push origin vX.Y.Z
```

`release.yml` runs the tests and publishes a release with the macOS `.dmg` and `.app.zip`, the Android `.apk`, the extension `.zip`, the CLI for the five systems, the multi-arch Docker image and `SHA256SUMS.txt`. It also checks that the iOS app builds. Pull requests build everything and leave the artifacts in the workflow run without publishing.

## Architecture

```
sesamo/
├── cmd/
│   ├── server/          # HTTP server
│   ├── sesamo/          # CLI, local REST API and MCP server
│   └── client/          # Minimal client for development
├── internal/
│   ├── config/          # Configuration from environment variables
│   ├── database/        # PostgreSQL connection and migrations
│   ├── models/          # Domain models
│   ├── repository/      # Data access
│   ├── service/         # Business logic
│   ├── handler/         # HTTP handlers
│   ├── gateway/         # REST and MCP with decrypted vaults (sesamo serve and HOSTED_API)
│   ├── integrationkey/  # API keys
│   ├── middleware/      # JWT, CORS, logging, errors
│   ├── router/          # Routes
│   └── srp/             # SRP sessions
├── pkg/
│   ├── dto/             # Data transfer objects
│   └── sesamo/          # Go client library with the encryption
├── web/                 # PWA and landing page (vanilla JS)
├── extension/           # Chrome and Edge extension (Manifest V3)
├── macos/               # macOS app (SwiftUI)
├── ios/                 # iPhone and iPad app, and the Swift core shared with macOS
├── android/             # Android app (Kotlin)
├── docs/                # Integrations reference
├── testdata/            # Cases shared by the tests of several clients
└── scripts/             # Database setup and Google Cloud deployment
```

### Stack

| Layer | Technology |
|------|-----------|
| Backend, CLI | Go 1.26, Gin |
| Database | PostgreSQL, sqlx, golang-migrate |
| Authentication | SRP-6a, JWT |
| Web | HTML5, CSS3, vanilla JavaScript |
| macOS, iOS | Swift 5.9, SwiftUI, CryptoKit, CommonCrypto, AuthenticationServices (XcodeGen) |
| Android | Kotlin, Material 3, Android Keystore, AutofillService (Gradle) |
| Extension | Manifest V3 (closed Shadow DOM) |

## API

The routes the apps use. For scripts and services, see [Integrations](#integrations-cli-rest-and-mcp).

### Public endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/auth/signup` | Sign up with an SRP verifier |
| POST | `/auth/login/step1` | SRP handshake, step 1 |
| POST | `/auth/login/step2` | SRP handshake, step 2; returns the JWT |
| GET | `/auth/reset/:token` | Describes a reset link: whose account it resets and who asked for it |
| POST | `/auth/reset/:token/confirm` | Runs the reset an admin sent by email |

### Protected endpoints (JWT)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/vaults` | List accessible vaults |
| POST | `/api/vaults` | Create a personal vault |
| DELETE | `/api/vaults/:id` | Delete a vault (owner or team admin) |
| GET | `/api/vaults/:id/items` | List the items of a vault |
| POST | `/api/vaults/:id/items` | Create an encrypted item |
| PUT | `/api/vaults/:id/items/:itemId` | Update an item |
| POST | `/api/vaults/:id/share` | Share a vault with a team |
| POST | `/api/teams` | Create a team |
| GET | `/api/teams` | List the user's teams |
| POST | `/api/teams/:teamId/members` | Add a member |
| POST | `/api/users/keys` | Upload the RSA key pair |
| POST | `/api/audit` | Record an audit event seen by the client |
| POST | `/api/auth/reset-account` | Reset your own account (master password and recovery key lost) |
| GET | `/api/admin/users` | User directory of the admin panel (`ADMIN_EMAILS` only) |
| POST | `/api/admin/users/invite` | Invite someone: creates the empty account and emails them (`ADMIN_EMAILS` only) |
| POST | `/api/admin/users/:userId/reset-request` | Email someone the reset link of their account (`ADMIN_EMAILS` only) |
| GET | `/api/admin/analytics` | Usage counts of the admin panel (`ADMIN_EMAILS` only) |

### Integration keys

| Method | Path | Description |
|--------|------|-------------|
| GET, POST | `/api/integration-keys` | List and create keys (user session) |
| DELETE | `/api/integration-keys/:id` | Revoke a key (user session) |
| GET, POST | `/api/vaults/:id/rekey` | Give a personal vault its own key (user session) |
| GET | `/api/v1/me` | The key in use and its vaults (integration key) |
| GET, POST | `/api/v1/vaults/:id/items` | Read and create encrypted items (integration key) |
| PUT, DELETE | `/api/v1/vaults/:id/items/:itemId` | Change and delete items (integration key) |

`/api/v1` returns ciphertext. `sesamo serve` and the hosted `/v1` return decrypted secrets.

### Admin panel

Anyone listed in `ADMIN_EMAILS` sees **Admin panel** at the bottom of the menu. Its pages replace the side menu until you go back:

- **Appearance:** default theme of the instance.
- **Access:** the invitation-only switch (`require_invitation` in `app_settings`, also in `/auth/mode`). When on, the SSO callback, the IAP headers and SRP signup reject emails that do not exist yet (403 `INVITATION_REQUIRED`; SSO shows an error page). An account is only created when an admin invites someone or somebody adds them to a team. When off, the default, anyone who passes SSO gets an account.
- **Users:** account directory (encryption set up, teams, vaults, passkeys and devices, sign-up date and last activity), the invitation form (audit event `user.invited`) and the button that sends a reset link.
- **Analytics:** row counts (users, active in 30 days, items, vaults, teams, passkeys, devices, links) and sign-ups and items created per month. The server cannot read contents, so it can only count rows.

### Account reset (master password lost)

The server holds nothing that can decrypt a vault. Someone who loses both the master password and the recovery key cannot get their personal data back. A reset leaves the account as if it were new:

- It deletes the person's own vaults that nobody else can open, with their items, history and links.
- It deletes the user's vault keys, which were encrypted with the old public key, and their passkeys, and revokes their devices.
- It clears the SRP credentials, the key pair and the recovery blob. Teams, memberships and the name stay.
- Team vaults stay on the server. The next time a team admin opens Sésamo, their client finds the member without a vault key and shares it again with the new public key, as it does for a new member.

The person runs the reset themselves in one of two ways:

- From their SSO session, on the unlock screen (the forgotten master password link), confirming their email. Device tokens cannot run a reset.
- From the link an admin sends them from Users in the admin panel. It works once and expires after 24 hours. Only its hash is stored (`account_reset_requests`), sending another one cancels the previous one, and nothing changes until the person opens `/app#/reset/<token>`, types their email and confirms.

The person and their team admins get an email. The audit log records `account.reset` (self-service), `account.reset_requested` (an admin sends the link) and `account.reset_confirmed` (the person runs it), always with the email of the account.

## Sign-in identity and email changes

The first time someone signs in with SSO, their account is found by email and tied to the identifier the provider gives that person (the OIDC `sub`, in `user_identities`). From then on that identifier decides, not the email:

- If their address changes at the provider, they keep their account. The new address is recorded and shown on the next sign-in.
- If somebody else is given an address that belongs to a tied account, they are turned away.

`users.email` never changes on an account that has a master password: clients salt its keys with it, and the vault would stop opening. The current address lives in `user_login_emails`.

People whose address changed before they were tied need the new one recorded by hand:

```sql
-- Accounts with a master password
INSERT INTO user_login_emails (user_id, email)
SELECT id, 'ana@new.example' FROM users WHERE email = 'ana@old.example';

-- If she already signed in with the new address, release the identity from
-- that second account so the next sign-in ties it to the original one
DELETE FROM user_identities
 WHERE user_id = (SELECT id FROM users WHERE email = 'ana@new.example');

-- Invited accounts that were never set up have no keys: rename them
UPDATE users SET email = 'ana@new.example'
 WHERE email = 'ana@old.example' AND public_key IS NULL AND srp_verifier IS NULL;
```

- Go person by person, from the identity provider's own list. Swapping the domain for everyone can hand an account to a namesake.
- The second account stays in the database, but SSO no longer opens it. Have them move anything they saved there first.
- They keep the master password of the original account.
- If the provider deletes and recreates someone's user, its identifier is new and they are turned away. Once you have checked who they are, delete their row in `user_identities`.

## Recovery key and personal vaults

The recovery key gives back the account's private key. Vaults with a key of their own, wrapped for that private key, open again after a recovery. Personal vaults used to be encrypted straight under the master-password key, which the recovery key cannot give back.

The web app gives every personal vault its own key when it is created and, for older ones, the next time the owner unlocks. A recovery that would still leave vaults unreadable says how many and asks before going on.

## Audit

Every relevant action writes a JSON line to stdout:

```json
{"audit":true,"time":"2026-08-18T09:30:00Z","severity":"INFO","action":"item.create","source":"server","user_id":"<uuid>","user_email":"ana@example.com","vault_id":"<uuid>","status":201,"result":"success","ip":"1.2.3.4","user_agent":"..."}
```

- `source=server`: changes recorded by the middleware, such as logins (failed ones with `severity=WARNING`), items, vaults, teams, shares, devices and passkeys. A client cannot skip these.
- `source=client`: actions the server cannot see, such as revealing or copying a decrypted secret, or exporting or importing a vault. The web app reports them through `POST /api/audit`, with the action and fields checked against closed lists. A modified client could leave them out, so do not treat them as evidence.
- Lines carry ids (UUID), fixed field names (`password`, `card_cvv`...), formats and counts, never contents.

On Cloud Run the lines reach Cloud Logging with the fields in `jsonPayload`:

```bash
gcloud logging read 'resource.labels.service_name="sesamo" AND jsonPayload.audit=true AND jsonPayload.action="item.secret_viewed"' \
  --project=my-project --limit=20 --format='table(jsonPayload.time, jsonPayload.user_email, jsonPayload.item_id)'
```

For continuous analysis, create a Cloud Logging sink to BigQuery with the filter `jsonPayload.audit=true`.

## Development

You need Go 1.26 or later and PostgreSQL 14 or later. The READMEs of [`macos/`](macos/README.md), [`ios/`](ios/README.md), [`android/`](android/README.md) and [`extension/`](extension/README.md) cover those clients.

```bash
bash scripts/setup-db.sh      # creates vault_user, vault_internal and the uuid-ossp extension
cp .env.example .env          # then edit the values
go build -o sesamo-server ./cmd/server
./sesamo-server               # applies the migrations and serves http://localhost:8080
```

| Variable | Description | Default |
|----------|-------------|---------|
| `DATABASE_URL` | PostgreSQL connection string | `postgres://vault_user:vault_pass@localhost:5432/vault_internal?sslmode=disable` |
| `JWT_SECRET` | Secret that signs the JWTs | None, required |
| `SERVER_PORT` | HTTP port | `8080` |
| `CORS_ORIGINS` | Allowed CORS origins | `http://localhost:3000` |
| `SRP_BITS` | SRP group size | `2048` |
| `REDIRECT_ALL_TO` | Retires the deployment: redirects (301) every request to this origin without touching the database | Off |
| `HOSTED_API` | `true` serves REST and MCP with decrypted vaults at `/v1` and `/mcp`. The server receives the full API key and decrypts in memory while it answers. See [`docs/integrations.md`](docs/integrations.md) | `false` |

### Tests

```bash
go test ./...
node --test web/tests/*.test.js
cd extension && node --test ./*.test.mjs
```

### Development client

A minimal client to try the server. For real use, there is the [`sesamo` CLI](#integrations-cli-rest-and-mcp).

```bash
go build -o client ./cmd/client

./client signup user@example.com password
./client login user@example.com password
./client vaults <token> list
./client vaults <token> create "My vault"
./client items <token> <vault_id> list
```
