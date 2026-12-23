# Sésamo for macOS

Native SwiftUI app for macOS 13+ (universal `arm64` + `x86_64`), with the `SesamoAutoFill` extension (`ASCredentialProviderExtension`) for system AutoFill in Safari and native apps. It replaces the old Tauri wrapper and shares `MasPasswordCore`, `Shared` and `SharedApp` with the iOS app.

## Features

- **Several accounts at once**, on the same server or on different ones, all unlocked together in RAM. Switcher at the bottom left, in the menu bar and on the unlock screen, plus an "All accounts" view. Signing out (from the switcher, the Account menu, Settings or the unlock screen) deletes the account's keys and cache from the Mac and revokes the device on the server.
- **Shared vaults and teams**: create teams and shared vaults, add or remove people, change their role, and move or copy items between vaults.
- **Three-column interface** (`NavigationSplitView`): categories (all, favourites, logins, cards, secure notes, identities, passkeys), tools, and personal and shared vaults.
- **Menu bar access** (`MenuBarExtra`): unlock, search, copy username, password or 2FA code, and generate passwords.
- **Full editing**, byte-compatible with `web/app.js` (keeps unknown fields and embedded passkeys).
- **Typed fields**: 26 kinds, including file, image, JSON, GCP service account and AWS credentials, with a searchable picker. Pasting something recognisable into the notes offers to save it with its kind.
- **Site icons** in lists and items (Google favicons; not requested for IP addresses or private network names).
- **Native SSO** (`ASWebAuthenticationSession` → `sesamo://auth/callback`, exchanged for a revocable `mpd_...` through `POST /api/devices`) when the server announces `native_sso: true`, or linking with a QR code or pasted token. Default server: `https://opensesamo.com`.
- **Encrypted offline cache** and **optional Touch ID unlock**, which keeps the derived 32-byte key in the keychain protected with `.biometryCurrentSet` and never the master password. In `.dmg` builds not signed with an Apple Developer account, macOS returns `-34018` for the Data Protection Keychain and the app falls back to the master password.
- **Generator** (passwords and passphrases) and **local security audit** (weak, reused, missing 2FA).
- **API keys** (`⌘,` › API keys): create and revoke keys for the CLI, the REST API and MCP, and choose which vaults each one opens. See [`docs/integrations.md`](../docs/integrations.md).
- **Temporary, concealed clipboard** (`TransientType` + `ConcealedType`, cleared after 45 s if unchanged) and **configurable auto-lock**.
- **Shortcuts**: `⌘N` new item, `⌘E` edit, `⌘R` sync, `⌘L` lock, `⌘,` settings.

## Build from source

You need Xcode and `xcodegen` (`brew install xcodegen`):

```bash
cd macos
xcodegen generate
open Sesamo.xcodeproj
```

To build the universal, unsigned `.dmg`:

```bash
./macos/scripts/build-dmg.sh vX.Y.Z
# writes dist/Sesamo-vX.Y.Z-macos-universal.dmg and .app.zip
```
