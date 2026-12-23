# Sésamo for Chrome and Edge

Manifest V3 extension with autofill, passkeys (WebAuthn), saving and updating of credentials, TOTP, cards and a generator.

## Features

- **Several accounts at once**, on the same server or on different ones, all unlocked together. Switcher in the popup header with an "All accounts" view. Autofill, the badge and passkeys search every open account, and the drop-down shows each account's email.
- **Default server**: `https://opensesamo.com` (configurable; the old Cloud Run URL is migrated automatically).
- **Autofill that leaves the page's DOM alone**: icons, drop-downs, the save banner and passkey dialogs live in a **closed Shadow DOM** placed by coordinates (`position: fixed`). No `<input>` is wrapped, so React, Vue and flex layouts keep working.
- **Detection** of username, email, password, `new-password`, OTP and card fields, including two-step sign-ins, open Shadow DOM and `iframes` (`all_frames: true`). Keyboard navigation with `↑`, `↓`, `Enter` and `Esc`.
- **Secrets on demand**: the content script receives only metadata in lists. It gets a password or card after the user clicks, and always after checking `sender.url` (never `msg.url`).
- **Persistent, revocable session**: after SSO or SRP sign-in it creates an `mpd_...` device token with `POST /api/devices` and keeps an encrypted cache in `chrome.storage.local`. Derived and decrypted keys live only in memory and `chrome.storage.session`. **Lock** keeps the account linked; **Unlink** revokes the token on the server.
- **Auto-lock** (`chrome.alarms`), a **badge** with the number of logins for the active site, **shortcuts** (`Ctrl+Shift+L` / `⌘+Shift+L` to fill, `Ctrl+Shift+Y` / `⌘+Shift+Y` to open), a **context menu**, the **2FA code copied** after filling, and a **list of sites where it never offers to save**.
- **API keys** (Settings › API keys): create and revoke keys for the CLI, the REST API and MCP, and choose which vaults each one opens. See [`docs/integrations.md`](../docs/integrations.md).
- **Full editing** from the popup (logins, cards, notes, identities) and a **generator** of passwords and passphrases.

## Install and test

1. Open `chrome://extensions` (or `edge://extensions`), turn on developer mode, click **Load unpacked** and choose `extension/`, or the unzipped folder of the release.
2. Unit tests (Node 22+):

```bash
cd extension && node --test ./*.test.mjs
```
