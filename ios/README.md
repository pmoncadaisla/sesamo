# Sésamo for iPhone and iPad

Native SwiftUI app for iOS and iPadOS 16+, with an **AutoFill Credential Provider** extension (`MasPasswordAutoFill`) that fills in Safari and in native apps. It shares `MasPasswordCore`, `MasPassword/Shared` and `MasPassword/SharedApp` with the macOS app (`../macos`).

There is no published build: installing it on a device needs an Apple Developer account.

## Features

- **Several accounts at once**, on the same server or on different ones, all unlocked together. Quick switcher in Home, Vaults and Unlock, an "All accounts" view, and support in the AutoFill extension.
- **Five tabs**: Home (global search, category filters and quick actions), Vaults (personal and shared, create a vault), Generator (passwords and passphrases), Security (local audit of weak, reused and missing 2FA) and Settings.
- **Full editing** of the four item types (`login`, `card`, `note`, `identity`), tags, favourites and live TOTP (`Base32` and `otpauth://`). Editing keeps unknown fields and embedded passkeys.
- **Typed fields**: 26 kinds, including file, image, JSON, GCP service account and AWS credentials, with a searchable picker. Pasting something recognisable into the notes offers to save it with its kind.
- **Site icons** in lists and items (Google favicons; not requested for IP addresses or private network names).
- **Sign-in**: native SSO (`ASWebAuthenticationSession` → `sesamo://auth/callback`, when the server announces `native_sso: true`), QR scanner (`AVFoundation`), or a pasted `mpd_...` code. Default server: `https://opensesamo.com`.
- **Optional biometric unlock (Face ID / Touch ID)**: keeps the derived 32-byte key in the shared keychain with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and `.biometryCurrentSet`, which invalidates it if another biometric is enrolled. It unlocks both the app and the AutoFill extension. When it is off, no key leaves RAM. The master password is never stored.
- **Encrypted offline cache** in the App Group `group.com.maspassword.shared` (ciphertext only).
- **API keys** (Settings › API keys): create and revoke keys for the CLI, the REST API and MCP, and choose which vaults each one opens. See [`docs/integrations.md`](../docs/integrations.md).
- **2FA code copied** after autofill, and a local clipboard that expires after 45 s.

## Build (needs a Mac)

```bash
brew install xcodegen
cd ios
xcodegen generate
open MasPassword.xcodeproj
```

To sign for a real device, set your `DEVELOPMENT_TEAM` in `ios/project.yml` (or in Xcode) and enable the App Group `group.com.maspassword.shared` and Keychain Sharing `$(AppIdentifierPrefix)com.maspassword.shared` in `com.maspassword.ios` and `com.maspassword.ios.autofill`.

## Core tests

```bash
cd ios/MasPasswordCore && swift test
```
