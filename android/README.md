# Sésamo for Android

Native Kotlin app (Material 3) for Android 8+ (API 26), with a system **AutofillService**.

To install it, download `sesamo-android-<version>.apk` from [Releases](https://github.com/pmoncadaisla/sesamo/releases/latest) and choose Sésamo as the autofill service in the system settings. It is a debug build and is not on Google Play.

## Features

- **Several accounts at once**, on the same server or on different ones, all unlocked together. Switcher in the top bar, the unlock screen and Settings. The `AutofillService` searches every unlocked account, and each account has its own biometric key.
- **Five tabs** (`BottomNavigationView`): Vault (search, category chips, vault filter, pull to refresh), Vaults (personal and shared, create a personal vault), Generator (passwords and passphrases), Security (local audit of weak, reused and missing 2FA) and Settings.
- **Full editing** of `login`, `card`, `note` and `identity`. Editing keeps unknown fields and embedded passkeys. Typed fields are kept and shown, but their kind can only be chosen in the web, macOS and iOS apps.
- **Sign-in**: SSO with Chrome Custom Tabs (`sesamo://auth/callback`, when the server announces `native_sso: true`), QR scanner (ZXing, without Play Services), or a pasted `mpd_...` code. Default server: `https://opensesamo.com`.
- **Biometric unlock**: an AES-256-GCM key in `AndroidKeyStore` (`setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, `AUTH_BIOMETRIC_STRONG`) wraps the derived 32-byte key through `BiometricPrompt.CryptoObject`. It works in the app and in `AutofillAuthActivity`. The master password is never stored.
- **Encrypted offline cache** (`filesDir/vault-cache.json`, ciphertext only).
- **Autofill**:
  - Inline keyboard suggestions (Android 11+ / API 30+, `android:supportsInlineSuggestions="true"`), with the classic drop-down as a fallback.
  - Strict matching by registrable domain (eTLD+1) for logins, a manual picker for native apps, and support for cards.
  - `SaveInfo` and `onSaveRequest` to save or update passwords sent from other apps and browsers.
  - 2FA code copied after autofill (marked `EXTRA_IS_SENSITIVE`, cleared after 45 s).
- **API keys** (Settings › API keys): create and revoke keys for the CLI, the REST API and MCP, and choose which vaults each one opens. See [`docs/integrations.md`](../docs/integrations.md).
- **Languages**: Spanish (`values-es`) and English (`values`).

## Build and test

You need JDK 17 or 21, the Android SDK (`compileSdk 36`, `targetSdk 35`, `minSdk 26`) and Gradle 8.11.1 (`gradle-wrapper.jar` is not committed).

```bash
cd android
gradle wrapper --gradle-version 8.11.1
./gradlew :core:test
./gradlew :app:assembleDebug
```

The APK is written to `android/app/build/outputs/apk/debug/app-debug.apk`.
