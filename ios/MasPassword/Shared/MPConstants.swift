import Foundation

/// Identifiers and defaults shared across the iOS app, macOS app, and both
/// AutoFill credential provider extensions.
enum MPConstants {
    static let defaultServerUrl = "https://opensesamo.com"
    static let callbackScheme = "sesamo"
    static let callbackUrl = "sesamo://auth/callback"
    static let appVersion = "0.18.0"

    /// App Group container shared by app + extension (encrypted cache lives here).
    static let appGroupId = "group.com.maspassword.shared"

    /// Keychain service/account for the linked-account record (no key material).
    static let keychainService = "com.maspassword.account"
    static let keychainAccount = "linked-account"

    /// Keychain entry for the OPTIONAL biometric-protected 32-byte derived key.
    static let bioKeyService = "com.maspassword.biometric-key"
    static let bioKeyAccount = "derived-key"

    /// UserDefaults(suiteName: appGroupId) keys.
    static let biometricGateKey = "mp.biometricGateEnabled"
    static let biometricUnlockKey = "mp.biometricUnlockEnabled"
    static let autoLockMinutesKey = "mp.autoLockMinutes"
    static let autoCopyTotpKey = "mp.autoCopyTotp"
    static let clipboardTtlKey = "mp.clipboardTtlSeconds"

    static var sharedDefaults: UserDefaults {
        UserDefaults(suiteName: appGroupId) ?? .standard
    }

    static var defaultAutoLockMinutes: Int {
        #if os(macOS)
        return 15
        #else
        return 5
        #endif
    }

    static let defaultClipboardTtlSeconds: TimeInterval = 45
}
