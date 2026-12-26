import Foundation
import Security

/// Identifiers and defaults shared across the iOS app, macOS app, and both
/// AutoFill credential provider extensions.
enum MPConstants {
    static let defaultServerUrl = "https://opensesamo.com"
    static let callbackScheme = "sesamo"
    static let callbackUrl = "sesamo://auth/callback"
    static let appVersion = "0.24.1"

    static let appGroupId = "group.com.maspassword.shared"
    static let keychainService = "com.maspassword.account"
    static let keychainAccount = "linked-account"
    static let bioKeyService = "com.maspassword.biometric-key"
    static let bioKeyAccountLegacy = "derived-key"

    static let biometricUnlockKeyLegacy = "mp.biometricUnlockEnabled"
    static let selectedAccountKey = "mp.selectedAccountId"
    static let autoLockMinutesKey = "mp.autoLockMinutes"
    static let autoCopyTotpKey = "mp.autoCopyTotp"
    static let clipboardTtlKey = "mp.clipboardTtlSeconds"

    static func bioKeyAccount(for storageKey: String) -> String { "derived-key-\(storageKey)" }
    static func bioFlagKey(for storageKey: String) -> String { "mp.bioEnabled.\(storageKey)" }

    /// On macOS, `containerURL(forSecurityApplicationGroupIdentifier:)` and
    /// `UserDefaults(suiteName:)` return paths inside `~/Library/Group Containers/`
    /// even when an ad-hoc/unsigned app lacks the `application-groups` entitlement.
    static let hasAppGroupEntitlement: Bool = {
        #if os(macOS)
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return false }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return false }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any],
              let entitlements = dict[kSecCodeInfoEntitlementsDict as String] as? [String: Any],
              let groups = entitlements["com.apple.security.application-groups"] as? [String] else {
            return false
        }
        return groups.contains(appGroupId)
        #else
        return true
        #endif
    }()

    static var sharedDefaults: UserDefaults {
        if hasAppGroupEntitlement, let suite = UserDefaults(suiteName: appGroupId) {
            return suite
        }
        return .standard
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
