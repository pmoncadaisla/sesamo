import Foundation
import Security
import LocalAuthentication

/// The linked account record stored in the shared Keychain group.
/// Contains the revocable `mpd_...` device token, NEVER the master password
/// or any derived/vault key.
struct LinkedAccount: Codable, Equatable, Sendable {
    var serverUrl: String
    var email: String
    var token: String
    var deviceId: String?
    var displayName: String
    var linkedAt: Date
}

/// Keychain wrapper for:
///  1. The `LinkedAccount` record (`AfterFirstUnlockThisDeviceOnly`).
///  2. The OPTIONAL biometric-protected 32-byte PBKDF2 derived key
///     (`WhenPasscodeSetThisDeviceOnly` + `.biometryCurrentSet`).
///
/// The master password is NEVER written to Keychain. On unsigned macOS builds
/// where Keychain access-group / data-protection entitlements return
/// `errSecMissingEntitlement` (-34018), account storage falls back cleanly to
/// the standard login Keychain and biometric key storage reports `.entitlementMissing`.
enum KeychainStore {

    enum KeychainError: Error, Equatable, LocalizedError {
        case unexpectedStatus(OSStatus)
        case encoding
        case entitlementMissing
        case userCanceled
        case biometryUnavailable

        var errorDescription: String? {
            switch self {
            case .unexpectedStatus(let s): return "Keychain error (\(s))"
            case .encoding: return "Keychain encoding error"
            case .entitlementMissing: return L10n.s("Falta el permiso de llavero en esta compilación sin firmar.", "Missing keychain entitlement in unsigned build.")
            case .userCanceled: return L10n.s("Operación cancelada.", "Operation cancelled.")
            case .biometryUnavailable: return L10n.s("Biometría no disponible.", "Biometrics unavailable.")
            }
        }
    }

    // MARK: - Linked account

    static func saveAccount(_ account: LinkedAccount) throws {
        guard let data = try? JSONEncoder().encode(account) else {
            throw KeychainError.encoding
        }
        SecItemDelete(accountQuery() as CFDictionary)
        var attrs = accountQuery()
        attrs[kSecValueData] = data
        attrs[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    static func loadAccount() -> LinkedAccount? {
        var query = accountQuery()
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return try? JSONDecoder().decode(LinkedAccount.self, from: data)
    }

    static func deleteAccount() {
        SecItemDelete(accountQuery() as CFDictionary)
    }

    private static func accountQuery() -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: MPConstants.keychainService,
            kSecAttrAccount: MPConstants.keychainAccount,
        ]
    }

    // MARK: - Optional biometric-protected derived key

    static func canUseBiometricKeyStorage() -> Bool {
        let ctx = LAContext()
        var err: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    static var biometryType: LABiometryType {
        let ctx = LAContext()
        var err: NSError?
        _ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
        return ctx.biometryType
    }

    /// Persist the 32-byte derived AES key protected by Face ID / Touch ID
    /// (`.biometryCurrentSet` invalidates the key if new biometrics are enrolled).
    static func saveBiometricKey(_ derivedKey: Data) throws {
        guard derivedKey.count == 32 else { throw KeychainError.encoding }
        guard canUseBiometricKeyStorage() else { throw KeychainError.biometryUnavailable }
        deleteBiometricKey()

        var cfError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            .biometryCurrentSet,
            &cfError
        ) else {
            throw KeychainError.biometryUnavailable
        }

        var attrs: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: MPConstants.bioKeyService,
            kSecAttrAccount: MPConstants.bioKeyAccount,
            kSecValueData: derivedKey,
            kSecAttrAccessControl: access,
        ]
        #if os(macOS)
        attrs[kSecUseDataProtectionKeychain] = true
        #endif

        let status = SecItemAdd(attrs as CFDictionary, nil)
        if status == errSecMissingEntitlement {
            throw KeychainError.entitlementMissing
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    /// Check whether a biometric key exists without prompting the user.
    static func hasBiometricKey() -> Bool {
        guard MPConstants.sharedDefaults.bool(forKey: MPConstants.biometricUnlockKey) else { return false }
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: MPConstants.bioKeyService,
            kSecAttrAccount: MPConstants.bioKeyAccount,
            kSecReturnAttributes: true,
            kSecMatchLimit: kSecMatchLimitOne,
            kSecUseAuthenticationContext: ctx,
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain] = true
        #endif
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    /// Prompt Face ID / Touch ID and return the 32-byte derived key.
    static func loadBiometricKey(reason: String) async throws -> Data {
        let ctx = LAContext()
        ctx.localizedReason = reason
        let ok = try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        guard ok else { throw KeychainError.userCanceled }

        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: MPConstants.bioKeyService,
            kSecAttrAccount: MPConstants.bioKeyAccount,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
            kSecUseAuthenticationContext: ctx,
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain] = true
        #endif

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecUserCanceled { throw KeychainError.userCanceled }
        if status == errSecItemNotFound {
            MPConstants.sharedDefaults.set(false, forKey: MPConstants.biometricUnlockKey)
        }
        guard status == errSecSuccess, let data = result as? Data, data.count == 32 else {
            throw KeychainError.unexpectedStatus(status)
        }
        return data
    }

    static func deleteBiometricKey() {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: MPConstants.bioKeyService,
            kSecAttrAccount: MPConstants.bioKeyAccount,
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain] = true
        #endif
        SecItemDelete(query as CFDictionary)
    }
}
