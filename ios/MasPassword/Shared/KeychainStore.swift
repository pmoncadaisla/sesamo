import Foundation
import Security
import LocalAuthentication
import CryptoKit

/// A linked Sésamo account stored in the shared Keychain.
/// Holds the revocable `mpd_...` device token, NEVER the master password
/// or any derived/vault key.
struct LinkedAccount: Codable, Equatable, Hashable, Identifiable, Sendable {
    var serverUrl: String
    var email: String
    var token: String
    var deviceId: String?
    var displayName: String
    var linkedAt: Date

    /// Stable canonical identifier allowing multiple accounts on the same
    /// server as well as accounts across different servers.
    var id: String {
        "\(serverUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/")).lowercased())|\(email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())"
    }

    /// Filesystem-safe 16-hex-char slug derived from `id`.
    var storageKey: String {
        let digest = SHA256.hash(data: Data(id.utf8))
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    /// Id used to revoke this device's token. Accounts linked with a pairing code
    /// have no stored `deviceId`, but the token embeds it: `mpd_<uuid>_<secret>`.
    var revocableDeviceId: String? {
        if let deviceId { return deviceId }
        guard token.hasPrefix("mpd_") else { return nil }
        return UUID(uuidString: String(token.dropFirst(4).prefix(36)))?.uuidString.lowercased()
    }

    var hostLabel: String {
        URL(string: serverUrl)?.host?.replacingOccurrences(of: "^www\\.", with: "", options: .regularExpression) ?? serverUrl
    }

    var shortLabel: String {
        displayName.trimmingCharacters(in: .whitespaces).isEmpty ? email : displayName
    }

    var colorIndex: Int {
        let bytes = Data(SHA256.hash(data: Data(id.utf8)))
        return Int(bytes.first ?? 0) % 6
    }

    var initials: String {
        let src = shortLabel
        let parts = src.split(whereSeparator: { $0 == " " || $0 == "." || $0 == "@" || $0 == "_" || $0 == "-" })
        if parts.count >= 2, let a = parts[0].first, let b = parts[1].first {
            return "\(a)\(b)".uppercased()
        }
        return String(src.prefix(1)).uppercased().ifEmpty("S")
    }
}

private extension String {
    func ifEmpty(_ fallback: String) -> String { isEmpty ? fallback : self }
}

/// Keychain wrapper storing:
///  1. All linked accounts as a JSON array in a single Keychain item
///     (automatically reads legacy single-account JSON without losing access).
///  2. Optional per-account biometric-protected 32-byte PBKDF2 derived keys.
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

    // MARK: - Accounts (multi-account with seamless single-account migration)

    static func loadAccounts() -> [LinkedAccount] {
        var query = accountQuery()
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return [] }
        if let list = try? JSONDecoder().decode([LinkedAccount].self, from: data) {
            return list
        }
        if let single = try? JSONDecoder().decode(LinkedAccount.self, from: data) {
            return [single]
        }
        return []
    }

    static func saveAccounts(_ accounts: [LinkedAccount]) throws {
        SecItemDelete(accountQuery() as CFDictionary)
        guard !accounts.isEmpty else { return }
        guard let data = try? JSONEncoder().encode(accounts) else {
            throw KeychainError.encoding
        }
        var attrs = accountQuery()
        attrs[kSecValueData] = data
        attrs[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    @discardableResult
    static func upsertAccount(_ account: LinkedAccount) throws -> [LinkedAccount] {
        var list = loadAccounts()
        if let idx = list.firstIndex(where: { $0.id == account.id }) {
            list[idx] = account
        } else {
            list.append(account)
        }
        try saveAccounts(list)
        return list
    }

    @discardableResult
    static func deleteAccount(id: String) -> [LinkedAccount] {
        var list = loadAccounts()
        list.removeAll { $0.id == id }
        try? saveAccounts(list)
        return list
    }

    private static func accountQuery() -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: MPConstants.keychainService,
            kSecAttrAccount: MPConstants.keychainAccount,
        ]
    }

    // MARK: - Per-account biometric-protected derived key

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

    static func saveBiometricKey(_ derivedKey: Data, forAccountKey storageKey: String) throws {
        guard derivedKey.count == 32 else { throw KeychainError.encoding }
        guard canUseBiometricKeyStorage() else { throw KeychainError.biometryUnavailable }
        deleteBiometricKey(forAccountKey: storageKey)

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
            kSecAttrAccount: MPConstants.bioKeyAccount(for: storageKey),
            kSecValueData: derivedKey,
            kSecAttrAccessControl: access,
        ]
        #if os(macOS)
        attrs[kSecUseDataProtectionKeychain] = true
        #endif

        let status = SecItemAdd(attrs as CFDictionary, nil)
        if status == errSecMissingEntitlement { throw KeychainError.entitlementMissing }
        guard status == errSecSuccess else { throw KeychainError.unexpectedStatus(status) }
        MPConstants.sharedDefaults.set(true, forKey: MPConstants.bioFlagKey(for: storageKey))
    }

    static func hasBiometricKey(forAccountKey storageKey: String) -> Bool {
        let defaults = MPConstants.sharedDefaults
        let enabled = defaults.bool(forKey: MPConstants.bioFlagKey(for: storageKey))
        if enabled && bioEntryExists(account: MPConstants.bioKeyAccount(for: storageKey)) {
            return true
        }
        // Legacy single-account biometric flag migration support.
        if defaults.bool(forKey: MPConstants.biometricUnlockKeyLegacy),
           loadAccounts().count == 1,
           bioEntryExists(account: MPConstants.bioKeyAccountLegacy) {
            return true
        }
        return false
    }

    private static func bioEntryExists(account: String) -> Bool {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: MPConstants.bioKeyService,
            kSecAttrAccount: account,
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

    static func loadBiometricKey(forAccountKey storageKey: String, reason: String) async throws -> Data {
        let ctx = LAContext()
        ctx.localizedReason = reason
        let ok = try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        guard ok else { throw KeychainError.userCanceled }

        let targetAccount = bioEntryExists(account: MPConstants.bioKeyAccount(for: storageKey))
            ? MPConstants.bioKeyAccount(for: storageKey)
            : MPConstants.bioKeyAccountLegacy

        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: MPConstants.bioKeyService,
            kSecAttrAccount: targetAccount,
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
            MPConstants.sharedDefaults.set(false, forKey: MPConstants.bioFlagKey(for: storageKey))
        }
        guard status == errSecSuccess, let data = result as? Data, data.count == 32 else {
            throw KeychainError.unexpectedStatus(status)
        }
        return data
    }

    static func deleteBiometricKey(forAccountKey storageKey: String) {
        for acct in [MPConstants.bioKeyAccount(for: storageKey), MPConstants.bioKeyAccountLegacy] {
            var query: [CFString: Any] = [
                kSecClass: kSecClassGenericPassword,
                kSecAttrService: MPConstants.bioKeyService,
                kSecAttrAccount: acct,
            ]
            #if os(macOS)
            query[kSecUseDataProtectionKeychain] = true
            #endif
            if acct == MPConstants.bioKeyAccountLegacy && loadAccounts().count > 1 { continue }
            SecItemDelete(query as CFDictionary)
        }
        MPConstants.sharedDefaults.set(false, forKey: MPConstants.bioFlagKey(for: storageKey))
        if loadAccounts().count <= 1 {
            MPConstants.sharedDefaults.set(false, forKey: MPConstants.biometricUnlockKeyLegacy)
        }
    }
}
