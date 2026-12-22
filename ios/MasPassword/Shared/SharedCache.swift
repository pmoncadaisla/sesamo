import Foundation

/// Offline ciphertext-only vault cache per linked account.
/// Uses the App Group container when entitled, falling back cleanly to
/// Application Support on unsigned macOS builds.
struct VaultCache: Codable, Equatable, Sendable {
    struct CachedVault: Codable, Equatable, Sendable {
        var id: String
        var nameEncrypted: String
        var teamId: String?
        var encryptedVaultKey: String?
        var hasOwnKey: Bool? // missing in caches written before 0.20
        var ownerId: String? // missing in caches written before 0.21

        var usesOwnKey: Bool { teamId != nil || hasOwnKey == true }
    }

    struct CachedItem: Codable, Equatable, Sendable {
        var id: String
        var vaultId: String
        var dataEncrypted: String
        var version: Int
    }

    var fetchedAt: Date
    var email: String
    var encryptedPrivateKey: String
    var vaults: [CachedVault]
    var items: [CachedItem]
}

enum SharedCache {

    private static let legacyFileName = "vault-cache.json"

    private static func fileName(for storageKey: String) -> String {
        "vault-cache-\(storageKey).json"
    }

    private static func groupContainerURL() -> URL? {
        guard MPConstants.hasAppGroupEntitlement else { return nil }
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: MPConstants.appGroupId)
    }

    private static func fallbackContainerURL() -> URL? {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        return base.appendingPathComponent("com.maspassword.sesamo", isDirectory: true)
    }

    private static func containerDirs() -> [URL] {
        [groupContainerURL(), fallbackContainerURL()].compactMap { $0 }
    }

    static func load(forAccountKey storageKey: String, expectedEmail: String? = nil) -> VaultCache? {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let name = fileName(for: storageKey)
        for dir in containerDirs() {
            let url = dir.appendingPathComponent(name)
            if let data = try? Data(contentsOf: url),
               let cache = try? decoder.decode(VaultCache.self, from: data) {
                return cache
            }
        }
        // Seamless one-time read from legacy single-account `vault-cache.json`.
        for dir in containerDirs() {
            let legacy = dir.appendingPathComponent(legacyFileName)
            if let data = try? Data(contentsOf: legacy),
               let cache = try? decoder.decode(VaultCache.self, from: data) {
                if let expectedEmail, !expectedEmail.isEmpty,
                   cache.email.lowercased() != expectedEmail.lowercased() {
                    continue
                }
                return cache
            }
        }
        return nil
    }

    static func save(_ cache: VaultCache, forAccountKey storageKey: String) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(cache)
        let name = fileName(for: storageKey)

        var lastError: Error = CocoaError(.fileNoSuchFile)
        for dir in containerDirs() {
            let url = dir.appendingPathComponent(name)
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                #if os(iOS)
                try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                #else
                try data.write(to: url, options: [.atomic])
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                #endif
                // Remove legacy file once migrated to per-account cache.
                let legacy = dir.appendingPathComponent(legacyFileName)
                if FileManager.default.fileExists(atPath: legacy.path),
                   let old = try? Data(contentsOf: legacy) {
                    let dec = JSONDecoder()
                    dec.dateDecodingStrategy = .iso8601
                    if let parsed = try? dec.decode(VaultCache.self, from: old),
                       parsed.email.lowercased() == cache.email.lowercased() {
                        try? FileManager.default.removeItem(at: legacy)
                    }
                }
                return
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    static func clear(forAccountKey storageKey: String) {
        let name = fileName(for: storageKey)
        for dir in containerDirs() {
            try? FileManager.default.removeItem(at: dir.appendingPathComponent(name))
        }
    }
}
