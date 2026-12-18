import Foundation

/// Offline ciphertext-only vault cache written after every sync and shared with
/// the AutoFill extension through the App Group container (when entitled),
/// falling back cleanly to Application Support on unsigned macOS builds.
struct VaultCache: Codable, Equatable, Sendable {
    struct CachedVault: Codable, Equatable, Sendable {
        var id: String
        var nameEncrypted: String
        var teamId: String?
        var encryptedVaultKey: String?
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

    static var fileName = "vault-cache.json"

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

    private static func candidateURLs() -> [URL] {
        [groupContainerURL(), fallbackContainerURL()].compactMap { $0?.appendingPathComponent(fileName) }
    }

    static func load() -> VaultCache? {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        for url in candidateURLs() {
            if let data = try? Data(contentsOf: url),
               let cache = try? decoder.decode(VaultCache.self, from: data) {
                return cache
            }
        }
        return nil
    }

    static func save(_ cache: VaultCache) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(cache)

        var lastError: Error = CocoaError(.fileNoSuchFile)
        for url in candidateURLs() {
            do {
                try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                #if os(iOS)
                try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                #else
                try data.write(to: url, options: [.atomic])
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                #endif
                return
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    static func clear() {
        for url in candidateURLs() {
            try? FileManager.default.removeItem(at: url)
        }
    }
}
