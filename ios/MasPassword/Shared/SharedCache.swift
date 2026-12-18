import Foundation

/// Offline ciphertext-only vault cache written after every sync and shared with
/// the AutoFill extension through the App Group container.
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

    static func containerURL() -> URL? {
        if let group = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: MPConstants.appGroupId) {
            return group
        }
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        let dir = base.appendingPathComponent("com.maspassword.sesamo", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func fileURL() -> URL? {
        containerURL()?.appendingPathComponent(fileName)
    }

    static func load() -> VaultCache? {
        guard let url = fileURL(), let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(VaultCache.self, from: data)
    }

    static func save(_ cache: VaultCache) throws {
        guard let url = fileURL() else { throw CocoaError(.fileNoSuchFile) }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(cache)
        #if os(iOS)
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try data.write(to: url, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        #endif
    }

    static func clear() {
        guard let url = fileURL() else { return }
        try? FileManager.default.removeItem(at: url)
    }
}
