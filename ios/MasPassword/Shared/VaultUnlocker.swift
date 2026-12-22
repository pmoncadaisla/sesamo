import Foundation
import Security
import MasPasswordCore

struct UnlockedVault: Identifiable, Equatable, Hashable, Sendable {
    let id: String
    let accountId: String
    let accountEmail: String
    let name: String
    let isShared: Bool
    let usesOwnKey: Bool
    var teamId: String? = nil
    var ownerId: String? = nil
}

struct DecryptedItem: Identifiable, Equatable, Sendable {
    let id: String
    let vaultId: String
    let accountId: String
    let accountEmail: String
    let version: Int
    let data: ItemData
}

/// In-RAM decrypted session for one linked account. Multiple `UnlockedSession`
/// instances coexist simultaneously in `AppState.sessions`.
final class UnlockedSession: @unchecked Sendable {
    let accountId: String
    let email: String
    private(set) var derivedKey: Data
    let privateKey: SecKey?
    private var vaultKeys: [String: Data] = [:]

    private(set) var vaults: [UnlockedVault] = []
    private(set) var itemsByVault: [String: [DecryptedItem]] = [:]

    init(accountId: String, email: String, derivedKey: Data, privateKey: SecKey?) {
        self.accountId = accountId
        self.email = email
        self.derivedKey = derivedKey
        self.privateKey = privateKey
    }

    deinit {
        wipe()
    }

    func wipe() {
        if !derivedKey.isEmpty {
            derivedKey.resetBytes(in: 0..<derivedKey.count)
        }
        let keys = Array(vaultKeys.keys)
        for k in keys {
            if let n = vaultKeys[k]?.count, n > 0 {
                vaultKeys[k]?.resetBytes(in: 0..<n)
            }
        }
        vaultKeys.removeAll()
        itemsByVault.removeAll()
        vaults.removeAll()
    }

    var allItems: [DecryptedItem] {
        itemsByVault.values.flatMap { $0 }.sorted(by: Self.itemSort)
    }

    func items(inVault vaultId: String) -> [DecryptedItem] {
        itemsByVault[vaultId] ?? []
    }

    func item(withId id: String) -> DecryptedItem? {
        for list in itemsByVault.values {
            if let found = list.first(where: { $0.id == id }) { return found }
        }
        return nil
    }

    func vaultName(_ vaultId: String) -> String {
        vaults.first { $0.id == vaultId }?.name ?? ""
    }

    func key(forVault vaultId: String) -> Data? {
        if let cached = vaultKeys[vaultId] { return cached }
        if let v = vaults.first(where: { $0.id == vaultId }), !v.isShared { return derivedKey }
        return nil
    }

    func applyCache(_ cache: VaultCache) {
        var newVaults: [UnlockedVault] = []
        var newItems: [String: [DecryptedItem]] = [:]

        for vault in cache.vaults {
            guard let key = resolveKey(for: vault) else { continue }
            guard let name = try? VaultCrypto.decrypt(key: key, encoded: vault.nameEncrypted) else { continue }
            newVaults.append(UnlockedVault(
                id: vault.id, accountId: accountId, accountEmail: email,
                name: name, isShared: vault.teamId != nil, usesOwnKey: vault.usesOwnKey,
                teamId: vault.teamId, ownerId: vault.ownerId
            ))
        }

        for item in cache.items {
            guard let key = vaultKeys[item.vaultId] else { continue }
            guard let plaintext = try? VaultCrypto.decrypt(key: key, encoded: item.dataEncrypted),
                  let data = try? ItemData.fromJson(plaintext) else { continue }
            newItems[item.vaultId, default: []].append(
                DecryptedItem(
                    id: item.id, vaultId: item.vaultId,
                    accountId: accountId, accountEmail: email,
                    version: item.version, data: data
                ))
        }

        for vaultId in newItems.keys {
            newItems[vaultId]?.sort(by: Self.itemSort)
        }

        vaults = newVaults.sorted { a, b in
            if a.isShared != b.isShared { return !a.isShared }
            return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
        }
        itemsByVault = newItems
    }

    static func itemSort(_ a: DecryptedItem, _ b: DecryptedItem) -> Bool {
        if a.data.favorite != b.data.favorite { return a.data.favorite }
        return a.data.title.localizedCaseInsensitiveCompare(b.data.title) == .orderedAscending
    }

    private func resolveKey(for vault: VaultCache.CachedVault) -> Data? {
        let key: Data?
        if !vault.usesOwnKey {
            key = derivedKey
        } else if let cached = vaultKeys[vault.id], cached != derivedKey {
            return cached
        } else if let wrapped = vault.encryptedVaultKey, let privateKey {
            key = try? RsaKeys.unwrapVaultKey(privateKey: privateKey, encryptedVaultKey: wrapped)
        } else {
            key = nil
        }
        if let key { vaultKeys[vault.id] = key }
        return key
    }

    /// QuickType identities carry `"\(accountId)\t\(item.id)"` so the AutoFill
    /// extension knows exactly which account owns the tapped suggestion.
    func credentialIdentityRows() -> [(domain: String, username: String, recordId: String)] {
        allItems.compactMap { item in
            guard item.data.isLogin, !item.data.username.isEmpty,
                  let domain = Domains.identityDomain(forItemUrl: item.data.url) else { return nil }
            return (domain, item.data.username, "\(accountId)\t\(item.id)")
        }
    }
}

enum VaultUnlocker {

    enum UnlockError: Error, Equatable {
        case wrongMasterPassword
        case encryptionNotSetUp
        case noCache
    }

    static func unlock(accountId: String, cache: VaultCache, masterPassword: String) throws -> UnlockedSession {
        guard !cache.encryptedPrivateKey.isEmpty else { throw UnlockError.encryptionNotSetUp }
        let derivedKey = try VaultCrypto.deriveKey(masterPassword: masterPassword, email: cache.email)
        return try unlock(accountId: accountId, cache: cache, derivedKey: derivedKey)
    }

    static func unlock(accountId: String, cache: VaultCache, derivedKey: Data) throws -> UnlockedSession {
        guard !cache.encryptedPrivateKey.isEmpty else { throw UnlockError.encryptionNotSetUp }
        let privateKey: SecKey
        do {
            privateKey = try RsaKeys.decryptPrivateKey(derivedKey: derivedKey,
                                                       encryptedPrivateKey: cache.encryptedPrivateKey)
        } catch CryptoError.decryptionFailed {
            throw UnlockError.wrongMasterPassword
        }
        let session = UnlockedSession(accountId: accountId, email: cache.email, derivedKey: derivedKey, privateKey: privateKey)
        session.applyCache(cache)
        return session
    }
}
