import Foundation
import SwiftUI
import LocalAuthentication
import MasPasswordCore
#if canImport(UIKit)
import UIKit
#endif

enum SidebarFilter: Hashable, Sendable {
    case all
    case favorites
    case type(String)
    case passkeys
    case vault(String)
    case generator
    case audit
}

/// Central app state shared between the native iOS and macOS apps.
/// All PBKDF2 / AES-GCM / RSA work runs off the main actor so the UI stays fluid.
@MainActor
final class AppState: ObservableObject {

    enum Phase: Equatable {
        case unlinked
        case locked
        case unlocked
    }

    @Published private(set) var phase: Phase = .unlinked
    @Published private(set) var account: LinkedAccount?
    @Published private(set) var session: UnlockedSession?
    @Published private(set) var syncing = false
    @Published var lastSyncError: String?
    @Published var toastMessage: String?
    @Published var biometricallyCovered = false
    @Published var biometricUnlockEnabled: Bool = false
    @Published var autoLockMinutes: Int = MPConstants.defaultAutoLockMinutes
    @Published var autoCopyTotp: Bool = true
    @Published private(set) var revision: Int = 0

    private let defaults = MPConstants.sharedDefaults
    private var autoLockTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private var backgroundedAt: Date?

    var hasBiometricKey: Bool { KeychainStore.hasBiometricKey() }
    var canUseBiometrics: Bool { KeychainStore.canUseBiometricKeyStorage() }

    init() {
        account = KeychainStore.loadAccount()
        biometricUnlockEnabled = defaults.bool(forKey: MPConstants.biometricUnlockKey)
        if defaults.object(forKey: MPConstants.autoLockMinutesKey) != nil {
            autoLockMinutes = defaults.integer(forKey: MPConstants.autoLockMinutesKey)
        }
        if defaults.object(forKey: MPConstants.autoCopyTotpKey) != nil {
            autoCopyTotp = defaults.bool(forKey: MPConstants.autoCopyTotpKey)
        }
        phase = account == nil ? .unlinked : .locked
    }

    // MARK: - Linking & SSO

    static func defaultDeviceName() -> String {
        #if os(macOS)
        return Host.current().localizedName ?? "Mac"
        #elseif canImport(UIKit)
        return UIDevice.current.name
        #else
        return "Sésamo"
        #endif
    }

    /// Exchange a short-lived SSO JWT for a revocable `mpd_...` device token,
    /// then verify the master password and persist the link.
    func completeSSOLink(serverUrl: String, ssoJwt: String, masterPassword: String) async throws {
        let cleanUrl = Self.normalizeServerUrl(serverUrl)
        guard let jwtClient = ApiClient(serverUrl: cleanUrl, token: ssoJwt) else {
            throw ApiClientError.invalidResponse
        }
        let sessionInfo = try await jwtClient.fetchSession()
        guard sessionInfo.encryptionSetup, !sessionInfo.encryptedPrivateKey.isEmpty else {
            throw VaultUnlocker.UnlockError.encryptionNotSetUp
        }
        // Verify master password BEFORE minting a permanent device token.
        let derivedKey = try await Task.detached(priority: .userInitiated) {
            try VaultCrypto.deriveKey(masterPassword: masterPassword, email: sessionInfo.email)
        }.value
        do {
            _ = try RsaKeys.decryptPrivateKey(derivedKey: derivedKey, encryptedPrivateKey: sessionInfo.encryptedPrivateKey)
        } catch CryptoError.decryptionFailed {
            throw VaultUnlocker.UnlockError.wrongMasterPassword
        }

        let created = try await jwtClient.createDevice(name: String(Self.defaultDeviceName().prefix(60)))
        try await finishLink(serverUrl: cleanUrl, token: created.token, deviceId: created.id, derivedKey: derivedKey, sessionInfo: sessionInfo)
    }

    /// Pair with a QR payload or raw `mpd_...` device token + master password.
    func link(payload: LinkPayload, masterPassword: String) async throws {
        let cleanUrl = Self.normalizeServerUrl(payload.serverUrl)
        guard let client = ApiClient(serverUrl: cleanUrl, token: payload.token) else {
            throw ApiClientError.invalidResponse
        }
        let sessionInfo = try await client.fetchSession()
        guard sessionInfo.encryptionSetup, !sessionInfo.encryptedPrivateKey.isEmpty else {
            throw VaultUnlocker.UnlockError.encryptionNotSetUp
        }
        let derivedKey = try await Task.detached(priority: .userInitiated) {
            try VaultCrypto.deriveKey(masterPassword: masterPassword, email: sessionInfo.email)
        }.value
        // Verify the master password BEFORE downloading every vault.
        do {
            _ = try RsaKeys.decryptPrivateKey(derivedKey: derivedKey, encryptedPrivateKey: sessionInfo.encryptedPrivateKey)
        } catch CryptoError.decryptionFailed {
            throw VaultUnlocker.UnlockError.wrongMasterPassword
        }
        try await finishLink(serverUrl: cleanUrl, token: payload.token, deviceId: nil, derivedKey: derivedKey, sessionInfo: sessionInfo)
    }

    private func finishLink(
        serverUrl: String,
        token: String,
        deviceId: String?,
        derivedKey: Data,
        sessionInfo: ApiModels.SessionInfo
    ) async throws {
        guard let client = ApiClient(serverUrl: serverUrl, token: token) else {
            throw ApiClientError.invalidResponse
        }
        let cache = try await Self.buildCache(client: client, email: sessionInfo.email, encryptedPrivateKey: sessionInfo.encryptedPrivateKey)
        let unlocked = try await Task.detached(priority: .userInitiated) {
            try VaultUnlocker.unlock(cache: cache, derivedKey: derivedKey)
        }.value
        let linkedAccount = LinkedAccount(
            serverUrl: serverUrl,
            email: sessionInfo.email,
            token: token,
            deviceId: deviceId,
            displayName: sessionInfo.displayName,
            linkedAt: Date()
        )
        // Save cache first so a filesystem failure never leaves a half-linked keychain item.
        try SharedCache.save(cache)
        try KeychainStore.saveAccount(linkedAccount)

        account = linkedAccount
        session = unlocked
        phase = .unlocked
        revision += 1
        resetAutoLockTimer()
        let rows = unlocked.credentialIdentityRows()
        Task { await CredentialIdentityUpdater.replaceAll(with: rows) }
    }

    static func normalizeServerUrl(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return MPConstants.defaultServerUrl }
        if !s.lowercased().hasPrefix("http://") && !s.lowercased().hasPrefix("https://") {
            s = "https://" + s
        }
        while s.hasSuffix("/") { s.removeLast() }
        return s
    }

    // MARK: - Unlock / Lock

    func unlock(masterPassword: String) async throws {
        let cache: VaultCache
        let unlocked: UnlockedSession
        if let local = SharedCache.load() {
            cache = local
            unlocked = try await Task.detached(priority: .userInitiated) {
                try VaultUnlocker.unlock(cache: cache, masterPassword: masterPassword)
            }.value
        } else if let account, let client = ApiClient(account: account) {
            let info = try await client.fetchSession()
            guard info.encryptionSetup, !info.encryptedPrivateKey.isEmpty else {
                throw VaultUnlocker.UnlockError.encryptionNotSetUp
            }
            let derived = try await Task.detached(priority: .userInitiated) {
                try VaultCrypto.deriveKey(masterPassword: masterPassword, email: info.email)
            }.value
            do {
                _ = try RsaKeys.decryptPrivateKey(derivedKey: derived, encryptedPrivateKey: info.encryptedPrivateKey)
            } catch CryptoError.decryptionFailed {
                throw VaultUnlocker.UnlockError.wrongMasterPassword
            }
            cache = try await Self.buildCache(client: client, email: info.email, encryptedPrivateKey: info.encryptedPrivateKey)
            try SharedCache.save(cache)
            unlocked = try await Task.detached(priority: .userInitiated) {
                try VaultUnlocker.unlock(cache: cache, derivedKey: derived)
            }.value
        } else {
            throw VaultUnlocker.UnlockError.noCache
        }
        activateSession(unlocked)
        Task { await self.sync() }
    }

    func unlockWithBiometrics() async throws {
        guard let cache = SharedCache.load() else { throw VaultUnlocker.UnlockError.noCache }
        let reason = L10n.s("Desbloquear tus bóvedas de Sésamo", "Unlock your Sésamo vaults")
        let derivedKey = try await KeychainStore.loadBiometricKey(reason: reason)
        let unlocked = try await Task.detached(priority: .userInitiated) {
            try VaultUnlocker.unlock(cache: cache, derivedKey: derivedKey)
        }.value
        activateSession(unlocked)
        Task { await self.sync() }
    }

    private func activateSession(_ unlocked: UnlockedSession) {
        session = unlocked
        phase = .unlocked
        biometricallyCovered = false
        revision += 1
        resetAutoLockTimer()
        let rows = unlocked.credentialIdentityRows()
        Task { await CredentialIdentityUpdater.replaceAll(with: rows) }
    }

    func setBiometricUnlock(_ enabled: Bool) throws {
        if enabled {
            guard let session else { return }
            try KeychainStore.saveBiometricKey(session.derivedKey)
            defaults.set(true, forKey: MPConstants.biometricUnlockKey)
            biometricUnlockEnabled = true
        } else {
            KeychainStore.deleteBiometricKey()
            defaults.set(false, forKey: MPConstants.biometricUnlockKey)
            biometricUnlockEnabled = false
        }
    }

    func setAutoLockMinutes(_ minutes: Int) {
        autoLockMinutes = minutes
        defaults.set(minutes, forKey: MPConstants.autoLockMinutesKey)
        resetAutoLockTimer()
    }

    func setAutoCopyTotp(_ enabled: Bool) {
        autoCopyTotp = enabled
        defaults.set(enabled, forKey: MPConstants.autoCopyTotpKey)
    }

    func touchActivity() {
        if phase == .unlocked { resetAutoLockTimer() }
    }

    private func resetAutoLockTimer() {
        autoLockTask?.cancel()
        guard phase == .unlocked, autoLockMinutes > 0 else { return }
        let seconds = UInt64(autoLockMinutes) * 60
        autoLockTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            guard !Task.isCancelled else { return }
            self?.lock()
        }
    }

    func lock() {
        autoLockTask?.cancel()
        session?.wipe()
        session = nil
        biometricallyCovered = false
        revision += 1
        if phase == .unlocked { phase = .locked }
    }

    func unlink() async {
        if let account, let deviceId = account.deviceId, let client = ApiClient(account: account) {
            try? await client.revokeDevice(id: deviceId)
        }
        autoLockTask?.cancel()
        KeychainStore.deleteAccount()
        KeychainStore.deleteBiometricKey()
        defaults.set(false, forKey: MPConstants.biometricUnlockKey)
        SharedCache.clear()
        await CredentialIdentityUpdater.removeAll()
        session?.wipe()
        session = nil
        account = nil
        biometricUnlockEnabled = false
        biometricallyCovered = false
        lastSyncError = nil
        phase = .unlinked
        revision += 1
    }

    // MARK: - Sync & CRUD

    func sync() async {
        guard phase == .unlocked, let session, let account,
              let client = ApiClient(account: account) else { return }
        syncing = true
        defer { syncing = false }
        do {
            let info = try await client.fetchSession()
            let keyBlob = info.encryptedPrivateKey.isEmpty
                ? (SharedCache.load()?.encryptedPrivateKey ?? "")
                : info.encryptedPrivateKey
            let cache = try await Self.buildCache(client: client, email: info.email, encryptedPrivateKey: keyBlob)
            try SharedCache.save(cache)
            session.applyCache(cache)
            lastSyncError = nil
            revision += 1
            await CredentialIdentityUpdater.replaceAll(with: session.credentialIdentityRows())
        } catch ApiClientError.unauthorized {
            await unlink()
        } catch {
            lastSyncError = (error as? LocalizedError)?.errorDescription ?? "\(error)"
        }
    }

    @discardableResult
    func createItem(vaultId: String, data: ItemData) async throws -> DecryptedItem {
        guard let session, let account, let client = ApiClient(account: account),
              let key = session.key(forVault: vaultId) else {
            throw ApiClientError.invalidResponse
        }
        let json = try data.toJson()
        let encrypted = try VaultCrypto.encrypt(key: key, plaintext: json)
        let created = try await client.createItem(vaultId: vaultId, dataEncrypted: encrypted)
        try mutateCache { cache in
            cache.items.append(.init(id: created.id, vaultId: vaultId, dataEncrypted: encrypted, version: created.version))
        }
        touchActivity()
        showToast(L10n.s("Elemento guardado", "Item saved"))
        return session.item(withId: created.id) ?? DecryptedItem(id: created.id, vaultId: vaultId, version: created.version, data: data)
    }

    @discardableResult
    func updateItem(_ existing: DecryptedItem, data: ItemData) async throws -> DecryptedItem {
        guard let session, let account, let client = ApiClient(account: account),
              let key = session.key(forVault: existing.vaultId) else {
            throw ApiClientError.invalidResponse
        }
        let json = try data.toJson(previousPassword: existing.data.password)
        let encrypted = try VaultCrypto.encrypt(key: key, plaintext: json)
        let updated = try await client.updateItem(
            vaultId: existing.vaultId, itemId: existing.id,
            dataEncrypted: encrypted, version: existing.version
        )
        try mutateCache { cache in
            if let idx = cache.items.firstIndex(where: { $0.id == existing.id }) {
                cache.items[idx] = .init(id: existing.id, vaultId: existing.vaultId, dataEncrypted: encrypted, version: updated.version)
            }
        }
        touchActivity()
        return session.item(withId: existing.id) ?? existing
    }

    func toggleFavorite(_ item: DecryptedItem) async {
        var copy = item.data
        copy.favorite.toggle()
        _ = try? await updateItem(item, data: copy)
    }

    func deleteItem(_ item: DecryptedItem) async throws {
        guard let account, let client = ApiClient(account: account) else { throw ApiClientError.invalidResponse }
        try await client.deleteItem(vaultId: item.vaultId, itemId: item.id)
        try mutateCache { cache in
            cache.items.removeAll { $0.id == item.id }
        }
        touchActivity()
        showToast(L10n.s("Elemento eliminado", "Item deleted"))
    }

    @discardableResult
    func createVault(name: String) async throws -> UnlockedVault {
        guard let session, let account, let client = ApiClient(account: account) else {
            throw ApiClientError.invalidResponse
        }
        let encrypted = try VaultCrypto.encrypt(key: session.derivedKey, plaintext: name)
        let created = try await client.createVault(nameEncrypted: encrypted)
        try mutateCache { cache in
            cache.vaults.append(.init(id: created.id, nameEncrypted: encrypted, teamId: nil, encryptedVaultKey: nil))
        }
        touchActivity()
        showToast(L10n.s("Bóveda creada", "Vault created"))
        return session.vaults.first(where: { $0.id == created.id }) ?? UnlockedVault(id: created.id, name: name, isShared: false)
    }

    func deleteVault(_ vault: UnlockedVault) async throws {
        guard let account, let client = ApiClient(account: account) else { throw ApiClientError.invalidResponse }
        try await client.deleteVault(id: vault.id)
        try mutateCache { cache in
            cache.vaults.removeAll { $0.id == vault.id }
            cache.items.removeAll { $0.vaultId == vault.id }
        }
        touchActivity()
        showToast(L10n.s("Bóveda eliminada", "Vault deleted"))
    }

    func reportAudit(action: String, item: DecryptedItem, field: String? = nil) {
        guard let account, let client = ApiClient(account: account) else { return }
        Task { await client.reportAudit(action: action, vaultId: item.vaultId, itemId: item.id, field: field) }
    }

    func copy(_ value: String, label: String? = nil, sensitive: Bool = true, auditItem: DecryptedItem? = nil, auditField: String? = nil) {
        Pasteboard.copy(value, sensitive: sensitive)
        touchActivity()
        if sensitive {
            showToast(L10n.s("Copiado · se borrará en \(Int(MPConstants.defaultClipboardTtlSeconds)) s",
                             "Copied · clears in \(Int(MPConstants.defaultClipboardTtlSeconds)) s"))
        } else {
            showToast(label.map { L10n.s("\($0) copiado", "\($0) copied") } ?? L10n.s("Copiado", "Copied"))
        }
        if let auditItem, let auditField {
            reportAudit(action: "item.secret_copied", item: auditItem, field: auditField)
        }
    }

    func showToast(_ message: String) {
        toastMessage = message
        toastTask?.cancel()
        toastTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_200_000_000)
            guard !Task.isCancelled else { return }
            self?.toastMessage = nil
        }
    }

    func filteredItems(filter: SidebarFilter, query: String) -> [DecryptedItem] {
        guard let session else { return [] }
        let base: [DecryptedItem]
        switch filter {
        case .all: base = session.allItems
        case .favorites: base = session.allItems.filter { $0.data.favorite }
        case .type(let t): base = session.allItems.filter { $0.data.type == t }
        case .passkeys: base = session.allItems.filter { $0.data.hasPasskey }
        case .vault(let id): base = session.items(inVault: id)
        case .generator, .audit: return []
        }
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return base }
        return base.filter { $0.data.matchesQuery(q) }
    }

    private func mutateCache(_ body: (inout VaultCache) -> Void) throws {
        guard var cache = SharedCache.load(), let session else { return }
        body(&cache)
        cache.fetchedAt = Date()
        try SharedCache.save(cache)
        session.applyCache(cache)
        revision += 1
        let rows = session.credentialIdentityRows()
        Task { await CredentialIdentityUpdater.replaceAll(with: rows) }
    }

    private static func buildCache(client: ApiClient, email: String, encryptedPrivateKey: String) async throws -> VaultCache {
        let vaults = try await client.fetchVaults()
        var cachedVaults: [VaultCache.CachedVault] = []
        var cachedItems: [VaultCache.CachedItem] = []
        for vault in vaults {
            var wrappedKey: String?
            if vault.isShared {
                wrappedKey = try? await client.fetchVaultKey(vaultId: vault.id)
                if wrappedKey == nil { continue }
            }
            cachedVaults.append(.init(id: vault.id, nameEncrypted: vault.nameEncrypted, teamId: vault.teamId, encryptedVaultKey: wrappedKey))
            let items = try await client.fetchItems(vaultId: vault.id)
            cachedItems.append(contentsOf: items.map {
                .init(id: $0.id, vaultId: $0.vaultId, dataEncrypted: $0.dataEncrypted, version: $0.version)
            })
        }
        return VaultCache(fetchedAt: Date(), email: email, encryptedPrivateKey: encryptedPrivateKey, vaults: cachedVaults, items: cachedItems)
    }

    // MARK: - Scene phase (privacy curtain + elapsed auto-lock)

    func handleScenePhase(_ scenePhase: ScenePhase) {
        guard phase == .unlocked else { return }
        switch scenePhase {
        case .background:
            backgroundedAt = Date()
            #if os(iOS)
            biometricallyCovered = true
            #endif
        case .active:
            if let since = backgroundedAt, autoLockMinutes > 0,
               Date().timeIntervalSince(since) >= TimeInterval(autoLockMinutes * 60) {
                backgroundedAt = nil
                lock()
                return
            }
            backgroundedAt = nil
            biometricallyCovered = false
            resetAutoLockTimer()
        default:
            break
        }
    }
}
