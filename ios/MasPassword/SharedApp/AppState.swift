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
    case team(String)
    case generator
    case audit
}

extension Array where Element: Identifiable {
    /// Keeps the first element with each id.
    func uniqued() -> [Element] {
        var seen = Set<Element.ID>()
        return filter { seen.insert($0.id).inserted }
    }
}

/// Multi-account central state shared between the native iOS and macOS apps.
/// Multiple accounts stay linked AND unlocked simultaneously in `sessions`;
/// switching accounts is instant and never locks the others.
@MainActor
final class AppState: ObservableObject {

    static let allAccountsId = "__all__"

    enum Phase: Equatable {
        case unlinked
        case locked
        case unlocked
    }

    @Published private(set) var accounts: [LinkedAccount] = []
    @Published private(set) var selectedAccountId: String?
    @Published private(set) var sessions: [String: UnlockedSession] = [:]
    /// Teams by account id, for unlocked accounts.
    @Published var teams: [String: [TeamInfo]] = [:]
    /// Item waiting for the user to confirm its move or copy in the main window.
    @Published var pendingTransfer: ItemTransfer?
    @Published var showAddAccountSheet = false
    /// Account waiting for the user to confirm its sign-out in the main window.
    @Published var accountToSignOut: LinkedAccount?
    @Published private(set) var syncing = false
    @Published var lastSyncError: String?
    @Published var toastMessage: String?
    @Published var biometricallyCovered = false
    @Published var autoLockMinutes: Int = MPConstants.defaultAutoLockMinutes
    @Published var autoCopyTotp: Bool = true
    @Published private(set) var revision: Int = 0

    private let defaults = MPConstants.sharedDefaults
    private var autoLockTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private var backgroundedAt: Date?

    var hasMultipleAccounts: Bool { accounts.count > 1 }
    var hasMultipleServers: Bool { Set(accounts.map { $0.serverUrl.lowercased() }).count > 1 }

    var isShowingAllAccounts: Bool {
        selectedAccountId == Self.allAccountsId && accounts.count > 1
    }

    /// Currently focused account (or the first unlocked/linked account when viewing All Accounts).
    var account: LinkedAccount? {
        if let id = selectedAccountId, id != Self.allAccountsId,
           let match = accounts.first(where: { $0.id == id }) {
            return match
        }
        return accounts.first(where: { sessions[$0.id] != nil }) ?? accounts.first
    }

    /// Active account's unlocked session (nil if locked or viewing All Accounts).
    var session: UnlockedSession? {
        guard !isShowingAllAccounts, let id = selectedAccountId else { return nil }
        return sessions[id]
    }

    var unlockedCount: Int { sessions.count }
    var anyUnlocked: Bool { !sessions.isEmpty }
    func isUnlocked(_ accountId: String) -> Bool { sessions[accountId] != nil }
    func account(for id: String) -> LinkedAccount? { accounts.first { $0.id == id } }

    var phase: Phase {
        if accounts.isEmpty { return .unlinked }
        if isShowingAllAccounts { return sessions.isEmpty ? .locked : .unlocked }
        if let id = selectedAccountId, sessions[id] != nil { return .unlocked }
        return .locked
    }

    /// Sessions currently visible according to the account switcher.
    private var visibleSessions: [UnlockedSession] {
        if isShowingAllAccounts {
            return accounts.compactMap { sessions[$0.id] }
        }
        if let s = session { return [s] }
        return []
    }

    /// Two linked accounts can be in the same team and both hold its vaults: the
    /// account on screen goes first, and lists show each vault and item once.
    private var sessionsByPreference: [UnlockedSession] {
        let visible = visibleSessions
        return visible + accounts.compactMap { sessions[$0.id] }.filter { s in !visible.contains { $0 === s } }
    }

    var allUnlockedVaults: [UnlockedVault] {
        sessionsByPreference.flatMap(\.vaults).uniqued()
    }

    var visibleVaults: [UnlockedVault] {
        visibleSessions.flatMap(\.vaults).uniqued()
    }

    var visibleItems: [DecryptedItem] {
        visibleSessions.flatMap(\.allItems).uniqued().sorted(by: UnlockedSession.itemSort)
    }

    func findItem(id: String) -> DecryptedItem? {
        for s in sessionsByPreference {
            if let found = s.item(withId: id) { return found }
        }
        return nil
    }

    func vaultName(_ vaultId: String) -> String {
        for s in sessionsByPreference {
            let n = s.vaultName(vaultId)
            if !n.isEmpty { return n }
        }
        return ""
    }

    func items(inVault vaultId: String) -> [DecryptedItem] {
        for s in sessionsByPreference {
            if s.vaults.contains(where: { $0.id == vaultId }) {
                return s.items(inVault: vaultId)
            }
        }
        return []
    }

    func securityAudit() -> SecurityAuditReport {
        SecurityAuditReport.analyze(items: visibleItems.map { ($0.id, $0.data) })
    }

    var canUseBiometrics: Bool { KeychainStore.canUseBiometricKeyStorage() }

    func hasBiometricKey(for acct: LinkedAccount?) -> Bool {
        guard let acct else { return false }
        return KeychainStore.hasBiometricKey(forAccountKey: acct.storageKey)
    }

    init() {
        accounts = KeychainStore.loadAccounts()
        if defaults.object(forKey: MPConstants.autoLockMinutesKey) != nil {
            autoLockMinutes = defaults.integer(forKey: MPConstants.autoLockMinutesKey)
        }
        if defaults.object(forKey: MPConstants.autoCopyTotpKey) != nil {
            autoCopyTotp = defaults.bool(forKey: MPConstants.autoCopyTotpKey)
        }
        let saved = defaults.string(forKey: MPConstants.selectedAccountKey)
        if let saved, (saved == Self.allAccountsId && accounts.count > 1) || accounts.contains(where: { $0.id == saved }) {
            selectedAccountId = saved
        } else {
            selectedAccountId = accounts.first?.id
        }
    }

    // MARK: - Switching

    func switchAccount(to id: String) {
        guard id == Self.allAccountsId || accounts.contains(where: { $0.id == id }) else { return }
        selectedAccountId = id
        defaults.set(id, forKey: MPConstants.selectedAccountKey)
        lastSyncError = nil
        revision += 1
        touchActivity()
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

    func completeSSOLink(serverUrl: String, ssoJwt: String, masterPassword: String) async throws {
        let cleanUrl = Self.normalizeServerUrl(serverUrl)
        guard let jwtClient = ApiClient(serverUrl: cleanUrl, token: ssoJwt) else {
            throw ApiClientError.invalidResponse
        }
        let sessionInfo = try await jwtClient.fetchSession()
        guard sessionInfo.encryptionSetup, !sessionInfo.encryptedPrivateKey.isEmpty else {
            throw VaultUnlocker.UnlockError.encryptionNotSetUp
        }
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
        let linkedAccount = LinkedAccount(
            serverUrl: serverUrl,
            email: sessionInfo.email,
            token: token,
            deviceId: deviceId,
            displayName: sessionInfo.displayName,
            linkedAt: Date()
        )
        let cache = try await Self.buildCache(client: client, email: sessionInfo.email, encryptedPrivateKey: sessionInfo.encryptedPrivateKey)
        let acctId = linkedAccount.id
        let unlocked = try await Task.detached(priority: .userInitiated) {
            try VaultUnlocker.unlock(accountId: acctId, cache: cache, derivedKey: derivedKey)
        }.value

        try SharedCache.save(cache, forAccountKey: linkedAccount.storageKey)
        accounts = try KeychainStore.upsertAccount(linkedAccount)
        sessions[acctId]?.wipe()
        sessions[acctId] = unlocked
        selectedAccountId = acctId
        defaults.set(acctId, forKey: MPConstants.selectedAccountKey)
        showAddAccountSheet = false
        revision += 1
        Task { await self.refreshTeams(linkedAccount, userId: sessionInfo.userId) }
        resetAutoLockTimer()
        refreshCredentialIdentities()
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

    func unlock(account target: LinkedAccount? = nil, masterPassword: String) async throws {
        guard let acct = target ?? account else { throw VaultUnlocker.UnlockError.noCache }
        let unlocked: UnlockedSession
        if let local = SharedCache.load(forAccountKey: acct.storageKey, expectedEmail: acct.email) {
            let acctId = acct.id
            unlocked = try await Task.detached(priority: .userInitiated) {
                try VaultUnlocker.unlock(accountId: acctId, cache: local, masterPassword: masterPassword)
            }.value
        } else if let client = ApiClient(account: acct) {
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
            let cache = try await Self.buildCache(client: client, email: info.email, encryptedPrivateKey: info.encryptedPrivateKey)
            try SharedCache.save(cache, forAccountKey: acct.storageKey)
            let acctId = acct.id
            unlocked = try await Task.detached(priority: .userInitiated) {
                try VaultUnlocker.unlock(accountId: acctId, cache: cache, derivedKey: derived)
            }.value
        } else {
            throw VaultUnlocker.UnlockError.noCache
        }
        activateSession(unlocked)
        Task { await self.syncAccount(acct) }
    }

    func unlockWithBiometrics(account target: LinkedAccount? = nil) async throws {
        guard let acct = target ?? account,
              let cache = SharedCache.load(forAccountKey: acct.storageKey, expectedEmail: acct.email) else {
            throw VaultUnlocker.UnlockError.noCache
        }
        let reason = L10n.s("Desbloquear \(acct.email)", "Unlock \(acct.email)")
        let derivedKey = try await KeychainStore.loadBiometricKey(forAccountKey: acct.storageKey, reason: reason)
        let acctId = acct.id
        let unlocked = try await Task.detached(priority: .userInitiated) {
            try VaultUnlocker.unlock(accountId: acctId, cache: cache, derivedKey: derivedKey)
        }.value
        activateSession(unlocked)
        Task { await self.syncAccount(acct) }
    }

    private func activateSession(_ unlocked: UnlockedSession) {
        sessions[unlocked.accountId]?.wipe()
        sessions[unlocked.accountId] = unlocked
        if selectedAccountId == nil || (selectedAccountId != Self.allAccountsId && selectedAccountId != unlocked.accountId) {
            selectedAccountId = unlocked.accountId
            defaults.set(unlocked.accountId, forKey: MPConstants.selectedAccountKey)
        }
        biometricallyCovered = false
        revision += 1
        resetAutoLockTimer()
        refreshCredentialIdentities()
    }

    func setBiometricUnlock(_ enabled: Bool, for target: LinkedAccount? = nil) throws {
        guard let acct = target ?? account else { return }
        if enabled {
            guard let s = sessions[acct.id] else { return }
            try KeychainStore.saveBiometricKey(s.derivedKey, forAccountKey: acct.storageKey)
        } else {
            KeychainStore.deleteBiometricKey(forAccountKey: acct.storageKey)
        }
        revision += 1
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
        if anyUnlocked { resetAutoLockTimer() }
    }

    private func resetAutoLockTimer() {
        autoLockTask?.cancel()
        guard anyUnlocked, autoLockMinutes > 0 else { return }
        let seconds = UInt64(autoLockMinutes) * 60
        autoLockTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            guard !Task.isCancelled else { return }
            self?.lockAll()
        }
    }

    func lock(accountId: String) {
        sessions[accountId]?.wipe()
        sessions.removeValue(forKey: accountId)
        teams.removeValue(forKey: accountId)
        if sessions.isEmpty {
            autoLockTask?.cancel()
            biometricallyCovered = false
        }
        revision += 1
    }

    func lockAll() {
        autoLockTask?.cancel()
        for s in sessions.values { s.wipe() }
        sessions.removeAll()
        teams.removeAll()
        biometricallyCovered = false
        revision += 1
    }

    func lock() { lockAll() }

    /// Signs one account out of this device: wipes its keys, encrypted cache and
    /// stored token first (so it also works offline), then revokes the token on
    /// the server. Other accounts keep their sessions.
    func signOut(account acct: LinkedAccount) async {
        guard accounts.contains(where: { $0.id == acct.id }) else { return }
        await removeLocally(acct)
        showToast(L10n.s("Sesión cerrada: \(acct.email)", "Signed out: \(acct.email)"))

        guard let deviceId = acct.revocableDeviceId, let client = ApiClient(account: acct) else { return }
        do {
            try await client.revokeDevice(id: deviceId)
        } catch ApiClientError.unauthorized {
            // Already revoked on the server.
        } catch {
            showToast(L10n.s("Sesión cerrada aquí, pero el servidor no respondió. Revoca este dispositivo desde la web.",
                             "Signed out here, but the server did not respond. Revoke this device from the web."),
                      seconds: 7)
        }
    }

    private func removeLocally(_ acct: LinkedAccount) async {
        sessions[acct.id]?.wipe()
        sessions.removeValue(forKey: acct.id)
        teams.removeValue(forKey: acct.id)
        KeychainStore.deleteBiometricKey(forAccountKey: acct.storageKey)
        SharedCache.clear(forAccountKey: acct.storageKey)
        accounts = KeychainStore.deleteAccount(id: acct.id)

        if accounts.isEmpty {
            autoLockTask?.cancel()
            selectedAccountId = nil
            defaults.removeObject(forKey: MPConstants.selectedAccountKey)
            await CredentialIdentityUpdater.removeAll()
        } else {
            if selectedAccountId == acct.id || (selectedAccountId == Self.allAccountsId && accounts.count == 1) {
                selectedAccountId = accounts.first(where: { sessions[$0.id] != nil })?.id ?? accounts.first?.id
                defaults.set(selectedAccountId, forKey: MPConstants.selectedAccountKey)
            }
            refreshCredentialIdentities()
        }
        lastSyncError = nil
        revision += 1
    }

    // MARK: - Sync & CRUD

    func sync() async {
        let targets = accounts.filter { sessions[$0.id] != nil }
        guard !targets.isEmpty else { return }
        syncing = true
        defer { syncing = false }
        lastSyncError = nil
        for acct in targets {
            await syncAccount(acct)
        }
        refreshCredentialIdentities()
    }

    func syncAccount(_ acct: LinkedAccount) async {
        guard let s = sessions[acct.id], let client = ApiClient(account: acct) else { return }
        do {
            let info = try await client.fetchSession()
            let keyBlob = info.encryptedPrivateKey.isEmpty
                ? (SharedCache.load(forAccountKey: acct.storageKey, expectedEmail: acct.email)?.encryptedPrivateKey ?? "")
                : info.encryptedPrivateKey
            let cache = try await Self.buildCache(client: client, email: info.email, encryptedPrivateKey: keyBlob)
            // Signed out while downloading: do not write its cache back to disk.
            guard accounts.contains(where: { $0.id == acct.id }) else { return }
            try SharedCache.save(cache, forAccountKey: acct.storageKey)
            s.applyCache(cache)
            await refreshTeams(acct, userId: info.userId)
            revision += 1
        } catch ApiClientError.unauthorized {
            guard accounts.contains(where: { $0.id == acct.id }) else { return }
            await removeLocally(acct)
            showToast(L10n.s("La sesión de \(acct.email) ya no es válida. Vuelve a iniciar sesión.",
                             "The session for \(acct.email) is no longer valid. Sign in again."), seconds: 7)
        } catch {
            guard accounts.contains(where: { $0.id == acct.id }) else { return }
            lastSyncError = "\(acct.email): \((error as? LocalizedError)?.errorDescription ?? "\(error)")"
        }
    }

    @discardableResult
    func createItem(vaultId: String, data: ItemData) async throws -> DecryptedItem {
        guard let s = sessionsByPreference.first(where: { $0.vaults.contains(where: { $0.id == vaultId }) }),
              let acct = account(for: s.accountId),
              let client = ApiClient(account: acct) else {
            throw ApiClientError.invalidResponse
        }
        let json = try data.toJson()
        let (encrypted, created) = try await writeItem(json, vaultId: vaultId, session: s, account: acct) {
            try await client.createItem(vaultId: vaultId, dataEncrypted: $0, ownKey: $1)
        }
        try mutateCache(for: acct) { cache in
            cache.items.append(.init(id: created.id, vaultId: vaultId, dataEncrypted: encrypted, version: created.version))
        }
        touchActivity()
        showToast(L10n.s("Elemento guardado", "Item saved"))
        return s.item(withId: created.id) ?? DecryptedItem(id: created.id, vaultId: vaultId, accountId: acct.id, accountEmail: acct.email, version: created.version, data: data)
    }

    @discardableResult
    func updateItem(_ existing: DecryptedItem, data: ItemData) async throws -> DecryptedItem {
        guard let s = sessions[existing.accountId],
              let acct = account(for: existing.accountId),
              let client = ApiClient(account: acct) else {
            throw ApiClientError.invalidResponse
        }
        let json = try data.toJson(previousPassword: existing.data.password)
        let (encrypted, updated) = try await writeItem(json, vaultId: existing.vaultId, session: s, account: acct) {
            // Giving a vault its own key bumps every version: after a sync, use
            // the new one unless somebody also edited the item.
            let current = s.item(withId: existing.id) ?? existing
            let version = current.data == existing.data ? current.version : existing.version
            return try await client.updateItem(vaultId: existing.vaultId, itemId: existing.id,
                                               dataEncrypted: $0, version: version, ownKey: $1)
        }
        try mutateCache(for: acct) { cache in
            if let idx = cache.items.firstIndex(where: { $0.id == existing.id }) {
                cache.items[idx] = .init(id: existing.id, vaultId: existing.vaultId, dataEncrypted: encrypted, version: updated.version)
            }
        }
        touchActivity()
        return s.item(withId: existing.id) ?? existing
    }

    /// Encrypts and sends an item. If the vault got its own key since we last
    /// synced, the server refuses the old one: sync and try once more.
    private func writeItem(
        _ json: String, vaultId: String, session s: UnlockedSession, account acct: LinkedAccount,
        send: (String, Bool) async throws -> ApiModels.EncryptedItem
    ) async throws -> (String, ApiModels.EncryptedItem) {
        func attempt() async throws -> (String, ApiModels.EncryptedItem) {
            guard let vault = s.vaults.first(where: { $0.id == vaultId }), let key = s.key(forVault: vaultId) else {
                throw ApiClientError.invalidResponse
            }
            let encrypted = try VaultCrypto.encrypt(key: key, plaintext: json)
            return (encrypted, try await send(encrypted, vault.usesOwnKey))
        }
        do {
            return try await attempt()
        } catch let error as ApiClientError where error.apiCode == "STALE_VAULT_KEY" {
            await syncAccount(acct)
            return try await attempt()
        }
    }

    // MARK: - Integration keys (CLI, REST gateway, MCP)

    /// nil when the account's server predates integration keys.
    func integrationKeys(for acct: LinkedAccount) async throws -> [IntegrationKeyInfo]? {
        guard let client = ApiClient(account: acct) else { throw ApiClientError.invalidResponse }
        do {
            return try await client.fetchIntegrationKeys()
        } catch ApiClientError.iapBlocked {
            return nil // an old server answers unknown routes with the web app
        }
    }

    /// Returns the key's secret, which cannot be read again.
    func createIntegrationKey(name: String, canWrite: Bool, expiresAt: Date?,
                              vaultIds: Set<String>, for acct: LinkedAccount) async throws -> String {
        guard let client = ApiClient(account: acct) else { throw ApiClientError.invalidResponse }
        await syncAccount(acct) // which vaults have their own key must be current
        guard let s = sessions[acct.id], let privateKey = s.privateKey else { throw ApiClientError.invalidResponse }
        let issuer = IntegrationKeyIssuer(userId: try await client.fetchSession().userId, masterKey: s.derivedKey,
                                          privateKey: privateKey, api: client.send)
        let vaults = s.vaults.filter { vaultIds.contains($0.id) }.map { (id: $0.id, usesOwnKey: $0.usesOwnKey) }
        touchActivity()
        let result: Result<String, Error>
        do {
            result = .success(try await issuer.create(name: name, canWrite: canWrite, expiresAt: expiresAt, vaults: vaults))
        } catch {
            result = .failure(error)
        }
        // Personal vaults may have a new key now, even if a later step failed.
        await syncAccount(acct)
        return try result.get()
    }

    func revokeIntegrationKey(id: String, for acct: LinkedAccount) async throws {
        guard let client = ApiClient(account: acct) else { throw ApiClientError.invalidResponse }
        try await client.revokeIntegrationKey(id: id)
        touchActivity()
    }

    func toggleFavorite(_ item: DecryptedItem) async {
        var copy = item.data
        copy.favorite.toggle()
        _ = try? await updateItem(item, data: copy)
    }

    func deleteItem(_ item: DecryptedItem) async throws {
        guard let acct = account(for: item.accountId), let client = ApiClient(account: acct) else {
            throw ApiClientError.invalidResponse
        }
        try await client.deleteItem(vaultId: item.vaultId, itemId: item.id)
        try mutateCache(for: acct) { cache in
            cache.items.removeAll { $0.id == item.id }
        }
        touchActivity()
        showToast(L10n.s("Elemento eliminado", "Item deleted"))
    }

    @discardableResult
    func createVault(name: String, for target: LinkedAccount? = nil) async throws -> UnlockedVault {
        guard let acct = target ?? account,
              let s = sessions[acct.id],
              let client = ApiClient(account: acct) else {
            throw ApiClientError.invalidResponse
        }
        let encrypted = try VaultCrypto.encrypt(key: s.derivedKey, plaintext: name)
        let created = try await client.createVault(nameEncrypted: encrypted)
        try mutateCache(for: acct) { cache in
            cache.vaults.append(.init(id: created.id, nameEncrypted: encrypted, teamId: nil, encryptedVaultKey: nil))
        }
        touchActivity()
        showToast(L10n.s("Bóveda creada", "Vault created"))
        return s.vaults.first(where: { $0.id == created.id }) ?? UnlockedVault(id: created.id, accountId: acct.id, accountEmail: acct.email, name: name, isShared: false, usesOwnKey: false)
    }

    func deleteVault(_ vault: UnlockedVault) async throws {
        guard let acct = account(for: team(id: vault.teamId)?.accountId ?? vault.accountId),
              let client = ApiClient(account: acct) else {
            throw ApiClientError.invalidResponse
        }
        try await client.deleteVault(id: vault.id)
        try mutateCache(for: acct) { cache in
            cache.vaults.removeAll { $0.id == vault.id }
            cache.items.removeAll { $0.vaultId == vault.id }
        }
        touchActivity()
        showToast(L10n.s("Bóveda eliminada", "Vault deleted"))
    }

    func reportAudit(action: String, item: DecryptedItem, field: String? = nil) {
        guard let acct = account(for: item.accountId), let client = ApiClient(account: acct) else { return }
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

    func showToast(_ message: String, seconds: Double = 2.2) {
        toastMessage = message
        toastTask?.cancel()
        toastTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            guard !Task.isCancelled else { return }
            self?.toastMessage = nil
        }
    }

    func filteredItems(filter: SidebarFilter, query: String) -> [DecryptedItem] {
        let base: [DecryptedItem]
        switch filter {
        case .all: base = visibleItems
        case .favorites: base = visibleItems.filter { $0.data.favorite }
        case .type(let t): base = visibleItems.filter { $0.data.type == t }
        case .passkeys: base = visibleItems.filter { $0.data.hasPasskey }
        case .vault(let id): base = items(inVault: id)
        case .team, .generator, .audit: return []
        }
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return base }
        let ql = q.lowercased()
        return base.filter { $0.data.matchesQuery(q) || $0.accountEmail.lowercased().contains(ql) }
    }

    private func refreshCredentialIdentities() {
        let rows = sessions.values.flatMap { $0.credentialIdentityRows() }
        Task { await CredentialIdentityUpdater.replaceAll(with: rows) }
    }

    private func mutateCache(for acct: LinkedAccount, _ body: (inout VaultCache) -> Void) throws {
        guard var cache = SharedCache.load(forAccountKey: acct.storageKey, expectedEmail: acct.email),
              let s = sessions[acct.id] else { return }
        body(&cache)
        cache.fetchedAt = Date()
        try SharedCache.save(cache, forAccountKey: acct.storageKey)
        s.applyCache(cache)
        revision += 1
        refreshCredentialIdentities()

        let shared = Set(s.vaults.filter(\.isShared).map(\.id))
        let others = accounts.filter { other in
            other.id != acct.id && sessions[other.id]?.vaults.contains { shared.contains($0.id) } == true
        }
        if !others.isEmpty { Task { for other in others { await self.syncAccount(other) } } }
    }

    private static func buildCache(client: ApiClient, email: String, encryptedPrivateKey: String) async throws -> VaultCache {
        let vaults = try await client.fetchVaults()
        var cachedVaults: [VaultCache.CachedVault] = []
        var cachedItems: [VaultCache.CachedItem] = []
        for vault in vaults {
            var wrappedKey: String?
            if vault.usesOwnKey {
                wrappedKey = try? await client.fetchVaultKey(vaultId: vault.id)
                if wrappedKey == nil { continue }
            }
            cachedVaults.append(.init(id: vault.id, nameEncrypted: vault.nameEncrypted, teamId: vault.teamId, encryptedVaultKey: wrappedKey, hasOwnKey: vault.hasOwnKey, ownerId: vault.ownerId))
            let items = try await client.fetchItems(vaultId: vault.id)
            cachedItems.append(contentsOf: items.map {
                .init(id: $0.id, vaultId: $0.vaultId, dataEncrypted: $0.dataEncrypted, version: $0.version)
            })
        }
        return VaultCache(fetchedAt: Date(), email: email, encryptedPrivateKey: encryptedPrivateKey, vaults: cachedVaults, items: cachedItems)
    }

    func handleScenePhase(_ scenePhase: ScenePhase) {
        guard anyUnlocked else { return }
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
                lockAll()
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
