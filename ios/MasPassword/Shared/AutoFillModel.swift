import Foundation
import LocalAuthentication
import MasPasswordCore

/// Multi-account AutoFill model shared by iOS and macOS extensions.
/// Supports switching between linked accounts, unlocking multiple accounts at
/// once, and matching across all unlocked accounts.
@MainActor
final class AutoFillModel: ObservableObject {

    enum Phase: Equatable {
        case notLinked
        case locked
        case unlocked
        case configurationInfo
    }

    struct Request {
        var serviceIdentifiers: [(value: String, kind: Domains.ServiceIdentifierKind)] = []
        var recordIdentifier: String?
    }

    @Published private(set) var phase: Phase = .locked
    @Published private(set) var accounts: [LinkedAccount] = []
    @Published private(set) var selectedAccountId: String?
    @Published private(set) var unlockedIds: Set<String> = []
    @Published private(set) var matchingItems: [DecryptedItem] = []
    @Published private(set) var otherLoginItems: [DecryptedItem] = []
    @Published var errorMessage: String?
    @Published var working = false

    var onProvide: ((_ username: String, _ password: String) -> Void)?
    var onCancel: (() -> Void)?

    private var request = Request()
    private var sessions: [String: UnlockedSession] = [:]

    var selectedAccount: LinkedAccount? {
        accounts.first { $0.id == selectedAccountId } ?? accounts.first
    }

    var canUnlockBiometrically: Bool {
        guard let acct = selectedAccount else { return false }
        return KeychainStore.hasBiometricKey(forAccountKey: acct.storageKey)
    }

    var hasMultipleAccounts: Bool { accounts.count > 1 }
    var hasLockedAccounts: Bool { accounts.contains { !unlockedIds.contains($0.id) } }

    func begin(request: Request) {
        self.request = request
        errorMessage = nil
        accounts = KeychainStore.loadAccounts().filter {
            SharedCache.load(forAccountKey: $0.storageKey, expectedEmail: $0.email) != nil
        }
        guard !accounts.isEmpty else {
            phase = .notLinked
            return
        }
        // If arriving from a QuickType tap, focus the owning account immediately.
        if let rec = request.recordIdentifier, rec.contains("\t") {
            let parts = rec.split(separator: "\t", maxSplits: 1)
            if parts.count == 2, let match = accounts.first(where: { $0.id == String(parts[0]) }) {
                selectedAccountId = match.id
            }
        }
        if selectedAccountId == nil {
            let saved = MPConstants.sharedDefaults.string(forKey: MPConstants.selectedAccountKey)
            selectedAccountId = accounts.first(where: { $0.id == saved })?.id ?? accounts.first?.id
        }
        phase = .locked
        if canUnlockBiometrically {
            Task { await self.unlockWithBiometrics() }
        }
    }

    func selectAccount(_ id: String) {
        selectedAccountId = id
        errorMessage = nil
        if unlockedIds.contains(id) {
            rebuildLists()
            phase = .unlocked
        } else {
            phase = .locked
            if canUnlockBiometrically {
                Task { await self.unlockWithBiometrics() }
            }
        }
    }

    func beginConfigurationInfo() {
        phase = .configurationInfo
    }

    func cancel() {
        for s in sessions.values { s.wipe() }
        sessions.removeAll()
        onCancel?()
    }

    func unlockWithBiometrics() async {
        guard let acct = selectedAccount,
              let cache = SharedCache.load(forAccountKey: acct.storageKey, expectedEmail: acct.email),
              !working else { return }
        working = true
        errorMessage = nil
        do {
            let reason = L10n.s("Desbloquear \(acct.email)", "Unlock \(acct.email)")
            let derivedKey = try await KeychainStore.loadBiometricKey(forAccountKey: acct.storageKey, reason: reason)
            let unlocked = try await Task.detached(priority: .userInitiated) {
                try VaultUnlocker.unlock(accountId: acct.id, cache: cache, derivedKey: derivedKey)
            }.value
            working = false
            finishUnlock(session: unlocked)
        } catch KeychainStore.KeychainError.userCanceled {
            working = false
        } catch let laErr as LAError where laErr.code == .userCancel || laErr.code == .systemCancel || laErr.code == .appCancel || laErr.code == .userFallback {
            working = false
        } catch {
            working = false
            errorMessage = L10n.s("Usa tu contraseña maestra para desbloquear.", "Use your master password to unlock.")
        }
    }

    func unlock(masterPassword: String) {
        guard !masterPassword.isEmpty,
              let acct = selectedAccount,
              let cache = SharedCache.load(forAccountKey: acct.storageKey, expectedEmail: acct.email) else {
            errorMessage = L10n.s("Sin caché local. Abre Sésamo y desbloquéalo una vez.", "No local cache. Open Sésamo and unlock once.")
            return
        }
        working = true
        errorMessage = nil
        let acctId = acct.id
        Task.detached(priority: .userInitiated) {
            do {
                let unlocked = try VaultUnlocker.unlock(accountId: acctId, cache: cache, masterPassword: masterPassword)
                await MainActor.run {
                    self.working = false
                    self.finishUnlock(session: unlocked)
                }
            } catch {
                await MainActor.run {
                    self.working = false
                    if case VaultUnlocker.UnlockError.wrongMasterPassword = error {
                        self.errorMessage = L10n.s("Contraseña maestra incorrecta.", "Wrong master password.")
                    } else {
                        self.errorMessage = "\(error)"
                    }
                }
            }
        }
    }

    private func finishUnlock(session: UnlockedSession) {
        sessions[session.accountId] = session
        unlockedIds.insert(session.accountId)

        if let rec = request.recordIdentifier {
            let targetItemId = rec.contains("\t") ? String(rec.split(separator: "\t", maxSplits: 1)[1]) : rec
            if let item = session.allItems.first(where: { $0.id == targetItemId }) {
                provide(item)
                return
            }
        }
        rebuildLists()
        phase = .unlocked
    }

    private func rebuildLists() {
        let logins = sessions.values.flatMap(\.allItems).filter { $0.data.isLogin }.sorted(by: UnlockedSession.itemSort)
        matchingItems = logins.filter { item in
            request.serviceIdentifiers.contains { id in
                Domains.matches(serviceIdentifier: id.value, kind: id.kind, itemUrl: item.data.url)
            }
        }
        let matchedIds = Set(matchingItems.map { "\($0.accountId)\t\($0.id)" })
        otherLoginItems = logins.filter { !matchedIds.contains("\($0.accountId)\t\($0.id)") }
    }

    func provide(_ item: DecryptedItem) {
        let defaults = MPConstants.sharedDefaults
        let autoCopy = defaults.object(forKey: MPConstants.autoCopyTotpKey) as? Bool ?? true
        if autoCopy, item.data.hasTotp, let totp = try? Totp.generate(secret: item.data.totpSecret) {
            Pasteboard.copy(totp.code, sensitive: true)
        }
        let u = item.data.username
        let p = item.data.password
        for s in sessions.values { s.wipe() }
        sessions.removeAll()
        onProvide?(u, p)
    }

    func filteredOthers(query: String) -> [DecryptedItem] {
        guard !query.isEmpty else { return otherLoginItems }
        return otherLoginItems.filter { $0.data.matchesQuery(query) || $0.accountEmail.lowercased().contains(query.lowercased()) }
    }
}
