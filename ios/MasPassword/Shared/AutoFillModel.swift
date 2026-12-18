import Foundation
import LocalAuthentication
import MasPasswordCore

/// Shared AutoFill extension model (used by both iOS and macOS credential
/// provider extensions). Supports instant Face ID / Touch ID unlock when the
/// user enabled biometric unlock in the main app, plus master-password fallback
/// and automatic TOTP clipboard copy on fill.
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
    @Published private(set) var accountEmail = ""
    @Published private(set) var canUnlockBiometrically = false
    @Published private(set) var matchingItems: [DecryptedItem] = []
    @Published private(set) var otherLoginItems: [DecryptedItem] = []
    @Published var errorMessage: String?
    @Published var working = false

    var onProvide: ((_ username: String, _ password: String) -> Void)?
    var onCancel: (() -> Void)?

    private var request = Request()
    private var session: UnlockedSession?

    func begin(request: Request) {
        self.request = request
        errorMessage = nil
        guard let account = KeychainStore.loadAccount(), SharedCache.load() != nil else {
            phase = .notLinked
            return
        }
        accountEmail = account.email
        canUnlockBiometrically = KeychainStore.hasBiometricKey()
        phase = .locked
        if canUnlockBiometrically {
            Task { await self.unlockWithBiometrics() }
        }
    }

    func beginConfigurationInfo() {
        phase = .configurationInfo
    }

    func cancel() {
        session?.wipe()
        session = nil
        onCancel?()
    }

    func unlockWithBiometrics() async {
        guard let cache = SharedCache.load(), !working else { return }
        working = true
        errorMessage = nil
        do {
            let reason = L10n.s("Desbloquear Sésamo para autorrellenar", "Unlock Sésamo to autofill")
            let derivedKey = try await KeychainStore.loadBiometricKey(reason: reason)
            let unlocked = try await Task.detached(priority: .userInitiated) {
                try VaultUnlocker.unlock(cache: cache, derivedKey: derivedKey)
            }.value
            working = false
            finishUnlock(session: unlocked, request: request)
        } catch KeychainStore.KeychainError.userCanceled {
            working = false
        } catch let laErr as LAError where laErr.code == .userCancel || laErr.code == .systemCancel || laErr.code == .appCancel || laErr.code == .userFallback {
            working = false
        } catch {
            working = false
            canUnlockBiometrically = KeychainStore.hasBiometricKey()
            errorMessage = L10n.s("Usa tu contraseña maestra para desbloquear.", "Use your master password to unlock.")
        }
    }

    func unlock(masterPassword: String) {
        guard !masterPassword.isEmpty, let cache = SharedCache.load() else {
            errorMessage = L10n.s("Sin caché local. Abre Sésamo y desbloquéalo una vez.", "No local cache. Open Sésamo and unlock once.")
            return
        }
        working = true
        errorMessage = nil
        let req = request
        Task.detached(priority: .userInitiated) {
            do {
                let unlocked = try VaultUnlocker.unlock(cache: cache, masterPassword: masterPassword)
                await MainActor.run {
                    self.working = false
                    self.finishUnlock(session: unlocked, request: req)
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

    private func finishUnlock(session: UnlockedSession, request: Request) {
        self.session = session
        if let recordId = request.recordIdentifier,
           let item = session.allItems.first(where: { $0.id == recordId }) {
            provide(item)
            return
        }
        let logins = session.allItems.filter { $0.data.isLogin }
        matchingItems = logins.filter { item in
            request.serviceIdentifiers.contains { id in
                Domains.matches(serviceIdentifier: id.value, kind: id.kind, itemUrl: item.data.url)
            }
        }
        let matchedIds = Set(matchingItems.map(\.id))
        otherLoginItems = logins.filter { !matchedIds.contains($0.id) }
        phase = .unlocked
    }

    func provide(_ item: DecryptedItem) {
        let defaults = MPConstants.sharedDefaults
        let autoCopy = defaults.object(forKey: MPConstants.autoCopyTotpKey) as? Bool ?? true
        if autoCopy, item.data.hasTotp, let totp = try? Totp.generate(secret: item.data.totpSecret) {
            Pasteboard.copy(totp.code, sensitive: true)
        }
        let u = item.data.username
        let p = item.data.password
        session?.wipe()
        session = nil
        onProvide?(u, p)
    }

    func filteredOthers(query: String) -> [DecryptedItem] {
        guard !query.isEmpty else { return otherLoginItems }
        return otherLoginItems.filter { $0.data.matchesQuery(query) }
    }
}
