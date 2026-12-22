import Foundation
import MasPasswordCore

/// A team as seen by one of the linked accounts.
struct TeamInfo: Identifiable, Equatable {
    let accountId: String
    let accountEmail: String
    let myUserId: String
    let team: Team
    let members: [TeamMember]

    var id: String { team.id }
    var isAdmin: Bool { members.first { $0.userId == myUserId }?.isAdmin == true }
}

extension AppState {

    var visibleTeams: [TeamInfo] {
        // If two accounts are in the same team, act as the one that can manage it.
        let all = accounts.filter { isShowingAllAccounts || $0.id == selectedAccountId }.flatMap { teams[$0.id] ?? [] }
        return (all.filter(\.isAdmin) + all.filter { !$0.isAdmin }).uniqued()
            .sorted { $0.team.name.localizedCaseInsensitiveCompare($1.team.name) == .orderedAscending }
    }

    func team(id: String?) -> TeamInfo? {
        guard let id else { return nil }
        return visibleTeams.first { $0.id == id }
    }

    /// The server lets a vault's owner, or an admin of its team, delete it.
    func canDelete(_ vault: UnlockedVault) -> Bool {
        guard vault.isShared else { return true }
        guard let info = team(id: vault.teamId) else { return false }
        return info.isAdmin || vault.ownerId == info.myUserId
    }

    /// Reads the account's teams and members. Keeps the last known ones on error.
    func refreshTeams(_ acct: LinkedAccount, userId: String) async {
        guard let client = ApiClient(account: acct),
              let list = try? await TeamSharing.teams(api: client.send) else { return }
        let previous = teams[acct.id] ?? []
        var loaded: [TeamInfo] = []
        for team in list {
            let members = (try? await TeamSharing.members(teamId: team.id, api: client.send))
                ?? previous.first { $0.id == team.id }?.members ?? []
            loaded.append(TeamInfo(accountId: acct.id, accountEmail: acct.email, myUserId: userId, team: team, members: members))
        }
        guard isUnlocked(acct.id) else { return }
        teams[acct.id] = loaded.sorted { $0.team.name.localizedCaseInsensitiveCompare($1.team.name) == .orderedAscending }
    }

    /// Runs one team operation and then brings vaults, teams and members up to
    /// date, also when it failed halfway.
    private func withSharing<T>(_ accountId: String, _ body: (TeamSharing) async throws -> T) async throws -> T {
        guard let acct = account(for: accountId), let privateKey = sessions[accountId]?.privateKey,
              let client = ApiClient(account: acct) else { throw ApiClientError.invalidResponse }
        touchActivity()
        let sharing = TeamSharing(userId: try await client.fetchSession().userId, privateKey: privateKey, api: client.send)
        let result: Result<T, Error>
        do { result = .success(try await body(sharing)) } catch { result = .failure(error) }
        await syncAccount(acct)
        return try result.get()
    }

    func createTeam(name: String, accountId: String) async throws -> String {
        let id = try await withSharing(accountId) { try await $0.createTeam(name: name).id }
        showToast(L10n.s("Equipo creado", "Team created"))
        return id
    }

    func createSharedVault(name: String, in info: TeamInfo) async throws -> String {
        let id = try await withSharing(info.accountId) { try await $0.createVault(teamId: info.id, name: name) }
        showToast(L10n.s("Bóveda compartida creada", "Shared vault created"))
        return id
    }

    func addMember(email: String, to info: TeamInfo) async throws {
        try await withSharing(info.accountId) { try await $0.addMember(teamId: info.id, email: email) }
    }

    func setRole(of member: TeamMember, admin: Bool, in info: TeamInfo) async throws {
        try await withSharing(info.accountId) { try await $0.setRole(teamId: info.id, userId: member.userId, admin: admin) }
    }

    func remove(_ member: TeamMember, from info: TeamInfo) async throws {
        try await withSharing(info.accountId) { try await $0.removeMember(teamId: info.id, userId: member.userId) }
    }

    /// Opening a team gives its vaults to people who joined since the last time.
    func deliverPendingKeys(in info: TeamInfo) async {
        guard info.isAdmin else { return }
        try? await withSharing(info.accountId) { try await $0.deliverPendingKeys(teamId: info.id) }
    }

    /// Re-encrypts the item for the other vault. The original is deleted only
    /// once the copy exists.
    func transfer(_ item: DecryptedItem, to vault: UnlockedVault, keepOriginal: Bool) async throws -> DecryptedItem {
        let copy = try await createItem(vaultId: vault.id, data: item.data)
        if !keepOriginal { try await deleteItem(item) }
        showToast(keepOriginal ? L10n.s("Copiado a «\(vault.name)»", "Copied to “\(vault.name)”")
                               : L10n.s("Movido a «\(vault.name)»", "Moved to “\(vault.name)”"))
        return copy
    }
}
