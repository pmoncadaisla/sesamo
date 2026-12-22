import SwiftUI
import MasPasswordCore

private func message(_ error: Error) -> String {
    if let api = error as? ApiClientError, api.apiCode == "ALREADY_MEMBER" {
        return L10n.s("Esa persona ya está en el equipo.", "That person is already in the team.")
    }
    return (error as? LocalizedError)?.errorDescription ?? "\(error)"
}

/// Middle column for a team: its shared vaults.
struct TeamVaultsColumn: View {
    @EnvironmentObject private var appState: AppState
    let info: TeamInfo
    let onOpen: (String) -> Void
    let onNewVault: () -> Void

    var body: some View {
        let vaults = appState.visibleVaults.filter { $0.teamId == info.id }
        VStack(spacing: 0) {
            if vaults.isEmpty {
                EmptyStateView(
                    icon: "person.2.fill",
                    title: L10n.s("Sin bóvedas compartidas", "No shared vaults"),
                    subtitle: L10n.s("Crea una y todo el equipo podrá ver y editar lo que guardes en ella.",
                                     "Create one and the whole team can see and edit what you put in it.")
                )
            } else {
                List(vaults) { vault in
                    Button { onOpen(vault.id) } label: {
                        HStack {
                            Label(vault.name, systemImage: "person.2.fill")
                            Spacer()
                            Text("\(appState.items(inVault: vault.id).count)").foregroundStyle(.secondary)
                            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
                        }
                        .padding(.vertical, 4)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            Divider()
            Button(action: onNewVault) {
                Label(L10n.s("Nueva bóveda compartida", "New shared vault"), systemImage: "plus")
            }
            .padding(10)
        }
        .navigationTitle(info.team.name)
    }
}

/// Detail column for a team: who can open its vaults.
struct TeamMembersView: View {
    @EnvironmentObject private var appState: AppState
    let info: TeamInfo

    @State private var email = ""
    @State private var working = false
    @State private var error: String?
    @State private var toRemove: TeamMember?

    private var trimmedEmail: String { email.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        Form {
            if info.isAdmin {
                Section {
                    HStack {
                        TextField("Email", text: $email, prompt: Text("nombre@empresa.com"))
                            .labelsHidden()
                            .autocorrectionDisabled()
                            .onSubmit(add)
                        Button(L10n.s("Añadir", "Add"), action: add)
                            .disabled(working || !trimmedEmail.contains("@"))
                    }
                } header: {
                    Text(L10n.s("Añadir a una persona", "Add a person"))
                } footer: {
                    Text(L10n.s("Recibirá un correo y podrá ver y editar todas las bóvedas de este equipo.",
                                "They get an email and can see and edit every vault of this team."))
                }
            }
            Section {
                ForEach(info.members) { member in row(member) }
            } header: {
                Text(L10n.s("Personas con acceso (\(info.members.count))", "People with access (\(info.members.count))"))
            } footer: {
                if !info.isAdmin {
                    Text(L10n.s("Solo los administradores del equipo pueden añadir o quitar personas.",
                                "Only team admins can add or remove people."))
                }
            }
            if let error { Text(error).foregroundStyle(SesamoTheme.danger) }
        }
        .formStyle(.grouped)
        .disabled(working)
        .overlay { if working { ProgressView() } }
        .task(id: info.id) {
            (email, error) = ("", nil)
            await appState.deliverPendingKeys(in: info)
        }
        .confirmationDialog(
            L10n.s("¿Quitar a \(toRemove?.email ?? "") del equipo?", "Remove \(toRemove?.email ?? "") from the team?"),
            isPresented: Binding(get: { toRemove != nil }, set: { if !$0 { toRemove = nil } }),
            titleVisibility: .visible, presenting: toRemove
        ) { member in
            Button(L10n.s("Quitar", "Remove"), role: .destructive) {
                run { try await appState.remove(member, from: info) }
            }
            Button(L10n.s("Cancelar", "Cancel"), role: .cancel) {}
        } message: { _ in
            Text(L10n.s("Dejará de ver las bóvedas del equipo. Cambia las contraseñas que ya haya podido ver.",
                        "They lose access to the team's vaults. Change any password they may already have seen."))
        }
    }

    private func row(_ member: TeamMember) -> some View {
        let isOwner = member.userId == info.team.ownerId
        return HStack(spacing: 10) {
            Image(systemName: "person.crop.circle.fill").font(.title2).foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(member.displayName.isEmpty ? member.email : member.displayName).lineLimit(1)
                    if member.userId == info.myUserId { SmallBadge(text: L10n.s("TÚ", "YOU")) }
                    if !member.hasPublicKey { SmallBadge(text: L10n.s("PENDIENTE", "PENDING")) }
                }
                Text(member.hasPublicKey ? member.email
                     : member.email + " · " + L10n.s("aún no ha creado su cuenta", "has not set up their account yet"))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            if info.isAdmin && !isOwner {
                Picker(L10n.s("Permiso", "Role"), selection: Binding(
                    get: { member.isAdmin },
                    set: { admin in run { try await appState.setRole(of: member, admin: admin, in: info) } }
                )) {
                    Text(L10n.s("Miembro", "Member")).tag(false)
                    Text(L10n.s("Administrador", "Admin")).tag(true)
                }
                .labelsHidden()
                .fixedSize()
                Button { toRemove = member } label: { Image(systemName: "minus.circle") }
                    .buttonStyle(.borderless)
                    .help(L10n.s("Quitar del equipo", "Remove from team"))
                    .accessibilityLabel(L10n.s("Quitar a \(member.email)", "Remove \(member.email)"))
            } else {
                Text(isOwner ? L10n.s("Propietario", "Owner")
                     : member.isAdmin ? L10n.s("Administrador", "Admin") : L10n.s("Miembro", "Member"))
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func add() {
        let address = trimmedEmail
        guard !working, address.contains("@") else { return }
        run {
            try await appState.addMember(email: address, to: info)
            email = ""
        }
    }

    private func run(_ action: @escaping () async throws -> Void) {
        working = true
        error = nil
        Task {
            defer { working = false }
            do { try await action() } catch { self.error = message(error) }
        }
    }
}

/// Bar above the items of a shared vault: who it is shared with.
struct SharedVaultBar: View {
    let info: TeamInfo
    let onManage: () -> Void

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "person.2.fill").foregroundStyle(SesamoTheme.accent)
            Text("\(info.team.name) · " + (info.members.count == 1
                ? L10n.s("1 persona", "1 person")
                : L10n.s("\(info.members.count) personas", "\(info.members.count) people")))
                .lineLimit(1)
            Spacer()
            Button(info.isAdmin ? L10n.s("Gestionar", "Manage") : L10n.s("Ver", "View"), action: onManage)
                .controlSize(.small)
        }
        .font(.caption)
        .padding(8)
        .background(SesamoTheme.accent.opacity(0.08), ignoresSafeAreaEdges: [])
    }
}

/// What the "new" sheet creates.
enum NewSpace: Identifiable {
    case vault(teamId: String?)
    case team
    var id: String {
        switch self {
        case .vault(let teamId): return "vault-\(teamId ?? "")"
        case .team: return "team"
        }
    }
}

/// Creates a personal vault, a shared vault or a team.
struct NewSpaceSheet: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss
    let kind: NewSpace
    let onCreated: (SidebarFilter) -> Void

    private enum Place: Hashable {
        case personal(accountId: String)
        case team(String)
    }

    @State private var name = ""
    @State private var place: Place?
    @State private var working = false
    @State private var error: String?

    private var isTeam: Bool { if case .team = kind { return true } else { return false } }
    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var accounts: [LinkedAccount] {
        appState.accounts.filter {
            appState.isUnlocked($0.id) && (appState.isShowingAllAccounts || $0.id == appState.selectedAccountId)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Form {
                Section {
                    TextField(L10n.s("Nombre", "Name"), text: $name).onSubmit(create)
                    if isTeam {
                        if accounts.count > 1 {
                            Picker(L10n.s("Cuenta", "Account"), selection: $place) { personalOptions }
                        }
                    } else {
                        Picker(L10n.s("Quién puede verla", "Who can see it"), selection: $place) {
                            personalOptions
                            ForEach(appState.visibleTeams) { info in
                                Text(L10n.s("Equipo ", "Team ") + info.team.name + (accounts.count > 1 ? " · \(info.accountEmail)" : ""))
                                    .tag(Optional(Place.team(info.id)))
                            }
                        }
                    }
                } header: {
                    Text(isTeam ? L10n.s("Nuevo equipo", "New team") : L10n.s("Nueva bóveda", "New vault")).font(.headline)
                } footer: {
                    if isTeam {
                        Text(L10n.s("Las bóvedas compartidas pertenecen a un equipo. Después podrás añadir personas y bóvedas.",
                                    "Shared vaults belong to a team. You can add people and vaults next."))
                    } else if appState.visibleTeams.isEmpty {
                        Text(L10n.s("Para compartir una bóveda, crea antes un equipo.", "To share a vault, create a team first."))
                    }
                }
                if let error { Text(error).foregroundStyle(SesamoTheme.danger) }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button(L10n.s("Cancelar", "Cancel"), role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(L10n.s("Crear", "Create"), action: create)
                    .keyboardShortcut(.defaultAction)
                    .disabled(trimmedName.isEmpty || place == nil || working)
            }
            .padding(16)
        }
        .frame(width: 420, height: 270)
        .onAppear {
            if case .vault(let teamId?) = kind {
                place = .team(teamId)
            } else {
                place = (appState.account.flatMap { a in accounts.first { $0.id == a.id } } ?? accounts.first)
                    .map { .personal(accountId: $0.id) }
            }
        }
    }

    private var personalOptions: some View {
        ForEach(accounts) { acct in
            Text(isTeam ? acct.email : L10n.s("Solo yo", "Only me") + (accounts.count > 1 ? " · \(acct.email)" : ""))
                .tag(Optional(Place.personal(accountId: acct.id)))
        }
    }

    private func create() {
        guard !trimmedName.isEmpty, let place, !working else { return }
        working = true
        error = nil
        Task {
            defer { working = false }
            do {
                switch place {
                case .personal(let accountId) where isTeam:
                    onCreated(.team(try await appState.createTeam(name: trimmedName, accountId: accountId)))
                case .personal(let accountId):
                    onCreated(.vault(try await appState.createVault(name: trimmedName, for: appState.account(for: accountId)).id))
                case .team(let teamId):
                    guard let info = appState.team(id: teamId) else { return }
                    onCreated(.vault(try await appState.createSharedVault(name: trimmedName, in: info)))
                }
                dismiss()
            } catch { self.error = message(error) }
        }
    }
}
