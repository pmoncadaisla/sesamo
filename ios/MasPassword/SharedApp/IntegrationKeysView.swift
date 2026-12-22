import SwiftUI
import MasPasswordCore

/// Create, list and revoke the integration keys that let the sesamo CLI, the
/// REST gateway and MCP clients open some of the user's vaults. Shared by iOS
/// and macOS.
struct IntegrationKeysView: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var accountId = ""
    @State private var keys: [IntegrationKeyInfo] = []
    @State private var unsupported = false
    @State private var error: String?
    @State private var loading = false

    @State private var name = ""
    @State private var selected: Set<String> = []
    @State private var canWrite = false
    @State private var days = 90
    @State private var creating = false
    @State private var token: String?
    @State private var toRevoke: IntegrationKeyInfo?

    private var accounts: [LinkedAccount] { appState.accounts.filter { appState.isUnlocked($0.id) } }
    private var account: LinkedAccount? { accounts.first { $0.id == accountId } }
    private var vaults: [UnlockedVault] { appState.sessions[accountId]?.vaults ?? [] }
    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        NavigationStack {
            Form {
                if accounts.count > 1 {
                    Picker(L10n.s("Cuenta", "Account"), selection: $accountId) {
                        ForEach(accounts) { Text($0.email + " · " + $0.hostLabel).tag($0.id) }
                    }
                    .disabled(creating)
                }
                if unsupported {
                    Text(L10n.s("El servidor de esta cuenta todavía no admite claves de API.",
                                "This account's server does not support API keys yet."))
                } else {
                    if let token { tokenSection(token) } else { formSections }
                    listSection
                }
                if let error { Text(error).foregroundStyle(SesamoTheme.danger) }
            }
            .formStyle(.grouped)
            .navigationTitle(L10n.s("Claves de API", "API keys"))
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.s("Cerrar", "Close")) { dismiss() }.disabled(creating)
                }
            }
        }
        #if os(macOS)
        .frame(width: 480, height: 600)
        #endif
        .interactiveDismissDisabled(creating || token != nil)
        .onAppear { accountId = (appState.account.flatMap { a in accounts.first { $0.id == a.id } } ?? accounts.first)?.id ?? "" }
        .task(id: accountId) {
            (selected, token, keys) = ([], nil, [])
            await load()
        }
        .confirmationDialog(
            L10n.s("¿Revocar «\(toRevoke?.name ?? "")»?", "Revoke “\(toRevoke?.name ?? "")”?"),
            isPresented: Binding(get: { toRevoke != nil }, set: { if !$0 { toRevoke = nil } }),
            titleVisibility: .visible, presenting: toRevoke
        ) { key in
            Button(L10n.s("Revocar", "Revoke"), role: .destructive) { Task { await revoke(key) } }
        } message: { _ in
            Text(L10n.s("Lo que la use dejará de funcionar al momento.", "Whatever uses it stops working at once."))
        }
    }

    @ViewBuilder private var formSections: some View {
        Section(L10n.s("Nueva clave", "New key")) {
            TextField(L10n.s("Nombre de la integración", "Integration name"), text: $name)
            Picker(L10n.s("Permiso", "Permission"), selection: $canWrite) {
                Text(L10n.s("Solo lectura", "Read only")).tag(false)
                Text(L10n.s("Lectura y escritura", "Read and write")).tag(true)
            }
            Picker(L10n.s("Caducidad", "Expires"), selection: $days) {
                Text(L10n.s("30 días", "30 days")).tag(30)
                Text(L10n.s("90 días", "90 days")).tag(90)
                Text(L10n.s("1 año", "1 year")).tag(365)
                Text(L10n.s("No caduca", "Never")).tag(0)
            }
        }
        Section {
            ForEach(vaults) { vault in
                Toggle(isOn: Binding(
                    get: { selected.contains(vault.id) },
                    set: { if $0 { selected.insert(vault.id) } else { selected.remove(vault.id) } }
                )) {
                    Label(vault.name, systemImage: vault.isShared ? "person.2" : "lock")
                }
            }
        } header: {
            Text(L10n.s("Bóvedas a las que tendrá acceso", "Vaults it can open"))
        } footer: {
            if vaults.contains(where: { selected.contains($0.id) && !$0.usesOwnKey }) {
                Text(L10n.s("Una bóveda personal elegida recibirá su propia clave de cifrado. Las apps de Sésamo sin actualizar podrán leerla, pero no modificarla.",
                            "A selected personal vault will get its own encryption key. Sésamo apps that are not up to date will be able to read it but not change it."))
            }
        }
        Section {
            Button {
                Task { await create() }
            } label: {
                if creating { ProgressView() } else { Text(L10n.s("Crear clave", "Create key")) }
            }
            .disabled(creating || loading || trimmedName.isEmpty || selected.isEmpty)
        }
    }

    private func tokenSection(_ token: String) -> some View {
        Section {
            Text(token).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
            Button {
                appState.copy(token)
            } label: {
                Label(L10n.s("Copiar clave", "Copy key"), systemImage: "doc.on.doc")
            }
            Text("sesamo login --url \(account?.serverUrl ?? "")")
                .font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
        } header: {
            Text(L10n.s("Tu clave nueva", "Your new key"))
        } footer: {
            Text(L10n.s("Guárdala ahora: no se volverá a mostrar. Quien la tenga puede abrir las bóvedas elegidas.",
                        "Save it now: it won't be shown again. Anyone who has it can open the selected vaults."))
        }
    }

    private var listSection: some View {
        Section(L10n.s("Claves creadas", "Your keys")) {
            if loading && keys.isEmpty {
                ProgressView()
            } else if keys.isEmpty {
                Text(L10n.s("Todavía no has creado ninguna.", "You have not created any yet.")).foregroundStyle(.secondary)
            }
            ForEach(keys) { key in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(key.name).font(.subheadline.weight(.semibold))
                        Text(vaultNames(key)).font(.caption).foregroundStyle(.secondary)
                        Text(details(key)).font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if key.status() != .revoked {
                        Button(role: .destructive) { toRevoke = key } label: { Image(systemName: "trash") }
                            .buttonStyle(.borderless)
                            .accessibilityLabel(L10n.s("Revocar", "Revoke"))
                    }
                }
                .opacity(key.status() == .active ? 1 : 0.55)
            }
        }
    }

    private func vaultNames(_ key: IntegrationKeyInfo) -> String {
        key.vaultIds.map { id in vaults.first { $0.id == id }?.name ?? L10n.s("bóveda sin acceso", "vault without access") }
            .joined(separator: ", ")
    }

    private func details(_ key: IntegrationKeyInfo) -> String {
        func day(_ d: Date) -> String { d.formatted(date: .abbreviated, time: .omitted) }
        var parts = [key.canWrite ? L10n.s("Lectura y escritura", "Read and write") : L10n.s("Solo lectura", "Read only")]
        parts.append(key.lastUsedAt.map { L10n.s("Último uso: ", "Last used: ") + day($0) } ?? L10n.s("Sin usar", "Never used"))
        switch key.status() {
        case .revoked: parts.insert(L10n.s("Revocada", "Revoked"), at: 0)
        case .expired: parts.insert(L10n.s("Caducada", "Expired"), at: 0)
        case .active: parts.append(key.expiresAt.map { L10n.s("Caduca el ", "Expires on ") + day($0) } ?? L10n.s("No caduca", "Never expires"))
        }
        return parts.joined(separator: " · ")
    }

    private func load() async {
        guard let account else { return }
        loading = true
        defer { loading = false }
        do {
            let list = try await appState.integrationKeys(for: account)
            guard account.id == accountId else { return }
            unsupported = list == nil
            keys = list ?? []
            error = nil
        } catch is CancellationError {
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func create() async {
        guard let account else { return }
        creating = true
        defer { creating = false }
        do {
            token = try await appState.createIntegrationKey(
                name: trimmedName, canWrite: canWrite,
                expiresAt: days == 0 ? nil : Date().addingTimeInterval(TimeInterval(days) * 86_400),
                vaultIds: selected, for: account)
            name = ""
            await load()
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func revoke(_ key: IntegrationKeyInfo) async {
        guard let account else { return }
        do {
            try await appState.revokeIntegrationKey(id: key.id, for: account)
            await load()
        } catch {
            self.error = error.localizedDescription
        }
    }
}
