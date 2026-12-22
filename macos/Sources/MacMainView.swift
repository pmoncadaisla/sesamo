import SwiftUI
import MasPasswordCore

/// 3-column native macOS vault browser (sidebar / item list / detail inspector).
struct MacMainView: View {
    @EnvironmentObject private var appState: AppState
    @Binding var triggerNewItem: Bool

    @State private var sidebarSelection: SidebarFilter? = .all
    @State private var selectedItemId: String?
    @State private var searchQuery = ""
    @State private var showNewItem = false
    @State private var showNewVault = false
    @State private var newVaultName = ""
    @State private var vaultToDelete: UnlockedVault?

    private var activeFilter: SidebarFilter { sidebarSelection ?? .all }

    var body: some View {
        let _ = appState.revision
        NavigationSplitView {
            sidebar
                .navigationSplitViewColumnWidth(min: 200, ideal: 228, max: 280)
        } content: {
            contentColumn
                .navigationSplitViewColumnWidth(min: 240, ideal: 290, max: 380)
        } detail: {
            detailColumn
        }
        .searchable(text: $searchQuery, placement: .sidebar, prompt: L10n.s("Buscar…", "Search…"))
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                if appState.syncing {
                    ProgressView().controlSize(.small)
                }
                Button { showNewItem = true } label: {
                    Image(systemName: "plus")
                }
                .help(L10n.s("Nuevo elemento (⌘N)", "New item (⌘N)"))

                Button { Task { await appState.sync() } } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .disabled(appState.syncing)
                .help(L10n.s("Sincronizar (⌘R)", "Sync (⌘R)"))

                Button { appState.lock() } label: {
                    Image(systemName: "lock")
                }
                .help(L10n.s("Bloquear (⌘L)", "Lock (⌘L)"))
            }
        }
        .onChange(of: triggerNewItem) { fired in
            if fired {
                showNewItem = true
                triggerNewItem = false
            }
        }
        .sheet(isPresented: $showNewItem) {
            let defaultVault: String? = {
                if case .vault(let id) = activeFilter { return id }
                return nil
            }()
            ItemEditorView(existing: nil, defaultVaultId: defaultVault) { saved in
                if activeFilter == .generator || activeFilter == .audit {
                    sidebarSelection = .all
                }
                selectedItemId = saved.id
            }
            .environmentObject(appState)
        }
        .alert(L10n.s("Nueva bóveda personal", "New personal vault"), isPresented: $showNewVault) {
            TextField(L10n.s("Nombre", "Name"), text: $newVaultName)
            Button(L10n.s("Cancelar", "Cancel"), role: .cancel) { newVaultName = "" }
            Button(L10n.s("Crear", "Create")) {
                let name = newVaultName.trimmingCharacters(in: .whitespaces)
                newVaultName = ""
                guard !name.isEmpty else { return }
                Task {
                    if let v = try? await appState.createVault(name: name) {
                        sidebarSelection = .vault(v.id)
                    }
                }
            }
        }
        .confirmationDialog(
            L10n.s("¿Eliminar la bóveda «\(vaultToDelete?.name ?? "")»?", "Delete vault “\(vaultToDelete?.name ?? "")”?"),
            isPresented: Binding(get: { vaultToDelete != nil }, set: { if !$0 { vaultToDelete = nil } }),
            titleVisibility: .visible
        ) {
            Button(L10n.s("Eliminar", "Delete"), role: .destructive) {
                guard let v = vaultToDelete else { return }
                vaultToDelete = nil
                Task {
                    try? await appState.deleteVault(v)
                    if sidebarSelection == .vault(v.id) { sidebarSelection = .all }
                }
            }
        } message: {
            Text(L10n.s("Se eliminarán todos los elementos que contiene.", "All items inside will be permanently deleted."))
        }
    }

    private var sidebar: some View {
        let allItems = appState.visibleItems
        let allCount = allItems.count
        let favCount = allItems.filter { $0.data.favorite }.count
        let auditCount = appState.securityAudit().issueCount
        let vaults = appState.visibleVaults
        return List(selection: $sidebarSelection) {
            Section {
                sidebarRow(L10n.s("Todos los elementos", "All items"), icon: "square.grid.2x2", count: allCount, tag: .all)
                sidebarRow(L10n.s("Favoritos", "Favorites"), icon: "star.fill", count: favCount, tag: .favorites)
            }
            Section(L10n.s("Categorías", "Categories")) {
                sidebarRow(L10n.s("Inicios de sesión", "Logins"), icon: "key.fill", count: countType("login"), tag: .type("login"))
                sidebarRow(L10n.s("Tarjetas", "Cards"), icon: "creditcard.fill", count: countType("card"), tag: .type("card"))
                sidebarRow(L10n.s("Notas seguras", "Secure notes"), icon: "note.text", count: countType("note"), tag: .type("note"))
                sidebarRow(L10n.s("Identidades", "Identities"), icon: "person.text.rectangle.fill", count: countType("identity"), tag: .type("identity"))
                sidebarRow("Passkeys", icon: "person.badge.key.fill", count: allItems.filter { $0.data.hasPasskey }.count, tag: .passkeys)
            }
            Section(L10n.s("Herramientas", "Tools")) {
                Label(L10n.s("Generador", "Generator"), systemImage: "wand.and.stars")
                    .tag(SidebarFilter.generator)
                HStack {
                    Label(L10n.s("Seguridad", "Security"), systemImage: "checkmark.shield.fill")
                    Spacer()
                    if auditCount > 0 {
                        Text("\(auditCount)")
                            .font(.caption2.bold().monospacedDigit())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(SesamoTheme.danger.opacity(0.18), in: Capsule())
                            .foregroundStyle(SesamoTheme.danger)
                    }
                }
                .tag(SidebarFilter.audit)
            }
            Section {
                ForEach(vaults) { vault in
                    let baseName = vault.name.isEmpty ? L10n.s("Bóveda", "Vault") : vault.name
                    let label = appState.isShowingAllAccounts ? "\(baseName) · \(vault.accountEmail)" : baseName
                    sidebarRow(
                        label,
                        icon: vault.isShared ? "person.2.fill" : "lock.fill",
                        count: appState.items(inVault: vault.id).count,
                        tag: .vault(vault.id)
                    )
                    .contextMenu {
                        if !vault.isShared {
                            Button(L10n.s("Eliminar bóveda…", "Delete vault…"), role: .destructive) {
                                vaultToDelete = vault
                            }
                        }
                    }
                }
                Button { showNewVault = true } label: {
                    Label(L10n.s("Nueva bóveda", "New vault"), systemImage: "plus.circle")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            } header: {
                Text(L10n.s("Bóvedas", "Vaults"))
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .top, spacing: 0) {
            AccountSwitcherMenu()
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(.bar)
        }
        .onChange(of: appState.selectedAccountId) { _ in
            if case .vault(let vid) = activeFilter,
               !appState.visibleVaults.contains(where: { $0.id == vid }) {
                sidebarSelection = .all
            }
            if let sid = selectedItemId, !appState.visibleItems.contains(where: { $0.id == sid }) {
                selectedItemId = nil
            }
        }
    }

    private func countType(_ t: String) -> Int {
        appState.visibleItems.filter { $0.data.type == t }.count
    }

    private func sidebarRow(_ title: String, icon: String, count: Int, tag: SidebarFilter) -> some View {
        HStack {
            Label(title, systemImage: icon)
            Spacer()
            if count > 0 {
                Text("\(count)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .tag(tag)
    }

    @ViewBuilder
    private var contentColumn: some View {
        switch activeFilter {
        case .generator:
            GeneratorView()
        case .audit:
            SecurityAuditView { id in selectedItemId = id }
        default:
            let items = appState.filteredItems(filter: activeFilter, query: searchQuery)
            VStack(spacing: 0) {
                if let err = appState.lastSyncError {
                    HStack {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        Text(err).font(.caption).lineLimit(2)
                        Spacer()
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.12))
                }
                if items.isEmpty {
                    EmptyStateView(
                        icon: "tray",
                        title: searchQuery.isEmpty
                            ? L10n.s("Sin elementos", "No items")
                            : L10n.s("Sin resultados", "No matches"),
                        subtitle: searchQuery.isEmpty
                            ? L10n.s("Pulsa ⌘N para crear tu primer elemento.", "Press ⌘N to create your first item.")
                            : nil
                    )
                } else {
                    List(items, selection: $selectedItemId) { item in
                        let vTag: String? = {
                            if appState.isShowingAllAccounts {
                                return [appState.vaultName(item.vaultId), item.accountEmail].filter { !$0.isEmpty }.joined(separator: " · ")
                            }
                            return showVaultTag ? appState.vaultName(item.vaultId) : nil
                        }()
                        ItemListRowView(item: item, vaultName: vTag)
                            .tag(item.id)
                            .contextMenu { itemContextMenu(item) }
                    }
                }
            }
            .navigationTitle(columnTitle)
        }
    }

    private var showVaultTag: Bool {
        if case .vault = activeFilter { return false }
        return appState.visibleVaults.count > 1
    }

    private var columnTitle: String {
        switch activeFilter {
        case .all: return L10n.s("Todos los elementos", "All items")
        case .favorites: return L10n.s("Favoritos", "Favorites")
        case .type(let t): return L10n.typeName(t)
        case .passkeys: return "Passkeys"
        case .vault(let id):
            let n = appState.vaultName(id)
            return n.isEmpty ? L10n.s("Bóveda", "Vault") : n
        case .generator: return L10n.s("Generador", "Generator")
        case .audit: return L10n.s("Seguridad", "Security")
        }
    }

    @ViewBuilder
    private func itemContextMenu(_ item: DecryptedItem) -> some View {
        if !item.data.username.isEmpty {
            Button(L10n.s("Copiar usuario", "Copy username")) {
                appState.copy(item.data.username, sensitive: false)
            }
        }
        if !item.data.password.isEmpty {
            Button(L10n.s("Copiar contraseña", "Copy password")) {
                appState.copy(item.data.password, sensitive: true, auditItem: item, auditField: "password")
            }
        }
        if item.data.hasTotp {
            Button(L10n.s("Copiar código 2FA", "Copy 2FA code")) {
                if let c = try? Totp.generate(secret: item.data.totpSecret) {
                    appState.copy(c.code, sensitive: true)
                }
            }
        }
        Divider()
        Button(item.data.favorite ? L10n.s("Quitar de favoritos", "Remove favorite") : L10n.s("Añadir a favoritos", "Add to favorites")) {
            Task { await appState.toggleFavorite(item) }
        }
    }

    @ViewBuilder
    private var detailColumn: some View {
        if let id = selectedItemId {
            ItemDetailView(itemId: id) { selectedItemId = nil }
        } else {
            EmptyStateView(
                icon: "key.fill",
                title: L10n.s("Selecciona un elemento", "Select an item"),
                subtitle: L10n.s("O usa el icono de Sésamo en la barra de menús para acceso rápido.",
                                 "Or use the Sésamo menu bar icon for quick access.")
            )
        }
    }
}
