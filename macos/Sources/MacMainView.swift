import SwiftUI
import MasPasswordCore

/// How the form for a new item starts.
enum NewItemRequest: String, Identifiable {
    case blank, screenshot
    var id: String { rawValue }
}

/// 3-column native macOS vault browser (sidebar / item list / detail inspector).
struct MacMainView: View {
    @EnvironmentObject private var appState: AppState
    @Binding var triggerNewItem: NewItemRequest?

    @State private var sidebarSelection: SidebarFilter? = .all
    @State private var selectedItemId: String?
    @State private var searchQuery = ""
    @State private var newItem: NewItemRequest?
    @State private var newSpace: NewSpace?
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
                Menu {
                    Button(L10n.s("Nuevo elemento", "New item")) { newItem = .blank }
                    Button(L10n.s("Desde la captura copiada", "From the copied screenshot")) { newItem = .screenshot }
                } label: {
                    Image(systemName: "plus")
                } primaryAction: {
                    newItem = .blank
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
        .onAppear { ScreenshotReader.prepare() }
        .onChange(of: triggerNewItem) { fired in
            if let fired {
                newItem = fired
                triggerNewItem = nil
            }
        }
        .sheet(item: $newItem) { request in
            let defaultVault: String? = {
                if case .vault(let id) = activeFilter { return id }
                return nil
            }()
            ItemEditorView(existing: nil, defaultVaultId: defaultVault, fromClipboard: request == .screenshot) { saved in
                if activeFilter == .generator || activeFilter == .audit {
                    sidebarSelection = .all
                }
                selectedItemId = saved.id
            }
            .environmentObject(appState)
        }
        .sheet(item: $newSpace) { kind in
            NewSpaceSheet(kind: kind) { sidebarSelection = $0 }
                .environmentObject(appState)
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
                    do { try await appState.deleteVault(v) } catch {
                        appState.showToast((error as? LocalizedError)?.errorDescription ?? "\(error)", seconds: 5)
                    }
                    if sidebarSelection == .vault(v.id) { sidebarSelection = .all }
                }
            }
        } message: {
            Text(vaultToDelete?.isShared == true
                ? L10n.s("Se eliminarán todos sus elementos para todo el equipo.", "All its items will be permanently deleted for the whole team.")
                : L10n.s("Se eliminarán todos los elementos que contiene.", "All items inside will be permanently deleted."))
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
                sidebarRow(L10n.s("Claves de API", "API keys"), icon: SesamoTheme.iconName(for: ItemData.typeApiKey), count: countType(ItemData.typeApiKey), tag: .type(ItemData.typeApiKey))
                sidebarRow(L10n.s("Tarjetas", "Cards"), icon: "creditcard.fill", count: countType("card"), tag: .type("card"))
                sidebarRow(L10n.s("Notas seguras", "Secure notes"), icon: "note.text", count: countType("note"), tag: .type("note"))
                sidebarRow(L10n.s("Identidades", "Identities"), icon: "person.text.rectangle.fill", count: countType("identity"), tag: .type("identity"))
                // The rest of the types, only those in use.
                ForEach(FieldKind.itemTypes.filter { $0.id != ItemData.typeApiKey && (countType($0.id) > 0 || sidebarSelection == .type($0.id)) }) { kind in
                    sidebarRow(L10n.kindName(kind), icon: kind.icon, count: countType(kind.id), tag: .type(kind.id))
                }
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
            Section(L10n.s("Bóvedas", "Vaults")) {
                ForEach(vaults.filter { !$0.isShared }) { vaultRow($0) }
                addRow(L10n.s("Nueva bóveda", "New vault")) { newSpace = .vault(teamId: nil) }
            }
            if vaults.contains(where: \.isShared) {
                Section(L10n.s("Bóvedas compartidas", "Shared vaults")) {
                    ForEach(vaults.filter(\.isShared)) { vaultRow($0) }
                }
            }
            Section(L10n.s("Equipos", "Teams")) {
                ForEach(appState.visibleTeams) { info in
                    sidebarRow(appState.isShowingAllAccounts ? "\(info.team.name) · \(info.accountEmail)" : info.team.name,
                               icon: "person.3.fill", count: info.members.count, tag: .team(info.id))
                }
                addRow(L10n.s("Nuevo equipo", "New team")) { newSpace = .team }
            }
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                Divider()
                AccountSwitcherMenu(popoverEdge: .top).padding(6)
            }
            .background(.bar)
        }
        .onChange(of: appState.selectedAccountId) { _ in
            if case .vault(let vid) = activeFilter,
               !appState.visibleVaults.contains(where: { $0.id == vid }) {
                sidebarSelection = .all
            }
            if case .team(let id) = activeFilter, appState.team(id: id) == nil { sidebarSelection = .all }
            if let sid = selectedItemId, !appState.visibleItems.contains(where: { $0.id == sid }) {
                selectedItemId = nil
            }
        }
    }

    private func vaultRow(_ vault: UnlockedVault) -> some View {
        let baseName = vault.name.isEmpty ? L10n.s("Bóveda", "Vault") : vault.name
        return sidebarRow(
            appState.isShowingAllAccounts ? "\(baseName) · \(vault.accountEmail)" : baseName,
            icon: vault.isShared ? "person.2.fill" : "lock.fill",
            count: appState.items(inVault: vault.id).count,
            tag: .vault(vault.id)
        )
        .contextMenu {
            if let info = appState.team(id: vault.teamId) {
                Button(L10n.s("Ver quién tiene acceso", "See who has access")) { sidebarSelection = .team(info.id) }
            }
            if appState.canDelete(vault) {
                Button(L10n.s("Eliminar bóveda…", "Delete vault…"), role: .destructive) { vaultToDelete = vault }
            }
        }
    }

    private func addRow(_ title: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: "plus.circle").foregroundStyle(.secondary)
        }
        .buttonStyle(.plain)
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
        case .team(let id):
            if let info = appState.team(id: id) {
                TeamVaultsColumn(info: info, onOpen: { sidebarSelection = .vault($0) }, onNewVault: { newSpace = .vault(teamId: id) })
            }
        default:
            let items = appState.filteredItems(filter: activeFilter, query: searchQuery)
            VStack(spacing: 0) {
                if case .vault(let id) = activeFilter,
                   let info = appState.team(id: appState.visibleVaults.first(where: { $0.id == id })?.teamId) {
                    SharedVaultBar(info: info) { sidebarSelection = .team(info.id) }
                }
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
        case .team(let id): return appState.team(id: id)?.team.name ?? ""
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
        ItemTransferMenu(item: item)
        Button(item.data.favorite ? L10n.s("Quitar de favoritos", "Remove favorite") : L10n.s("Añadir a favoritos", "Add to favorites")) {
            Task { await appState.toggleFavorite(item) }
        }
    }

    @ViewBuilder
    private var detailColumn: some View {
        if case .team(let id) = activeFilter, let info = appState.team(id: id) {
            TeamMembersView(info: info)
        } else if let id = selectedItemId {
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
