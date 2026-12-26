import SwiftUI
import MasPasswordCore

struct IOSLinkView: View {
    var isModal: Bool = false
    @State private var showScanner = false
    @State private var scannerCallback: ((String) -> Void)?

    var body: some View {
        SignInSharedView(isModal: isModal, onRequestQRScan: { onCode in
            scannerCallback = onCode
            showScanner = true
        })
        .sheet(isPresented: $showScanner) {
            NavigationStack {
                VStack(spacing: 16) {
                    QRScannerView { code in
                        showScanner = false
                        scannerCallback?(code)
                    }
                    .ignoresSafeArea(edges: .bottom)
                }
                .navigationTitle(L10n.s("Escanear QR", "Scan QR"))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(L10n.s("Cancelar", "Cancel")) { showScanner = false }
                    }
                }
            }
        }
    }
}

struct IOSMainTabView: View {
    @EnvironmentObject private var appState: AppState
    @State private var selectedTab = 0
    @State private var filter: SidebarFilter = .all
    @State private var query = ""
    @State private var showNewItem = false
    @State private var showNewVault = false
    @State private var newVaultName = ""
    @State private var navPath = NavigationPath()
    @State private var auditSelectedId: String?

    var body: some View {
        TabView(selection: $selectedTab) {
            // 1. All items (global search + category chips)
            NavigationStack(path: $navPath) {
                itemsHome
                    .navigationDestination(for: String.self) { id in
                        ItemDetailView(itemId: id) {
                            if !navPath.isEmpty { navPath.removeLast() }
                        }
                    }
            }
            .tabItem { Label(L10n.s("Inicio", "Home"), systemImage: "house.fill") }
            .tag(0)

            // 2. Vaults
            NavigationStack {
                vaultsTab
            }
            .tabItem { Label(L10n.s("Bóvedas", "Vaults"), systemImage: "lock.square.stack.fill") }
            .tag(1)

            // 3. Generator
            NavigationStack {
                GeneratorView()
            }
            .tabItem { Label(L10n.s("Generador", "Generator"), systemImage: "wand.and.stars") }
            .tag(2)

            // 4. Security Audit
            NavigationStack {
                SecurityAuditView { id in
                    auditSelectedId = id
                }
                .navigationDestination(isPresented: Binding(
                    get: { auditSelectedId != nil },
                    set: { if !$0 { auditSelectedId = nil } }
                )) {
                    if let id = auditSelectedId {
                        ItemDetailView(itemId: id) { auditSelectedId = nil }
                    }
                }
            }
            .tabItem { Label(L10n.s("Seguridad", "Security"), systemImage: "checkmark.shield.fill") }
            .tag(3)

            // 5. Settings
            NavigationStack {
                SettingsFormContent()
                    .navigationTitle(L10n.s("Ajustes", "Settings"))
            }
            .tabItem { Label(L10n.s("Ajustes", "Settings"), systemImage: "gearshape.fill") }
            .tag(4)
        }
        .sheet(isPresented: $showNewItem) {
            ItemEditorView(existing: nil, defaultVaultId: nil) { saved in
                navPath.append(saved.id)
                selectedTab = 0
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
                Task { _ = try? await appState.createVault(name: name) }
            }
        }
    }

    private var itemsHome: some View {
        let _ = appState.revision
        let items = appState.filteredItems(filter: filter, query: query)
        return List {
            if let error = appState.lastSyncError {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
            }

            Section {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        filterChip(L10n.s("Todo", "All"), target: .all)
                        filterChip("★ " + L10n.s("Favoritos", "Favorites"), target: .favorites)
                        filterChip(L10n.s("Logins", "Logins"), target: .type("login"))
                        filterChip(L10n.s("Claves de API", "API keys"), target: .type(ItemData.typeApiKey))
                        filterChip(L10n.s("Tarjetas", "Cards"), target: .type("card"))
                        filterChip(L10n.s("Notas", "Notes"), target: .type("note"))
                        filterChip(L10n.s("Identidad", "Identity"), target: .type("identity"))
                        ForEach(FieldKind.itemTypes.filter { kind in kind.id != ItemData.typeApiKey && appState.visibleItems.contains { $0.data.type == kind.id } }) { kind in
                            filterChip(L10n.kindName(kind), target: .type(kind.id))
                        }
                        filterChip("Passkeys", target: .passkeys)
                    }
                    .padding(.vertical, 2)
                }
                .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
                .listRowBackground(Color.clear)
            }

            if items.isEmpty {
                EmptyStateView(
                    icon: "tray",
                    title: query.isEmpty
                        ? L10n.s("Sin elementos todavía", "No items yet")
                        : L10n.s("Sin resultados para «\(query)»", "No matches for “\(query)”")
                )
                .listRowBackground(Color.clear)
            } else {
                ForEach(items) { item in
                    NavigationLink(value: item.id) {
                        let vTag = appState.isShowingAllAccounts
                            ? [appState.vaultName(item.vaultId), item.accountEmail].filter { !$0.isEmpty }.joined(separator: " · ")
                            : appState.vaultName(item.vaultId)
                        ItemListRowView(item: item, vaultName: vTag)
                    }
                    .swipeActions(edge: .leading, allowsFullSwipe: true) {
                        Button {
                            Task { await appState.toggleFavorite(item) }
                        } label: {
                            Label(L10n.s("Favorito", "Favorite"), systemImage: item.data.favorite ? "star.slash" : "star.fill")
                        }
                        .tint(SesamoTheme.accent)
                    }
                    .swipeActions(edge: .trailing) {
                        if item.data.isLogin, !item.data.password.isEmpty {
                            Button {
                                appState.copy(item.data.password, sensitive: true, auditItem: item, auditField: "password")
                            } label: {
                                Label(L10n.s("Clave", "Copy"), systemImage: "key.fill")
                            }
                            .tint(.blue)
                        }
                    }
                }
            }
        }
        .searchable(text: $query, prompt: L10n.s("Buscar en tu bóveda…", "Search your vault…"))
        .navigationTitle("sésamo")
        .refreshable { await appState.sync() }
        .toolbar {
            ToolbarItem(placement: .navigationBarLeading) {
                HStack(spacing: 8) {
                    AccountSwitcherMenu(compact: true)
                    if appState.syncing { ProgressView() }
                }
            }
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                Button { showNewItem = true } label: { Image(systemName: "plus") }
                Button { appState.lockAll() } label: { Image(systemName: "lock") }
            }
        }
    }

    private func filterChip(_ title: String, target: SidebarFilter) -> some View {
        let active = filter == target
        return Button(title) { filter = target }
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(active ? SesamoTheme.accent : Color(uiColor: .secondarySystemGroupedBackground), in: Capsule())
            .foregroundStyle(active ? SesamoTheme.onAccent : .primary)
    }

    private var vaultsTab: some View {
        let _ = appState.revision
        let vaults = appState.visibleVaults
        return List {
            ForEach(vaults) { vault in
                NavigationLink {
                    VaultDetailListView(vault: vault)
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: vault.isShared ? "person.2.fill" : "lock.fill")
                            .foregroundStyle(SesamoTheme.accent)
                            .frame(width: 28)
                        VStack(alignment: .leading) {
                            Text(vault.name.isEmpty ? L10n.s("Bóveda", "Vault") : vault.name)
                            Text("\(appState.items(inVault: vault.id).count) "
                                 + L10n.s("elementos", "items")
                                 + (vault.isShared ? L10n.s(" · compartida", " · shared") : "")
                                 + (appState.isShowingAllAccounts ? " · \(vault.accountEmail)" : ""))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle(L10n.s("Bóvedas", "Vaults"))
        .refreshable { await appState.sync() }
        .toolbar {
            ToolbarItem(placement: .navigationBarLeading) {
                AccountSwitcherMenu(compact: true)
            }
            ToolbarItem(placement: .navigationBarTrailing) {
                Button { showNewVault = true } label: { Image(systemName: "plus") }
            }
        }
    }
}

private struct VaultDetailListView: View {
    @EnvironmentObject private var appState: AppState
    let vault: UnlockedVault
    @State private var query = ""
    @State private var showNew = false

    var body: some View {
        let _ = appState.revision
        let items = appState.filteredItems(filter: .vault(vault.id), query: query)
        List(items) { item in
            NavigationLink {
                ItemDetailView(itemId: item.id)
            } label: {
                ItemListRowView(item: item)
            }
        }
        .searchable(text: $query, prompt: L10n.s("Buscar…", "Search…"))
        .navigationTitle(vault.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button { showNew = true } label: { Image(systemName: "plus") }
            }
        }
        .sheet(isPresented: $showNew) {
            ItemEditorView(existing: nil, defaultVaultId: vault.id)
                .environmentObject(appState)
        }
    }
}
