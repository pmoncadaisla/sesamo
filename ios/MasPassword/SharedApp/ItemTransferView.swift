import SwiftUI

/// A move or copy of an item to another vault, waiting for confirmation.
struct ItemTransfer: Equatable {
    let item: DecryptedItem
    let vault: UnlockedVault
    let keepOriginal: Bool
}

/// "Move to" and "Copy to" submenus with every other unlocked vault.
struct ItemTransferMenu: View {
    @EnvironmentObject private var appState: AppState
    let item: DecryptedItem

    var body: some View {
        let vaults = appState.allUnlockedVaults.filter { $0.id != item.vaultId }
        Menu {
            Menu(L10n.s("Mover a", "Move to")) { destinations(vaults, keepOriginal: false) }
            Menu(L10n.s("Copiar a", "Copy to")) { destinations(vaults, keepOriginal: true) }
        } label: {
            Label(L10n.s("Mover o copiar", "Move or copy"), systemImage: "folder")
        }
        .disabled(vaults.isEmpty)
        .help(L10n.s("Mover o copiar a otra bóveda", "Move or copy to another vault"))
    }

    private func destinations(_ vaults: [UnlockedVault], keepOriginal: Bool) -> some View {
        ForEach(vaults) { vault in
            Button {
                appState.pendingTransfer = ItemTransfer(item: item, vault: vault, keepOriginal: keepOriginal)
            } label: {
                Label(appState.hasMultipleAccounts ? "\(vault.name) · \(vault.accountEmail)" : vault.name,
                      systemImage: vault.isShared ? "person.2.fill" : "lock.fill")
            }
        }
    }
}

extension View {
    func itemTransferConfirmation(_ transfer: Binding<ItemTransfer?>) -> some View {
        modifier(ItemTransferConfirmation(transfer: transfer))
    }
}

private struct ItemTransferConfirmation: ViewModifier {
    @EnvironmentObject private var appState: AppState
    @Binding var transfer: ItemTransfer?
    @State private var error: String?

    func body(content: Content) -> some View {
        content
            .confirmationDialog(
                title, isPresented: Binding(get: { transfer != nil }, set: { if !$0 { transfer = nil } }),
                titleVisibility: .visible, presenting: transfer
            ) { t in
                Button(t.keepOriginal ? L10n.s("Copiar", "Copy") : L10n.s("Mover", "Move")) {
                    Task {
                        do { _ = try await appState.transfer(t.item, to: t.vault, keepOriginal: t.keepOriginal) } catch {
                            self.error = (error as? LocalizedError)?.errorDescription ?? "\(error)"
                        }
                    }
                }
                Button(L10n.s("Cancelar", "Cancel"), role: .cancel) {}
            } message: { t in
                if t.vault.isShared {
                    Text(L10n.s("Es una bóveda compartida: todo su equipo podrá ver este elemento.",
                                "It is a shared vault: everyone in its team will be able to see this item."))
                }
            }
            .alert(L10n.s("No se ha podido completar", "Could not finish"),
                   isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                Button("OK") {}
            } message: { Text(error ?? "") }
    }

    private var title: String {
        guard let t = transfer else { return "" }
        return t.keepOriginal
            ? L10n.s("¿Copiar «\(t.item.data.title)» a «\(t.vault.name)»?", "Copy “\(t.item.data.title)” to “\(t.vault.name)”?")
            : L10n.s("¿Mover «\(t.item.data.title)» a «\(t.vault.name)»?", "Move “\(t.item.data.title)” to “\(t.vault.name)”?")
    }
}
