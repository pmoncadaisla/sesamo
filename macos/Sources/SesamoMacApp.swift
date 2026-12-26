import SwiftUI
import AppKit

@main
struct SesamoMacApp: App {
    @StateObject private var appState = AppState()
    @State private var triggerNewItem: NewItemRequest?
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("Sésamo", id: "main") {
            MacRootView(triggerNewItem: $triggerNewItem)
                .environmentObject(appState)
                .tint(SesamoTheme.accent)
                .frame(minWidth: 820, minHeight: 540)
        }
        .defaultSize(width: 1080, height: 700)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button(L10n.s("Nuevo elemento", "New item")) {
                    triggerNewItem = .blank
                }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(appState.phase != .unlocked)
                Button(L10n.s("Nuevo desde la captura copiada", "New from the copied screenshot")) {
                    triggerNewItem = .screenshot
                }
                .keyboardShortcut("n", modifiers: [.command, .shift])
                .disabled(appState.phase != .unlocked)
            }
            CommandMenu(L10n.s("Bóveda", "Vault")) {
                Button(L10n.s("Sincronizar ahora", "Sync now")) {
                    Task { await appState.sync() }
                }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(!appState.anyUnlocked || appState.syncing)

                Divider()

                Button(L10n.s("Bloquear todo", "Lock all")) {
                    appState.lockAll()
                }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(!appState.anyUnlocked)
            }
            CommandMenu(L10n.s("Cuenta", "Account")) {
                // The add-account sheet and the sign-out dialog live in the main
                // window, which may be closed.
                AccountCommands(openMain: openMain)
                    .environmentObject(appState)
            }
        }

        Settings {
            SettingsFormContent()
                .environmentObject(appState)
                .tint(SesamoTheme.accent)
                .frame(width: 540, height: 520)
                .onChange(of: appState.showAddAccountSheet) { if $0 { openMain() } }
        }

        MenuBarExtra {
            MenuBarQuickView(onOpenMain: openMain)
                .environmentObject(appState)
                .onChange(of: appState.showAddAccountSheet) { if $0 { openMain() } }
                .onChange(of: appState.accountToSignOut) { if $0 != nil { openMain() } }
                .tint(SesamoTheme.accent)
        } label: {
            Image(systemName: appState.anyUnlocked ? "lock.open.fill" : "lock.fill")
                .accessibilityLabel("Sésamo")
        }
        .menuBarExtraStyle(.window)
    }

    private func openMain() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}

/// Contents of the "Account" menu: switch, add and sign out.
private struct AccountCommands: View {
    @EnvironmentObject private var appState: AppState
    let openMain: () -> Void

    var body: some View {
        ForEach(appState.accounts) { acct in
            Toggle(acct.email, isOn: Binding(
                get: { !appState.isShowingAllAccounts && appState.selectedAccountId == acct.id },
                set: { _ in
                    appState.switchAccount(to: acct.id)
                    openMain()
                }
            ))
        }
        if !appState.accounts.isEmpty { Divider() }
        Button(L10n.s("Añadir cuenta…", "Add account…")) {
            appState.showAddAccountSheet = true
            openMain()
        }
        if !appState.accounts.isEmpty {
            Divider()
            SignOutMenuItems(onRequest: openMain)
        }
    }
}

struct MacRootView: View {
    @EnvironmentObject private var appState: AppState
    @Binding var triggerNewItem: NewItemRequest?

    var body: some View {
        let _ = appState.revision
        Group {
            switch appState.phase {
            case .unlinked:
                SignInSharedView()
            case .locked:
                UnlockSharedView()
            case .unlocked:
                MacMainView(triggerNewItem: $triggerNewItem)
            }
        }
        .sheet(isPresented: $appState.showAddAccountSheet) {
            SignInSharedView(isModal: true)
                .environmentObject(appState)
                .tint(SesamoTheme.accent)
        }
        .signOutConfirmation($appState.accountToSignOut)
        .itemTransferConfirmation($appState.pendingTransfer)
        .overlay(alignment: .bottom) {
            ToastOverlay(message: appState.toastMessage)
        }
        .animation(.easeInOut(duration: 0.18), value: appState.toastMessage)
    }
}
