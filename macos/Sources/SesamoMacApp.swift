import SwiftUI
import AppKit

@main
struct SesamoMacApp: App {
    @StateObject private var appState = AppState()
    @State private var triggerNewItem = false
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
                    triggerNewItem = true
                }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(appState.phase != .unlocked)
            }
            CommandMenu(L10n.s("Bóveda", "Vault")) {
                Button(L10n.s("Sincronizar ahora", "Sync now")) {
                    Task { await appState.sync() }
                }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(!appState.anyUnlocked || appState.syncing)

                Button(L10n.s("Añadir cuenta…", "Add account…")) {
                    appState.showAddAccountSheet = true
                }

                Divider()

                Button(L10n.s("Bloquear todo", "Lock all")) {
                    appState.lockAll()
                }
                .keyboardShortcut("l", modifiers: .command)
                .disabled(!appState.anyUnlocked)
            }
        }

        Settings {
            SettingsFormContent()
                .environmentObject(appState)
                .tint(SesamoTheme.accent)
                .frame(width: 480, height: 480)
        }

        MenuBarExtra {
            MenuBarQuickView {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: "main")
            }
            .environmentObject(appState)
            .tint(SesamoTheme.accent)
        } label: {
            Image(systemName: appState.anyUnlocked ? "lock.open.fill" : "lock.fill")
                .accessibilityLabel("Sésamo")
        }
        .menuBarExtraStyle(.window)
    }
}

struct MacRootView: View {
    @EnvironmentObject private var appState: AppState
    @Binding var triggerNewItem: Bool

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
        .overlay(alignment: .bottom) {
            ToastOverlay(message: appState.toastMessage)
        }
        .animation(.easeInOut(duration: 0.18), value: appState.toastMessage)
    }
}
