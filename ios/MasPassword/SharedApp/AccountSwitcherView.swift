import SwiftUI

#if os(iOS)
/// Account switcher menu for the iOS toolbar and the unlock screen. The Mac app
/// has its own in macos/Sources/AccountSwitcher.swift.
struct AccountSwitcherMenu: View {
    @EnvironmentObject private var appState: AppState
    var compact: Bool = false

    var body: some View {
        let _ = appState.revision
        Menu {
            if appState.hasMultipleAccounts && appState.anyUnlocked {
                Button {
                    appState.switchAccount(to: AppState.allAccountsId)
                } label: {
                    let prefix = appState.isShowingAllAccounts ? "✓ " : ""
                    Label("\(prefix)\(L10n.s("Todas las cuentas", "All accounts")) (\(appState.unlockedCount))",
                          systemImage: "person.2.fill")
                }
                Divider()
            }

            ForEach(appState.accounts) { acct in
                let selected = !appState.isShowingAllAccounts && appState.selectedAccountId == acct.id
                let open = appState.isUnlocked(acct.id)
                let subtitle = appState.hasMultipleServers ? " · \(acct.hostLabel)" : ""
                let prefix = selected ? "✓ " : ""
                Button {
                    appState.switchAccount(to: acct.id)
                } label: {
                    Label("\(prefix)\(acct.email)\(subtitle)", systemImage: open ? "lock.open.fill" : "lock.fill")
                }
            }

            Divider()

            Button {
                appState.showAddAccountSheet = true
            } label: {
                Label(L10n.s("Añadir cuenta…", "Add account…"), systemImage: "person.badge.plus")
            }

            if !appState.isShowingAllAccounts, let acct = appState.account, appState.isUnlocked(acct.id), appState.unlockedCount > 1 {
                Button {
                    appState.lock(accountId: acct.id)
                } label: {
                    Label(L10n.s("Bloquear \(acct.shortLabel)", "Lock \(acct.shortLabel)"), systemImage: "lock")
                }
            }

            if appState.anyUnlocked {
                Button {
                    appState.lockAll()
                } label: {
                    Label(
                        appState.unlockedCount > 1
                            ? L10n.s("Bloquear todas las cuentas", "Lock all accounts")
                            : L10n.s("Bloquear", "Lock"),
                        systemImage: "lock.fill"
                    )
                }
            }

            if !appState.accounts.isEmpty {
                Divider()
                SignOutMenuItems()
            }
        } label: {
            if compact {
                if appState.isShowingAllAccounts {
                    Image(systemName: "person.2.circle.fill")
                        .font(.title3)
                        .foregroundStyle(SesamoTheme.accent)
                } else if let acct = appState.account {
                    AccountAvatarView(account: acct, size: 24, isUnlocked: appState.isUnlocked(acct.id))
                } else {
                    SesamoBadgeIcon(size: 22)
                }
            } else {
                HStack(spacing: 8) {
                    if appState.isShowingAllAccounts {
                        Image(systemName: "person.2.circle.fill")
                            .font(.title2)
                            .foregroundStyle(SesamoTheme.accent)
                            .frame(width: 26, height: 26)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(L10n.s("Todas las cuentas", "All accounts"))
                                .font(.caption.weight(.semibold))
                                .lineLimit(1)
                            Text("\(appState.unlockedCount)/\(appState.accounts.count) " + L10n.s("abiertas", "unlocked"))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    } else if let acct = appState.account {
                        AccountAvatarView(account: acct, size: 26, isUnlocked: appState.isUnlocked(acct.id))
                        VStack(alignment: .leading, spacing: 1) {
                            Text(acct.email)
                                .font(.caption.weight(.semibold))
                                .lineLimit(1)
                            if appState.hasMultipleServers {
                                Text(acct.hostLabel)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            } else if appState.hasMultipleAccounts {
                                Text("\(appState.unlockedCount)/\(appState.accounts.count) " + L10n.s("abiertas", "unlocked"))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    Spacer(minLength: 4)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
            }
        }
        .menuStyle(.borderlessButton)
    }
}
#endif

/// "Sign out…" for the only account, or a submenu to pick which one. Shared by the
/// account switcher and the macOS menu bar menu.
struct SignOutMenuItems: View {
    @EnvironmentObject private var appState: AppState
    /// Runs after picking an account, e.g. to open the window that asks for confirmation.
    var onRequest: (() -> Void)? = nil

    var body: some View {
        if appState.hasMultipleAccounts {
            Menu {
                ForEach(appState.accounts) { acct in
                    Button(appState.hasMultipleServers ? "\(acct.email) · \(acct.hostLabel)" : acct.email) {
                        request(acct)
                    }
                }
            } label: {
                Label(L10n.s("Cerrar sesión de", "Sign out of"), systemImage: "rectangle.portrait.and.arrow.right")
            }
        } else if let acct = appState.accounts.first {
            Button(role: .destructive) {
                request(acct)
            } label: {
                Label(L10n.s("Cerrar sesión…", "Sign out…"), systemImage: "rectangle.portrait.and.arrow.right")
            }
        }
    }

    private func request(_ acct: LinkedAccount) {
        appState.accountToSignOut = acct
        onRequest?()
    }
}

extension View {
    /// Asks before signing `account` out; clears the binding either way.
    func signOutConfirmation(_ account: Binding<LinkedAccount?>, onSignedOut: (() -> Void)? = nil) -> some View {
        modifier(SignOutConfirmation(account: account, onSignedOut: onSignedOut))
    }
}

private struct SignOutConfirmation: ViewModifier {
    @EnvironmentObject private var appState: AppState
    @Binding var account: LinkedAccount?
    let onSignedOut: (() -> Void)?

    func body(content: Content) -> some View {
        content.confirmationDialog(
            L10n.s("¿Cerrar la sesión de \(account?.email ?? "")?", "Sign out of \(account?.email ?? "")?"),
            isPresented: Binding(get: { account != nil }, set: { if !$0 { account = nil } }),
            titleVisibility: .visible,
            presenting: account
        ) { target in
            Button(L10n.s("Cerrar sesión", "Sign out"), role: .destructive) {
                Task {
                    await appState.signOut(account: target)
                    onSignedOut?()
                }
            }
            Button(L10n.s("Cancelar", "Cancel"), role: .cancel) {}
        } message: { _ in
            Text(L10n.s("Se borran sus claves y su copia cifrada de este dispositivo. Tus contraseñas siguen en el servidor y las demás cuentas no cambian.",
                        "Its keys and encrypted copy are removed from this device. Your passwords stay on the server and other accounts are not affected."))
        }
    }
}
