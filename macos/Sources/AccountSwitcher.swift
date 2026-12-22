import SwiftUI

/// Account button for the sidebar footer, the menu bar panel and the unlock
/// screen. A popover instead of a `Menu`: macOS reduces a menu's label to one
/// piece of text, which left only the avatar's initials.
struct AccountSwitcherMenu: View {
    @EnvironmentObject private var appState: AppState
    var popoverEdge: Edge = .bottom
    @State private var open = false

    var body: some View {
        let _ = appState.revision
        Button { open.toggle() } label: {
            HStack(spacing: 9) {
                if appState.isShowingAllAccounts {
                    Image(systemName: "person.2.circle.fill")
                        .font(.system(size: 26))
                        .foregroundStyle(SesamoTheme.accent)
                    label(L10n.s("Todas las cuentas", "All accounts"), openCount)
                } else if let acct = appState.account {
                    AccountAvatarView(account: acct, size: 28, isUnlocked: appState.isUnlocked(acct.id))
                    if acct.shortLabel == acct.email {
                        label(acct.email, acct.hostLabel)
                    } else {
                        label(acct.shortLabel, acct.email)
                    }
                }
                Spacer(minLength: 4)
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(L10n.s("Cambiar de cuenta", "Switch account"))
        .accessibilityLabel(L10n.s("Cuentas", "Accounts"))
        .popover(isPresented: $open, arrowEdge: popoverEdge) {
            AccountList { open = false }
        }
    }

    private var openCount: String {
        "\(appState.unlockedCount)/\(appState.accounts.count) " + L10n.s("abiertas", "unlocked")
    }

    private func label(_ title: String, _ subtitle: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title).font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
            Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
        }
    }
}

private struct AccountList: View {
    @EnvironmentObject private var appState: AppState
    let close: () -> Void

    var body: some View {
        let _ = appState.revision
        VStack(alignment: .leading, spacing: 2) {
            if appState.hasMultipleAccounts && appState.anyUnlocked {
                row(selected: appState.isShowingAllAccounts) {
                    appState.switchAccount(to: AppState.allAccountsId)
                } content: {
                    Image(systemName: "person.2.circle.fill")
                        .font(.system(size: 26))
                        .foregroundStyle(SesamoTheme.accent)
                    Text(L10n.s("Todas las cuentas", "All accounts"))
                }
            }
            ForEach(appState.accounts) { acct in
                HStack(spacing: 4) {
                    row(selected: !appState.isShowingAllAccounts && appState.selectedAccountId == acct.id) {
                        appState.switchAccount(to: acct.id)
                    } content: {
                        AccountAvatarView(account: acct, size: 28, isUnlocked: appState.isUnlocked(acct.id))
                        VStack(alignment: .leading, spacing: 1) {
                            Text(acct.email).lineLimit(1).truncationMode(.middle)
                            Text(acct.hostLabel + " · " + (appState.isUnlocked(acct.id)
                                ? L10n.s("Desbloqueada", "Unlocked") : L10n.s("Bloqueada", "Locked")))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Button {
                        close()
                        appState.accountToSignOut = acct
                    } label: {
                        Image(systemName: "rectangle.portrait.and.arrow.right").frame(width: 26, height: 26)
                    }
                    .buttonStyle(.borderless)
                    .help(L10n.s("Cerrar sesión de \(acct.email)", "Sign out of \(acct.email)"))
                    .accessibilityLabel(L10n.s("Cerrar sesión de \(acct.email)", "Sign out of \(acct.email)"))
                }
            }
            Divider().padding(.vertical, 4)
            action(L10n.s("Añadir cuenta…", "Add account…"), "person.badge.plus") { appState.showAddAccountSheet = true }
            if appState.anyUnlocked {
                action(appState.unlockedCount > 1 ? L10n.s("Bloquear todas las cuentas", "Lock all accounts")
                                                  : L10n.s("Bloquear", "Lock"), "lock") { appState.lockAll() }
            }
        }
        .padding(8)
        .frame(width: 310)
    }

    private func row<Content: View>(selected: Bool, _ pick: @escaping () -> Void,
                                    @ViewBuilder content: () -> Content) -> some View {
        Button {
            close()
            pick()
        } label: {
            HStack(spacing: 9) {
                content()
                Spacer(minLength: 4)
                if selected { Image(systemName: "checkmark").foregroundStyle(SesamoTheme.accent) }
            }
            .padding(6)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func action(_ title: String, _ icon: String, _ run: @escaping () -> Void) -> some View {
        Button {
            close()
            run()
        } label: {
            Label(title, systemImage: icon)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(6)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
