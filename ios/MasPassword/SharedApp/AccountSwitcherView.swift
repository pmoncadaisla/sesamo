import SwiftUI

/// Reusable 1Password-style account switcher menu (macOS sidebar, macOS menu bar,
/// iOS toolbar, and the Unlock screen).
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
