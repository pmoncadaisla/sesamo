import SwiftUI
import AppKit
import MasPasswordCore

/// Compact Quick Access popover shown from the macOS menu bar icon.
struct MenuBarQuickView: View {
    @EnvironmentObject private var appState: AppState
    let onOpenMain: () -> Void

    @State private var query = ""
    @State private var masterPassword = ""
    @State private var unlocking = false
    @State private var errorMessage: String?

    var body: some View {
        let _ = appState.revision
        return VStack(spacing: 0) {
            HStack(spacing: 8) {
                if appState.accounts.isEmpty {
                    SesamoBadgeIcon(size: 20)
                    Text("sésamo").font(.headline)
                    Spacer()
                } else {
                    AccountSwitcherMenu()
                }
                if appState.anyUnlocked {
                    Button {
                        appState.copy(PasswordGenerator.generate(.init(length: 20)), sensitive: true)
                    } label: {
                        Image(systemName: "wand.and.stars")
                    }
                    .buttonStyle(.borderless)
                    .help(L10n.s("Generar y copiar contraseña", "Generate & copy password"))

                    Button { appState.lockAll() } label: {
                        Image(systemName: "lock")
                    }
                    .buttonStyle(.borderless)
                    .help(L10n.s("Bloquear", "Lock"))
                }
                Button(action: onOpenMain) {
                    Image(systemName: "macwindow")
                }
                .buttonStyle(.borderless)
                .help(L10n.s("Abrir ventana principal", "Open main window"))
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)

            Divider()

            switch appState.phase {
            case .unlinked:
                VStack(spacing: 10) {
                    Text(L10n.s("Inicia sesión en la app para empezar.", "Sign in to the app to get started."))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Button(L10n.s("Abrir Sésamo", "Open Sésamo"), action: onOpenMain)
                        .buttonStyle(.borderedProminent)
                        .tint(SesamoTheme.accent)
                        .foregroundStyle(SesamoTheme.onAccent)
                }
                .frame(maxWidth: .infinity, minHeight: 160)
                .padding()

            case .locked:
                VStack(spacing: 10) {
                    if let email = appState.account?.email {
                        Text(email).font(.caption).foregroundStyle(.secondary)
                    }
                    if appState.hasBiometricKey(for: appState.account) {
                        Button {
                            Task {
                                unlocking = true
                                defer { unlocking = false }
                                do { try await appState.unlockWithBiometrics() }
                                catch { errorMessage = L10n.s("Usa tu contraseña maestra.", "Use your master password.") }
                            }
                        } label: {
                            Label(L10n.s("Touch ID", "Touch ID"), systemImage: "touchid")
                                .frame(maxWidth: .infinity)
                                .foregroundStyle(SesamoTheme.onAccent)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(SesamoTheme.accent)
                    }
                    SecureField(L10n.s("Contraseña maestra", "Master password"), text: $masterPassword)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { Task { await unlock() } }
                    Button(L10n.s("Desbloquear", "Unlock")) { Task { await unlock() } }
                        .buttonStyle(.bordered)
                        .disabled(masterPassword.isEmpty || unlocking)
                    if let errorMessage {
                        Text(errorMessage).font(.caption2).foregroundStyle(SesamoTheme.danger)
                    }
                }
                .padding(14)

            case .unlocked:
                let _ = appState.revision
                let items = appState.filteredItems(filter: .all, query: query)
                TextField(L10n.s("Buscar…", "Search…"), text: $query)
                    .textFieldStyle(.roundedBorder)
                    .padding(10)

                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(items.prefix(30)) { item in
                            HStack(spacing: 8) {
                                ItemAvatarView(data: item.data, size: 26)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.data.title.isEmpty ? L10n.s("Sin título", "Untitled") : item.data.title)
                                        .font(.subheadline.weight(.medium))
                                        .lineLimit(1)
                                    if !item.data.subtitle.isEmpty {
                                        Text(item.data.subtitle)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                }
                                Spacer()
                                if !item.data.username.isEmpty {
                                    Button { appState.copy(item.data.username, sensitive: false) } label: {
                                        Image(systemName: "person.fill").font(.caption)
                                    }
                                    .buttonStyle(.borderless)
                                    .help(L10n.s("Copiar usuario", "Copy username"))
                                }
                                if !item.data.password.isEmpty {
                                    Button { appState.copy(item.data.password, sensitive: true, auditItem: item, auditField: "password") } label: {
                                        Image(systemName: "key.fill").font(.caption)
                                    }
                                    .buttonStyle(.borderless)
                                    .help(L10n.s("Copiar contraseña", "Copy password"))
                                }
                                if item.data.hasTotp {
                                    Button {
                                        if let c = try? Totp.generate(secret: item.data.totpSecret) {
                                            appState.copy(c.code, sensitive: true)
                                        }
                                    } label: {
                                        Text("2FA").font(.caption2.bold())
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .contentShape(Rectangle())
                        }
                    }
                    .padding(.bottom, 6)
                }
                .frame(height: 300)
            }

            Divider()

            HStack {
                if let toast = appState.toastMessage {
                    Text(toast).font(.caption2).foregroundStyle(SesamoTheme.accent)
                }
                Spacer()
                Button(L10n.s("Salir", "Quit")) { NSApp.terminate(nil) }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
        }
        .frame(width: 320)
    }

    private func unlock() async {
        guard !masterPassword.isEmpty, !unlocking else { return }
        unlocking = true
        defer { unlocking = false }
        errorMessage = nil
        do {
            try await appState.unlock(masterPassword: masterPassword)
            masterPassword = ""
        } catch VaultUnlocker.UnlockError.wrongMasterPassword {
            errorMessage = L10n.s("Contraseña incorrecta.", "Wrong password.")
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription ?? "\(error)"
        }
    }
}
