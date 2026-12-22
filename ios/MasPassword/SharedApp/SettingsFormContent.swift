import SwiftUI
import LocalAuthentication

/// Shared settings form for iOS and macOS with full multi-account management.
struct SettingsFormContent: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.openURL) private var openURL
    var onUnlinked: (() -> Void)? = nil

    @State private var accountToUnlink: LinkedAccount?
    @State private var bioError: String?
    @State private var showIntegrationKeys = false

    var body: some View {
        let _ = appState.revision
        Form {
            Section(L10n.s("Cuentas conectadas", "Connected accounts")) {
                ForEach(appState.accounts) { acct in
                    let isOpen = appState.isUnlocked(acct.id)
                    let isActive = !appState.isShowingAllAccounts && appState.selectedAccountId == acct.id
                    HStack(spacing: 10) {
                        AccountAvatarView(account: acct, size: 32, isUnlocked: isOpen)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 5) {
                                Text(acct.email).font(.subheadline.weight(.semibold)).lineLimit(1)
                                if isActive {
                                    SmallBadge(text: L10n.s("ACTIVA", "ACTIVE"))
                                }
                            }
                            Text(acct.hostLabel + " · " + (isOpen ? L10n.s("Desbloqueada", "Unlocked") : L10n.s("Bloqueada", "Locked")))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if !isActive {
                            Button(L10n.s("Usar", "Switch")) {
                                appState.switchAccount(to: acct.id)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        Button(role: .destructive) {
                            accountToUnlink = acct
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                        .help(L10n.s("Desvincular cuenta", "Unlink account"))
                    }
                    .padding(.vertical, 2)
                }

                Button {
                    appState.showAddAccountSheet = true
                } label: {
                    Label(L10n.s("Añadir otra cuenta", "Add another account"), systemImage: "person.badge.plus")
                }
            }

            if let acct = appState.account, appState.canUseBiometrics {
                Section {
                    Toggle(bioToggleLabel + (appState.hasMultipleAccounts ? " (\(acct.shortLabel))" : ""), isOn: Binding(
                        get: { appState.hasBiometricKey(for: acct) },
                        set: { enabled in
                            bioError = nil
                            do {
                                try appState.setBiometricUnlock(enabled, for: acct)
                            } catch KeychainStore.KeychainError.entitlementMissing {
                                bioError = L10n.s("Esta compilación sin firmar no tiene acceso al llavero biométrico de macOS.",
                                                  "This unsigned build cannot access the macOS data-protection keychain.")
                            } catch {
                                bioError = error.localizedDescription
                            }
                        }
                    ))
                    .disabled(!appState.isUnlocked(acct.id))
                } header: {
                    Text(L10n.s("Biometría", "Biometrics"))
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        if let bioError { Text(bioError).foregroundStyle(SesamoTheme.danger) }
                        Text(L10n.s("La clave derivada de cada cuenta se guarda por separado en el llavero protegido por hardware. La contraseña maestra nunca se almacena.",
                                    "Each account's derived key is stored separately in the hardware-backed Keychain. Your master password is never stored."))
                    }
                }
            }

            Section(L10n.s("Seguridad", "Security")) {
                Picker(L10n.s("Bloqueo automático", "Auto-lock"), selection: Binding(
                    get: { appState.autoLockMinutes },
                    set: { appState.setAutoLockMinutes($0) }
                )) {
                    ForEach([1, 5, 15, 30, 60, 240, 0], id: \.self) { mins in
                        Text(L10n.autoLockLabel(mins)).tag(mins)
                    }
                }

                Toggle(L10n.s("Copiar código 2FA al autorrellenar", "Auto-copy 2FA code on fill"), isOn: Binding(
                    get: { appState.autoCopyTotp },
                    set: { appState.setAutoCopyTotp($0) }
                ))

                if appState.anyUnlocked {
                    Button(L10n.s("Bloquear todas las cuentas", "Lock all accounts")) {
                        appState.lockAll()
                    }
                }
            }

            Section {
                Button {
                    showIntegrationKeys = true
                } label: {
                    Label(L10n.s("Claves de API", "API keys"), systemImage: "key.horizontal")
                }
                .disabled(!appState.anyUnlocked)
            } footer: {
                Text(L10n.s("Conecta scripts, servicios y asistentes de IA a las bóvedas que elijas.",
                            "Connect scripts, services and AI assistants to the vaults you choose."))
            }

            Section(L10n.s("Autorrelleno", "AutoFill")) {
                #if os(iOS)
                Text(L10n.s("Actívalo en Ajustes › General › Autorrelleno y contraseñas › Sésamo. Puedes cambiar de cuenta desde la propia hoja de autorrelleno.",
                            "Enable it in Settings › General › AutoFill & Passwords › Sésamo. You can switch accounts right inside the AutoFill sheet."))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                #else
                Text(L10n.s("Actívalo en Ajustes del Sistema › General › Autorrelleno y contraseñas › Sésamo. Para Chrome, instala la extensión de Sésamo.",
                            "Enable it in System Settings › General › AutoFill & Passwords › Sésamo. For Chrome, install the Sésamo extension."))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                #endif
            }

            Section {
                Button(L10n.s("Sincronizar todas ahora", "Sync all now")) {
                    Task { await appState.sync() }
                }
                .disabled(!appState.anyUnlocked || appState.syncing)

                if let srv = appState.account?.serverUrl, let url = URL(string: srv + "/app") {
                    Button(L10n.s("Abrir Sésamo en la web", "Open Sésamo on the web")) {
                        openURL(url)
                    }
                }
            } footer: {
                if let error = appState.lastSyncError {
                    Text(error).foregroundStyle(SesamoTheme.danger)
                }
            }

            Section {
                LabeledContent(L10n.s("Versión", "Version"), value: "v\(MPConstants.appVersion)")
            }
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showIntegrationKeys) {
            IntegrationKeysView().environmentObject(appState)
        }
        .confirmationDialog(
            L10n.s("¿Desvincular \(accountToUnlink?.email ?? "")?", "Unlink \(accountToUnlink?.email ?? "")?"),
            isPresented: Binding(get: { accountToUnlink != nil }, set: { if !$0 { accountToUnlink = nil } }),
            titleVisibility: .visible
        ) {
            Button(L10n.s("Desvincular", "Unlink"), role: .destructive) {
                guard let target = accountToUnlink else { return }
                accountToUnlink = nil
                Task {
                    await appState.unlink(account: target)
                    if appState.accounts.isEmpty { onUnlinked?() }
                }
            }
        } message: {
            Text(L10n.s("Solo se eliminará esta cuenta de este dispositivo. El resto de cuentas y tus datos en el servidor no se ven afectados.",
                        "Only this account is removed from this device. Other accounts and your server data stay untouched."))
        }
    }

    private var bioToggleLabel: String {
        switch KeychainStore.biometryType {
        case .faceID: return L10n.s("Desbloquear con Face ID", "Unlock with Face ID")
        case .touchID: return L10n.s("Desbloquear con Touch ID", "Unlock with Touch ID")
        default: return L10n.s("Desbloquear con biometría", "Unlock with biometrics")
        }
    }
}
