import SwiftUI
import LocalAuthentication

/// Shared settings form for iOS and macOS (biometric unlock, auto-lock, TOTP
/// auto-copy, sync, AutoFill instructions, unlink).
struct SettingsFormContent: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.openURL) private var openURL
    var onUnlinked: (() -> Void)? = nil

    @State private var confirmUnlink = false
    @State private var bioError: String?

    var body: some View {
        Form {
            if let account = appState.account {
                Section(L10n.s("Cuenta vinculada", "Linked account")) {
                    LabeledContent("Email", value: account.email)
                    LabeledContent(L10n.s("Servidor", "Server"), value: account.serverUrl)
                    if !account.displayName.isEmpty {
                        LabeledContent(L10n.s("Nombre", "Name"), value: account.displayName)
                    }
                    LabeledContent(L10n.s("Vinculado", "Linked"),
                                   value: account.linkedAt.formatted(date: .abbreviated, time: .shortened))
                }
            }

            Section {
                if appState.canUseBiometrics {
                    Toggle(bioToggleLabel, isOn: Binding(
                        get: { appState.biometricUnlockEnabled },
                        set: { enabled in
                            bioError = nil
                            do {
                                try appState.setBiometricUnlock(enabled)
                            } catch KeychainStore.KeychainError.entitlementMissing {
                                bioError = L10n.s("Esta compilación sin firmar no tiene acceso al llavero biométrico de macOS.",
                                                  "This unsigned build cannot access the macOS data-protection keychain.")
                            } catch {
                                bioError = "\(error)"
                            }
                        }
                    ))
                    .disabled(appState.phase != .unlocked)
                }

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
            } header: {
                Text(L10n.s("Seguridad", "Security"))
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    if let bioError {
                        Text(bioError).foregroundStyle(SesamoTheme.danger)
                    }
                    Text(L10n.s("Cuando está activo, la clave derivada se guarda en el llavero protegido por hardware y se comparte con el autorrelleno del sistema. La contraseña maestra nunca se almacena.",
                                "When enabled, the derived key is stored in the hardware-backed Keychain and shared with system AutoFill. Your master password is never stored."))
                }
            }

            Section(L10n.s("Autorrelleno", "AutoFill")) {
                #if os(iOS)
                Text(L10n.s("Actívalo en Ajustes › General › Autorrelleno y contraseñas › Sésamo.",
                            "Enable it in Settings › General › AutoFill & Passwords › Sésamo."))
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
                Button(L10n.s("Sincronizar ahora", "Sync now")) {
                    Task { await appState.sync() }
                }
                .disabled(appState.phase != .unlocked || appState.syncing)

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
                Button(L10n.s("Desvincular este dispositivo", "Unlink this device"), role: .destructive) {
                    confirmUnlink = true
                }
            } footer: {
                Text(L10n.s("Elimina el token, la caché cifrada, la clave biométrica y las sugerencias de autorrelleno de este dispositivo. Tus datos permanecen en el servidor.",
                            "Removes the device token, encrypted cache, biometric key and AutoFill entries from this device. Your data remains on the server."))
            }

            Section {
                LabeledContent(L10n.s("Versión", "Version"), value: "v\(MPConstants.appVersion)")
            }
        }
        .formStyle(.grouped)
        .confirmationDialog(
            L10n.s("¿Desvincular este dispositivo?", "Unlink this device?"),
            isPresented: $confirmUnlink,
            titleVisibility: .visible
        ) {
            Button(L10n.s("Desvincular", "Unlink"), role: .destructive) {
                Task {
                    await appState.unlink()
                    onUnlinked?()
                }
            }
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
