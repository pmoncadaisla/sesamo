import SwiftUI
import LocalAuthentication
import MasPasswordCore

/// Unlock screen shared between iOS and macOS (auto-triggers Face ID / Touch ID
/// when enabled, with master-password fallback).
struct UnlockSharedView: View {
    @EnvironmentObject private var appState: AppState
    @State private var masterPassword = ""
    @State private var working = false
    @State private var errorMessage: String?
    @State private var triedAutoBio = false
    @State private var confirmUnlink = false

    var body: some View {
        VStack(spacing: 20) {
            Spacer()
            SesamoBadgeIcon(size: 64)
            VStack(spacing: 4) {
                Text("sésamo").font(.title.bold())
                if let account = appState.account {
                    Text(account.email).font(.subheadline.weight(.medium))
                    Text(account.serverUrl).font(.caption).foregroundStyle(.secondary)
                }
            }

            VStack(spacing: 12) {
                if appState.hasBiometricKey {
                    Button { Task { await unlockBio() } } label: {
                        Label(biometricLabel, systemImage: biometricIcon)
                            .frame(maxWidth: .infinity)
                            .foregroundStyle(SesamoTheme.onAccent)
                            .fontWeight(.semibold)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .tint(SesamoTheme.accent)
                    .disabled(working)
                }

                SecureField(L10n.s("Contraseña maestra", "Master password"), text: $masterPassword)
                    .textFieldStyle(.roundedBorder)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .submitLabel(.go)
                    .onSubmit { Task { await unlockPassword() } }

                Button { Task { await unlockPassword() } } label: {
                    if working {
                        ProgressView().frame(maxWidth: .infinity)
                    } else {
                        Text(L10n.s("Desbloquear", "Unlock"))
                            .frame(maxWidth: .infinity)
                            .foregroundStyle(appState.hasBiometricKey ? Color.primary : SesamoTheme.onAccent)
                            .fontWeight(.semibold)
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .tint(appState.hasBiometricKey ? Color.secondary.opacity(0.22) : SesamoTheme.accent)
                .disabled(masterPassword.isEmpty || working)

                if let errorMessage {
                    Text(errorMessage)
                        .font(.footnote)
                        .foregroundStyle(SesamoTheme.danger)
                        .multilineTextAlignment(.center)
                }
            }
            .frame(maxWidth: 320)

            Spacer()

            Button(L10n.s("Desvincular este dispositivo…", "Unlink this device…"), role: .destructive) {
                confirmUnlink = true
            }
            .font(.footnote)
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .padding(.bottom, 16)
        }
        .padding(24)
        .onAppear {
            if !triedAutoBio && appState.hasBiometricKey {
                triedAutoBio = true
                Task { await unlockBio() }
            }
        }
        .confirmationDialog(
            L10n.s("¿Desvincular este dispositivo?", "Unlink this device?"),
            isPresented: $confirmUnlink,
            titleVisibility: .visible
        ) {
            Button(L10n.s("Desvincular", "Unlink"), role: .destructive) {
                Task { await appState.unlink() }
            }
        }
    }

    private func unlockBio() async {
        guard !working else { return }
        working = true
        defer { working = false }
        errorMessage = nil
        do {
            try await appState.unlockWithBiometrics()
        } catch KeychainStore.KeychainError.userCanceled {
            /* user cancelled, stay on password prompt */
        } catch let la as LAError where la.code == .userCancel || la.code == .systemCancel || la.code == .appCancel || la.code == .userFallback {
            /* ignore */
        } catch {
            errorMessage = L10n.s("Usa tu contraseña maestra.", "Use your master password.")
        }
    }

    private func unlockPassword() async {
        guard !masterPassword.isEmpty, !working else { return }
        working = true
        defer { working = false }
        errorMessage = nil
        do {
            try await appState.unlock(masterPassword: masterPassword)
            masterPassword = ""
        } catch VaultUnlocker.UnlockError.wrongMasterPassword {
            errorMessage = L10n.s("Contraseña maestra incorrecta.", "Wrong master password.")
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription ?? "\(error)"
        }
    }

    private var biometricIcon: String {
        switch KeychainStore.biometryType {
        case .faceID: return "faceid"
        case .opticID: return "opticid"
        default: return "touchid"
        }
    }

    private var biometricLabel: String {
        switch KeychainStore.biometryType {
        case .faceID: return L10n.s("Desbloquear con Face ID", "Unlock with Face ID")
        case .touchID: return L10n.s("Desbloquear con Touch ID", "Unlock with Touch ID")
        default: return L10n.s("Desbloquear con biometría", "Unlock with biometrics")
        }
    }
}
