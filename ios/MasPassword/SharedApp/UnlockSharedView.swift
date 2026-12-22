import SwiftUI
import LocalAuthentication
import MasPasswordCore

/// Unlock screen shared between iOS and macOS (supports switching between
/// linked accounts or jumping back to an already-unlocked account).
struct UnlockSharedView: View {
    @EnvironmentObject private var appState: AppState
    @State private var masterPassword = ""
    @State private var working = false
    @State private var errorMessage: String?
    @State private var lastAutoBioAccountId: String?
    @State private var confirmUnlink = false

    private var targetAccount: LinkedAccount? { appState.account }

    var body: some View {
        let _ = appState.revision
        VStack(spacing: 20) {
            if appState.accounts.count >= 1 {
                HStack {
                    if appState.hasMultipleAccounts || appState.anyUnlocked {
                        AccountSwitcherMenu()
                            .frame(maxWidth: 280)
                    } else {
                        Spacer()
                    }
                    Spacer()
                    Button {
                        appState.showAddAccountSheet = true
                    } label: {
                        Label(L10n.s("Añadir cuenta", "Add account"), systemImage: "person.badge.plus")
                            .font(.caption)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            Spacer()

            if let acct = targetAccount {
                AccountAvatarView(account: acct, size: 64, isUnlocked: false)
                VStack(spacing: 4) {
                    Text(acct.shortLabel).font(.title2.bold())
                    Text(acct.email).font(.subheadline).foregroundStyle(.secondary)
                    Text(acct.hostLabel).font(.caption).foregroundStyle(.tertiary)
                }
            } else {
                SesamoBadgeIcon(size: 64)
            }

            VStack(spacing: 12) {
                if appState.hasBiometricKey(for: targetAccount) {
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

                let hasBio = appState.hasBiometricKey(for: targetAccount)
                Button { Task { await unlockPassword() } } label: {
                    if working {
                        ProgressView().frame(maxWidth: .infinity)
                    } else {
                        Text(L10n.s("Desbloquear", "Unlock"))
                            .frame(maxWidth: .infinity)
                            .foregroundStyle(hasBio ? Color.primary : SesamoTheme.onAccent)
                            .fontWeight(.semibold)
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .tint(hasBio ? Color.secondary.opacity(0.22) : SesamoTheme.accent)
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

            Button(L10n.s("Desvincular esta cuenta…", "Unlink this account…"), role: .destructive) {
                confirmUnlink = true
            }
            .font(.footnote)
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .padding(.bottom, 16)
        }
        .padding(24)
        .onAppear { maybeAutoBio() }
        .onChange(of: appState.selectedAccountId) { _ in
            masterPassword = ""
            errorMessage = nil
            maybeAutoBio()
        }
        .confirmationDialog(
            L10n.s("¿Desvincular \(targetAccount?.email ?? "")?", "Unlink \(targetAccount?.email ?? "")?"),
            isPresented: $confirmUnlink,
            titleVisibility: .visible
        ) {
            Button(L10n.s("Desvincular", "Unlink"), role: .destructive) {
                Task { await appState.unlink(account: targetAccount) }
            }
        }
    }

    private func maybeAutoBio() {
        guard let acct = targetAccount,
              lastAutoBioAccountId != acct.id,
              appState.hasBiometricKey(for: acct) else { return }
        lastAutoBioAccountId = acct.id
        Task { await unlockBio() }
    }

    private func unlockBio() async {
        guard let acct = targetAccount, !working else { return }
        working = true
        defer { working = false }
        errorMessage = nil
        do {
            try await appState.unlockWithBiometrics(account: acct)
        } catch KeychainStore.KeychainError.userCanceled {
        } catch let la as LAError where la.code == .userCancel || la.code == .systemCancel || la.code == .appCancel || la.code == .userFallback {
        } catch {
            errorMessage = L10n.s("Usa tu contraseña maestra.", "Use your master password.")
        }
    }

    private func unlockPassword() async {
        guard let acct = targetAccount, !masterPassword.isEmpty, !working else { return }
        working = true
        defer { working = false }
        errorMessage = nil
        do {
            try await appState.unlock(account: acct, masterPassword: masterPassword)
            masterPassword = ""
        } catch VaultUnlocker.UnlockError.wrongMasterPassword {
            errorMessage = L10n.s("Contraseña maestra incorrecta.", "Wrong master password.")
        } catch VaultUnlocker.UnlockError.noCache {
            errorMessage = L10n.s("Sin caché local. Vuelve a vincular esta cuenta.", "No local cache. Please re-link this account.")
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
