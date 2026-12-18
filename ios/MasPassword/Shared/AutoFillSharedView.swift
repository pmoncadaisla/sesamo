import SwiftUI
import MasPasswordCore

/// Cross-platform SwiftUI interface for the iOS and macOS AutoFill extensions.
struct AutoFillSharedView: View {
    @ObservedObject var model: AutoFillModel
    @State private var masterPassword = ""
    @State private var query = ""

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("Sésamo")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(L10n.s("Cancelar", "Cancel")) { model.cancel() }
                    }
                }
        }
        .tint(SesamoTheme.accent)
        #if os(macOS)
        .frame(minWidth: 380, minHeight: 420)
        #endif
    }

    @ViewBuilder
    private var content: some View {
        switch model.phase {
        case .notLinked:
            VStack(spacing: 12) {
                SesamoBadgeIcon(size: 48)
                Text(L10n.s("Sin cuenta vinculada", "No linked account")).font(.headline)
                Text(L10n.s("Abre la app de Sésamo, inicia sesión y desbloquéala una vez.",
                            "Open the Sésamo app, sign in, and unlock it once."))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
            }
            .padding()

        case .configurationInfo:
            VStack(spacing: 12) {
                Image(systemName: "checkmark.seal.fill").font(.largeTitle).foregroundStyle(SesamoTheme.ok)
                Text(L10n.s("Sésamo está listo", "Sésamo is ready")).font(.headline)
                Text(L10n.s("Las sugerencias aparecerán al iniciar sesión en apps y webs. Activa Face ID / Touch ID en Ajustes para rellenar al instante.",
                            "Suggestions appear when signing in to apps and websites. Enable Face ID / Touch ID in Settings for instant autofill."))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
                Button(L10n.s("Listo", "Done")) { model.cancel() }
                    .buttonStyle(.borderedProminent)
            }
            .padding()

        case .locked:
            unlockForm

        case .unlocked:
            itemList
        }
    }

    private var unlockForm: some View {
        VStack(spacing: 16) {
            Spacer()
            SesamoBadgeIcon(size: 52)
            Text(model.accountEmail)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.secondary)

            if model.canUnlockBiometrically {
                Button {
                    Task { await model.unlockWithBiometrics() }
                } label: {
                    Label(biometricLabel, systemImage: biometricIcon)
                        .frame(maxWidth: .infinity)
                        .foregroundStyle(SesamoTheme.onAccent)
                        .fontWeight(.semibold)
                }
                .buttonStyle(.borderedProminent)
                .tint(SesamoTheme.accent)
                .disabled(model.working)
                .padding(.horizontal, 28)
            }

            SecureField(L10n.s("Contraseña maestra", "Master password"), text: $masterPassword)
                .textFieldStyle(.roundedBorder)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .submitLabel(.go)
                .onSubmit { model.unlock(masterPassword: masterPassword) }
                .padding(.horizontal, 28)

            Button {
                model.unlock(masterPassword: masterPassword)
            } label: {
                if model.working {
                    ProgressView().frame(maxWidth: .infinity)
                } else {
                    Text(L10n.s("Desbloquear", "Unlock"))
                        .frame(maxWidth: .infinity)
                        .foregroundStyle(model.canUnlockBiometrically ? Color.primary : SesamoTheme.onAccent)
                        .fontWeight(.semibold)
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(model.canUnlockBiometrically ? Color.secondary.opacity(0.25) : SesamoTheme.accent)
            .disabled(masterPassword.isEmpty || model.working)
            .padding(.horizontal, 28)

            if let error = model.errorMessage {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(SesamoTheme.danger)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
            }
            Spacer()
        }
    }

    private var itemList: some View {
        List {
            if !model.matchingItems.isEmpty {
                Section(L10n.s("Para este sitio", "For this site")) {
                    ForEach(model.matchingItems) { row($0) }
                }
            }
            Section(model.matchingItems.isEmpty
                    ? L10n.s("Todos los inicios de sesión", "All logins")
                    : L10n.s("Otros inicios de sesión", "Other logins")) {
                ForEach(model.filteredOthers(query: query)) { row($0) }
            }
        }
        .searchable(text: $query, prompt: L10n.s("Buscar…", "Search…"))
    }

    private func row(_ item: DecryptedItem) -> some View {
        Button { model.provide(item) } label: {
            HStack(spacing: 10) {
                ItemAvatarView(data: item.data, size: 30)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(item.data.title.isEmpty ? L10n.s("Sin título", "Untitled") : item.data.title)
                            .foregroundStyle(.primary)
                            .fontWeight(.medium)
                        if item.data.hasTotp {
                            Text("2FA")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .background(SesamoTheme.accent.opacity(0.15), in: RoundedRectangle(cornerRadius: 3))
                                .foregroundStyle(SesamoTheme.accent)
                        }
                    }
                    if !item.data.username.isEmpty {
                        Text(item.data.username)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }
        }
        .buttonStyle(.plain)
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
