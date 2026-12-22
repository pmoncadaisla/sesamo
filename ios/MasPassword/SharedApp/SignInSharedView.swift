import SwiftUI
import MasPasswordCore

/// Shared sign-in / device-linking flow for macOS and iOS.
/// Supports:
///  1. Direct SSO (`ASWebAuthenticationSession` -> `sesamo://auth/callback`)
///     when the server advertises `native_sso: true`.
///  2. Pairing QR scan (on iOS, via `onRequestQRScan`).
///  3. Pasting a pairing code or raw `mpd_...` token from the web app.
struct SignInSharedView: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.openURL) private var openURL
    @Environment(\.dismiss) private var dismiss

    var isModal: Bool = false
    var onRequestQRScan: ((@escaping (String) -> Void) -> Void)? = nil

    @StateObject private var authRunner = WebAuthRunner()
    @State private var serverUrl = MPConstants.defaultServerUrl
    @State private var mode: ApiModels.AuthMode?
    @State private var loadingMode = false
    @State private var showServerField = false
    @State private var showManualPairing = false

    @State private var pastedCode = ""
    @State private var parsedPayload: LinkPayload?
    @State private var pendingSso: (jwt: String, email: String, server: String)?

    @State private var masterPassword = ""
    @State private var working = false
    @State private var errorMessage: String?

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                if isModal {
                    HStack {
                        Text(L10n.s("Añadir cuenta", "Add account")).font(.headline)
                        Spacer()
                        Button(L10n.s("Cancelar", "Cancel")) { dismiss() }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                    .frame(maxWidth: 380)
                }
                VStack(spacing: 8) {
                    SesamoBadgeIcon(size: isModal ? 48 : 64)
                    Text("sésamo").font(.title.bold())
                    Text(L10n.s("Gestor de contraseñas zero-knowledge.\nTus datos se cifran siempre en tu dispositivo.",
                                "Zero-knowledge password manager.\nYour data is always encrypted on-device."))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .padding(.top, 28)

                if let pending = pendingSso {
                    masterPasswordStep(
                        server: pending.server,
                        email: pending.email,
                        onSubmit: { try await appState.completeSSOLink(serverUrl: pending.server, ssoJwt: pending.jwt, masterPassword: masterPassword) },
                        onBack: { pendingSso = nil; masterPassword = ""; errorMessage = nil }
                    )
                } else if let payload = parsedPayload {
                    masterPasswordStep(
                        server: payload.serverUrl,
                        email: payload.email.isEmpty ? payload.serverUrl : payload.email,
                        onSubmit: { try await appState.link(payload: payload, masterPassword: masterPassword) },
                        onBack: { parsedPayload = nil; masterPassword = ""; errorMessage = nil }
                    )
                } else {
                    entryStep
                }

                if let errorMessage {
                    Text(errorMessage)
                        .font(.footnote)
                        .foregroundStyle(SesamoTheme.danger)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 340)
                }
            }
            .padding(24)
            .frame(maxWidth: .infinity)
        }
        .task { await loadMode() }
        #if os(macOS)
        .frame(minWidth: isModal ? 440 : 0, minHeight: isModal ? 500 : 0)
        #endif
    }

    private var entryStep: some View {
        VStack(spacing: 14) {
            if loadingMode {
                ProgressView().padding(.vertical, 8)
            }

            if let mode, mode.nativeSso, !mode.ssoProviders.isEmpty {
                ForEach(mode.ssoProviders) { provider in
                    Button { Task { await startSSO(provider) } } label: {
                        Text(L10n.s("Continuar con \(provider.name)", "Continue with \(provider.name)"))
                            .frame(maxWidth: .infinity)
                            .foregroundStyle(SesamoTheme.onAccent)
                            .fontWeight(.semibold)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .tint(SesamoTheme.accent)
                    .disabled(working)
                }
            }

            if let onRequestQRScan {
                Button {
                    onRequestQRScan { code in handleCandidate(code) }
                } label: {
                    Label(L10n.s("Escanear código QR", "Scan QR code"), systemImage: "qrcode.viewfinder")
                        .frame(maxWidth: .infinity)
                        .foregroundStyle(hasPrimarySSO ? Color.primary : SesamoTheme.onAccent)
                        .fontWeight(.semibold)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .tint(hasPrimarySSO ? Color.secondary.opacity(0.22) : SesamoTheme.accent)
            }

            DisclosureGroup(
                L10n.s("Vincular con código o token", "Link with pairing code or token"),
                isExpanded: Binding(
                    get: { showManualPairing || (!hasPrimarySSO && onRequestQRScan == nil) },
                    set: { showManualPairing = $0 }
                )
            ) {
                VStack(alignment: .leading, spacing: 10) {
                    Text(L10n.s("Abre la web de Sésamo › Ajustes › Dispositivos › Vincular dispositivo y pega el código o token aquí.",
                                "Open Sésamo web › Settings › Devices › Link device and paste the pairing code or token here."))
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    TextField(L10n.s("Código QR o token mpd_…", "Pairing code or mpd_… token"), text: $pastedCode)
                        .textFieldStyle(.roundedBorder)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()

                    HStack {
                        Button(L10n.s("Continuar", "Continue")) { handleCandidate(pastedCode) }
                            .buttonStyle(.borderedProminent)
                            .tint(SesamoTheme.accent)
                            .foregroundStyle(SesamoTheme.onAccent)
                            .disabled(pastedCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        Spacer()

                        if let url = URL(string: AppState.normalizeServerUrl(serverUrl) + "/app") {
                            Button(L10n.s("Abrir web", "Open web")) { openURL(url) }
                                .buttonStyle(.bordered)
                        }
                    }
                }
                .padding(.top, 8)
            }

            DisclosureGroup(L10n.s("Servidor (\(hostLabel))", "Server (\(hostLabel))"), isExpanded: $showServerField) {
                HStack {
                    TextField("https://opensesamo.com", text: $serverUrl)
                        .textFieldStyle(.roundedBorder)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .autocorrectionDisabled()
                    Button(L10n.s("Comprobar", "Check")) { Task { await loadMode() } }
                        .buttonStyle(.bordered)
                }
                .padding(.top, 8)
            }
        }
        .frame(maxWidth: 340)
    }

    private func masterPasswordStep(
        server: String,
        email: String,
        onSubmit: @escaping () async throws -> Void,
        onBack: @escaping () -> Void
    ) -> some View {
        VStack(spacing: 14) {
            VStack(spacing: 4) {
                Text(email).font(.headline)
                Text(server).font(.caption).foregroundStyle(.secondary)
            }
            SecureField(L10n.s("Contraseña maestra", "Master password"), text: $masterPassword)
                .textFieldStyle(.roundedBorder)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .submitLabel(.go)
                .onSubmit { runSubmit(onSubmit) }

            Text(L10n.s("Se verifica en local descifrando tu clave privada. Nunca se envía al servidor.",
                        "Verified locally by decrypting your private key. Never sent to the server."))
                .font(.caption2)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            Button { runSubmit(onSubmit) } label: {
                if working {
                    ProgressView().frame(maxWidth: .infinity)
                } else {
                    Text(L10n.s("Verificar y entrar", "Verify & sign in"))
                        .frame(maxWidth: .infinity)
                        .foregroundStyle(SesamoTheme.onAccent)
                        .fontWeight(.semibold)
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .tint(SesamoTheme.accent)
            .disabled(masterPassword.isEmpty || working)

            Button(L10n.s("Volver", "Back"), action: onBack)
                .buttonStyle(.plain)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .disabled(working)
        }
        .frame(maxWidth: 340)
    }

    private var hasPrimarySSO: Bool {
        mode?.nativeSso == true && !(mode?.ssoProviders.isEmpty ?? true)
    }

    private var hostLabel: String {
        URL(string: AppState.normalizeServerUrl(serverUrl))?.host ?? serverUrl
    }

    private func loadMode() async {
        loadingMode = true
        defer { loadingMode = false }
        mode = try? await ApiClient.fetchAuthMode(serverUrl: AppState.normalizeServerUrl(serverUrl))
    }

    private func startSSO(_ provider: ApiModels.SsoProvider) async {
        working = true
        errorMessage = nil
        defer { working = false }
        do {
            let clean = AppState.normalizeServerUrl(serverUrl)
            guard let jwt = try await authRunner.signIn(
                serverUrl: clean,
                providerId: provider.id,
                preferFreshLogin: !appState.accounts.isEmpty
            ) else { return }
            guard let client = ApiClient(serverUrl: clean, token: jwt) else { throw ApiClientError.invalidResponse }
            let info = try await client.fetchSession()
            guard info.encryptionSetup, !info.encryptedPrivateKey.isEmpty else {
                errorMessage = L10n.s("Tu cuenta aún no tiene contraseña maestra. Créala primero en la web.",
                                      "Your account has no master password yet. Create it on the web first.")
                return
            }
            pendingSso = (jwt: jwt, email: info.email, server: clean)
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription ?? "\(error)"
        }
    }

    private func handleCandidate(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let parsed = try? QrPayload.parse(trimmed) {
            errorMessage = nil
            parsedPayload = parsed
        } else if QrPayload.isDeviceToken(trimmed) {
            errorMessage = nil
            parsedPayload = LinkPayload(version: 1, serverUrl: AppState.normalizeServerUrl(serverUrl), email: "", token: trimmed)
        } else {
            errorMessage = L10n.s("El código o token no es válido.", "Invalid pairing code or token.")
        }
    }

    private func runSubmit(_ action: @escaping () async throws -> Void) {
        guard !masterPassword.isEmpty, !working else { return }
        working = true
        errorMessage = nil
        Task {
            defer { working = false }
            do {
                try await action()
                masterPassword = ""
                if isModal { dismiss() }
            } catch VaultUnlocker.UnlockError.wrongMasterPassword {
                errorMessage = L10n.s("Contraseña maestra incorrecta.", "Wrong master password.")
            } catch VaultUnlocker.UnlockError.encryptionNotSetUp {
                errorMessage = L10n.s("Tu cuenta aún no tiene el cifrado configurado. Entra primero en la web.",
                                      "Your account has no encryption set up yet. Open the web vault once first.")
            } catch {
                errorMessage = (error as? LocalizedError)?.errorDescription ?? "\(error)"
            }
        }
    }
}
