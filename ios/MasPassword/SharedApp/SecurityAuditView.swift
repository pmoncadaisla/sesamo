import SwiftUI
import MasPasswordCore

/// Client-side security audit (Watchtower) — computes weak, reused, and
/// non-2FA logins locally from decrypted RAM state.
struct SecurityAuditView: View {
    @EnvironmentObject private var appState: AppState
    let onSelectItem: (String) -> Void

    var body: some View {
        let _ = appState.revision
        let report = appState.session?.securityAudit()
            ?? SecurityAuditReport(totalLogins: 0, weakIds: [], reusedIds: [], noTotpIds: [])
        let weak = report.weakIds.compactMap { appState.session?.item(withId: $0) }
        let reused = report.reusedIds.compactMap { appState.session?.item(withId: $0) }
        let noTotp = report.noTotpIds.compactMap { appState.session?.item(withId: $0) }

        List {
            Section {
                HStack(spacing: 12) {
                    kpi(count: weak.count, label: L10n.s("Débiles", "Weak"), color: weak.isEmpty ? SesamoTheme.ok : SesamoTheme.danger)
                    kpi(count: reused.count, label: L10n.s("Repetidas", "Reused"), color: reused.isEmpty ? SesamoTheme.ok : .orange)
                    kpi(count: noTotp.count, label: L10n.s("Sin 2FA", "No 2FA"), color: .secondary)
                }
                .listRowInsets(EdgeInsets(top: 10, leading: 12, bottom: 10, trailing: 12))
            } footer: {
                Text(L10n.s("Análisis realizado 100 % en tu dispositivo sobre \(report.totalLogins) inicios de sesión.",
                            "Computed 100% on-device across \(report.totalLogins) logins."))
            }

            if !weak.isEmpty {
                Section(L10n.s("Contraseñas débiles", "Weak passwords")) {
                    ForEach(weak) { item in
                        Button { onSelectItem(item.id) } label: { ItemListRowView(item: item) }
                            .buttonStyle(.plain)
                    }
                }
            }
            if !reused.isEmpty {
                Section(L10n.s("Contraseñas reutilizadas", "Reused passwords")) {
                    ForEach(reused) { item in
                        Button { onSelectItem(item.id) } label: { ItemListRowView(item: item) }
                            .buttonStyle(.plain)
                    }
                }
            }
            if !noTotp.isEmpty {
                Section(L10n.s("Sin verificación en dos pasos", "Without 2FA")) {
                    ForEach(noTotp) { item in
                        Button { onSelectItem(item.id) } label: { ItemListRowView(item: item) }
                            .buttonStyle(.plain)
                    }
                }
            }
            if weak.isEmpty && reused.isEmpty && report.totalLogins > 0 {
                Section {
                    Label(L10n.s("No hay contraseñas débiles ni reutilizadas.", "No weak or reused passwords found."),
                          systemImage: "checkmark.shield.fill")
                        .foregroundStyle(SesamoTheme.ok)
                }
            }
        }
        .navigationTitle(L10n.s("Seguridad", "Security"))
    }

    private func kpi(count: Int, label: String, color: Color) -> some View {
        VStack(spacing: 4) {
            Text("\(count)")
                .font(.title.bold().monospacedDigit())
                .foregroundStyle(color)
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
    }
}
