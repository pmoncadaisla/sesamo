import SwiftUI
import MasPasswordCore

/// Full item inspector shared between iOS and macOS (every item type, live
/// TOTP ring, strength bar, visual card, passkey metadata, custom fields,
/// attachments metadata, tags, edit/delete/favorite).
struct ItemDetailView: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.openURL) private var openURL
    let itemId: String
    var onDeleted: (() -> Void)? = nil

    @State private var revealedFields: Set<String> = []
    @State private var showEditor = false
    @State private var confirmDelete = false

    private var item: DecryptedItem? {
        _ = appState.revision
        return appState.findItem(id: itemId)
    }

    var body: some View {
        if let item {
            let d = item.data
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    // Header
                    HStack(spacing: 14) {
                        ItemAvatarView(data: d, size: 52)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(d.title.isEmpty ? L10n.s("Sin título", "Untitled") : d.title)
                                .font(.title2.weight(.bold))
                            HStack(spacing: 6) {
                                SmallBadge(text: L10n.typeName(d.type).uppercased())
                                let vaultName = appState.vaultName(item.vaultId)
                                if !vaultName.isEmpty {
                                    Text(vaultName + (appState.hasMultipleAccounts ? " · \(item.accountEmail)" : ""))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                        }
                        Spacer()
                    }

                    if d.isCard {
                        CardPreviewView(data: d, revealNumber: revealedFields.contains("card_number"))
                    }

                    // Type-specific fields
                    VStack(spacing: 1) {
                        if d.isCard {
                            if !d.cardHolder.isEmpty {
                                plainField(L10n.s("Titular", "Cardholder"), d.cardHolder, copy: true)
                            }
                            if !d.cardNumber.isEmpty {
                                secretField(L10n.s("Número", "Number"), d.cardNumber, id: "card_number", item: item, audit: "card_number")
                            }
                            if !d.cardExp.isEmpty {
                                plainField(L10n.s("Caducidad", "Expiry"), d.cardExp, copy: true, mono: true)
                            }
                            if !d.cardCvv.isEmpty {
                                secretField("CVV", d.cardCvv, id: "card_cvv", item: item, audit: "card_cvv")
                            }
                            if !d.cardPin.isEmpty {
                                secretField("PIN", d.cardPin, id: "card_pin", item: item, audit: "card_pin")
                            }
                        } else if d.isIdentity {
                            if !d.idFullname.isEmpty { plainField(L10n.s("Nombre completo", "Full name"), d.idFullname, copy: true) }
                            if !d.idEmail.isEmpty { plainField("Email", d.idEmail, copy: true) }
                            if !d.idPhone.isEmpty { plainField(L10n.s("Teléfono", "Phone"), d.idPhone, copy: true) }
                            if !d.idCompany.isEmpty { plainField(L10n.s("Empresa", "Company"), d.idCompany, copy: true) }
                            if !d.idAddress.isEmpty { plainField(L10n.s("Dirección", "Address"), d.idAddress, copy: true) }
                        } else {
                            if !d.username.isEmpty {
                                plainField(L10n.s("Usuario", "Username"), d.username, copy: true)
                            }
                            if !d.password.isEmpty {
                                VStack(alignment: .leading, spacing: 8) {
                                    secretField(L10n.s("Contraseña", "Password"), d.password, id: "password", item: item, audit: "password", colored: true)
                                    PasswordStrengthBar(password: d.password)
                                        .padding(.horizontal, 14)
                                        .padding(.bottom, 10)
                                }
                                .background(fieldBackground)
                            }
                            if d.hasTotp {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text(L10n.s("Código 2FA (TOTP)", "2FA code (TOTP)"))
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    TotpRow(secret: d.totpSecret) { code in
                                        appState.copy(code, sensitive: true)
                                    }
                                }
                                .padding(14)
                                .background(fieldBackground)
                            }
                            if !d.url.isEmpty {
                                HStack {
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(L10n.s("Sitio web", "Website"))
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.secondary)
                                        Text(d.url)
                                            .foregroundStyle(SesamoTheme.accent)
                                            .textSelection(.enabled)
                                            .lineLimit(2)
                                    }
                                    Spacer()
                                    if let url = resolvedUrl(d.url) {
                                        Button { openURL(url) } label: {
                                            Image(systemName: "safari")
                                        }
                                        .buttonStyle(.borderless)
                                    }
                                    Button { appState.copy(d.url, sensitive: false) } label: {
                                        Image(systemName: "doc.on.doc")
                                    }
                                    .buttonStyle(.borderless)
                                }
                                .padding(14)
                                .background(fieldBackground)
                            }
                        }
                    }
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

                    if let pk = d.passkey {
                        sectionBox(title: "Passkey") {
                            plainField(L10n.s("Sitio (RP ID)", "Site (RP ID)"), pk.rpId, copy: true)
                            if !pk.userName.isEmpty {
                                plainField(L10n.s("Cuenta", "Account"), pk.userName, copy: true)
                            }
                        }
                    }

                    if !d.customFields.isEmpty {
                        sectionBox(title: FieldKind.itemType(d.type) == nil ? L10n.s("Campos personalizados", "Custom fields") : L10n.s("Datos", "Details")) {
                            ForEach(Array(d.customFields.enumerated()), id: \.offset) { idx, cf in
                                customField(cf, idx: idx, item: item)
                            }
                        }
                    }

                    if !d.notes.isEmpty {
                        sectionBox(title: L10n.s("Notas", "Notes")) {
                            HStack(alignment: .top) {
                                Text(d.notes)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                Button { appState.copy(d.notes, sensitive: false) } label: {
                                    Image(systemName: "doc.on.doc")
                                }
                                .buttonStyle(.borderless)
                            }
                            .padding(14)
                            .background(fieldBackground)
                        }
                    }

                    if !d.tags.isEmpty {
                        sectionBox(title: L10n.s("Etiquetas", "Tags")) {
                            HStack(spacing: 6) {
                                ForEach(d.tags, id: \.self) { tag in
                                    Text("#\(tag)")
                                        .font(.caption.weight(.medium))
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 4)
                                        .background(fieldBackground, in: Capsule())
                                }
                                Spacer()
                            }
                        }
                    }

                    if !d.looseAttachments.isEmpty {
                        sectionBox(title: L10n.s("Adjuntos", "Attachments")) {
                            ForEach(Array(d.looseAttachments.enumerated()), id: \.offset) { _, att in
                                AttachmentRow(attachment: att)
                                .padding(12)
                                .background(fieldBackground)
                            }
                        }
                    }
                }
                .padding(20)
                .frame(maxWidth: 720, alignment: .leading)
            }
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItemGroup {
                    Button {
                        Task { await appState.toggleFavorite(item) }
                    } label: {
                        Image(systemName: d.favorite ? "star.fill" : "star")
                            .foregroundStyle(d.favorite ? SesamoTheme.accent : .secondary)
                    }
                    .help(L10n.s("Favorito", "Favorite"))

                    Button { showEditor = true } label: {
                        Image(systemName: "pencil")
                    }
                    .keyboardShortcut("e", modifiers: .command)
                    .help(L10n.s("Editar", "Edit"))

                    ItemTransferMenu(item: item)

                    Button(role: .destructive) { confirmDelete = true } label: {
                        Image(systemName: "trash")
                    }
                    .help(L10n.s("Eliminar", "Delete"))
                }
            }
            .sheet(isPresented: $showEditor) {
                ItemEditorView(existing: item, defaultVaultId: item.vaultId)
                    .environmentObject(appState)
            }
            .confirmationDialog(
                L10n.s("¿Eliminar «\(d.title)»?", "Delete “\(d.title)”?"),
                isPresented: $confirmDelete,
                titleVisibility: .visible
            ) {
                Button(L10n.s("Eliminar", "Delete"), role: .destructive) {
                    Task {
                        try? await appState.deleteItem(item)
                        onDeleted?()
                    }
                }
            } message: {
                Text(L10n.s("Esta acción no se puede deshacer.", "This action cannot be undone."))
            }
        } else {
            EmptyStateView(
                icon: "key.fill",
                title: L10n.s("Selecciona un elemento", "Select an item")
            )
        }
    }

    private var fieldBackground: Color {
        #if os(macOS)
        return Color(nsColor: .controlBackgroundColor)
        #else
        return Color(uiColor: .secondarySystemGroupedBackground)
        #endif
    }

    @ViewBuilder
    private func sectionBox<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title.uppercased())
                .font(.caption2.weight(.bold))
                .foregroundStyle(.secondary)
            VStack(spacing: 1) { content() }
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
    }

    /// A custom field, shown according to its kind.
    @ViewBuilder
    private func customField(_ cf: CustomField, idx: Int, item: DecryptedItem) -> some View {
        let kind = cf.fieldKind
        let label = cf.label.isEmpty ? L10n.s("Campo", "Field") : cf.label
        let file = kind.ext.isEmpty ? "" : "\(label).\(kind.ext)"
        if kind.isFile {
            if let att = item.data.attachments.first(where: { $0.name == cf.value }) {
                AttachmentRow(attachment: att, label: label)
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(fieldBackground)
            } else {
                plainField(label, L10n.s("Falta el fichero \(cf.value)", "The file \(cf.value) is missing"))
            }
        } else if let parts = FieldValue.parts(of: cf.value, kind: kind.id) {
            HStack {
                Label(label, systemImage: kind.icon).font(.callout.weight(.semibold))
                Spacer()
                Button { appState.copy(cf.value, sensitive: true, auditItem: item, auditField: "custom") } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless)
                if !file.isEmpty { saveButton(file, cf.value, item: item) }
            }
            .padding(14)
            .background(fieldBackground)
            ForEach(kind.parts, id: \.name) { part in
                if let value = parts[part.name], !value.isEmpty {
                    if part.secret {
                        secretField(part.label, value, id: "cf-\(idx)-\(part.name)", item: item, audit: "custom")
                    } else {
                        plainField(part.label, value, copy: true, mono: true)
                    }
                }
            }
        } else {
            ForEach(FieldValue.summary(of: cf.value, kind: kind.id), id: \.name) { entry in
                plainField(entry.name, entry.value, copy: true, mono: true)
            }
            if cf.hidden {
                secretField(label, cf.value, id: "cf-\(idx)", item: item, audit: "custom", file: file)
            } else {
                plainField(label, cf.value, copy: true, mono: kind.multiline && kind.id != "multiline", file: file,
                           link: kind.id == "url" ? resolvedUrl(cf.value) : nil)
            }
        }
    }

    private func saveButton(_ name: String, _ value: String, item: DecryptedItem? = nil) -> some View {
        SaveFileButton(name: name, content: { Data(value.utf8) }) {
            if let item { appState.reportAudit(action: "item.secret_copied", item: item, field: "custom") }
        }
    }

    private func plainField(_ label: String, _ value: String, copy: Bool = false, mono: Bool = false, file: String = "", link: URL? = nil) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                Text(value)
                    .font(mono ? .body.monospaced() : .body)
                    .textSelection(.enabled)
            }
            Spacer()
            if let link {
                Button { openURL(link) } label: { Image(systemName: "safari") }
                    .buttonStyle(.borderless)
            }
            if !file.isEmpty { saveButton(file, value) }
            if copy {
                Button { appState.copy(value, label: label, sensitive: false) } label: {
                    Image(systemName: "doc.on.doc")
                }
                .buttonStyle(.borderless)
            }
        }
        .padding(14)
        .background(fieldBackground)
    }

    private func secretField(_ label: String, _ value: String, id: String, item: DecryptedItem, audit: String, colored: Bool = false, file: String = "") -> some View {
        let revealed = revealedFields.contains(id)
        return HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                if revealed {
                    if colored {
                        ColoredPasswordText(password: value)
                    } else {
                        Text(value).font(.body.monospaced()).textSelection(.enabled)
                    }
                } else {
                    Text(String(repeating: "•", count: min(max(value.count, 8), 18)))
                        .font(.body.monospaced())
                }
            }
            Spacer()
            Button {
                if revealed { revealedFields.remove(id) }
                else {
                    revealedFields.insert(id)
                    appState.reportAudit(action: "item.secret_viewed", item: item, field: audit)
                }
            } label: {
                Image(systemName: revealed ? "eye.slash" : "eye")
            }
            .buttonStyle(.borderless)

            if !file.isEmpty { saveButton(file, value, item: item) }

            Button {
                appState.copy(value, sensitive: true, auditItem: item, auditField: audit)
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .buttonStyle(.borderless)
        }
        .padding(14)
        .background(fieldBackground)
    }

    private func resolvedUrl(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let u = URL(string: trimmed), u.scheme == "http" || u.scheme == "https" { return u }
        return URL(string: "https://" + trimmed)
    }
}
