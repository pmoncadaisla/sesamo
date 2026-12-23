import SwiftUI
import MasPasswordCore

/// Create / edit sheet for all four item types, shared between iOS and macOS.
struct ItemEditorView: View {
    @EnvironmentObject private var appState: AppState
    @Environment(\.dismiss) private var dismiss

    let existing: DecryptedItem?
    let defaultVaultId: String?
    var onSaved: ((DecryptedItem) -> Void)? = nil

    @State private var vaultId: String = ""
    @State private var type: String = ItemData.typeLogin
    @State private var title: String = ""
    @State private var icon: String = ""
    @State private var favorite: Bool = false
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var url: String = ""
    @State private var totpSecret: String = ""
    @State private var cardHolder: String = ""
    @State private var cardNumber: String = ""
    @State private var cardBrand: String = ""
    @State private var cardExp: String = ""
    @State private var cardCvv: String = ""
    @State private var cardPin: String = ""
    @State private var idFullname: String = ""
    @State private var idEmail: String = ""
    @State private var idPhone: String = ""
    @State private var idAddress: String = ""
    @State private var idCompany: String = ""
    @State private var notes: String = ""
    @State private var tagsText: String = ""
    @State private var customFields: [EditableField] = []
    @State private var looseAttachments: [Attachment] = []
    @State private var pasted: Pasted?
    @State private var saving = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                if existing == nil {
                    Picker(L10n.s("Tipo", "Type"), selection: $type) {
                        Text(L10n.typeName("login")).tag(ItemData.typeLogin)
                        Text(L10n.typeName("card")).tag(ItemData.typeCard)
                        Text(L10n.typeName("note")).tag(ItemData.typeNote)
                        Text(L10n.typeName("identity")).tag(ItemData.typeIdentity)
                    }
                    .pickerStyle(.segmented)

                    let vaults = appState.visibleVaults
                    if !vaults.isEmpty {
                        Picker(L10n.s("Bóveda", "Vault"), selection: $vaultId) {
                            ForEach(vaults) { v in
                                let suffix = (v.isShared ? L10n.s(" (compartida)", " (shared)") : "")
                                    + (appState.hasMultipleAccounts ? " · \(v.accountEmail)" : "")
                                Text(v.name + suffix).tag(v.id)
                            }
                        }
                    }
                }

                Section {
                    HStack {
                        TextField(L10n.s("Título", "Title"), text: $title)
                        TextField("🔑", text: $icon)
                            .frame(width: 44)
                            .multilineTextAlignment(.center)
                    }
                    Toggle(L10n.s("Favorito", "Favorite"), isOn: $favorite)
                }

                if type == ItemData.typeLogin {
                    Section(L10n.s("Credenciales", "Credentials")) {
                        TextField(L10n.s("Usuario o email", "Username or email"), text: $username)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                TextField(L10n.s("Contraseña", "Password"), text: $password)
                                    .font(.body.monospaced())
                                    #if os(iOS)
                                    .textInputAutocapitalization(.never)
                                    #endif
                                    .autocorrectionDisabled()
                                Button(L10n.s("Generar", "Generate")) {
                                    password = PasswordGenerator.generate(.init(length: 20))
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            PasswordStrengthBar(password: password)
                        }
                        TextField(L10n.s("Sitio web (https://…)", "Website (https://…)"), text: $url)
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.URL)
                            #endif
                            .autocorrectionDisabled()
                        TextField(L10n.s("Secreto TOTP (Base32 / otpauth://)", "TOTP secret (Base32 / otpauth://)"), text: $totpSecret)
                            .font(.body.monospaced())
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                            .autocorrectionDisabled()
                    }
                } else if type == ItemData.typeCard {
                    Section(L10n.s("Tarjeta", "Card")) {
                        TextField(L10n.s("Titular", "Cardholder"), text: $cardHolder)
                        TextField(L10n.s("Número", "Number"), text: $cardNumber).font(.body.monospaced())
                        TextField(L10n.s("Red / banco (Visa, Mastercard…)", "Brand (Visa, Mastercard…)"), text: $cardBrand)
                        TextField(L10n.s("Caducidad (MM/AA)", "Expiry (MM/YY)"), text: $cardExp).font(.body.monospaced())
                        TextField("CVV", text: $cardCvv).font(.body.monospaced())
                        TextField("PIN", text: $cardPin).font(.body.monospaced())
                    }
                } else if type == ItemData.typeIdentity {
                    Section(L10n.s("Identidad", "Identity")) {
                        TextField(L10n.s("Nombre completo", "Full name"), text: $idFullname)
                        TextField("Email", text: $idEmail)
                        TextField(L10n.s("Teléfono", "Phone"), text: $idPhone)
                        TextField(L10n.s("Empresa", "Company"), text: $idCompany)
                        TextField(L10n.s("Dirección", "Address"), text: $idAddress)
                    }
                }

                Section(L10n.s("Notas", "Notes")) {
                    TextEditor(text: $notes)
                        .frame(minHeight: 80)
                        .onChange(of: notes) { [notes] new in noticePaste(from: notes, to: new) }
                    if let pasted {
                        SuggestionRow(name: pasted.kind.map(L10n.kindName) ?? "TOTP", onAccept: acceptPasted) { self.pasted = nil }
                    }
                }

                Section(L10n.s("Etiquetas", "Tags")) {
                    TextField(L10n.s("trabajo, banco, dev", "work, bank, dev"), text: $tagsText)
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                }

                Section(L10n.s("Campos personalizados", "Custom fields")) {
                    ForEach($customFields) { $field in
                        let id = field.id
                        CustomFieldRow(field: $field, canAddFile: canAddFile,
                                       onRemove: { customFields.removeAll { $0.id == id } },
                                       onError: { errorMessage = $0 })
                    }
                    KindPickerButton(onPick: { customFields.append(EditableField(kind: $0)) }) {
                        Label(L10n.s("Añadir campo", "Add field"), systemImage: "plus.circle")
                    }
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage).foregroundStyle(SesamoTheme.danger).font(.footnote)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(existing == nil ? L10n.s("Nuevo elemento", "New item") : L10n.s("Editar elemento", "Edit item"))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L10n.s("Cancelar", "Cancel")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L10n.s("Guardar", "Save")) { Task { await save() } }
                        .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty || saving)
                        .fontWeight(.semibold)
                }
            }
        }
        .tint(SesamoTheme.accent)
        #if os(macOS)
        .frame(minWidth: 480, minHeight: 540)
        #endif
        .onAppear { populate() }
    }

    /// Something recognisable pasted into the notes. Without a kind it is a
    /// TOTP secret, which goes to the login's own field.
    private struct Pasted {
        let text: String
        let kind: FieldKind?
    }

    /// TextEditor does not say what was pasted: it is the text that appeared at
    /// once between what was already there.
    private func noticePaste(from old: String, to new: String) {
        guard new.count > old.count + 8 else {
            if let pasted, !new.contains(pasted.text) { self.pasted = nil }
            return
        }
        let prefix = new.commonPrefix(with: old, options: .literal)
        let rest = old.dropFirst(prefix.count)
        var suffix = 0
        for (a, b) in zip(rest.reversed(), new.dropFirst(prefix.count).reversed()) {
            if a != b { break }
            suffix += 1
        }
        let text = String(new.dropFirst(prefix.count).dropLast(suffix)).trimmingCharacters(in: .whitespacesAndNewlines)
        let id = FieldValue.detect(text)
        if id == FieldValue.totp {
            pasted = type == ItemData.typeLogin && totpSecret.isEmpty ? Pasted(text: text, kind: nil) : nil
        } else {
            pasted = id.flatMap(FieldKind.with(id:)).flatMap { $0.weak ? nil : Pasted(text: text, kind: $0) }
        }
    }

    private func acceptPasted() {
        guard let pasted else { return }
        self.pasted = nil
        if let range = notes.range(of: pasted.text, options: .backwards) {
            let before = notes[..<range.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
            let after = notes[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
            notes = [before, after].filter { !$0.isEmpty }.joined(separator: "\n")
        }
        if let kind = pasted.kind {
            customFields.append(EditableField(kind: kind, value: pasted.text))
        } else {
            totpSecret = pasted.text
        }
    }

    private func canAddFile(replacing: Bool) -> Bool {
        let used = looseAttachments.count + customFields.filter { $0.attachment != nil }.count - (replacing ? 1 : 0)
        if used < Attachment.maxPerItem { return true }
        errorMessage = L10n.s("Máximo \(Attachment.maxPerItem) adjuntos por elemento", "At most \(Attachment.maxPerItem) attachments per item")
        return false
    }

    private func populate() {
        if let existing {
            let d = existing.data
            vaultId = existing.vaultId
            type = d.type
            title = d.title
            icon = d.icon
            favorite = d.favorite
            username = d.username
            password = d.password
            url = d.url
            totpSecret = d.totpSecret
            cardHolder = d.cardHolder
            cardNumber = d.cardNumber
            cardBrand = d.cardBrand
            cardExp = d.cardExp
            cardCvv = d.cardCvv
            cardPin = d.cardPin
            idFullname = d.idFullname
            idEmail = d.idEmail
            idPhone = d.idPhone
            idAddress = d.idAddress
            idCompany = d.idCompany
            notes = d.notes
            tagsText = d.tags.joined(separator: ", ")
            customFields = d.customFields.map { EditableField($0, attachments: d.attachments) }
            looseAttachments = d.looseAttachments
        } else {
            let vaults = appState.visibleVaults
            vaultId = defaultVaultId
                ?? vaults.first(where: { !$0.isShared })?.id
                ?? vaults.first?.id
                ?? ""
        }
    }

    private func save() async {
        saving = true
        defer { saving = false }
        let tags = tagsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let stored = EditableField.stored(customFields, loose: looseAttachments)
        let data = ItemData(
            type: type,
            title: title.trimmingCharacters(in: .whitespaces),
            username: username.trimmingCharacters(in: .whitespaces),
            password: password,
            url: url.trimmingCharacters(in: .whitespaces),
            notes: notes,
            totpSecret: totpSecret.trimmingCharacters(in: .whitespaces),
            icon: icon.trimmingCharacters(in: .whitespaces),
            pwChangedAt: existing?.data.pwChangedAt,
            tags: tags,
            favorite: favorite,
            customFields: stored.fields,
            attachments: stored.attachments,
            passkey: existing?.data.passkey,
            cardHolder: cardHolder.trimmingCharacters(in: .whitespaces),
            cardNumber: cardNumber.trimmingCharacters(in: .whitespaces),
            cardBrand: cardBrand.trimmingCharacters(in: .whitespaces),
            cardExp: cardExp.trimmingCharacters(in: .whitespaces),
            cardCvv: cardCvv.trimmingCharacters(in: .whitespaces),
            cardPin: cardPin.trimmingCharacters(in: .whitespaces),
            idFullname: idFullname.trimmingCharacters(in: .whitespaces),
            idEmail: idEmail.trimmingCharacters(in: .whitespaces),
            idPhone: idPhone.trimmingCharacters(in: .whitespaces),
            idAddress: idAddress.trimmingCharacters(in: .whitespaces),
            idCompany: idCompany.trimmingCharacters(in: .whitespaces),
            raw: existing?.data.raw ?? ""
        )
        do {
            let saved: DecryptedItem
            if let existing {
                saved = try await appState.updateItem(existing, data: data)
            } else {
                saved = try await appState.createItem(vaultId: vaultId, data: data)
            }
            onSaved?(saved)
            dismiss()
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription ?? "\(error)"
        }
    }
}
