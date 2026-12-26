import SwiftUI
import UniformTypeIdentifiers
import MasPasswordCore

extension L10n {
    static func kindName(_ kind: FieldKind) -> String { s(kind.es, kind.en) }

    static func groupName(_ group: FieldKind.Group) -> String {
        switch group {
        case .basic: return s("Básicos", "Basic")
        case .files: return s("Ficheros", "Files")
        case .cloud: return s("Nube", "Cloud")
        case .dev: return s("Desarrollo", "Development")
        case .other: return s("Otros", "Other")
        }
    }
}

/// What to look at when a value was read from a screenshot.
struct ScreenshotCheck {
    /// The part of the picture with the value.
    let image: CGImage?
    /// The picture ends before the value does.
    let isCut: Bool
}

/// The piece of the screenshot a value comes from, to compare them.
struct ScreenshotCheckRow: View {
    let check: ScreenshotCheck

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let image = check.image {
                Image(decorative: image, scale: 1)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 420, maxHeight: 44, alignment: .leading)
                    .clipShape(RoundedRectangle(cornerRadius: 5))
                    .accessibilityHidden(true)
            }
            Label(check.isCut
                    ? L10n.s("La captura corta este valor. Pega aquí el valor completo.", "The screenshot cuts this value off. Paste the whole value here.")
                    : L10n.s("Compáralo con la captura: 0 y O, o l, I y 1, se confunden.", "Compare it with the screenshot: 0 and O, or l, I and 1, are easy to mix up."),
                  systemImage: check.isCut ? "exclamationmark.triangle.fill" : "text.viewfinder")
                .font(.caption)
                .foregroundStyle(check.isCut ? SesamoTheme.danger : .secondary)
        }
    }
}

/// A custom field while it is being edited.
struct EditableField: Identifiable {
    let id = UUID()
    var label: String
    var value: String
    var hidden: Bool
    var kind: FieldKind
    var parts: [String: String]?
    var attachment: Attachment?
    var suggestionDismissed = false
    var check: ScreenshotCheck?
    /// Shown while editing even if it is stored as hidden.
    var revealed = false

    init(kind: FieldKind, label: String = "", value: String = "", attachment: Attachment? = nil) {
        self.kind = kind
        self.label = label
        self.value = value
        self.attachment = attachment
        hidden = kind.secret
        readParts()
    }

    init(_ cf: CustomField, attachments: [Attachment]) {
        self.init(kind: cf.fieldKind, label: cf.label, value: cf.value)
        hidden = cf.hidden
        if kind.isFile { attachment = attachments.first { $0.name == cf.value } }
    }

    // A value that is not in the format of its kind is edited as it is.
    private mutating func readParts() {
        parts = kind.parts.isEmpty ? nil : (value.isEmpty ? [:] : FieldValue.parts(of: value, kind: kind.id))
    }

    var currentValue: String { parts.map { FieldValue.format($0, kind: kind.id) } ?? value }

    mutating func setValue(_ text: String) {
        value = text
        readParts()
    }

    /// Changing the kind never throws the value away: text becomes a file and
    /// a text file becomes its contents. False when it cannot be done.
    mutating func change(to next: FieldKind) -> Bool {
        let text = currentValue
        if next.isFile && !kind.isFile {
            if !text.isEmpty {
                let content = Data(text.utf8)
                guard content.count <= Attachment.maxBytes else { return false }
                let name = label.trimmingCharacters(in: .whitespaces)
                attachment = Attachment(name: "\(name.isEmpty ? "file" : name).\(kind.ext.isEmpty ? "txt" : kind.ext)", type: "text/plain", content: content)
            }
            value = attachment?.name ?? ""
        } else if !next.isFile && kind.isFile {
            if let attachment {
                guard let content = attachment.text else { return false }
                value = content
            } else {
                value = ""
            }
            attachment = nil
        } else {
            value = text
        }
        if hidden == kind.secret { hidden = next.secret }
        kind = next
        readParts()
        return true
    }

    /// What the value looks like, when it is kept as something more generic.
    var suggestion: FieldKind? {
        guard !suggestionDismissed, ["text", "password", "multiline", "file"].contains(kind.id),
              let found = FieldValue.detect(attachment?.text ?? value).flatMap(FieldKind.with(id:)) else { return nil }
        return attachment != nil && !found.multiline && found.parts.isEmpty ? nil : found
    }

    /// The fields as stored, with the attachments they own after the loose ones.
    static func stored(_ fields: [EditableField], loose: [Attachment]) -> (fields: [CustomField], attachments: [Attachment]) {
        var attachments = loose
        var taken = Set(loose.map(\.name))
        var out: [CustomField] = []
        for f in fields {
            var label = f.label.trimmingCharacters(in: .whitespaces)
            var value = f.currentValue
            if let att = f.attachment {
                let name = Attachment.uniqueName(att.name, taken: taken)
                taken.insert(name)
                attachments.append(Attachment(name: name, type: att.type, size: att.size, data: att.data))
                value = name
            }
            if label.isEmpty && value.isEmpty { continue }
            if label.isEmpty && !f.kind.isPlain { label = L10n.kindName(f.kind) }
            out.append(CustomField(label: label, value: value, hidden: !f.kind.isFile && f.hidden, kind: f.kind.isPlain ? "" : f.kind.id))
        }
        return (out, attachments)
    }
}

/// Short list of the usual kinds with a search box over all of them.
struct KindPicker: View {
    /// Kinds to choose from. The short list first makes no sense for a part of them.
    var kinds = FieldKind.all
    let onPick: (FieldKind) -> Void
    @State private var query = ""
    @State private var showAll = false
    @FocusState private var searching: Bool

    var body: some View {
        let searchingFor = query.trimmingCharacters(in: .whitespaces)
        let everything = showAll || kinds.count < FieldKind.all.count
        let grouped = everything || !searchingFor.isEmpty
        let kinds = everything && searchingFor.isEmpty ? self.kinds : FieldKind.search(query, in: self.kinds)
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField(L10n.s("Buscar tipo", "Search types"), text: $query)
                    .textFieldStyle(.plain)
                    .autocorrectionDisabled()
                    .focused($searching)
                    .onSubmit { if let first = kinds.first { onPick(first) } }
            }
            .padding(12)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if grouped {
                        ForEach(FieldKind.Group.allCases, id: \.self) { group in
                            let inGroup = kinds.filter { $0.group == group }
                            if !inGroup.isEmpty {
                                Text(L10n.groupName(group))
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 12).padding(.top, 10).padding(.bottom, 2)
                                ForEach(inGroup) { row($0) }
                            }
                        }
                        if kinds.isEmpty {
                            Text(L10n.s("Ningún tipo coincide", "No matching type"))
                                .foregroundStyle(.secondary)
                                .padding(12)
                        }
                    } else {
                        ForEach(kinds) { row($0) }
                        button(icon: "ellipsis", text: L10n.s("Ver los \(FieldKind.all.count) tipos", "Show all \(FieldKind.all.count) types")) { showAll = true }
                    }
                }
                .padding(.vertical, 4)
            }
        }
        #if os(macOS)
        .frame(width: 290, height: 340)
        #else
        .presentationDetents([.medium, .large])
        .padding(.top, 8)
        #endif
        .onAppear { searching = true }
    }

    private func row(_ kind: FieldKind) -> some View {
        button(icon: kind.icon, text: L10n.kindName(kind)) { onPick(kind) }
    }

    private func button(icon: String, text: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: icon).frame(width: 20).foregroundStyle(.secondary)
                Text(text)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 12)
            #if os(macOS)
            .padding(.vertical, 6)
            #else
            .padding(.vertical, 11)
            #endif
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

/// Button that opens the picker next to it, or as a sheet on the iPhone.
struct KindPickerButton<Content: View>: View {
    var kinds = FieldKind.all
    let onPick: (FieldKind) -> Void
    @ViewBuilder let label: () -> Content
    @State private var open = false

    var body: some View {
        Button { open = true } label: { label() }
            .popover(isPresented: $open, arrowEdge: .bottom) {
                KindPicker(kinds: kinds) { kind in
                    open = false
                    onPick(kind)
                }
            }
    }
}

struct SuggestionRow: View {
    let name: String
    let onAccept: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        HStack {
            Label(L10n.s("Parece: \(name)", "Looks like: \(name)"), systemImage: "sparkles")
                .font(.callout)
                .foregroundStyle(SesamoTheme.accent)
            Spacer()
            Button(L10n.s("Usar este tipo", "Use this type"), action: onAccept)
                .buttonStyle(.bordered)
                .controlSize(.small)
            Button(action: onDismiss) { Image(systemName: "xmark") }
                .buttonStyle(.borderless)
                .accessibilityLabel(L10n.s("Descartar", "Dismiss"))
        }
    }
}

/// One custom field in the item form.
struct CustomFieldRow: View {
    @Binding var field: EditableField
    let canAddFile: (_ replacing: Bool) -> Bool
    let onRemove: () -> Void
    let onError: (String) -> Void

    @State private var importing = false
    @FocusState private var writing: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                KindPickerButton(onPick: change) {
                    HStack(spacing: 4) {
                        Label(L10n.kindName(field.kind), systemImage: field.kind.icon).lineLimit(1)
                        Image(systemName: "chevron.down").font(.caption2)
                    }
                    .font(.callout)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                Spacer()
                Button(role: .destructive, action: onRemove) { Image(systemName: "minus.circle.fill") }
                    .buttonStyle(.borderless)
                    .help(L10n.s("Quitar el campo", "Remove the field"))
                    .accessibilityLabel(L10n.s("Quitar el campo", "Remove the field"))
            }
            labelled(L10n.s("Nombre", "Name")) {
                TextField("", text: $field.label, prompt: Text(namePrompt))
                    .modifier(BoxedInput())
                    .accessibilityLabel(L10n.s("Nombre del campo", "Field name"))
            }
            content
            if let check = field.check, isVisible { ScreenshotCheckRow(check: check) }
            if !field.kind.isFile {
                Toggle(L10n.s("Ocultar el valor en la ficha", "Hide the value in the item"), isOn: $field.hidden)
                    .font(.callout)
                    #if os(macOS)
                    .toggleStyle(.checkbox)
                    #endif
            }
            if let kind = field.suggestion {
                SuggestionRow(name: L10n.kindName(kind), onAccept: { change(kind) }, onDismiss: { field.suggestionDismissed = true })
            }
        }
        .padding(.vertical, 4)
        .fileImporter(isPresented: $importing, allowedContentTypes: field.kind.id == "image" ? [.image] : [.item]) { result in
            if case .success(let url) = result { load(url) }
        }
    }

    private var isVisible: Bool { !field.hidden || field.revealed }

    private var namePrompt: String {
        field.kind.isPlain ? L10n.s("p. ej. ID de la organización", "e.g. Organization ID") : L10n.kindName(field.kind)
    }

    private func labelled<Input: View>(_ title: String, @ViewBuilder input: () -> Input) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            input()
        }
    }

    private var revealButton: some View {
        Button { field.revealed.toggle() } label: {
            Image(systemName: field.revealed ? "eye.slash" : "eye").frame(width: 20)
        }
        .buttonStyle(.borderless)
        .help(field.revealed ? L10n.s("Tapar", "Conceal") : L10n.s("Ver", "Show"))
        .accessibilityLabel(field.revealed ? L10n.s("Tapar el valor", "Conceal the value") : L10n.s("Ver el valor", "Show the value"))
    }

    @ViewBuilder
    private func lineInput(_ title: String, prompt: String, secret: Bool, text: Binding<String>) -> some View {
        labelled(title) {
            HStack(spacing: 6) {
                Group {
                    if secret && !field.revealed {
                        SecureField("", text: text, prompt: Text(prompt))
                    } else {
                        TextField("", text: text, prompt: Text(prompt))
                    }
                }
                .modifier(CodeInput())
                .modifier(BoxedInput())
                .accessibilityLabel(title)
                if secret { revealButton }
            }
        }
    }

    @ViewBuilder
    private var content: some View {
        if field.kind.isFile {
            HStack(spacing: 10) {
                if let att = field.attachment {
                    if field.kind.id == "image", let image = att.content.flatMap(Image.init(imageData:)) {
                        image.resizable().scaledToFit().frame(width: 44, height: 44)
                    }
                    Text(att.name).lineLimit(1)
                    Text(ByteCountFormatter.string(fromByteCount: att.size, countStyle: .file))
                        .font(.caption).foregroundStyle(.secondary)
                } else if !field.value.isEmpty {
                    Text(L10n.s("Falta el fichero \(field.value)", "The file \(field.value) is missing")).foregroundStyle(.secondary)
                }
                Spacer()
                Button(field.attachment == nil ? L10n.s("Elegir fichero", "Choose file") : L10n.s("Cambiar fichero", "Replace file")) { importing = true }
            }
        } else if field.parts != nil {
            ForEach(field.kind.parts, id: \.name) { part in
                lineInput(part.label, prompt: "", secret: field.hidden && part.secret, text: Binding(
                    get: { field.parts?[part.name] ?? "" },
                    set: { text in
                        // The whole credential pasted into one part fills them all.
                        if FieldValue.parts(of: text, kind: field.kind.id) != nil { field.setValue(text) }
                        else { field.parts?[part.name] = text.trimmingCharacters(in: .whitespacesAndNewlines) }
                    }
                ))
            }
            loadButton
        } else if field.kind.multiline || !field.kind.parts.isEmpty || field.value.contains(where: \.isNewline) {
            labelled(L10n.s("Valor", "Value")) {
                HStack(alignment: .top, spacing: 6) {
                    // There is no secure editor of several lines: the text is
                    // covered as soon as the cursor leaves it.
                    if field.hidden && !field.revealed && !writing && !field.value.isEmpty {
                        Button { field.revealed = true } label: {
                            Text(String(repeating: "•", count: 12) + "  " + L10n.s("\(field.value.count) caracteres", "\(field.value.count) characters"))
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.quaternary))
                        .accessibilityLabel(L10n.s("Ver el valor", "Show the value"))
                    } else {
                        TextEditor(text: $field.value)
                            .modifier(CodeInput())
                            .focused($writing)
                            .frame(minHeight: 90, maxHeight: 220)
                            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.quaternary))
                            .accessibilityLabel(L10n.s("Valor", "Value"))
                    }
                    if field.hidden { revealButton }
                }
            }
            loadButton
        } else {
            lineInput(L10n.s("Valor", "Value"), prompt: L10n.s("Escribe o pega el valor", "Type or paste the value"), secret: field.hidden, text: $field.value)
        }
    }

    private var loadButton: some View {
        Button { importing = true } label: { Label(L10n.s("Cargar desde un fichero", "Load from a file"), systemImage: "square.and.arrow.down") }
            .buttonStyle(.borderless)
            .font(.callout)
    }

    private func change(_ kind: FieldKind) {
        if kind.isFile && !field.kind.isFile && !field.currentValue.isEmpty && !canAddFile(false) { return }
        if !field.change(to: kind) { onError(L10n.s("Ese contenido no se puede convertir a \(L10n.kindName(kind))", "That content cannot become \(L10n.kindName(kind))")) }
    }

    private func load(_ url: URL) {
        if field.kind.isFile && !canAddFile(field.attachment != nil) { return }
        do {
            let att = try Attachment(contentsOf: url)
            if field.kind.isFile {
                field.attachment = att
                field.value = att.name
                field.suggestionDismissed = false
            } else if let text = att.text {
                field.setValue(text)
            } else {
                onError(L10n.s("Ese fichero no es de texto", "That file is not text"))
            }
        } catch {
            onError((error as? LocalizedError)?.errorDescription ?? "\(error)")
        }
    }
}

/// A box around the input: in a grouped form on the Mac an empty text field
/// cannot be told from the background.
struct BoxedInput: ViewModifier {
    func body(content: Content) -> some View {
        content
            .labelsHidden()
            .textFieldStyle(.roundedBorder)
            .multilineTextAlignment(.leading)
    }
}

private struct CodeInput: ViewModifier {
    func body(content: Content) -> some View {
        content
            .font(.body.monospaced())
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .autocorrectionDisabled()
    }
}

struct FileTooBig: LocalizedError {
    var errorDescription: String? { L10n.s("El archivo es demasiado grande (máx. 2 MB)", "File is too big (max 2 MB)") }
}

extension Attachment {
    init(contentsOf url: URL) throws {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        // Look at the size first, not to read a huge file by mistake.
        if let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > Attachment.maxBytes { throw FileTooBig() }
        let content = try Data(contentsOf: url)
        guard content.count <= Attachment.maxBytes else { throw FileTooBig() }
        self.init(name: url.lastPathComponent, type: UTType(filenameExtension: url.pathExtension)?.preferredMIMEType ?? "", content: content)
    }
}
