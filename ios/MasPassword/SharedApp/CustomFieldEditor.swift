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
    let onPick: (FieldKind) -> Void
    @State private var query = ""
    @State private var showAll = false
    @FocusState private var searching: Bool

    var body: some View {
        let grouped = showAll || !query.trimmingCharacters(in: .whitespaces).isEmpty
        let kinds = showAll && query.isEmpty ? FieldKind.all : FieldKind.search(query)
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField(L10n.s("Buscar tipo de campo", "Search field types"), text: $query)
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
    let onPick: (FieldKind) -> Void
    @ViewBuilder let label: () -> Content
    @State private var open = false

    var body: some View {
        Button { open = true } label: { label() }
            .popover(isPresented: $open, arrowEdge: .bottom) {
                KindPicker { kind in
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

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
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
                TextField(L10n.s("Etiqueta", "Label"), text: $field.label)
                    .labelsHidden()
                if !field.kind.isFile {
                    Button { field.hidden.toggle() } label: { Image(systemName: field.hidden ? "eye.slash" : "eye") }
                        .buttonStyle(.borderless)
                        .help(L10n.s("Ocultar valor", "Hide value"))
                        .accessibilityLabel(L10n.s("Ocultar valor", "Hide value"))
                        .accessibilityAddTraits(field.hidden ? .isSelected : [])
                }
                Button(role: .destructive, action: onRemove) { Image(systemName: "minus.circle.fill") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(L10n.s("Eliminar", "Delete"))
            }
            content
            if let kind = field.suggestion {
                SuggestionRow(name: L10n.kindName(kind), onAccept: { change(kind) }, onDismiss: { field.suggestionDismissed = true })
            }
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: field.kind.id == "image" ? [.image] : [.item]) { result in
            if case .success(let url) = result { load(url) }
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
                TextField(part.label, text: Binding(
                    get: { field.parts?[part.name] ?? "" },
                    set: { text in
                        // The whole credential pasted into one part fills them all.
                        if FieldValue.parts(of: text, kind: field.kind.id) != nil { field.setValue(text) }
                        else { field.parts?[part.name] = text.trimmingCharacters(in: .whitespacesAndNewlines) }
                    }
                ))
                .modifier(CodeInput())
            }
            loadButton
        } else if field.kind.multiline || !field.kind.parts.isEmpty || field.value.contains(where: \.isNewline) {
            TextEditor(text: $field.value)
                .modifier(CodeInput())
                .frame(minHeight: 90, maxHeight: 220)
            loadButton
        } else {
            TextField(L10n.s("Valor", "Value"), text: $field.value)
                .labelsHidden()
                .autocorrectionDisabled()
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
