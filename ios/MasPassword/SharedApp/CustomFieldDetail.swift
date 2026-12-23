import SwiftUI
import UniformTypeIdentifiers
import MasPasswordCore

/// Content handed to the system's save panel.
struct ExportedFile: FileDocument {
    static let readableContentTypes: [UTType] = [.data]
    let content: Data

    init(content: Data) { self.content = content }
    init(configuration: ReadConfiguration) throws { content = configuration.file.regularFileContents ?? Data() }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: content) }
}

/// Saves some content wherever the person chooses.
struct SaveFileButton: View {
    let name: String
    let content: () -> Data?
    var onSave: () -> Void = {}
    @State private var file: ExportedFile?

    var body: some View {
        Button {
            file = content().map(ExportedFile.init(content:))
        } label: {
            Image(systemName: "square.and.arrow.down")
        }
        .buttonStyle(.borderless)
        .help(L10n.s("Guardar como fichero", "Save as a file"))
        .accessibilityLabel(L10n.s("Guardar como fichero", "Save as a file"))
        .fileExporter(isPresented: Binding(get: { file != nil }, set: { if !$0 { file = nil } }),
                      document: file, contentType: .data,
                      defaultFilename: name.replacingOccurrences(of: "[/:\\\\]", with: "_", options: .regularExpression)) { result in
            if case .success = result { onSave() }
        }
    }
}

/// An attachment: preview if it is an image, name, size and a save button.
struct AttachmentRow: View {
    let attachment: Attachment
    var label: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let label { Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary) }
            if attachment.type.hasPrefix("image/"), let image = attachment.content.flatMap(Image.init(imageData:)) {
                image.resizable().scaledToFit().frame(maxWidth: 360, maxHeight: 240, alignment: .leading)
            }
            HStack {
                Image(systemName: "paperclip").foregroundStyle(.secondary)
                Text(attachment.name).lineLimit(1)
                Spacer()
                Text(ByteCountFormatter.string(fromByteCount: attachment.size, countStyle: .file))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                SaveFileButton(name: attachment.name, content: { attachment.content })
            }
        }
    }
}
