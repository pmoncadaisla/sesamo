import SwiftUI
import CoreText
import ImageIO
import UniformTypeIdentifiers
import Vision
import MasPasswordCore
#if os(iOS)
import PhotosUI
#endif

/// Reads a screenshot on this device: neither the picture nor its text go
/// anywhere, and the picture is dropped once the form is filled in.
struct ScreenshotReader {
    struct Result {
        let draft: ScreenshotDraft
        let image: CGImage

        /// The part of the picture with those lines, with some air around it.
        func check(for field: ScreenshotDraft.Field) -> ScreenshotCheck {
            let boxes = field.lines.map { CGRect(x: $0.x, y: $0.y, width: $0.width, height: $0.height) }
            guard var box = boxes.first else { return ScreenshotCheck(image: nil, isCut: field.isCut) }
            boxes.dropFirst().forEach { box = box.union($0) }
            let size = CGSize(width: image.width, height: image.height)
            let air = 0.35 * (boxes.first?.height ?? 0) * size.height
            let pixels = CGRect(x: box.minX * size.width, y: box.minY * size.height, width: box.width * size.width, height: box.height * size.height)
                .insetBy(dx: -air, dy: -air)
            return ScreenshotCheck(image: image.cropping(to: pixels), isCut: field.isCut)
        }
    }

    enum Failure: LocalizedError {
        case notAnImage, nothingFound, noImageInClipboard

        var errorDescription: String? {
            switch self {
            case .notAnImage: return L10n.s("Ese fichero no es una imagen", "That file is not an image")
            case .nothingFound: return L10n.s("No he encontrado datos en la captura. Prueba con una donde se vean los nombres de los campos y sus valores.",
                                              "No data found in the screenshot. Try one that shows the names of the fields and their values.")
            case .noImageInClipboard:
                #if os(macOS)
                return L10n.s("No hay ninguna imagen copiada. Con ⌃⇧⌘4 copias un trozo de la pantalla.", "There is no image copied. ⌃⇧⌘4 copies a part of the screen.")
                #else
                return L10n.s("No hay ninguna imagen copiada", "There is no image copied")
                #endif
            }
        }
    }

    static func read(_ data: Data) async throws -> Result {
        try await Task.detached(priority: .userInitiated) {
            guard let image = decode(data) else { throw Failure.notAnImage }
            let lines = try recognise(image).compactMap { found -> ScreenshotLine? in
                guard let text = found.topCandidates(1).first?.string else { return nil }
                let box = found.boundingBox
                return ScreenshotLine(text, x: box.minX, y: 1 - box.maxY, width: box.width, height: box.height)
            }
            let draft = ScreenshotDraft(lines: lines)
            if draft.isEmpty { throw Failure.nothingFound }
            return Result(draft: draft, image: image)
        }.value
    }

    private static func recognise(_ image: CGImage) throws -> [VNRecognizedTextObservation] {
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        // Reads as well as the third revision and is ready in half the time.
        request.revision = VNRecognizeTextRequestRevision2
        // Correcting the language would "fix" keys into words.
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US", "es-ES", "fr-FR"]
        try VNImageRequestHandler(cgImage: image).perform([request])
        return request.results ?? []
    }

    /// The system prepares the model the first time each version of the app
    /// uses it, which takes 15 seconds or more; after that it is immediate.
    /// Reading a couple of words ahead of time hides that wait.
    @MainActor static func prepare() {
        guard !prepared else { return }
        prepared = true
        Task.detached(priority: .utility) {
            guard let context = CGContext(data: nil, width: 400, height: 80, bitsPerComponent: 8, bytesPerRow: 0,
                                          space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return }
            context.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
            context.fill(CGRect(x: 0, y: 0, width: 400, height: 80))
            let font = CTFontCreateWithName("Helvetica" as CFString, 32, nil)
            let text = NSAttributedString(string: "API key 1234", attributes: [NSAttributedString.Key(kCTFontAttributeName as String): font])
            context.textPosition = CGPoint(x: 20, y: 28)
            CTLineDraw(CTLineCreateWithAttributedString(text), context)
            if let image = context.makeImage() { _ = try? recognise(image) }
        }
    }

    @MainActor private static var prepared = false

    /// Upright, and small pictures at twice their size: letters of a screen
    /// that is not Retina are too small to be read well.
    private static func decode(_ data: Data) -> CGImage? {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: 6000,
              ] as CFDictionary) else { return nil }
        guard image.width < 1400 else { return image }
        let size = CGSize(width: image.width * 2, height: image.height * 2)
        guard let context = CGContext(data: nil, width: Int(size.width), height: Int(size.height), bitsPerComponent: 8, bytesPerRow: 0,
                                      space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return image }
        context.interpolationQuality = .high
        context.draw(image, in: CGRect(origin: .zero, size: size))
        return context.makeImage() ?? image
    }

    static func clipboardImage() -> Data? {
        #if os(macOS)
        let board = NSPasteboard.general
        if let data = board.data(forType: .png) ?? board.data(forType: .tiff) { return data }
        // A file copied in the Finder.
        guard let url = (board.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL])?.first else { return nil }
        return try? Data(contentsOf: url)
        #else
        return UIPasteboard.general.image?.pngData()
        #endif
    }
}

/// The part of the form that takes a screenshot: pasted, chosen or dropped.
struct ScreenshotSection: View {
    let reading: Bool
    let error: String?
    let onImage: (Data?) -> Void

    @State private var importing = false
    #if os(iOS)
    @State private var photo: PhotosPickerItem?
    #endif

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 8) {
                Label(L10n.s("Rellenar con una captura", "Fill in from a screenshot"), systemImage: "text.viewfinder")
                    .font(.callout.weight(.semibold))
                Text(L10n.s("Se lee en este dispositivo y no se guarda.", "It is read on this device and not kept."))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack {
                    Button(L10n.s("Pegar captura", "Paste screenshot")) { onImage(ScreenshotReader.clipboardImage()) }
                        .keyboardShortcut("v", modifiers: [.command, .shift])
                        .help("⇧⌘V")
                    #if os(iOS)
                    PhotosPicker(L10n.s("Elegir foto", "Choose photo"), selection: $photo, matching: .images)
                    #else
                    Button(L10n.s("Elegir imagen…", "Choose image…")) { importing = true }
                    #endif
                    if reading { ProgressView().controlSize(.small) }
                }
                .buttonStyle(.bordered)
                .disabled(reading)
                if reading {
                    Text(L10n.s("La primera vez puede tardar unos segundos.", "The first time it may take a few seconds."))
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let error { Text(error).font(.footnote).foregroundStyle(SesamoTheme.danger) }
            }
        }
        .onAppear { ScreenshotReader.prepare() }
        #if os(iOS)
        .onChange(of: photo) { item in
            guard let item else { return }
            photo = nil
            Task { onImage((try? await item.loadTransferable(type: Data.self)) ?? Data()) }
        }
        #else
        .fileImporter(isPresented: $importing, allowedContentTypes: [.image]) { result in
            guard case .success(let url) = result else { return }
            onImage((try? Data(contentsOf: url)) ?? Data())
        }
        #endif
    }
}
