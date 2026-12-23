import SwiftUI
import MasPasswordCore

/// Icons of the sites, kept in memory and in a small disk cache.
@MainActor
final class FaviconStore {
    static let shared = FaviconStore()

    /// The AutoFill extension has no network access; it shows the initial.
    private let enabled = !Bundle.main.bundlePath.hasSuffix(".appex")
    private var images: [String: Image] = [:]
    private var missing: Set<String> = []
    private var loading: [String: Task<Image?, Never>] = [:]

    private lazy var session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = URLCache(memoryCapacity: 1 << 20, diskCapacity: 20 << 20, directory:
            FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first?.appendingPathComponent("favicons"))
        config.requestCachePolicy = .returnCacheDataElseLoad
        config.timeoutIntervalForRequest = 10
        config.httpMaximumConnectionsPerHost = 4
        return URLSession(configuration: config)
    }()

    func cached(_ host: String) -> Image? { images[host] }

    func image(for host: String) async -> Image? {
        if let image = images[host] { return image }
        if !enabled || missing.contains(host) { return nil }
        if let task = loading[host] { return await task.value }
        let task = Task { await fetch(host) }
        loading[host] = task
        let image = await task.value
        loading[host] = nil
        return image
    }

    private func fetch(_ host: String) async -> Image? {
        guard let url = Favicon.url(host: host), let (data, response) = try? await session.data(from: url) else {
            return nil // offline: try again the next time it is shown
        }
        // An unknown site answers 404 with a generic globe: the initial says more.
        guard (response as? HTTPURLResponse)?.statusCode == 200, let image = Image(imageData: data) else {
            missing.insert(host)
            return nil
        }
        images[host] = image
        return image
    }
}

extension Image {
    init?(imageData: Data) {
        #if canImport(UIKit)
        guard let image = UIImage(data: imageData) else { return nil }
        self.init(uiImage: image)
        #else
        guard let image = NSImage(data: imageData) else { return nil }
        self.init(nsImage: image)
        #endif
    }
}

/// The favicon of a host, or `fallback` until there is one.
struct FaviconView<Fallback: View>: View {
    let host: String
    let size: CGFloat
    @ViewBuilder let fallback: () -> Fallback
    @State private var image: Image?

    var body: some View {
        Group {
            if let image = image ?? FaviconStore.shared.cached(host) {
                image.resizable().interpolation(.high).scaledToFit()
                    .frame(width: size * 0.62, height: size * 0.62)
                    .clipShape(RoundedRectangle(cornerRadius: size * 0.1, style: .continuous))
            } else {
                fallback()
            }
        }
        .task(id: host) {
            image = nil // the row may have been reused for another site
            image = await FaviconStore.shared.image(for: host)
        }
    }
}
