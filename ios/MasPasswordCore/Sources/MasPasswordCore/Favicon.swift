import Foundation

/// Where to ask for the icon of a site, the same service as web/icons.js.
public enum Favicon {
    /// Public host of a login's address, or nil when there is no icon to ask
    /// for. Names of a private network are never sent out.
    public static func host(of address: String) -> String? {
        var raw = address.trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.isEmpty { return nil }
        if !raw.contains("://") { raw = "https://" + raw }
        guard let url = URLComponents(string: raw), url.scheme == "https" || url.scheme == "http",
              let host = url.host?.lowercased(), host.contains("."), !host.contains(":") else { return nil }
        let last = host.split(separator: ".").last ?? ""
        if last.allSatisfy(\.isNumber) || ["local", "lan", "internal", "home", "localhost", "test"].contains(String(last)) { return nil }
        return host
    }

    public static func url(host: String, size: Int = 64) -> URL? {
        var c = URLComponents(string: "https://www.google.com/s2/favicons")
        c?.queryItems = [URLQueryItem(name: "domain", value: host), URLQueryItem(name: "sz", value: String(size))]
        return c?.url
    }
}
