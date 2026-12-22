import Foundation
import MasPasswordCore

enum ApiClientError: Error, LocalizedError, ApiCodedError {
    case unauthorized(String)
    case server(status: Int, message: String, code: String = "")
    case iapBlocked
    case invalidResponse
    case network(Error)

    var apiCode: String {
        if case .server(_, _, let code) = self { return code }
        return ""
    }

    var errorDescription: String? {
        switch self {
        case .unauthorized(let message):
            return L10n.isSpanish
                ? "Dispositivo no autorizado: \(message). Vuelve a iniciar sesión."
                : "Device not authorized: \(message). Please sign in again."
        case .server(let status, let message, _):
            return message.isEmpty ? "HTTP \(status)" : message
        case .iapBlocked:
            return L10n.isSpanish
                ? "El servidor devolvió una redirección/HTML (posible proxy SSO/IAP delante de /api)."
                : "The server answered with a redirect/HTML page (likely an SSO/IAP proxy blocking /api)."
        case .invalidResponse:
            return L10n.isSpanish ? "Respuesta inesperada del servidor." : "Unexpected response from server."
        case .network(let error):
            return error.localizedDescription
        }
    }
}

/// Async URLSession client shared between iOS and macOS.
/// Refuses redirects so an SSO/IAP proxy surfaces clearly instead of returning HTML.
final class ApiClient: NSObject, URLSessionTaskDelegate, @unchecked Sendable {

    private let baseURL: URL
    private let token: String?
    private lazy var session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 30
        cfg.httpAdditionalHeaders = ["Accept": "application/json"]
        return URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
    }()

    init?(serverUrl: String, token: String?) {
        let trimmed = serverUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), url.scheme == "https" || url.scheme == "http" else { return nil }
        self.baseURL = url
        self.token = token
    }

    convenience init?(account: LinkedAccount) {
        self.init(serverUrl: account.serverUrl, token: account.token)
    }

    // MARK: - Public

    static func fetchAuthMode(serverUrl: String) async throws -> ApiModels.AuthMode {
        guard let client = ApiClient(serverUrl: serverUrl, token: nil) else {
            throw ApiClientError.invalidResponse
        }
        return try ApiModels.parseAuthMode(await client.request(method: "GET", path: "/auth/mode"))
    }

    // MARK: - Read

    func fetchSession() async throws -> ApiModels.SessionInfo {
        try ApiModels.parseSession(await request(method: "GET", path: "/api/auth/session"))
    }

    func fetchVaults() async throws -> [ApiModels.VaultSummary] {
        try ApiModels.parseVaults(await request(method: "GET", path: "/api/vaults"))
    }

    func fetchItems(vaultId: String) async throws -> [ApiModels.EncryptedItem] {
        try ApiModels.parseItems(await request(method: "GET", path: "/api/vaults/\(vaultId)/items"))
    }

    func fetchVaultKey(vaultId: String) async throws -> String {
        try ApiModels.parseVaultKey(await request(method: "GET", path: "/api/vaults/\(vaultId)/key"))
    }

    // MARK: - Devices

    func createDevice(name: String) async throws -> ApiModels.CreatedDevice {
        let body = try JSONSerialization.data(withJSONObject: ["name": name])
        return try ApiModels.parseCreatedDevice(await request(method: "POST", path: "/api/devices", body: body))
    }

    func revokeDevice(id: String) async throws {
        _ = try await request(method: "DELETE", path: "/api/devices/\(id)")
    }

    // MARK: - Vaults

    func createVault(nameEncrypted: String) async throws -> ApiModels.VaultSummary {
        let body = try JSONSerialization.data(withJSONObject: ["name_encrypted": nameEncrypted])
        return try ApiModels.parseVault(await request(method: "POST", path: "/api/vaults", body: body))
    }

    func deleteVault(id: String) async throws {
        _ = try await request(method: "DELETE", path: "/api/vaults/\(id)")
    }

    // MARK: - Items

    /// `ownKey` states which key encrypted the data, so the server can refuse
    /// one made with a key the vault no longer uses (STALE_VAULT_KEY).
    func createItem(vaultId: String, dataEncrypted: String, ownKey: Bool) async throws -> ApiModels.EncryptedItem {
        let body = try JSONSerialization.data(withJSONObject: ["data_encrypted": dataEncrypted, "own_key": ownKey] as [String: Any])
        return try ApiModels.parseItem(await request(method: "POST", path: "/api/vaults/\(vaultId)/items", body: body))
    }

    func updateItem(vaultId: String, itemId: String, dataEncrypted: String, version: Int, ownKey: Bool) async throws -> ApiModels.EncryptedItem {
        let body = try JSONSerialization.data(withJSONObject: [
            "data_encrypted": dataEncrypted,
            "version": version,
            "own_key": ownKey,
        ] as [String: Any])
        return try ApiModels.parseItem(await request(method: "PUT", path: "/api/vaults/\(vaultId)/items/\(itemId)", body: body))
    }

    func deleteItem(vaultId: String, itemId: String) async throws {
        _ = try await request(method: "DELETE", path: "/api/vaults/\(vaultId)/items/\(itemId)")
    }

    // MARK: - Integration keys

    func fetchIntegrationKeys() async throws -> [IntegrationKeyInfo] {
        try IntegrationKeyInfo.parseList(await request(method: "GET", path: "/api/integration-keys"))
    }

    func revokeIntegrationKey(id: String) async throws {
        _ = try await request(method: "DELETE", path: "/api/integration-keys/\(id)")
    }

    func send(_ method: String, _ path: String, _ json: [String: Any]?) async throws -> String {
        try await request(method: method, path: path, body: json.map { try JSONSerialization.data(withJSONObject: $0) })
    }

    // MARK: - Audit (best effort)

    func reportAudit(action: String, vaultId: String? = nil, itemId: String? = nil, field: String? = nil) async {
        var payload: [String: Any] = ["action": action]
        if let vaultId { payload["vault_id"] = vaultId }
        if let itemId { payload["item_id"] = itemId }
        if let field { payload["field"] = field }
        guard let body = try? JSONSerialization.data(withJSONObject: payload) else { return }
        _ = try? await request(method: "POST", path: "/api/audit", body: body)
    }

    // MARK: - Plumbing

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        nil
    }

    private func request(method: String, path: String, body: Data? = nil) async throws -> String {
        let cleanBase = baseURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: cleanBase + path) else { throw ApiClientError.invalidResponse }
        var req = URLRequest(url: url)
        req.httpMethod = method
        // We understand has_own_key in vault listings.
        req.setValue("1", forHTTPHeaderField: "X-Sesamo-Own-Key")
        if let token, !token.isEmpty {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw ApiClientError.network(error)
        }
        guard let http = response as? HTTPURLResponse else { throw ApiClientError.invalidResponse }
        if http.statusCode == 204 { return "" }

        let text = String(data: data, encoding: .utf8) ?? ""
        let contentType = (http.value(forHTTPHeaderField: "Content-Type") ?? "").lowercased()
        let looksLikeHtml = contentType.contains("text/html") || text.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("<")

        if (300...399).contains(http.statusCode) || looksLikeHtml {
            throw ApiClientError.iapBlocked
        }
        guard (200...299).contains(http.statusCode) else {
            let apiErr = ApiModels.parseError(text)
            let msg = apiErr?.message ?? ""
            if http.statusCode == 401 {
                throw ApiClientError.unauthorized(msg.isEmpty ? "HTTP 401" : msg)
            }
            throw ApiClientError.server(status: http.statusCode, message: msg, code: apiErr?.code ?? "")
        }
        return text
    }
}
