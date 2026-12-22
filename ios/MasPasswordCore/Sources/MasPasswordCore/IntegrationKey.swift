import Foundation

/// An integration key as listed by GET /api/integration-keys.
public struct IntegrationKeyInfo: Decodable, Identifiable, Equatable, Sendable {
    public enum Status: Sendable { case active, expired, revoked }

    public let id: String
    public let name: String
    public let canWrite: Bool
    public let vaultIds: [String]
    public let lastUsedAt: Date?
    public let expiresAt: Date?
    public let revokedAt: Date?

    private enum CodingKeys: String, CodingKey {
        case id, name, access
        case vaultIds = "vault_ids"
        case lastUsedAt = "last_used_at"
        case expiresAt = "expires_at"
        case revokedAt = "revoked_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = c.lenientString(.name)
        canWrite = c.lenientString(.access) == "write"
        vaultIds = (try? c.decodeIfPresent([String].self, forKey: .vaultIds)) ?? []
        lastUsedAt = Self.date(c.lenientString(.lastUsedAt))
        expiresAt = Self.date(c.lenientString(.expiresAt))
        revokedAt = Self.date(c.lenientString(.revokedAt))
    }

    public func status(at now: Date = Date()) -> Status {
        if revokedAt != nil { return .revoked }
        if let expiresAt, expiresAt <= now { return .expired }
        return .active
    }

    public static func parseList(_ json: String) throws -> [IntegrationKeyInfo] {
        try JSONDecoder().decode([IntegrationKeyInfo].self, from: Data(json.utf8))
    }

    // Go prints as many fractional digits as it needs; ISO8601DateFormatter
    // wants none or exactly three, and seconds are plenty here.
    private static func date(_ s: String) -> Date? {
        ISO8601DateFormatter().date(from: s.replacingOccurrences(of: #"\.\d+"#, with: "", options: .regularExpression))
    }
}

/// An API error that carries the server's error code.
public protocol ApiCodedError: Error {
    var apiCode: String { get }
}

#if canImport(CryptoKit) && canImport(Security)
import CryptoKit
import Security

/// What a user creates so the sesamo CLI, the REST gateway or an MCP client can
/// open some of their vaults. One secret, "ssk_<uuid>_<base64url(32 bytes)>",
/// generated here and split with HKDF: the auth half identifies the key to the
/// server, which stores only its hash; the encryption half wraps the granted
/// vault keys and is never sent. Mirrors web/integration-key.js; the reference
/// is pkg/sesamo/crypto.go.
public struct IntegrationKey: Sendable {
    public let id: String
    public let credential: String
    public let authHash: String
    public let encKey: Data

    public init(token: String) throws {
        let parts = token.split(separator: "_", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts[0] == "ssk", UUID(uuidString: parts[1]) != nil,
              let secret = Base64URL.decode(parts[2]), secret.count == 32 else {
            throw CryptoError.invalidArgument("invalid integration key")
        }
        func half(_ info: String) -> Data {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), info: Data(info.utf8), outputByteCount: 32)
                .withUnsafeBytes { Data($0) }
        }
        id = parts[1]
        credential = "ssa_\(id)_" + Base64URL.encode(half("sesamo:integration-key:auth:v1"))
        authHash = SHA256.hash(data: Data(credential.utf8)).map { String(format: "%02x", $0) }.joined()
        encKey = half("sesamo:integration-key:enc:v1")
    }

    public static func generateToken() -> String {
        "ssk_\(UUID().uuidString.lowercased())_" + Base64URL.encode(randomKey())
    }

    fileprivate static func randomKey() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }
}

/// Creates integration keys with the unlocked account's keys.
public struct IntegrationKeyIssuer {
    /// (method, path, JSON body) -> response body.
    public typealias Api = (String, String, [String: Any]?) async throws -> String

    private static let rekeyAttempts = 3

    let api: Api
    let userId: String
    let masterKey: Data
    let privateKey: SecKey

    public init(userId: String, masterKey: Data, privateKey: SecKey, api: @escaping Api) {
        self.api = api
        self.userId = userId
        self.masterKey = masterKey
        self.privateKey = privateKey
    }

    /// Returns the secret, which is not stored anywhere: show it now or never.
    public func create(name: String, canWrite: Bool, expiresAt: Date?,
                       vaults: [(id: String, usesOwnKey: Bool)]) async throws -> String {
        let token = IntegrationKey.generateToken()
        let key = try IntegrationKey(token: token)
        var grants: [[String: String]] = []
        for vault in vaults {
            let vaultKey = vault.usesOwnKey ? try await fetchVaultKey(vault.id) : try await rekey(vaultId: vault.id)
            grants.append([
                "vault_id": vault.id,
                "encrypted_vault_key": try VaultCrypto.encrypt(key: key.encKey, plaintext: vaultKey.base64EncodedString()),
            ])
        }
        _ = try await api("POST", "/api/integration-keys", [
            "id": key.id, "name": name, "auth_hash": key.authHash, "access": canWrite ? "write" : "read",
            "expires_at": expiresAt.map { ISO8601DateFormatter().string(from: $0) as Any } ?? NSNull(),
            "vaults": grants,
        ])
        return token
    }

    private func fetchVaultKey(_ vaultId: String) async throws -> Data {
        let wrapped = try ApiModels.parseVaultKey(await api("GET", "/api/vaults/\(vaultId)/key", nil))
        return try RsaKeys.unwrapVaultKey(privateKey: privateKey, encryptedVaultKey: wrapped)
    }

    private struct PublicKey: Decodable { let public_key: String }
    private struct Snapshot: Decodable {
        struct Item: Decodable { let id: String; let version: Int; let data_encrypted: String }
        struct Version: Decodable { let id: String; let data_encrypted: String }
        let name_encrypted: String
        let items: [Item]
        let history: [Version]
    }

    /// Gives a personal vault its own key and returns it. Everything is
    /// re-encrypted here and swapped by the server in one transaction; if the
    /// vault changes meanwhile the server refuses and this starts over.
    func rekey(vaultId: String) async throws -> Data {
        let publicKey = try JSONDecoder().decode(
            PublicKey.self, from: Data(await api("GET", "/api/users/\(userId)/public-key", nil).utf8)).public_key
        var attempt = 1
        while true {
            let current = try JSONDecoder().decode(
                Snapshot.self, from: Data(await api("GET", "/api/vaults/\(vaultId)/rekey", nil).utf8))
            let vaultKey = IntegrationKey.randomKey()
            let wrapped = try RsaKeys.rsaOaepEncrypt(publicJwkJson: publicKey, plaintext: vaultKey.base64EncodedString())
            // If the published key were not ours, the vault would be lost: prove
            // we can open what we are about to store before replacing anything.
            guard try RsaKeys.unwrapVaultKey(privateKey: privateKey, encryptedVaultKey: wrapped) == vaultKey else {
                throw CryptoError.rsaFailed("public key mismatch")
            }
            func move(_ blob: String) throws -> String {
                try VaultCrypto.encrypt(key: vaultKey, plaintext: VaultCrypto.decrypt(key: masterKey, encoded: blob))
            }
            let body: [String: Any] = [
                "encrypted_vault_key": wrapped,
                "name_encrypted": try move(current.name_encrypted),
                "items": try current.items.map {
                    ["id": $0.id, "version": $0.version, "data_encrypted": try move($0.data_encrypted)] as [String: Any]
                },
                // An old version nobody can read any more stays as it was.
                "history": current.history.map {
                    ["id": $0.id, "data_encrypted": (try? move($0.data_encrypted)) ?? $0.data_encrypted]
                },
            ]
            do {
                _ = try await api("POST", "/api/vaults/\(vaultId)/rekey", body)
                return vaultKey
            } catch let error as ApiCodedError where error.apiCode == "VERSION_CONFLICT" && attempt < Self.rekeyAttempts {
                attempt += 1
            }
        }
    }
}
#endif
