import Foundation
#if canImport(CryptoKit) && canImport(Security)
import CryptoKit
import Security
#endif

/// A team whose members can open its shared vaults.
public struct Team: Decodable, Equatable, Identifiable, Sendable {
    public let id: String
    public let name: String
    public let ownerId: String

    public init(id: String, name: String, ownerId: String) {
        self.id = id
        self.name = name
        self.ownerId = ownerId
    }

    private enum CodingKeys: String, CodingKey {
        case id, name
        case ownerId = "owner_id"
    }
}

public struct TeamMember: Decodable, Equatable, Identifiable, Sendable {
    public let userId: String
    public let email: String
    public let displayName: String
    public let role: String
    /// False until an invited person signs in and sets a master password: they
    /// cannot receive vault keys before that.
    public let hasPublicKey: Bool

    public var id: String { userId }
    public var isAdmin: Bool { role == "admin" }

    public init(userId: String, email: String, displayName: String, role: String, hasPublicKey: Bool) {
        self.userId = userId
        self.email = email
        self.displayName = displayName
        self.role = role
        self.hasPublicKey = hasPublicKey
    }

    private enum CodingKeys: String, CodingKey {
        case email, role
        case userId = "user_id"
        case displayName = "display_name"
        case hasPublicKey = "has_public_key"
    }
}

#if canImport(CryptoKit) && canImport(Security)
/// Teams and their shared vaults, with the unlocked account's private key.
/// Every shared vault has a random AES key; each member gets a copy wrapped with
/// their public key, so the server never sees it. Mirrors the team functions of
/// web/app.js.
public struct TeamSharing {
    /// (method, path, JSON body) -> response body.
    public typealias Api = (String, String, [String: Any]?) async throws -> String

    let api: Api
    let userId: String
    let privateKey: SecKey

    public init(userId: String, privateKey: SecKey, api: @escaping Api) {
        self.api = api
        self.userId = userId
        self.privateKey = privateKey
    }

    // Go renders an empty list as "null".
    private static func list<T: Decodable>(_ json: String) throws -> [T] {
        try JSONDecoder().decode([T]?.self, from: Data(json.utf8)) ?? []
    }

    public static func teams(api: Api) async throws -> [Team] {
        try list(await api("GET", "/api/teams", nil))
    }

    public static func members(teamId: String, api: Api) async throws -> [TeamMember] {
        try list(await api("GET", "/api/teams/\(teamId)/members", nil))
    }

    public func createTeam(name: String) async throws -> Team {
        try JSONDecoder().decode(Team.self, from: Data(await api("POST", "/api/teams", ["name": name]).utf8))
    }

    /// Invites `email` and gives them the vault keys if they already have an
    /// account. Otherwise the keys go out once they do (`deliverPendingKeys`).
    public func addMember(teamId: String, email: String) async throws {
        _ = try await api("POST", "/api/teams/\(teamId)/members", ["email": email])
        try await deliverPendingKeys(teamId: teamId)
    }

    public func setRole(teamId: String, userId: String, admin: Bool) async throws {
        _ = try await api("PUT", "/api/teams/\(teamId)/members/\(userId)/role", ["role": admin ? "admin" : "member"])
    }

    public func removeMember(teamId: String, userId: String) async throws {
        _ = try await api("DELETE", "/api/teams/\(teamId)/members/\(userId)", nil)
    }

    private struct PublicKey: Decodable { let public_key: String }
    private struct Pending: Decodable {
        struct Entry: Decodable { let user_id: String; let vault_id: String; let public_key: String }
        let pending: [Entry]?
    }

    private func publicKey(of userId: String) async throws -> String {
        try JSONDecoder().decode(PublicKey.self, from: Data(await api("GET", "/api/users/\(userId)/public-key", nil).utf8)).public_key
    }

    /// Creates a vault every current member can open. Returns its id.
    public func createVault(teamId: String, name: String) async throws -> String {
        let vaultKey = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let encoded = vaultKey.base64EncodedString()

        // Our own copy has to work or nobody could ever read the vault.
        let own = try RsaKeys.rsaOaepEncrypt(publicJwkJson: await publicKey(of: userId), plaintext: encoded)
        guard try RsaKeys.unwrapVaultKey(privateKey: privateKey, encryptedVaultKey: own) == vaultKey else {
            throw CryptoError.rsaFailed("public key mismatch")
        }
        var keys = [["user_id": userId, "encrypted_vault_key": own]]
        for member in try await Self.members(teamId: teamId, api: api) where member.userId != userId && member.hasPublicKey {
            // A member we cannot wrap for now shows up later as pending.
            guard let jwk = try? await publicKey(of: member.userId),
                  let wrapped = try? RsaKeys.rsaOaepEncrypt(publicJwkJson: jwk, plaintext: encoded) else { continue }
            keys.append(["user_id": member.userId, "encrypted_vault_key": wrapped])
        }
        return try ApiModels.parseVault(await api("POST", "/api/teams/\(teamId)/vaults", [
            "name_encrypted": try VaultCrypto.encrypt(key: vaultKey, plaintext: name),
            "vault_keys": keys,
        ])).id
    }

    /// Hands the team's vault keys to members who still lack them (admins only).
    /// Vaults we cannot open ourselves are left for another admin.
    public func deliverPendingKeys(teamId: String) async throws {
        let entries = try JSONDecoder().decode(
            Pending.self, from: Data(await api("GET", "/api/teams/\(teamId)/pending-vault-keys", nil).utf8)).pending ?? []
        for (vaultId, waiting) in Dictionary(grouping: entries, by: \.vault_id) {
            guard let wrapped = try? ApiModels.parseVaultKey(await api("GET", "/api/vaults/\(vaultId)/key", nil)),
                  let vaultKey = try? RsaKeys.unwrapVaultKey(privateKey: privateKey, encryptedVaultKey: wrapped) else { continue }
            let keys: [[String: String]] = waiting.compactMap { entry in
                guard let copy = try? RsaKeys.rsaOaepEncrypt(publicJwkJson: entry.public_key,
                                                             plaintext: vaultKey.base64EncodedString()) else { return nil }
                return ["user_id": entry.user_id, "encrypted_vault_key": copy]
            }
            if !keys.isEmpty {
                _ = try await api("POST", "/api/vaults/\(vaultId)/share", ["vault_keys": keys])
            }
        }
    }
}
#endif
