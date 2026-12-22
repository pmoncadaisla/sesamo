import XCTest
@testable import MasPasswordCore

final class TeamSharingTests: XCTestCase {

    #if canImport(CryptoKit) && canImport(Security)

    /// "me" holds the 4096-bit fixture key and "ana" the 2048-bit one; "new" was
    /// invited but has no key yet.
    private final class FakeServer {
        var myPublicJwk = JwkFixtures.rsa4096JwkJson
        var pending: Any = NSNull()
        var posts: [(path: String, body: [String: Any])] = []

        func sharing() throws -> TeamSharing {
            TeamSharing(userId: "me", privateKey: try RsaKeys.privateKey(fromJwkJson: JwkFixtures.rsa4096JwkJson), api: api)
        }

        func api(_ method: String, _ path: String, _ body: [String: Any]?) async throws -> String {
            func json(_ o: Any) throws -> String { String(decoding: try JSONSerialization.data(withJSONObject: o), as: UTF8.self) }
            if let body { posts.append((path, body)) }
            switch (method, path) {
            case ("GET", "/api/teams"): return "null"
            case ("GET", "/api/teams/t/members"):
                return try json([
                    ["user_id": "me", "email": "me@x", "display_name": "", "role": "admin", "has_public_key": true],
                    ["user_id": "ana", "email": "ana@x", "display_name": "Ana", "role": "member", "has_public_key": true],
                    ["user_id": "new", "email": "new@x", "display_name": "", "role": "member", "has_public_key": false],
                ])
            case ("GET", "/api/users/me/public-key"): return try json(["public_key": myPublicJwk])
            case ("GET", "/api/users/ana/public-key"): return try json(["public_key": JwkFixtures.rsa2048JwkJson])
            case ("GET", "/api/teams/t/pending-vault-keys"): return try json(["pending": pending])
            case ("GET", "/api/vaults/v/key"): return try json(["encrypted_vault_key": WebVectors.encVaultKey])
            case ("POST", "/api/teams/t/vaults"): return try json(["id": "v", "team_id": "t"])
            case ("POST", "/api/vaults/v/share"), ("POST", "/api/teams/t/members"): return "{}"
            default: throw CryptoError.invalidArgument(path)
            }
        }
    }

    func testListsAndRoles() async throws {
        let server = FakeServer()
        let teams = try await TeamSharing.teams(api: server.api)
        XCTAssertEqual(teams, [])
        let members = try await TeamSharing.members(teamId: "t", api: server.api)
        XCTAssertEqual(members.map(\.isAdmin), [true, false, false])
        XCTAssertFalse(members[2].hasPublicKey)
    }

    func testEveryMemberWithAKeyCanOpenANewVault() async throws {
        let server = FakeServer()
        let id = try await server.sharing().createVault(teamId: "t", name: "Família")
        XCTAssertEqual(id, "v")
        let body = try XCTUnwrap(server.posts.first).body
        let keys = try XCTUnwrap(body["vault_keys"] as? [[String: String]])
        XCTAssertEqual(keys.map { $0["user_id"] }, ["me", "ana"])
        for (entry, jwk) in zip(keys, [JwkFixtures.rsa4096JwkJson, JwkFixtures.rsa2048JwkJson]) {
            let vaultKey = try RsaKeys.unwrapVaultKey(privateKey: RsaKeys.privateKey(fromJwkJson: jwk),
                                                      encryptedVaultKey: entry["encrypted_vault_key"]!)
            XCTAssertEqual(try VaultCrypto.decrypt(key: vaultKey, encoded: body["name_encrypted"] as! String), "Família")
        }
    }

    func testNoVaultIsCreatedIfWeCouldNotOpenIt() async throws {
        let server = FakeServer()
        server.myPublicJwk = JwkFixtures.rsa2048JwkJson
        do {
            _ = try await server.sharing().createVault(teamId: "t", name: "x")
            XCTFail("expected an error")
        } catch {}
        XCTAssertTrue(server.posts.isEmpty)
    }

    func testAddingAMemberHandsOverTheVaultKeys() async throws {
        let server = FakeServer()
        server.pending = [
            ["user_id": "ana", "vault_id": "v", "public_key": JwkFixtures.rsa2048JwkJson],
            ["user_id": "ana", "vault_id": "not-ours", "public_key": JwkFixtures.rsa2048JwkJson],
        ]
        try await server.sharing().addMember(teamId: "t", email: "ana@x")
        XCTAssertEqual(server.posts.map(\.path), ["/api/teams/t/members", "/api/vaults/v/share"])
        let keys = try XCTUnwrap(server.posts[1].body["vault_keys"] as? [[String: String]])
        let vaultKey = try RsaKeys.unwrapVaultKey(privateKey: RsaKeys.privateKey(fromJwkJson: JwkFixtures.rsa2048JwkJson),
                                                  encryptedVaultKey: keys[0]["encrypted_vault_key"]!)
        XCTAssertEqual(vaultKey.base64EncodedString(), WebVectors.vaultKeyB64)
    }

    #endif
}
