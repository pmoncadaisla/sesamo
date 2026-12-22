import XCTest
@testable import MasPasswordCore

final class IntegrationKeyTests: XCTestCase {

    func testListParsing() throws {
        let keys = try IntegrationKeyInfo.parseList("""
        [{"id":"a","name":"CI","access":"write","vault_ids":["v1"],"last_used_at":"2026-12-22T10:00:00.123456Z","expires_at":"2027-01-01T00:00:00Z","revoked_at":null},
         {"id":"b","name":"old","access":"read","vault_ids":[],"last_used_at":null,"expires_at":null,"revoked_at":"2026-12-22T10:00:00+01:00"}]
        """)
        XCTAssertTrue(keys[0].canWrite)
        XCTAssertNotNil(keys[0].lastUsedAt)
        let expiry = try XCTUnwrap(keys[0].expiresAt)
        XCTAssertEqual(keys[0].status(at: expiry.addingTimeInterval(-1)), .active)
        XCTAssertEqual(keys[0].status(at: expiry), .expired)
        XCTAssertEqual(keys[1].status(), .revoked)
        XCTAssertThrowsError(try IntegrationKeyInfo.parseList("<!doctype html>"))
    }

    func testConvertedVaultIsPersonalWithItsOwnKey() throws {
        let vaults = try ApiModels.parseVaults(#"[{"id":"v","name_encrypted":"x","team_id":null,"has_own_key":true},{"id":"w","name_encrypted":"x","team_id":null}]"#)
        XCTAssertFalse(vaults[0].isShared)
        XCTAssertTrue(vaults[0].usesOwnKey)
        XCTAssertFalse(vaults[1].usesOwnKey)
    }

    #if canImport(CryptoKit) && canImport(Security)

    /// Same vector as pkg/sesamo/sesamo_test.go and web/tests/integrations.test.js.
    func testDerivationMatchesTheOtherClients() throws {
        let token = "ssk_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        let key = try IntegrationKey(token: token)
        XCTAssertEqual(key.credential, "ssa_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_SomTtHYvJZ1tQKea7kugRncjmo2zF_wInII_-Peiu38")
        XCTAssertEqual(key.authHash, "6eda415816008399245ddf9bf4f19645d486fbf43c060b9be40454130ea009d2")
        XCTAssertEqual(key.encKey.hexString, "c7b9e67dc218a2411700b758fb2489f39ddfac45d1e97855b06a00661e8141ff")
        XCTAssertThrowsError(try IntegrationKey(token: String(token.dropLast())))
        XCTAssertNotNil(IntegrationKey.generateToken().range(of: "^ssk_[0-9a-f-]{36}_[A-Za-z0-9_-]{43}$", options: .regularExpression))
    }

    private struct Conflict: ApiCodedError { let apiCode = "VERSION_CONFLICT" }

    /// Keeps just enough state to exercise the client side.
    private final class FakeServer {
        let masterKey = Data(repeating: 1, count: 32)
        var publicJwk = JwkFixtures.rsa4096JwkJson
        var snapshot: [String: Any]
        var conflicts = 0
        var rekeyed: [String: Any]?
        var created: [String: Any]?

        init() throws {
            snapshot = [
                "name_encrypted": try VaultCrypto.encrypt(key: masterKey, plaintext: "Personal"),
                "items": [["id": "i1", "version": 3, "data_encrypted": try VaultCrypto.encrypt(key: masterKey, plaintext: "ñ")]],
                "history": [["id": "h1", "data_encrypted": try VaultCrypto.encrypt(key: masterKey, plaintext: "old")],
                            ["id": "h2", "data_encrypted": "bm90IGRlY3J5cHRhYmxl"]],
            ]
        }

        func issuer() throws -> IntegrationKeyIssuer {
            IntegrationKeyIssuer(userId: "u", masterKey: masterKey,
                                 privateKey: try RsaKeys.privateKey(fromJwkJson: JwkFixtures.rsa4096JwkJson)) { method, path, body in
                func json(_ o: Any) throws -> String { String(decoding: try JSONSerialization.data(withJSONObject: o), as: UTF8.self) }
                switch (method, path) {
                case ("GET", "/api/users/u/public-key"): return try json(["public_key": self.publicJwk])
                case ("GET", "/api/vaults/mine/rekey"): return try json(self.snapshot)
                case ("POST", "/api/vaults/mine/rekey"):
                    self.conflicts -= 1
                    if self.conflicts >= 0 { throw Conflict() }
                    self.rekeyed = body
                    return ""
                case ("GET", "/api/vaults/team/key"): return try json(["encrypted_vault_key": WebVectors.encVaultKey])
                case ("POST", "/api/integration-keys"):
                    _ = try json(body!) // must be serialisable
                    self.created = body
                    return "{}"
                default: throw CryptoError.invalidArgument(path)
                }
            }
        }
    }

    func testCreateGrantsTheChosenVaultsAndConvertsPersonalOnes() async throws {
        let server = try FakeServer()
        server.conflicts = 1
        let token = try await server.issuer().create(name: "ci", canWrite: false, expiresAt: nil,
                                                     vaults: [("team", true), ("mine", false)])
        let key = try IntegrationKey(token: token)
        let created = try XCTUnwrap(server.created)
        XCTAssertEqual(created["auth_hash"] as? String, key.authHash)
        XCTAssertEqual(created["access"] as? String, "read")
        XCTAssertTrue(created["expires_at"] is NSNull)
        let grants = try XCTUnwrap(created["vaults"] as? [[String: String]])
        XCTAssertEqual(grants.map { $0["vault_id"] }, ["team", "mine"])
        XCTAssertEqual(try VaultCrypto.decrypt(key: key.encKey, encoded: grants[0]["encrypted_vault_key"]!), WebVectors.vaultKeyB64)

        let mine = try VaultCrypto.importVaultKey(base64: VaultCrypto.decrypt(key: key.encKey, encoded: grants[1]["encrypted_vault_key"]!))
        let rekeyed = try XCTUnwrap(server.rekeyed)
        XCTAssertEqual(try VaultCrypto.decrypt(key: mine, encoded: rekeyed["name_encrypted"] as! String), "Personal")
        let item = (rekeyed["items"] as! [[String: Any]])[0]
        XCTAssertEqual(item["version"] as? Int, 3)
        XCTAssertEqual(try VaultCrypto.decrypt(key: mine, encoded: item["data_encrypted"] as! String), "ñ")
        let history = rekeyed["history"] as! [[String: String]]
        XCTAssertEqual(try VaultCrypto.decrypt(key: mine, encoded: history[0]["data_encrypted"]!), "old")
        XCTAssertEqual(history[1]["data_encrypted"], "bm90IGRlY3J5cHRhYmxl")
    }

    func testRekeyReplacesNothingWhenItCannotBeSafe() async throws {
        let broken = try FakeServer()
        broken.snapshot["items"] = [["id": "i1", "version": 1, "data_encrypted": "bm90IGRlY3J5cHRhYmxl"]]
        let foreign = try FakeServer()
        foreign.publicJwk = JwkFixtures.rsa2048JwkJson
        let busy = try FakeServer()
        busy.conflicts = 99
        for server in [broken, foreign, busy] {
            do {
                _ = try await server.issuer().rekey(vaultId: "mine")
                XCTFail("expected an error")
            } catch {}
            XCTAssertNil(server.rekeyed)
        }
        XCTAssertEqual(busy.conflicts, 96)
    }

    #endif
}
