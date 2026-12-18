import XCTest
@testable import MasPasswordCore

final class ExtendedCoreTests: XCTestCase {

    func testItemDataRoundTripPreservesUnknownFieldsAndPasskey() throws {
        let original = #"""
        {
          "type": "login",
          "title": "GitHub",
          "username": "alice",
          "password": "old",
          "url": "https://github.com",
          "customUnknown": "keep-me",
          "passkey": {"rpId": "github.com", "userName": "alice", "privateKey": {"kty": "EC", "d": "SECRET_D"}}
        }
        """#
        var item = try ItemData.fromJson(original)
        XCTAssertEqual(item.passkey?.rpId, "github.com")
        item.password = "new-strong-pass"
        item.favorite = true
        item.tags = ["dev", "code"]

        let encoded = try item.toJson(previousPassword: "old", nowMillis: 1_700_000_000_000)
        XCTAssertTrue(encoded.contains("keep-me"))
        XCTAssertTrue(encoded.contains("SECRET_D"))
        XCTAssertTrue(encoded.contains("1700000000000"))

        let reparsed = try ItemData.fromJson(encoded)
        XCTAssertEqual(reparsed.password, "new-strong-pass")
        XCTAssertTrue(reparsed.favorite)
        XCTAssertEqual(reparsed.tags, ["dev", "code"])
        XCTAssertEqual(reparsed.passkey?.rpId, "github.com")
    }

    func testCardAndIdentityRoundTrip() throws {
        let card = ItemData(
            type: "card", title: "Visa Personal",
            cardHolder: "Ana Perez", cardNumber: "4111 1111 1111 4242",
            cardBrand: "Visa", cardExp: "08/29", cardCvv: "123", cardPin: "4567"
        )
        let cardBack = try ItemData.fromJson(try card.toJson())
        XCTAssertEqual(cardBack.cardLast4, "4242")
        XCTAssertEqual(cardBack.cardCvv, "123")
        XCTAssertTrue(cardBack.matchesQuery("ana perez"))
        XCTAssertFalse(cardBack.matchesQuery("123"))

        let id = ItemData(
            type: "identity", title: "Datos",
            idFullname: "Ana Perez", idEmail: "ana@example.com",
            idPhone: "+34600111222", idAddress: "Calle Mayor 1", idCompany: "Acme"
        )
        let idBack = try ItemData.fromJson(try id.toJson())
        XCTAssertEqual(idBack.idCompany, "Acme")
        XCTAssertEqual(idBack.subtitle, "Ana Perez")
    }

    func testTotpOtpauthUri() throws {
        let uri = "otpauth://totp/Acme:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30"
        let code = try Totp.generate(secret: uri, unixSeconds: 59)
        XCTAssertEqual(code.code, "94287082")
    }

    func testPasswordGeneratorAndStrength() {
        for _ in 0..<15 {
            let pw = PasswordGenerator.generate(.init(length: 24, excludeAmbiguous: true))
            XCTAssertEqual(pw.count, 24)
            XCTAssertFalse(pw.contains("0"))
            XCTAssertFalse(pw.contains("O"))
            XCTAssertFalse(pw.contains("l"))
            XCTAssertGreaterThanOrEqual(PasswordStrength.evaluate(pw).score, 3)
        }
        let phrase = PasswordGenerator.generatePassphrase(.init(words: 6, separator: "-", capitalize: true, includeNumber: true))
        XCTAssertEqual(phrase.split(separator: "-").count, 6)
        XCTAssertEqual(PasswordStrength.evaluate("1234").score, 0)
    }

    func testSecurityAudit() {
        let items: [(String, ItemData)] = [
            ("1", ItemData(title: "A", password: "123")),
            ("2", ItemData(title: "B", password: "SamePassword!123456")),
            ("3", ItemData(title: "C", password: "SamePassword!123456", totpSecret: "JBSWY3DPEHPK3PXP")),
            ("4", ItemData(type: "note", title: "Note")),
        ]
        let report = SecurityAuditReport.analyze(items: items)
        XCTAssertEqual(report.totalLogins, 3)
        XCTAssertEqual(report.weakIds, ["1"])
        XCTAssertEqual(report.reusedIds, ["2", "3"])
        XCTAssertEqual(report.noTotpIds, ["1", "2"])
        XCTAssertEqual(report.issueCount, 3)
    }

    func testAuthModeAndSsoCallback() throws {
        let json = #"{"default_theme":"orange","version":"v0.18.0","password_login":false,"native_sso":true,"sso_providers":[{"id":"google","name":"Google"}]}"#
        let mode = try ApiModels.parseAuthMode(json)
        XCTAssertTrue(mode.nativeSso)
        XCTAssertEqual(mode.ssoProviders.first?.id, "google")

        let url = URL(string: "sesamo://auth/callback#sso=abc.def.ghi&other=1")!
        XCTAssertEqual(SsoCallback.extractToken(from: url), "abc.def.ghi")
        XCTAssertNil(SsoCallback.extractToken(from: URL(string: "sesamo://auth/callback?sso=nope")!))
    }
}
