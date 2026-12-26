import XCTest
@testable import MasPasswordCore

final class FieldKindsTests: XCTestCase {
    private struct Shared: Decodable {
        struct Sample: Decodable { let kind: String?; let value: [String] }
        let kinds: [String]
        let itemTypes: [String]
        let detect: [Sample]
    }

    private func shared() throws -> Shared {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { url.deleteLastPathComponent() }
        return try JSONDecoder().decode(Shared.self, from: Data(contentsOf: url.appendingPathComponent("testdata/field-kinds.json")))
    }

    private func sample(_ kind: String) throws -> String {
        try XCTUnwrap(shared().detect.first { $0.kind == kind }).value.joined()
    }

    func testKindsAreTheSharedList() throws {
        XCTAssertEqual(FieldKind.all.map(\.id), try shared().kinds)
        XCTAssertEqual(FieldKind.itemTypes.map(\.id), try shared().itemTypes)
    }

    func testDetectsTheSharedSamples() throws {
        for s in try shared().detect {
            XCTAssertEqual(FieldValue.detect(s.value.joined()), s.kind, s.value.joined())
        }
    }

    func testSearch() {
        XCTAssertLessThanOrEqual(FieldKind.search("").count, 8)
        XCTAssertEqual(FieldKind.search("google service").map(\.id), ["gcp_service_account"])
        XCTAssertTrue(FieldKind.search("contrasena").contains { $0.id == "password" })
        XCTAssertTrue(FieldKind.search("zzz").isEmpty)
    }

    func testPartsRoundTrip() throws {
        var aws = try XCTUnwrap(FieldValue.parts(of: "export AWS_ACCESS_KEY_ID=a\nexport AWS_SECRET_ACCESS_KEY=\"b\"", kind: "aws_credentials"))
        aws["region"] = "eu-west-1"
        XCTAssertEqual(FieldValue.format(aws, kind: "aws_credentials"), "[default]\naws_access_key_id = a\naws_secret_access_key = b\nregion = eu-west-1\n")
        XCTAssertEqual(FieldValue.parts(of: "[p]\naws_access_key_id=a\naws_secret_access_key=b", kind: "aws_credentials")?["profile"], "p")

        let azure = FieldValue.format(try XCTUnwrap(FieldValue.parts(of: #"{"appId":"a","displayName":"ci","password":"p","tenant":"t"}"#, kind: "azure_credentials")), kind: "azure_credentials")
        let object = try JSONSerialization.jsonObject(with: Data(azure.utf8)) as? [String: String]
        XCTAssertEqual(object, ["displayName": "ci", "clientId": "a", "clientSecret": "p", "tenantId": "t"])

        let wifi = ["ssid": "a;b:c\\d", "password": "p,\"q", "security": "WPA"]
        XCTAssertEqual(FieldValue.parts(of: FieldValue.format(wifi, kind: "wifi"), kind: "wifi"), wifi)

        XCTAssertEqual(FieldValue.format([:], kind: "wifi"), "")
        XCTAssertNil(FieldValue.parts(of: "free text", kind: "aws_credentials"))
    }

    func testSummaries() throws {
        XCTAssertEqual(FieldValue.summary(of: try sample("gcp_service_account"), kind: "gcp_service_account").map(\.name), ["client_email", "project_id", "private_key_id"])
        XCTAssertEqual(FieldValue.summary(of: try sample("connection_string"), kind: "connection_string").map(\.value), ["db.example.com:5432", "main"])
        XCTAssertEqual(FieldValue.summary(of: try sample("kubeconfig"), kind: "kubeconfig").map(\.value), ["https://k8s.example.com", "demo"])
        XCTAssertEqual(FieldValue.summary(of: try sample("jwt"), kind: "jwt").map(\.value), ["https://issuer.example", "2027-01-15 08:00 UTC"])
        XCTAssertTrue(FieldValue.summary(of: "broken", kind: "jwt").isEmpty)
    }

    func testKindAndFilesSurviveASave() throws {
        let png = Attachment(name: "a.png", type: "image/png", content: Data([0x89, 0]))
        var item = try ItemData.fromJson(#"{"type":"note","title":"t","customFields":[{"label":"E","value":"A=1","hidden":true,"kind":"env"},{"label":"Old","value":"x","hidden":false}],"attachments":[{"name":"loose","type":"","size":1,"data":"eA==","extra":1}]}"#)
        XCTAssertEqual(item.customFields[0].fieldKind.id, "env")
        XCTAssertEqual(item.customFields[1].fieldKind.id, "text")

        // Untouched attachments stay exactly as they were.
        XCTAssertTrue(try item.toJson().contains("\"extra\":1"))
        XCTAssertFalse(try item.toJson().contains("\"kind\":\"\""))

        item.customFields.append(CustomField(label: "Firma", value: "a.png", hidden: false, kind: "image"))
        item.attachments.append(png)
        let saved = try ItemData.fromJson(item.toJson())
        XCTAssertEqual(saved.customFields, item.customFields)
        XCTAssertEqual(saved.attachments, item.attachments)
        XCTAssertEqual(saved.looseAttachments.map(\.name), ["loose"])
        XCTAssertNil(png.text)

        item.attachments = []
        XCTAssertEqual(try ItemData.fromJson(item.toJson()).attachments, [])
    }

    func testUniqueName() {
        XCTAssertEqual(Attachment.uniqueName("a.png", taken: ["a.png", "a (2).png"]), "a (3).png")
        XCTAssertEqual(Attachment.uniqueName("a", taken: []), "a")
    }

    func testFaviconHost() {
        XCTAssertEqual(Favicon.host(of: "https://www.GitHub.com/login"), "www.github.com")
        XCTAssertEqual(Favicon.host(of: "github.com"), "github.com")
        for none in ["", "localhost:8080", "http://192.168.1.10/x", "http://[fe80::1]/", "nas.local", "router.lan", "db.internal", "android://abc", "not a url"] {
            XCTAssertNil(Favicon.host(of: none), none)
        }
    }
}
