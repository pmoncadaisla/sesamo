import XCTest
@testable import MasPasswordCore

final class ScreenshotTests: XCTestCase {
    /// Lines one under the other, as in a form.
    private func form(_ texts: String..., width: Double = 0.3) -> ScreenshotDraft {
        ScreenshotDraft(lines: texts.enumerated().map { ScreenshotLine($1, x: 0.3, y: 0.3 + 0.04 * Double($0), width: width, height: 0.02) })
    }

    // What the recogniser returns for a real page cut at its right side, with
    // the Cyrillic letters it slips in.
    private let atlassian: [ScreenshotLine] = [
        .init("º admin.atlassian.com/o/e5a1c0de-1234-4abc-8def-0123456789ab/api-keys", x: 0.072, y: 0.009, width: 0.842, height: 0.025),
        .init("G Q Github O Work", x: 0.069, y: 0.062, width: 0.368, height: 0.023),
        .init("Jenkins", x: 0.464, y: 0.064, width: 0.111, height: 0.022),
        .init("• gcр", x: 0.619, y: 0.068, width: 0.065, height: 0.017),
        .init("- Grafana", x: 0.835, y: 0.065, width: 0.114, height: 0.019),
        .init("Сорy АРІ key", x: 0.625, y: 0.365, width: 0.275, height: 0.043),
        .init("Copy your API key and save it s", x: 0.625, y: 0.419, width: 0.371, height: 0.028),
        .init("you're done with this step.", x: 0.622, y: 0.448, width: 0.313, height: 0.028),
        .init("We recommend these best pract", x: 0.615, y: 0.510, width: 0.381, height: 0.028),
        .init("• Only share your API key w", x: 0.663, y: 0.538, width: 0.333, height: 0.028),
        .init("• Save your API key in a pas", x: 0.663, y: 0.572, width: 0.333, height: 0.028),
        .init("Organization ID", x: 0.625, y: 0.632, width: 0.165, height: 0.023),
        .init("e5a1c0de-1234-4abc-8def-01234", x: 0.632, y: 0.674, width: 0.364, height: 0.025),
        .init("АРІkey", x: 0.625, y: 0.748, width: 0.086, height: 0.023),
        .init("АBСDE3xFfGH08IJKL5mNo91", x: 0.636, y: 0.793, width: 0.361, height: 0.023),
        .init("A Save your API key somewhe", x: 0.621, y: 0.840, width: 0.377, height: 0.044),
    ]

    func testReadsAPageWithAnApiKey() {
        let d = ScreenshotDraft(lines: atlassian)
        XCTAssertEqual(d.type, "api_token")
        XCTAssertEqual(d.site, "Atlassian")
        XCTAssertEqual(d.url, "https://admin.atlassian.com/o/e5a1c0de-1234-4abc-8def-0123456789ab/api-keys")
        XCTAssertEqual(d.fields.map(\.label), ["Organization ID", "API key"])
        // The identifier is cut in the picture but whole in the address.
        XCTAssertEqual(d.fields[0].value, "e5a1c0de-1234-4abc-8def-0123456789ab")
        XCTAssertFalse(d.fields[0].isCut)
        XCTAssertEqual(d.fields[1].value, "ABCDE3xFfGH08IJKL5mNo91")
        XCTAssertTrue(d.fields[1].value.allSatisfy(\.isASCII))
        XCTAssertEqual(d.fields[1].kind, "api_token")
        XCTAssertTrue(d.fields[1].isCut)
    }

    func testReadsALogin() {
        let d = form("Email", "ana@example.com", "Password", "Tr0ub4dor&3", "Confirm", "Forgot password?")
        XCTAssertEqual(d.type, "login")
        XCTAssertEqual(d.fields.map(\.role), [.username, .password])
        XCTAssertEqual(d.fields.map(\.value), ["ana@example.com", "Tr0ub4dor&3"])
        XCTAssertFalse(d.fields.contains(where: \.isCut))
    }

    func testIgnoresMasksButtonsAndProse() {
        XCTAssertTrue(form("Password", "••••••••").isEmpty)
        XCTAssertTrue(form("API key", "Copy").isEmpty)
        XCTAssertTrue(form("Copy API key", "Copy your API key and save it").isEmpty)
        XCTAssertTrue(form("Welcome back", "Choose a plan", "Settings").isEmpty)
    }

    func testReadsValuesInTheSameLine() {
        let one = form("API_KEY=abc123def456", "Client ID: 42-aa")
        XCTAssertEqual(one.fields.map(\.value), ["abc123def456", "42-aa"])
        XCTAssertEqual(one.fields.map(\.kind), ["api_token", "text"])
        let table = ScreenshotDraft(lines: [
            .init("Usuario", x: 0.1, y: 0.4, width: 0.1, height: 0.02), .init("ana", x: 0.4, y: 0.401, width: 0.05, height: 0.018),
            .init("Contraseña", x: 0.1, y: 0.45, width: 0.12, height: 0.02), .init("s3creta", x: 0.4, y: 0.451, width: 0.08, height: 0.018),
        ])
        XCTAssertEqual(table.fields.map(\.value), ["ana", "s3creta"])
        XCTAssertEqual(table.type, "login")
    }

    func testJoinsCredentialsOfSeveralParts() {
        let d = form("Access key ID", "AKIAIOSFODNN7EXAMPLE", "Secret access key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        XCTAssertEqual(d.type, "aws_credentials")
        XCTAssertEqual(FieldValue.parts(of: d.fields[0].value, kind: "aws_credentials")?["accessKeyId"], "AKIAIOSFODNN7EXAMPLE")
        let wifi = form("SSID", "casa", "Password", "hunter22")
        XCTAssertEqual(wifi.type, "wifi")
    }

    func testAKeyInSeveralLines() {
        let d = ScreenshotDraft(lines: [
            .init("Token", x: 0.1, y: 0.4, width: 0.1, height: 0.02),
            .init("abcdefghij0123456789ABCDEFGHIJ", x: 0.1, y: 0.43, width: 0.6, height: 0.02),
            .init("klmno98765", x: 0.1, y: 0.455, width: 0.2, height: 0.02),
            .init("Expires in 30 days", x: 0.1, y: 0.48, width: 0.3, height: 0.02),
        ])
        XCTAssertEqual(d.fields.map(\.value), ["abcdefghij0123456789ABCDEFGHIJklmno98765"])
    }

    func testAddress() {
        func url(_ text: String, y: Double = 0.02, width: Double = 0.4) -> String {
            ScreenshotDraft(lines: [.init(text, x: 0.1, y: y, width: width, height: 0.02)]).url
        }
        XCTAssertEqual(url("console.example.co.uk/keys?token=abc#x"), "https://console.example.co.uk/keys")
        XCTAssertEqual(ScreenshotDraft(lines: [.init("console.example.co.uk/keys", x: 0.1, y: 0.02, width: 0.4, height: 0.02)]).site, "Example")
        XCTAssertEqual(url("example.com/a/very/lo", width: 0.9), "https://example.com")
        XCTAssertEqual(url("ana@example.com"), "")
        XCTAssertEqual(url("see example.com for more", y: 0.6), "")
        XCTAssertEqual(url("config.json"), "")
    }

    func testTypedItemsKeepTheirTypeAndAddress() throws {
        let item = ItemData(type: ItemData.typeApiKey, title: "Atlassian", url: "https://admin.atlassian.com",
                            customFields: [CustomField(label: "API key", value: "x", hidden: true, kind: "api_token")])
        let back = try ItemData.fromJson(item.toJson())
        XCTAssertEqual(back.type, "api_token")
        XCTAssertEqual(back.url, "https://admin.atlassian.com")
        XCTAssertEqual(back.customFields, item.customFields)
        XCTAssertEqual(ItemData(type: "email").type, "login")
    }
}
