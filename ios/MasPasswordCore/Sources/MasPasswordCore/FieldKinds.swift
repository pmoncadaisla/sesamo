import Foundation

/// The kinds a custom field can have and how to recognise one from a pasted
/// value. Mirrors web/fieldkinds.js; testdata/field-kinds.json keeps both, and
/// the Go client, in step.
///
/// A kind is only a hint next to the value. A field without one (saved by an
/// older client) is plain text or, if hidden, a password. For files the value
/// is the name of the attachment that has the content.
public struct FieldKind: Identifiable, Hashable, Sendable {
    public enum Group: String, CaseIterable, Sendable { case basic, files, cloud, dev, other }

    public struct Part: Hashable, Sendable {
        public let name: String
        public let label: String
        public let secret: Bool
    }

    public let id: String
    public let group: Group
    /// SF Symbol.
    public let icon: String
    public let es: String
    public let en: String
    public let keywords: String
    /// Offered before searching.
    public let common: Bool
    /// Hidden by default.
    public let secret: Bool
    public let multiline: Bool
    public let isFile: Bool
    /// Too ordinary to interrupt somebody writing notes.
    public let weak: Bool
    /// Extension of the file it is saved as.
    public let ext: String
    public let parts: [Part]

    private init(_ id: String, _ group: Group, _ icon: String, _ es: String, _ en: String, _ keywords: String = "",
                 common: Bool = false, secret: Bool = false, multiline: Bool = false, isFile: Bool = false,
                 weak: Bool = false, ext: String = "", parts: [(String, String, Bool)] = []) {
        self.id = id
        self.group = group
        self.icon = icon
        self.es = es
        self.en = en
        self.keywords = keywords
        self.common = common
        self.secret = secret
        self.multiline = multiline
        self.isFile = isFile
        self.weak = weak
        self.ext = ext
        self.parts = parts.map { Part(name: $0.0, label: $0.1, secret: $0.2) }
    }

    public static let all: [FieldKind] = [
        .init("text", .basic, "textformat", "Texto", "Text", common: true),
        .init("password", .basic, "key", "Contraseña o secreto", "Password or secret", "clave pin", common: true, secret: true),
        .init("multiline", .basic, "note.text", "Texto largo", "Long text", "multilinea parrafo notas", common: true, multiline: true, ext: "txt"),
        .init("url", .basic, "globe", "Dirección web", "Web address", "url enlace link", common: true, weak: true),
        .init("file", .files, "paperclip", "Fichero", "File", "archivo adjunto p12 pdf attachment", common: true, isFile: true),
        .init("image", .files, "photo", "Imagen", "Image", "foto png jpg firma captura photo", common: true, isFile: true),
        .init("email", .basic, "envelope", "Correo", "Email", weak: true),
        .init("phone", .basic, "phone", "Teléfono", "Phone", "movil mobile"),
        .init("date", .basic, "calendar", "Fecha", "Date", "caducidad expiry"),
        .init("json", .files, "curlybraces", "Fichero JSON", "JSON file", "config", common: true, secret: true, multiline: true, ext: "json"),
        .init("env", .files, "terminal", "Variables de entorno (.env)", "Environment variables (.env)", "dotenv", secret: true, multiline: true, ext: "env"),
        .init("certificate", .files, "checkmark.shield", "Certificado (PEM)", "Certificate (PEM)", "x509 tls ssl crt", multiline: true, ext: "pem"),
        .init("gcp_service_account", .cloud, "cloud", "Cuenta de servicio de GCP", "GCP service account", "google cloud service account sa json key", secret: true, multiline: true, ext: "json"),
        .init("aws_credentials", .cloud, "cloud", "Credenciales de AWS", "AWS credentials", "amazon s3 access key scaleway ovh", secret: true, ext: "ini",
              parts: [("accessKeyId", "Access key ID", false), ("secretAccessKey", "Secret access key", true), ("sessionToken", "Session token", true), ("region", "Region", false)]),
        .init("azure_credentials", .cloud, "cloud", "Credenciales de Azure", "Azure credentials", "microsoft entra service principal", secret: true, ext: "json",
              parts: [("tenantId", "Tenant ID", false), ("clientId", "Client ID", false), ("clientSecret", "Client secret", true), ("subscriptionId", "Subscription ID", false)]),
        .init("kubeconfig", .cloud, "cloud", "Kubeconfig", "Kubeconfig", "kubernetes k8s cluster", secret: true, multiline: true, ext: "yaml"),
        .init("api_token", .dev, "key", "Token o clave de API", "API key or token", "github gitlab slack stripe openai anthropic bearer pat webhook", secret: true),
        .init("ssh_private_key", .dev, "terminal", "Clave privada SSH", "SSH private key", "openssh id_ed25519 id_rsa", secret: true, multiline: true, ext: "key"),
        .init("ssh_public_key", .dev, "terminal", "Clave pública SSH", "SSH public key", "authorized_keys", multiline: true, ext: "pub"),
        .init("private_key", .dev, "lock", "Clave privada (PEM)", "Private key (PEM)", "rsa ec tls github app", secret: true, multiline: true, ext: "pem"),
        .init("pgp_key", .dev, "lock", "Clave PGP", "PGP key", "gpg", secret: true, multiline: true, ext: "asc"),
        .init("jwt", .dev, "key", "Token JWT", "JWT", "bearer", secret: true, multiline: true, ext: "jwt"),
        .init("connection_string", .dev, "cylinder", "Cadena de conexión", "Connection string", "base de datos database postgres mysql mongodb redis dsn", secret: true),
        .init("iban", .other, "building.columns", "IBAN", "IBAN", "banco cuenta bank account"),
        .init("wifi", .other, "wifi", "Red wifi", "Wi-Fi network", "wlan ssid router", secret: true,
              parts: [("ssid", "SSID", false), ("password", "Password", true), ("security", "Security", false)]),
        .init("seed_phrase", .other, "lock", "Frase de recuperación", "Recovery phrase", "seed wallet cripto codigos backup codes", secret: true, multiline: true, ext: "txt"),
    ]

    private static let byId = Dictionary(uniqueKeysWithValues: all.map { ($0.id, $0) })

    public static func with(id: String) -> FieldKind? { byId[id] }
    public static var text: FieldKind { byId["text"]! }
    public static var password: FieldKind { byId["password"]! }

    /// Text and password are what a field without a kind already is.
    public var isPlain: Bool { id == "text" || id == "password" }

    /// Everything but the basic kinds can also be the type of an item, whose
    /// first field is then of that kind.
    public var isItemType: Bool { group != .basic }
    public static let itemTypes: [FieldKind] = all.filter(\.isItemType)
    public static func itemType(_ type: String) -> FieldKind? { with(id: type).flatMap { $0.isItemType ? $0 : nil } }

    /// Kinds matching every word of the query, in any language.
    public static func search(_ query: String, in kinds: [FieldKind] = all) -> [FieldKind] {
        let words = fold(query).split(whereSeparator: \.isWhitespace)
        if words.isEmpty { return kinds.filter(\.common) }
        return kinds.filter { k in
            let hay = fold([k.id, k.es, k.en, k.keywords].joined(separator: " "))
            return words.allSatisfy { hay.contains($0) }
        }
    }

    private static func fold(_ s: String) -> String {
        s.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en")).lowercased()
    }
}

extension CustomField {
    public var fieldKind: FieldKind {
        FieldKind.with(id: kind) ?? (hidden ? .password : .text)
    }
}

// MARK: - Detection

public enum FieldValue {
    /// What a login keeps in its own field rather than in a custom one.
    public static let totp = "totp"

    /// Id of the kind a value clearly is, or nil.
    public static func detect(_ raw: String) -> String? {
        let s = trim(raw)
        if s.isEmpty || s.utf8.count > 1024 * 1024 { return nil }

        if matches(s, "^(?i)otpauth://") { return totp }
        if s.hasPrefix("{") || s.hasPrefix("[") {
            if let list = json(s) as? [Any] { return list.isEmpty ? nil : "json" }
            if let o = json(s) as? [String: Any] {
                if o["type"] as? String == "service_account", o["private_key"] != nil, o["client_email"] != nil { return "gcp_service_account" }
                if parseAws(s) != nil { return "aws_credentials" }
                if parseAzure(s) != nil { return "azure_credentials" }
                return o.isEmpty ? nil : "json"
            }
        }
        if s.contains("-----BEGIN OPENSSH PRIVATE KEY-----") { return "ssh_private_key" }
        if matches(s, "-----BEGIN PGP [A-Z ]+-----") { return "pgp_key" }
        if matches(s, "-----BEGIN ([A-Z]+ )?PRIVATE KEY-----") { return "private_key" }
        if s.contains("-----BEGIN CERTIFICATE-----") { return "certificate" }
        if matches(s, "(?m)^kind:\\s*Config\\s*$"), matches(s, "(?m)^clusters:") { return "kubeconfig" }
        if parseAws(s) != nil { return "aws_credentials" }
        if parseWifi(s) != nil { return "wifi" }

        let lines = contentLines(s, comments: "#")
        if lines.count > 1 {
            return lines.allSatisfy { matches($0, "^(export\\s+)?[A-Za-z_][A-Za-z0-9_]*=.*$") } ? "env" : nil
        }
        if matches(s, "^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\\S+|sk-(ssh|ecdsa)-\\S+) AAAA[A-Za-z0-9+/=]+( .*)?$") { return "ssh_public_key" }
        if isIban(s) { return "iban" }
        if s.contains(where: \.isWhitespace) { return nil }
        if matches(s, "^eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$") { return "jwt" }
        if matches(s, apiToken) { return "api_token" }
        if matches(s, "^(?i)(postgres(ql)?|mysql|mariadb|mongodb(\\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse|cockroachdb|nats)://\\S+$") { return "connection_string" }
        if matches(s, "^(?i)https?://[^\\s/]+\\.\\S+$") { return "url" }
        if matches(s, "^[^\\s@:/]+@[^\\s@:/]+\\.[A-Za-z]{2,}$") { return "email" }
        return nil
    }

    private static let apiToken = "^(" + [
        "gh[pousr]_[A-Za-z0-9]{30,}", "github_pat_[A-Za-z0-9_]{40,}", "glpat-[A-Za-z0-9_-]{20,}",
        "xox[abeoprs]-[A-Za-z0-9_-]{20,}", "xapp-[A-Za-z0-9_-]{20,}", "https://hooks\\.slack\\.com/\\S+",
        "[srp]k_(live|test)_[A-Za-z0-9]{16,}", "whsec_[A-Za-z0-9+/=]{20,}",
        "sk-[A-Za-z0-9_-]{20,}", "AIza[A-Za-z0-9_-]{35}", "ya29\\.[A-Za-z0-9_.-]{20,}", "GOCSPX-[A-Za-z0-9_-]{20,}",
        "npm_[A-Za-z0-9]{36}", "pypi-[A-Za-z0-9_-]{40,}", "SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}",
        "hf_[A-Za-z0-9]{30,}", "dop_v1_[a-f0-9]{64}", "lin_api_[A-Za-z0-9]{30,}",
        "ssk_[A-Za-z0-9_-]{20,}", "[0-9]{8,12}:[A-Za-z0-9_-]{35}",
    ].joined(separator: "|") + ")$"

    private static func isIban(_ s: String) -> Bool {
        let c = s.replacingOccurrences(of: "[ -]", with: "", options: .regularExpression).uppercased()
        guard matches(c, "^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$") else { return false }
        var mod = 0
        for ch in c.dropFirst(4) + c.prefix(4) {
            guard let n = Int(String(ch), radix: 36) else { return false }
            mod = (mod * (n > 9 ? 100 : 10) + n) % 97
        }
        return mod == 1
    }

    // MARK: Parts

    // The value is always the native format of the tool that reads it, so
    // copying it gives something usable as it is.

    /// The parts of a value, or nil when it is not in the format of its kind.
    /// They may include names the kind does not show, to be handed back to
    /// `format` untouched.
    public static func parts(of value: String, kind: String) -> [String: String]? {
        let s = trim(value)
        switch kind {
        case "aws_credentials": return parseAws(s)
        case "azure_credentials": return parseAzure(s)
        case "wifi": return parseWifi(s)
        default: return nil
        }
    }

    /// The value for some parts; empty when none is filled in.
    public static func format(_ p: [String: String], kind: String) -> String {
        guard let k = FieldKind.with(id: kind), k.parts.contains(where: { !(p[$0.name] ?? "").isEmpty }) else { return "" }
        func v(_ name: String) -> String { p[name] ?? "" }
        switch kind {
        case "aws_credentials":
            var lines = ["[\(v("profile").isEmpty ? "default" : v("profile"))]",
                         "aws_access_key_id = \(v("accessKeyId"))", "aws_secret_access_key = \(v("secretAccessKey"))"]
            if !v("sessionToken").isEmpty { lines.append("aws_session_token = \(v("sessionToken"))") }
            if !v("region").isEmpty { lines.append("region = \(v("region"))") }
            return lines.joined(separator: "\n") + "\n"
        case "azure_credentials":
            var o = (json(v(restKey)) as? [String: Any]) ?? [:]
            for name in ["clientId", "clientSecret", "tenantId"] { o[name] = v(name) }
            if !v("subscriptionId").isEmpty { o["subscriptionId"] = v("subscriptionId") }
            return jsonText(o)
        case "wifi":
            func q(_ s: String) -> String { s.replacingOccurrences(of: "([\\\\;,:\"])", with: "\\\\$1", options: .regularExpression) }
            let security = v("security").isEmpty ? (v("password").isEmpty ? "nopass" : "WPA") : v("security")
            let hidden = v("hiddenNetwork").isEmpty ? "" : "H:\(q(v("hiddenNetwork")));"
            return "WIFI:T:\(q(security));S:\(q(v("ssid")));P:\(q(v("password")));\(hidden);"
        default:
            return ""
        }
    }

    private static let restKey = "rest"

    // Anything with a key this does not know is left alone: turning it into
    // parts would drop that key when saving.
    private static func parseAws(_ s: String) -> [String: String]? {
        var out: [String: String] = [:]
        if s.hasPrefix("{") {
            let names = ["AccessKeyId": "accessKeyId", "SecretAccessKey": "secretAccessKey", "SessionToken": "sessionToken", "Region": "region",
                         "Expiration": "", "UserName": "", "Status": "", "CreateDate": "", "Version": ""]
            guard var o = json(s) as? [String: Any] else { return nil }
            o = (o["AccessKey"] as? [String: Any]) ?? (o["Credentials"] as? [String: Any]) ?? o
            for (k, v) in o {
                guard let name = names[k] else { return nil }
                if !name.isEmpty, !(v is NSNull) { out[name] = "\(v)" }
            }
        } else {
            let names = ["aws_access_key_id": "accessKeyId", "aws_secret_access_key": "secretAccessKey", "aws_session_token": "sessionToken",
                         "region": "region", "aws_region": "region", "aws_default_region": "region"]
            let lines = contentLines(s, comments: "#;")
            if lines.count == 2, matches(lines[0], "^(?i)\u{FEFF}?access key id,secret access key$") {
                let cells = lines[1].split(separator: ",", omittingEmptySubsequences: false).map(String.init)
                guard cells.count == 2 else { return nil }
                out = ["accessKeyId": cells[0], "secretAccessKey": cells[1]]
            } else {
                for (i, line) in lines.enumerated() {
                    if i == 0, line.hasPrefix("["), line.hasSuffix("]"), line.count > 2 {
                        out["profile"] = trim(String(line.dropFirst().dropLast()))
                        continue
                    }
                    guard let m = groups(line, "^(?:export\\s+)?([A-Za-z0-9_]+)\\s*=\\s*(.*)$"), let name = names[m[1].lowercased()] else { return nil }
                    var value = m[2]
                    if value.count > 1, let q = value.first, q == "\"" || q == "'", value.last == q { value = String(value.dropFirst().dropLast()) }
                    out[name] = value
                }
            }
        }
        return (out["accessKeyId"] ?? "").isEmpty || (out["secretAccessKey"] ?? "").isEmpty ? nil : out
    }

    private static func parseAzure(_ s: String) -> [String: String]? {
        let names = ["tenantId": "tenantId", "tenant": "tenantId", "clientId": "clientId", "appId": "clientId",
                     "clientSecret": "clientSecret", "password": "clientSecret", "subscriptionId": "subscriptionId"]
        guard let o = json(s) as? [String: Any] else { return nil }
        var out: [String: String] = [:]
        var rest: [String: Any] = [:]
        for (k, v) in o {
            if let name = names[k] { out[name] = v is NSNull ? "" : "\(v)" } else { rest[k] = v }
        }
        guard ["tenantId", "clientId", "clientSecret"].allSatisfy({ !(out[$0] ?? "").isEmpty }) else { return nil }
        if !rest.isEmpty { out[restKey] = jsonText(rest) }
        return out
    }

    private static func parseWifi(_ s: String) -> [String: String]? {
        guard s.lowercased().hasPrefix("wifi:") else { return nil }
        let names: [Character: String] = ["S": "ssid", "P": "password", "T": "security", "H": "hiddenNetwork"]
        var out: [String: String] = [:]
        var key: Character?
        var value = ""
        var escaped = false
        for ch in s.dropFirst(5) {
            if escaped { value.append(ch); escaped = false; continue }
            switch ch {
            case "\\": escaped = true
            case ":" where key == nil && value.count == 1:
                key = Character(value.uppercased())
                value = ""
            case ";":
                if let key, let name = names[key] { out[name] = value }
                key = nil
                value = ""
            default: value.append(ch)
            }
        }
        return (out["ssid"] ?? "").isEmpty ? nil : out
    }

    // MARK: Summary

    /// What identifies a value without revealing it.
    public static func summary(of value: String, kind: String) -> [(name: String, value: String)] {
        let s = trim(value)
        func pick(_ o: Any?, _ names: [String]) -> [(name: String, value: String)] {
            guard let o = o as? [String: Any] else { return [] }
            return names.compactMap { n in (o[n] as? String).flatMap { $0.isEmpty ? nil : (n, $0) } }
        }
        switch kind {
        case "gcp_service_account":
            return pick(json(s), ["client_email", "project_id", "private_key_id"])
        case "kubeconfig":
            return [("server", "(?m)^\\s*server:\\s*(\\S+)"), ("current-context", "(?m)^current-context:\\s*(\\S+)")]
                .compactMap { name, re in groups(s, re).map { (name, $0[1]) } }
        case "jwt":
            let segments = s.split(separator: ".", omittingEmptySubsequences: false)
            guard segments.count == 3 else { return [] }
            var b64 = segments[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            b64 += String(repeating: "=", count: (4 - b64.count % 4) % 4)
            guard let data = Data(base64Encoded: b64), let claims = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [] }
            var out = pick(claims, ["iss"])
            if let exp = (claims["exp"] as? NSNumber)?.doubleValue {
                let f = DateFormatter()
                f.locale = Locale(identifier: "en_US_POSIX")
                f.timeZone = TimeZone(identifier: "UTC")
                f.dateFormat = "yyyy-MM-dd HH:mm 'UTC'"
                out.append(("exp", f.string(from: Date(timeIntervalSince1970: exp))))
            }
            return out
        case "connection_string":
            guard let m = groups(s, "^[A-Za-z0-9_+]+://(?:[^@/]*@)?([^/?\\s@]+)(?:/([^?\\s]*))?") else { return [] }
            return [("host", m[1]), ("database", m[2])].filter { !$0.1.isEmpty }
        default:
            return []
        }
    }

    // MARK: Helpers

    private static func trim(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }

    private static func contentLines(_ s: String, comments: String) -> [String] {
        s.components(separatedBy: .newlines).map(trim).filter { line in
            guard let first = line.first else { return false }
            return !comments.contains(first)
        }
    }

    private static func json(_ s: String) -> Any? {
        s.data(using: .utf8).flatMap { try? JSONSerialization.jsonObject(with: $0) }
    }

    private static func jsonText(_ o: [String: Any]) -> String {
        (try? JSONSerialization.data(withJSONObject: o, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]))
            .flatMap { String(data: $0, encoding: .utf8) } ?? ""
    }

    private static func matches(_ s: String, _ pattern: String) -> Bool {
        s.range(of: pattern, options: .regularExpression) != nil
    }

    /// Captured groups of the first match; those that did not take part are "".
    private static func groups(_ s: String, _ pattern: String) -> [String]? {
        guard let re = try? NSRegularExpression(pattern: pattern),
              let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) else { return nil }
        return (0..<m.numberOfRanges).map { Range(m.range(at: $0), in: s).map { String(s[$0]) } ?? "" }
    }
}

// MARK: - Files

extension Attachment {
    /// Limits shared with web/attachments.js.
    public static let maxBytes = 2 * 1024 * 1024
    public static let maxPerItem = 5

    public init(name: String, type: String, content: Data) {
        self.init(name: name, type: type, size: Int64(content.count), data: content.base64EncodedString())
    }

    public var content: Data? { Data(base64Encoded: data) }

    /// The content as text, or nil when it is not UTF-8 text.
    public var text: String? {
        content.flatMap { String(data: $0, encoding: .utf8) }.flatMap { $0.contains("\0") ? nil : $0 }
    }

    /// A name not in `taken`: "a.png" becomes "a (2).png".
    public static func uniqueName(_ name: String, taken: Set<String>) -> String {
        let ext = (name as NSString).pathExtension
        let base = ext.isEmpty ? name : (name as NSString).deletingPathExtension
        var out = name
        var n = 2
        while taken.contains(out) {
            out = "\(base) (\(n))" + (ext.isEmpty ? "" : ".\(ext)")
            n += 1
        }
        return out
    }
}

extension ItemData {
    /// Attachments shown on their own: those no file field refers to.
    public var looseAttachments: [Attachment] {
        let owned = Set(customFields.filter { $0.fieldKind.isFile }.map(\.value))
        return attachments.filter { !owned.contains($0.name) }
    }
}
