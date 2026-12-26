import Foundation

/// A line of text found in a screenshot. Positions go from 0 to 1 with the
/// origin at the top left.
public struct ScreenshotLine: Equatable, Sendable {
    public var text: String
    public var x: Double
    public var y: Double
    public var width: Double
    public var height: Double

    public init(_ text: String, x: Double, y: Double, width: Double, height: Double) {
        self.text = text
        self.x = x
        self.y = y
        self.width = width
        self.height = height
    }

    var maxX: Double { x + width }
    var maxY: Double { y + height }
    var midY: Double { y + height / 2 }
}

/// The item a screenshot seems to show: what is next to or under each label,
/// and the address of the page.
public struct ScreenshotDraft: Equatable, Sendable {
    public enum Role: Sendable { case username, password, custom }

    public struct Field: Equatable, Sendable {
        public var role: Role
        public var label: String
        public var value: String
        public var kind: String
        /// The text reaches the edge of the picture, so there may be more of it.
        public var isCut: Bool
        /// Where the value is, to show that part of the picture next to it.
        public var lines: [ScreenshotLine]
    }

    /// Type of the item: login, note or one of `FieldKind.itemTypes`.
    public var type = ItemData.typeLogin
    /// Name of the site, from its address.
    public var site = ""
    public var url = ""
    public var fields: [Field] = []

    public var isEmpty: Bool { url.isEmpty && fields.isEmpty }

    public init(lines raw: [ScreenshotLine]) {
        let lines = raw.map { line in
            var line = line
            line.text = Self.latin(line.text).trimmingCharacters(in: .whitespaces)
            return line
        }.sorted { ($0.y, $0.x) < ($1.y, $1.x) }

        let address = Self.address(in: lines)
        if let address {
            url = address.url
            site = address.site
        }
        fields = Self.fields(in: lines.enumerated().filter { $0.offset != address?.line }.map(\.element))
        completeFromAddress()
        joinParts()
        chooseType()
    }

    // MARK: Text

    /// The recogniser sometimes returns Cyrillic or Greek letters that look
    /// exactly like Latin ones, which would silently break a key.
    static func latin(_ s: String) -> String {
        String(s.map { lookalikes[$0] ?? $0 })
    }

    private static let lookalikes: [Character: Character] = {
        let from = "АВЕЅІЈКМНОРСТУХаеорсухѕіјԁһԛԝкт" + "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧοικ" + "–—‑‐"
        let to = "ABESIJKMHOPCTYXaeopcyxsijdhqwkT" + "ABEZHIKMNOPTYXoik" + "----"
        return Dictionary(uniqueKeysWithValues: zip(from, to))
    }()

    private static func groups(_ s: String, _ pattern: String) -> [String]? {
        guard let re = try? NSRegularExpression(pattern: pattern, options: .caseInsensitive),
              let m = re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) else { return nil }
        return (0..<m.numberOfRanges).map { Range(m.range(at: $0), in: s).map { String(s[$0]) } ?? "" }
    }

    private static func matches(_ s: String, _ pattern: String) -> Bool {
        s.range(of: pattern, options: [.regularExpression, .caseInsensitive]) != nil
    }

    // MARK: Address

    /// The address bar if there is one, or else a full address in the page.
    private static func address(in lines: [ScreenshotLine]) -> (line: Int, url: String, site: String)? {
        for (i, line) in lines.enumerated() {
            guard let m = groups(line.text, #"(?<![\w@.-])(https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,24})(:\d+)?(/\S*)?"#) else { continue }
            let (scheme, host, port, path) = (m[1], m[2].lowercased(), m[3], m[4])
            // Near the top a bare host is enough; further down it is just text.
            guard line.y < 0.2 ? scheme.isEmpty == false || path.isEmpty == false || line.y < 0.1 : !scheme.isEmpty else { continue }
            if path.isEmpty && scheme.isEmpty && matches(host, #"\.(json|js|ts|md|txt|png|jpe?g|pdf|py|go|html?|csv|sh|ya?ml|swift|env|pem|key)$"#) { continue }
            // The query is not part of where the item lives and may hold tokens.
            var kept = String(path.prefix { $0 != "?" && $0 != "#" })
            if reachesEdge(line) || kept.hasSuffix("…") || kept.hasSuffix("...") { kept = "" }
            return (i, "https://" + host + port + kept, siteName(host))
        }
        return nil
    }

    private static func siteName(_ host: String) -> String {
        let parts = host.split(separator: ".").map(String.init)
        var i = parts.count - 2
        if i > 0, parts[parts.count - 1].count == 2, ["co", "com", "org", "gov", "gob", "net", "ac", "edu"].contains(parts[i]) { i -= 1 }
        return parts[max(i, 0)].capitalized
    }

    private static func reachesEdge(_ line: ScreenshotLine) -> Bool { line.maxX >= 0.985 }

    // MARK: Labels and values

    private static let idWords = #"\b(id|ids|identifier|identificador|identifiant|name|nombre|nom|arn|account|cuenta|compte|organi[sz]ation|organizacion|project|proyecto|tenant|region|host|hostname|server|servidor|endpoint|port|puerto|database|base de datos|scopes?|url|ssid|red|network|security|seguridad)\b"#
    private static let secretWords = #"\b(api ?keys?|tokens?|secrets?|secreto|access key|private key|signing key|encryption key|licen[sc]e key|clave (de )?(api|acceso|secreta|privada|licencia)|cle (d )?api|jeton|webhook|bearer|credential)\b"#

    /// What a label announces, or nil when it is not one this knows.
    private static func meaning(of label: String) -> (role: Role, kind: String)? {
        var s = label.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: Locale(identifier: "en")).lowercased()
        s = s.replacingOccurrences(of: "[_'’*:-]+", with: " ", options: .regularExpression).trimmingCharacters(in: .whitespaces)
        // "АРІkey", "accesstoken": words the recogniser ran together.
        s = s.replacingOccurrences(of: "(?<=[a-z])(key|token|secret|id)\\b", with: " $1", options: .regularExpression)
        guard s.count <= 40, s.split(separator: " ").count <= 5 else { return nil }
        if matches(s, #"^(user ?name|user|login|usuario|nombre de usuario|utilisateur|nom d utilisateur|identifiant|(user ?name|usuario) (or|o) .*)$"#) { return (.username, "text") }
        if matches(s, #"^((your )?e ?mail( address)?|correo( electronico)?|adresse e ?mail|courriel)$"#) { return (.username, "email") }
        if matches(s, #"^((temporary |current |new |your |initial )?pass ?word|passcode|contrasena( temporal| nueva| actual)?|mot de passe)$"#) { return (.password, "password") }
        // "Secret access key ID" names the key; "Secret access key" is it.
        if matches(s, idWords) && (!matches(s, secretWords) || matches(s, #"\b(id|name|nombre|nom)$"#)) { return (.custom, matches(s, #"\burl$"#) ? "url" : "text") }
        if matches(s, secretWords) { return (.custom, "api_token") }
        return nil
    }

    /// The value in some text, or nil when it is prose, a button or a mask.
    private static func value(_ text: String, secret: Bool) -> String? {
        var words = text.split(separator: " ").map(String.init)
        // The icon of a copy or show button read as one or two more letters.
        if words.count > 1, words[0].count >= 8, words.last!.count <= 2 { words.removeLast() }
        guard let first = words.first else { return nil }
        if words.count > 1 {
            // A long key with a space the recogniser made up.
            guard secret, words.count <= 3, words.allSatisfy({ $0.count >= 6 && matches($0, "[0-9]") }) else { return nil }
        }
        let value = words.joined()
        if matches(value, #"^[•●∙·*.…○-]+$"#) { return nil }
        if words.count == 1, matches(first, #"^(copy|copiar|copier|show|mostrar|ver|hide|ocultar|edit|editar|delete|eliminar|regenerate|generate|generar|save|guardar|cancel|cancelar|done|close|cerrar|none|n/a|optional|opcional|required)$"#) { return nil }
        return value
    }

    private static func looksLikeKey(_ s: String) -> Bool {
        s.count >= 12 && !s.contains(" ") && matches(s, "[0-9]") && matches(s, "[a-z]") && !matches(s, "^https?:")
    }

    private static func fields(in lines: [ScreenshotLine]) -> [Field] {
        var used = Set<Int>()
        var out: [Field] = []

        func add(_ label: String, _ found: (role: Role, kind: String), _ value: String, _ at: [Int]) {
            used.formUnion(at)
            var (value, kind, role) = (value, found.kind, found.role)
            let cut = reachesEdge(lines[at.last!]) || value.hasSuffix("…") || value.hasSuffix("...")
            if cut { value = value.replacingOccurrences(of: #"(…|\.\.\.)$"#, with: "", options: .regularExpression) }
            // A second box with the same value is the confirmation of the first.
            if out.contains(where: { $0.value == value && $0.role == role && role != .custom }) { return }
            if out.contains(where: { $0.role == role && role != .custom }) { role = .custom }
            if role == .custom, let detected = FieldValue.detect(value), detected != FieldValue.totp, kind != "password" { kind = detected }
            out.append(Field(role: role, label: label, value: value, kind: kind, isCut: cut, lines: at.map { lines[$0] }))
        }

        for (i, line) in lines.enumerated() where !used.contains(i) {
            // "Client ID: abc" and "API_KEY=abc" in a single line.
            if let m = groups(line.text, #"^([^:=]{2,40}?)\s*[:=]\s*(\S.*)$"#), let found = meaning(of: m[1]),
               let value = value(m[2], secret: found.kind == "api_token") {
                add(m[1], found, value, [i])
                continue
            }
            let label = line.text.replacingOccurrences(of: #"[\s:*]+$"#, with: "", options: .regularExpression)
                .replacingOccurrences(of: "^API(?=(keys?|token)$)", with: "API ", options: [.regularExpression, .caseInsensitive])
            let known = meaning(of: label)
            guard known != nil || (label.count >= 2 && label.count <= 40 && label.split(separator: " ").count <= 4 && !looksLikeKey(label)) else { continue }

            let secret = known?.kind == "api_token"
            func fits(_ j: Int) -> String? {
                guard j != i, !used.contains(j), meaning(of: lines[j].text) == nil,
                      let value = value(lines[j].text, secret: secret) else { return nil }
                // Without a label this knows, only something that can be nothing else.
                return known != nil || looksLikeKey(value) ? value : nil
            }

            let right = lines.indices
                .filter { lines[$0].x >= line.maxX - 0.01 && abs(lines[$0].midY - line.midY) < 0.6 * max(line.height, lines[$0].height) }
                .min { lines[$0].x < lines[$1].x }
            let below = lines.indices
                .filter { lines[$0].y >= line.midY && lines[$0].y - line.maxY < 2.5 * line.height && lines[$0].x > line.x - 0.02 && lines[$0].x < line.x + 0.06 }
                .min { lines[$0].y < lines[$1].y }
            for j in [right, below].compactMap({ $0 }) {
                guard var value = fits(j) else { continue }
                var at = [j]
                // A long key goes on in the following lines of its box.
                if secret, value.count >= 24 {
                    for k in lines.indices where k > j && !used.contains(k) {
                        let (last, next) = (lines[at.last!], lines[k])
                        guard abs(next.x - last.x) < 0.01, next.y >= last.midY, next.y - last.maxY < 0.7 * last.height,
                              !next.text.contains(" "), meaning(of: next.text) == nil, matches(next.text, "[0-9]") || next.text.count > 16 else { continue }
                        value += next.text
                        at.append(k)
                    }
                }
                add(label, known ?? (.custom, "text"), value, at)
                break
            }
        }
        return out
    }

    // MARK: Putting it together

    /// Consoles often repeat an identifier in the address, whole.
    private mutating func completeFromAddress() {
        let segments = url.split(separator: "/").map(String.init).filter { $0.count >= 8 }
        for i in fields.indices where fields[i].isCut {
            // The last letter may be cut in half and read as another one.
            let start = fields[i].value.dropLast().lowercased()
            guard start.count >= 8, let whole = segments.first(where: { $0.lowercased().hasPrefix(start) }) else { continue }
            fields[i].value = whole
            fields[i].isCut = false
        }
    }

    /// Credentials made of several fields become a single one of their kind.
    private mutating func joinParts() {
        let recipes: [(kind: String, parts: [(name: String, label: String)])] = [
            ("aws_credentials", [("accessKeyId", "^access ?key( id)?$"), ("secretAccessKey", "^secret (access )?key$")]),
            ("azure_credentials", [("tenantId", #"(tenant|directory).*\bid"#), ("clientId", #"(client|application).*\bid"#), ("clientSecret", "^(client )?secret( value)?$")]),
            ("wifi", [("ssid", "^(ssid|network( name)?|red|nombre de la red)$"), ("password", "^(wi-?fi )?(password|contraseña|key|clave)$")]),
        ]
        for recipe in recipes {
            var values: [String: String] = [:]
            var taken: [Int] = []
            for part in recipe.parts {
                guard let i = fields.firstIndex(where: { Self.matches($0.label, part.label) }), !taken.contains(i) else { break }
                values[part.name] = fields[i].value
                taken.append(i)
            }
            guard taken.count == recipe.parts.count, let kind = FieldKind.with(id: recipe.kind) else { continue }
            let joined = Field(role: .custom, label: kind.en, value: FieldValue.format(values, kind: kind.id), kind: kind.id,
                               isCut: taken.contains { fields[$0].isCut }, lines: taken.flatMap { fields[$0].lines })
            fields = fields.indices.filter { !taken.contains($0) }.map { fields[$0] }
            fields.insert(joined, at: 0)
            return
        }
    }

    private mutating func chooseType() {
        if fields.contains(where: { $0.role == .password }) { return }
        if let main = fields.first(where: { FieldKind.itemType($0.kind) != nil }) {
            type = main.kind
        } else if !fields.isEmpty, !fields.contains(where: { $0.role == .username }) {
            type = ItemData.typeNote
        } else {
            return
        }
        for i in fields.indices { fields[i].role = .custom }
    }
}
