import Foundation

/// A custom field stored inside the encrypted blob: {label, value, hidden, kind}.
/// `kind` is empty in fields that are plain text or a password.
public struct CustomField: Equatable, Hashable, Sendable, Codable {
    public var label: String
    public var value: String
    public var hidden: Bool
    public var kind: String

    public init(label: String, value: String, hidden: Bool, kind: String = "") {
        self.label = label
        self.value = value
        self.hidden = hidden
        self.kind = kind
    }

    private enum CodingKeys: String, CodingKey { case label, value, hidden, kind }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        label = c.lenientString(.label)
        value = c.lenientString(.value)
        hidden = c.lenientBool(.hidden)
        kind = c.lenientString(.kind)
    }
}

/// An attachment stored INSIDE the encrypted blob (see web/attachments.js):
/// {name, type, size, data} where data is base64 without any "data:" prefix.
public struct Attachment: Equatable, Hashable, Sendable, Codable {
    public let name: String
    public let type: String
    public let size: Int64
    public let data: String

    public init(name: String, type: String, size: Int64, data: String) {
        self.name = name
        self.type = type
        self.size = size
        self.data = data
    }

    private enum CodingKeys: String, CodingKey { case name, type, size, data }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let rawName = c.lenientString(.name)
        name = rawName.isEmpty ? "file" : rawName
        type = c.lenientString(.type)
        size = c.lenientInt64(.size)
        data = c.lenientString(.data)
    }
}

/// Read-only display metadata of a passkey saved inside a login item by the
/// browser extension. The private key JWK stays untouched in `ItemData.raw`
/// and is preserved verbatim when `toJson()` merges edits.
public struct PasskeyInfo: Equatable, Hashable, Sendable, Codable {
    public let rpId: String
    public let userName: String
    public let userDisplayName: String
    public let createdAt: Int64?

    public init(rpId: String, userName: String = "", userDisplayName: String = "", createdAt: Int64? = nil) {
        self.rpId = rpId
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.createdAt = createdAt
    }

    private enum CodingKeys: String, CodingKey { case rpId, userName, userDisplayName, createdAt }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        rpId = c.lenientString(.rpId)
        userName = c.lenientString(.userName)
        userDisplayName = c.lenientString(.userDisplayName)
        let ts = c.lenientInt64(.createdAt, default: 0)
        createdAt = ts > 0 ? ts : nil
    }
}

/// The decrypted item JSON, matching `saveItem` in `web/app.js`.
/// Supports read AND write across every Sésamo type: `login`, `card`, `note`,
/// `identity` and the kinds in `FieldKind.itemTypes`. `toJson()` starts from the original `raw` JSON object
/// (when present) so unknown fields and embedded passkey private JWKs survive
/// edits untouched.
public struct ItemData: Equatable, Sendable {
    public var type: String
    public var title: String
    public var username: String
    public var password: String
    public var url: String
    public var notes: String
    public var totpSecret: String
    public var icon: String
    public var pwChangedAt: Int64?
    public var tags: [String]
    public var favorite: Bool
    public var customFields: [CustomField]
    public var attachments: [Attachment]
    public var passkey: PasskeyInfo?

    // Card fields (card_*)
    public var cardHolder: String
    public var cardNumber: String
    public var cardBrand: String
    public var cardExp: String
    public var cardCvv: String
    public var cardPin: String

    // Identity fields (id_*)
    public var idFullname: String
    public var idEmail: String
    public var idPhone: String
    public var idAddress: String
    public var idCompany: String

    /// The original decrypted JSON, untouched.
    public let raw: String

    public var isLogin: Bool { type == ItemData.typeLogin }
    public var isCard: Bool { type == ItemData.typeCard }
    public var isNote: Bool { type == ItemData.typeNote }
    public var isIdentity: Bool { type == ItemData.typeIdentity }
    public var hasPasskey: Bool { !(passkey?.rpId.isEmpty ?? true) }
    public var hasTotp: Bool { !totpSecret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    public var cardLast4: String {
        let digits = cardNumber.filter(\.isNumber)
        return String(digits.suffix(4))
    }

    public var subtitle: String {
        switch type {
        case Self.typeCard:
            let parts = [cardBrand, cardLast4.isEmpty ? "" : "•••• \(cardLast4)", cardHolder].filter { !$0.isEmpty }
            return parts.joined(separator: " · ")
        case Self.typeIdentity:
            if !idFullname.isEmpty { return idFullname }
            if !idEmail.isEmpty { return idEmail }
            return idCompany
        case Self.typeNote:
            return notes.split(separator: "\n", maxSplits: 1).first.map(String.init) ?? ""
        default:
            return username.isEmpty ? url : username
        }
    }

    public static let typeLogin = "login"
    public static let typeCard = "card"
    public static let typeNote = "note"
    public static let typeIdentity = "identity"
    public static let typeApiKey = "api_token"
    public static let knownTypes: Set<String> = Set([typeLogin, typeCard, typeNote, typeIdentity] + FieldKind.itemTypes.map(\.id))

    public enum ItemError: Error, Equatable {
        case notJsonObject
    }

    public init(
        type: String = ItemData.typeLogin,
        title: String = "",
        username: String = "",
        password: String = "",
        url: String = "",
        notes: String = "",
        totpSecret: String = "",
        icon: String = "",
        pwChangedAt: Int64? = nil,
        tags: [String] = [],
        favorite: Bool = false,
        customFields: [CustomField] = [],
        attachments: [Attachment] = [],
        passkey: PasskeyInfo? = nil,
        cardHolder: String = "",
        cardNumber: String = "",
        cardBrand: String = "",
        cardExp: String = "",
        cardCvv: String = "",
        cardPin: String = "",
        idFullname: String = "",
        idEmail: String = "",
        idPhone: String = "",
        idAddress: String = "",
        idCompany: String = "",
        raw: String = ""
    ) {
        self.type = Self.knownTypes.contains(type) ? type : Self.typeLogin
        self.title = title
        self.username = username
        self.password = password
        self.url = url
        self.notes = notes
        self.totpSecret = totpSecret
        self.icon = icon
        self.pwChangedAt = pwChangedAt
        self.tags = tags
        self.favorite = favorite
        self.customFields = customFields
        self.attachments = attachments
        self.passkey = (passkey?.rpId.isEmpty ?? true) ? nil : passkey
        self.cardHolder = cardHolder
        self.cardNumber = cardNumber
        self.cardBrand = cardBrand
        self.cardExp = cardExp
        self.cardCvv = cardCvv
        self.cardPin = cardPin
        self.idFullname = idFullname
        self.idEmail = idEmail
        self.idPhone = idPhone
        self.idAddress = idAddress
        self.idCompany = idCompany
        self.raw = raw
    }

    /// Parse decrypted item JSON. Throws `ItemError.notJsonObject` when the
    /// plaintext is not a JSON object at all.
    public static func fromJson(_ json: String) throws -> ItemData {
        guard let data = json.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(RawItem.self, from: data) else {
            throw ItemError.notJsonObject
        }
        return ItemData(decoded: decoded, raw: json)
    }

    /// Serialize back to a JSON object compatible with `web/app.js`.
    /// Merges over `raw` when `raw` is a valid JSON object so unmodeled fields
    /// (including passkey private JWK keys) are preserved untouched.
    public func toJson(previousPassword: String? = nil, nowMillis: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) throws -> String {
        var dict: [String: Any] = [:]
        if !raw.isEmpty,
           let rawData = raw.data(using: .utf8),
           let parsed = try? JSONSerialization.jsonObject(with: rawData) as? [String: Any] {
            dict = parsed
        }
        let normalizedType = Self.knownTypes.contains(type) ? type : Self.typeLogin
        dict["type"] = normalizedType
        dict["title"] = title
        dict["favorite"] = favorite
        dict["notes"] = notes

        let cleanTags = tags.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        if cleanTags.isEmpty { dict.removeValue(forKey: "tags") } else { dict["tags"] = cleanTags }

        let cleanIcon = icon.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanIcon.isEmpty { dict.removeValue(forKey: "icon") } else { dict["icon"] = String(cleanIcon.prefix(4)) }

        switch normalizedType {
        case Self.typeLogin:
            dict["username"] = username
            dict["password"] = password
            dict["url"] = url
            let cleanTotp = totpSecret.trimmingCharacters(in: .whitespacesAndNewlines)
            if cleanTotp.isEmpty { dict.removeValue(forKey: "totp_secret") } else { dict["totp_secret"] = cleanTotp }
            if !password.isEmpty && (previousPassword == nil || password != previousPassword) {
                dict["pwChangedAt"] = pwChangedAt ?? nowMillis
                if previousPassword != nil && password != previousPassword {
                    dict["pwChangedAt"] = nowMillis
                }
            } else if let ts = pwChangedAt {
                dict["pwChangedAt"] = ts
            }
        case Self.typeCard:
            dict["card_holder"] = cardHolder
            dict["card_number"] = cardNumber
            dict["card_brand"] = cardBrand
            dict["card_exp"] = cardExp
            dict["card_cvv"] = cardCvv
            dict["card_pin"] = cardPin
        case Self.typeIdentity:
            dict["id_fullname"] = idFullname
            dict["id_email"] = idEmail
            dict["id_phone"] = idPhone
            dict["id_address"] = idAddress
            dict["id_company"] = idCompany
        case Self.typeNote:
            break
        default:
            dict["url"] = url
        }

        let cleanFields = customFields.filter { !$0.label.isEmpty || !$0.value.isEmpty }
        if cleanFields.isEmpty {
            dict.removeValue(forKey: "customFields")
        } else {
            dict["customFields"] = cleanFields.map { cf -> [String: Any] in
                var out: [String: Any] = ["label": cf.label, "value": cf.value, "hidden": cf.hidden]
                if !cf.kind.isEmpty { out["kind"] = cf.kind }
                return out
            }
        }

        // Rewritten only if they changed, so the original JSON is kept as it is.
        if attachments != ((try? Self.fromJson(raw))?.attachments ?? []) {
            if attachments.isEmpty {
                dict.removeValue(forKey: "attachments")
            } else {
                dict["attachments"] = attachments.map { ["name": $0.name, "type": $0.type, "size": $0.size, "data": $0.data] as [String: Any] }
            }
        }

        let out = try JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys])
        guard let str = String(data: out, encoding: .utf8) else { throw ItemError.notJsonObject }
        return str
    }

    private init(decoded d: RawItem, raw: String) {
        self.init(
            type: d.type,
            title: d.title,
            username: d.username,
            password: d.password,
            url: d.url,
            notes: d.notes,
            totpSecret: d.totpSecret,
            icon: d.icon,
            pwChangedAt: d.pwChangedAt,
            tags: d.tags,
            favorite: d.favorite,
            customFields: d.customFields,
            attachments: d.attachments,
            passkey: d.passkey,
            cardHolder: d.cardHolder,
            cardNumber: d.cardNumber,
            cardBrand: d.cardBrand,
            cardExp: d.cardExp,
            cardCvv: d.cardCvv,
            cardPin: d.cardPin,
            idFullname: d.idFullname,
            idEmail: d.idEmail,
            idPhone: d.idPhone,
            idAddress: d.idAddress,
            idCompany: d.idCompany,
            raw: raw
        )
    }

    /// Case-insensitive search across display fields (never searches password/CVV/PIN).
    public func matchesQuery(_ query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return true }
        let fields = [title, username, url, notes, cardHolder, cardBrand, idFullname, idEmail, idCompany]
        if fields.contains(where: { $0.lowercased().contains(q) }) { return true }
        return tags.contains { $0.lowercased().contains(q) }
    }

    private struct RawItem: Decodable {
        let type: String
        let title: String
        let username: String
        let password: String
        let url: String
        let notes: String
        let totpSecret: String
        let icon: String
        let pwChangedAt: Int64?
        let tags: [String]
        let favorite: Bool
        let customFields: [CustomField]
        let attachments: [Attachment]
        let passkey: PasskeyInfo?
        let cardHolder: String
        let cardNumber: String
        let cardBrand: String
        let cardExp: String
        let cardCvv: String
        let cardPin: String
        let idFullname: String
        let idEmail: String
        let idPhone: String
        let idAddress: String
        let idCompany: String

        private enum CodingKeys: String, CodingKey {
            case type, title, username, password, url, notes, icon, pwChangedAt
            case totpSecret = "totp_secret"
            case tags, favorite, customFields, attachments, passkey
            case cardHolder = "card_holder"
            case cardNumber = "card_number"
            case cardBrand = "card_brand"
            case cardExp = "card_exp"
            case cardCvv = "card_cvv"
            case cardPin = "card_pin"
            case idFullname = "id_fullname"
            case idEmail = "id_email"
            case idPhone = "id_phone"
            case idAddress = "id_address"
            case idCompany = "id_company"
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            type = c.lenientString(.type)
            title = c.lenientString(.title)
            username = c.lenientString(.username)
            password = c.lenientString(.password)
            url = c.lenientString(.url)
            notes = c.lenientString(.notes)
            totpSecret = c.lenientString(.totpSecret)
            icon = c.lenientString(.icon)
            let ts = c.lenientInt64(.pwChangedAt, default: 0)
            pwChangedAt = ts > 0 ? ts : nil
            tags = c.lenientArray(LenientString.self, .tags)
                .map(\.value)
                .filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
            favorite = c.lenientBool(.favorite)
            customFields = c.lenientArray(CustomField.self, .customFields)
            attachments = c.lenientArray(Attachment.self, .attachments)
            let pk = try? c.decodeIfPresent(PasskeyInfo.self, forKey: .passkey)
            passkey = (pk?.rpId.isEmpty ?? true) ? nil : pk
            cardHolder = c.lenientString(.cardHolder)
            cardNumber = c.lenientString(.cardNumber)
            cardBrand = c.lenientString(.cardBrand)
            cardExp = c.lenientString(.cardExp)
            cardCvv = c.lenientString(.cardCvv)
            cardPin = c.lenientString(.cardPin)
            idFullname = c.lenientString(.idFullname)
            idEmail = c.lenientString(.idEmail)
            idPhone = c.lenientString(.idPhone)
            idAddress = c.lenientString(.idAddress)
            idCompany = c.lenientString(.idCompany)
        }
    }
}
