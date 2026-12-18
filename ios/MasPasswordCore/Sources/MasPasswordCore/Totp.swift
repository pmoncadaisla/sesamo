import Foundation

/// RFC 6238 TOTP, matching `generateTOTP` in web/crypto.js:
/// HMAC-SHA1, 30-second period, 6 digits, Base32 secret or `otpauth://` URI.
public enum Totp {

    public static let defaultPeriodSeconds = 30
    public static let defaultDigits = 6

    public struct Config: Equatable, Sendable {
        public let secret: String
        public let periodSeconds: Int
        public let digits: Int

        public init(secret: String, periodSeconds: Int = defaultPeriodSeconds, digits: Int = defaultDigits) {
            self.secret = secret
            self.periodSeconds = periodSeconds
            self.digits = digits
        }
    }

    public struct Code: Equatable, Sendable {
        public let code: String
        public let remainingSeconds: Int
        public let periodSeconds: Int

        public init(code: String, remainingSeconds: Int, periodSeconds: Int = defaultPeriodSeconds) {
            self.code = code
            self.remainingSeconds = remainingSeconds
            self.periodSeconds = periodSeconds
        }
    }

    public enum TotpError: Error, Equatable {
        case emptySecret
        case invalidPeriod
        case invalidDigits
    }

    /// Parse either a raw Base32 secret or an `otpauth://totp/...` URI.
    public static func parseInput(_ raw: String) -> Config? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.lowercased().hasPrefix("otpauth://") {
            guard let comps = URLComponents(string: trimmed),
                  let items = comps.queryItems,
                  let secret = items.first(where: { $0.name.lowercased() == "secret" })?.value?
                    .trimmingCharacters(in: .whitespacesAndNewlines),
                  !secret.isEmpty else {
                return nil
            }
            let period = items.first(where: { $0.name.lowercased() == "period" })?.value.flatMap(Int.init)
            let digits = items.first(where: { $0.name.lowercased() == "digits" })?.value.flatMap(Int.init)
            return Config(
                secret: secret,
                periodSeconds: (period ?? 0) > 0 ? period! : defaultPeriodSeconds,
                digits: (6...8).contains(digits ?? 0) ? digits! : defaultDigits
            )
        }
        return Config(secret: trimmed)
    }

    public static func generate(
        secret: String,
        unixSeconds: Int64 = Int64(Date().timeIntervalSince1970),
        periodSeconds: Int = defaultPeriodSeconds,
        digits: Int = defaultDigits
    ) throws -> Code {
        let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        let effSecret: String
        let effPeriod: Int
        let effDigits: Int
        if trimmed.lowercased().hasPrefix("otpauth://") {
            guard let cfg = parseInput(trimmed) else { throw TotpError.emptySecret }
            effSecret = cfg.secret
            effPeriod = periodSeconds == defaultPeriodSeconds ? cfg.periodSeconds : periodSeconds
            effDigits = digits == defaultDigits ? cfg.digits : digits
        } else {
            effSecret = trimmed
            effPeriod = periodSeconds
            effDigits = digits
        }

        guard effPeriod > 0 else { throw TotpError.invalidPeriod }
        guard (6...8).contains(effDigits) else { throw TotpError.invalidDigits }
        let keyBytes = Base32.decode(effSecret)
        guard !keyBytes.isEmpty else { throw TotpError.emptySecret }

        let seconds = UInt64(max(0, unixSeconds))
        let counter = seconds / UInt64(effPeriod)
        let remaining = effPeriod - Int(seconds % UInt64(effPeriod))

        var counterBytes = Data(capacity: 8)
        for shift in stride(from: 56, through: 0, by: -8) {
            counterBytes.append(UInt8((counter >> UInt64(shift)) & 0xff))
        }

        let hmac = [UInt8](PureCrypto.hmacSHA1(key: keyBytes, message: counterBytes))
        let offset = Int(hmac[hmac.count - 1] & 0x0f)
        let binary = (UInt32(hmac[offset] & 0x7f) << 24)
            | (UInt32(hmac[offset + 1]) << 16)
            | (UInt32(hmac[offset + 2]) << 8)
            | UInt32(hmac[offset + 3])

        var modulus: UInt32 = 1
        for _ in 0..<effDigits { modulus *= 10 }
        let code = String(format: "%0\(effDigits)d", binary % modulus)
        return Code(code: code, remainingSeconds: remaining, periodSeconds: effPeriod)
    }
}
