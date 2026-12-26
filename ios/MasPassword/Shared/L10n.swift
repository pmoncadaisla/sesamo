import Foundation
import MasPasswordCore

/// Compact Spanish/English string lookup shared across iOS, macOS and AutoFill.
/// Defaults to Spanish (matching opensesamo.com) unless the user's preferred
/// language starts with `en`.
enum L10n {
    static var isSpanish: Bool {
        guard let first = Locale.preferredLanguages.first?.lowercased() else { return true }
        return !first.hasPrefix("en")
    }

    static func s(_ es: String, _ en: String) -> String {
        isSpanish ? es : en
    }

    static func typeName(_ type: String) -> String {
        switch type {
        case "card": return s("Tarjeta", "Card")
        case "note": return s("Nota segura", "Secure note")
        case "identity": return s("Identidad", "Identity")
        case "api_token": return s("Clave de API", "API key")
        case _ where FieldKind.itemType(type) != nil: return FieldKind.itemType(type).map { s($0.es, $0.en) } ?? ""
        default: return s("Inicio de sesión", "Login")
        }
    }

    /// For the tabs of the form, where the whole name does not fit.
    static func shortTypeName(_ type: String) -> String {
        switch type {
        case "login": return "Login"
        case "note": return s("Nota", "Note")
        default: return typeName(type)
        }
    }

    static func strengthLabel(_ score: Int) -> String {
        switch score {
        case 0: return s("Muy débil", "Very weak")
        case 1: return s("Débil", "Weak")
        case 2: return s("Aceptable", "Fair")
        case 3: return s("Fuerte", "Strong")
        default: return s("Muy fuerte", "Very strong")
        }
    }

    static func autoLockLabel(_ minutes: Int) -> String {
        switch minutes {
        case 0: return s("Nunca", "Never")
        case 1: return s("1 minuto", "1 minute")
        case 60: return s("1 hora", "1 hour")
        case 240: return s("4 horas", "4 hours")
        default: return s("\(minutes) minutos", "\(minutes) minutes")
        }
    }
}
