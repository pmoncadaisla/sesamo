import Foundation

/// Cryptographically secure password & passphrase generator (backed by
/// `SystemRandomNumberGenerator` — `arc4random_buf` on Apple platforms,
/// `getrandom` on Linux). No modulo bias (`Int.random(in:)` uses Lemire's
/// unbiased rejection sampling in Swift's stdlib).
public enum PasswordGenerator {

    public struct Options: Equatable, Sendable {
        public var length: Int
        public var lowercase: Bool
        public var uppercase: Bool
        public var digits: Bool
        public var symbols: Bool
        public var excludeAmbiguous: Bool

        public init(
            length: Int = 20,
            lowercase: Bool = true,
            uppercase: Bool = true,
            digits: Bool = true,
            symbols: Bool = true,
            excludeAmbiguous: Bool = false
        ) {
            self.length = length
            self.lowercase = lowercase
            self.uppercase = uppercase
            self.digits = digits
            self.symbols = symbols
            self.excludeAmbiguous = excludeAmbiguous
        }
    }

    public struct PassphraseOptions: Equatable, Sendable {
        public var words: Int
        public var separator: String
        public var capitalize: Bool
        public var includeNumber: Bool

        public init(words: Int = 5, separator: String = "-", capitalize: Bool = true, includeNumber: Bool = true) {
            self.words = words
            self.separator = separator
            self.capitalize = capitalize
            self.includeNumber = includeNumber
        }
    }

    private static let lowerChars = Array("abcdefghijklmnopqrstuvwxyz")
    private static let upperChars = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    private static let digitChars = Array("0123456789")
    private static let symbolChars = Array("!@#$%^&*()-_=+[]{}<>?.,;:")
    private static let ambiguous: Set<Character> = Set("Il1O0o|`'\"")

    private static let wordList: [String] = (
        "abeja abrir acero agua aire alba aldea alfar aliso alma alto ambar amigo ancla " +
        "andar anhelo anillo arena arpa arbol arco aroma arroz atlas avena avion azul bahia balda " +
        "balsa banca barco barro bazar beca bella berro brisa brote bruma bueno cable cabra cacao " +
        "cadena cafe caja calma calor campo canal canto capa cardo carga carpa carro carta casa " +
        "cauce cedro ceja cena cereza cero cesta cielo cima cinco cinta cirio cisne clave clavo " +
        "clima cobre coche coco cola colina color cometa coral corcel corto costa cuadro cuarto " +
        "cuerda cueva cumbre cuna dado dardo delfin delta disco dulce duna eco eje encina enero " +
        "enlace erizo escala espejo espuma estrella faro fecha fresa fibra fiesta fila finca firma " +
        "flama flauta flecha flor foca foco fondo forma foso fruta fuego fuente fuerza gala galgo " +
        "ganso garza gato gema gesto globo goma gorra gota grano grava grifo grillo gruta guante " +
        "guia haba halcon harina helio hierba higo hilo hoja honda hora horno hueso humo icono " +
        "ideal isla jabon jade jarra jaula jazmin joven juego junio junta kiwi labor ladera lago " +
        "lana lanza lapiz largo laurel lazo leche lema lente leon letra libro lienzo limon lino " +
        "lirio listo litio llama llave lluvia lobo lodo loma lona loro lucero lugar luna lupa " +
        "luz madera magia maiz malva mambo mango manta mapa marca marea marfil marte masa mastil " +
        "mayo medusa menta mesa metal metro miel mimbre mina mirar mito moda molde molino moneda " +
        "monte mora morro motor mundo mural musgo nacar nado naranja nave neblina nieve nido " +
        "niebla nivel noble noche nogal norma norte nota nube nudo nuez oasis ocre oeste ola " +
        "olivo olmo onda opalo opera orbita orden oreja oriente oro oruga ostra otono oveja palma " +
        "panda papel parque perla piano piedra pino plata pluma poeta polo prado puerto pulso"
    ).split(separator: " ").map(String.init)

    public static func generate(_ options: Options = Options()) -> String {
        func filter(_ chars: [Character]) -> [Character] {
            options.excludeAmbiguous ? chars.filter { !ambiguous.contains($0) } : chars
        }
        var sets: [[Character]] = []
        if options.lowercase { sets.append(filter(lowerChars)) }
        if options.uppercase { sets.append(filter(upperChars)) }
        if options.digits { sets.append(filter(digitChars)) }
        if options.symbols { sets.append(filter(symbolChars)) }
        sets = sets.filter { !$0.isEmpty }
        if sets.isEmpty { sets = [filter(lowerChars)] }

        let pool = sets.flatMap { $0 }
        let len = max(1, min(128, options.length))
        var rng = SystemRandomNumberGenerator()
        var out: [Character] = []
        out.reserveCapacity(len)
        if len >= sets.count {
            for set in sets {
                out.append(set[Int.random(in: 0..<set.count, using: &rng)])
            }
        }
        while out.count < len {
            out.append(pool[Int.random(in: 0..<pool.count, using: &rng)])
        }
        out.shuffle(using: &rng)
        return String(out)
    }

    public static func generatePassphrase(_ options: PassphraseOptions = PassphraseOptions()) -> String {
        let count = max(3, min(10, options.words))
        var rng = SystemRandomNumberGenerator()
        var picked = (0..<count).map { _ -> String in
            let w = wordList[Int.random(in: 0..<wordList.count, using: &rng)]
            return options.capitalize ? w.prefix(1).uppercased() + w.dropFirst() : w
        }
        if options.includeNumber, !picked.isEmpty {
            let idx = Int.random(in: 0..<picked.count, using: &rng)
            picked[idx] += String(Int.random(in: 0..<100, using: &rng))
        }
        return picked.joined(separator: options.separator)
    }
}

public struct PasswordStrength: Equatable, Sendable {
    /// 0 = very weak, 1 = weak, 2 = fair, 3 = strong, 4 = very strong.
    public let score: Int
    public let bits: Int

    public static func evaluate(_ password: String) -> PasswordStrength {
        guard !password.isEmpty else { return PasswordStrength(score: 0, bits: 0) }
        var pool = 0
        if password.contains(where: { $0.isASCII && $0.isLowercase }) { pool += 26 }
        if password.contains(where: { $0.isASCII && $0.isUppercase }) { pool += 26 }
        if password.contains(where: { $0.isASCII && $0.isNumber }) { pool += 10 }
        if password.contains(where: { !($0.isASCII && ($0.isLetter || $0.isNumber)) }) { pool += 32 }
        let unique = Double(Set(password).count)
        let effLen = min(Double(password.count), unique * 1.5)
        let bits = Int((effLen * log2(Double(max(pool, 1)))).rounded())
        let score: Int
        if password.count < 8 || bits < 32 { score = 0 }
        else if bits < 48 { score = 1 }
        else if bits < 64 { score = 2 }
        else if bits < 88 { score = 3 }
        else { score = 4 }
        return PasswordStrength(score: score, bits: bits)
    }
}

public struct SecurityAuditReport: Equatable, Sendable {
    public let totalLogins: Int
    public let weakIds: [String]
    public let reusedIds: [String]
    public let noTotpIds: [String]

    public init(totalLogins: Int, weakIds: [String], reusedIds: [String], noTotpIds: [String]) {
        self.totalLogins = totalLogins
        self.weakIds = weakIds
        self.reusedIds = reusedIds
        self.noTotpIds = noTotpIds
    }

    public var issueCount: Int {
        Set(weakIds).union(reusedIds).count
    }

    public static func analyze(items: [(id: String, data: ItemData)]) -> SecurityAuditReport {
        let logins = items.filter { $0.data.isLogin }
        var weak: [String] = []
        var noTotp: [String] = []
        var byPassword: [String: [String]] = [:]

        for entry in logins {
            let pw = entry.data.password
            if !pw.isEmpty {
                if PasswordStrength.evaluate(pw).score <= 1 { weak.append(entry.id) }
                byPassword[pw, default: []].append(entry.id)
            }
            if !entry.data.hasTotp && !entry.data.hasPasskey {
                noTotp.append(entry.id)
            }
        }
        let reusedSet = Set(byPassword.values.filter { $0.count > 1 }.flatMap { $0 })
        let reused = logins.map(\.id).filter { reusedSet.contains($0) }
        return SecurityAuditReport(totalLogins: logins.count, weakIds: weak, reusedIds: reused, noTotpIds: noTotp)
    }
}

/// Helper for parsing the `sesamo://auth/callback#sso=<jwt>` redirect returned
/// by the server's `/auth/sso/:provider/callback` endpoint.
public enum SsoCallback {
    public static func extractToken(from url: URL) -> String? {
        guard let fragment = url.fragment, !fragment.isEmpty else { return nil }
        for part in fragment.split(separator: "&") {
            let kv = part.split(separator: "=", maxSplits: 1)
            if kv.count == 2, kv[0] == "sso" {
                return String(kv[1]).removingPercentEncoding
            }
        }
        return nil
    }
}
