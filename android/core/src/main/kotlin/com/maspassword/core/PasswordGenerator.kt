package com.maspassword.core

import java.net.URLDecoder
import java.security.SecureRandom
import kotlin.math.log2
import kotlin.math.min
import kotlin.math.roundToInt

/** Cryptographically secure password & passphrase generator (no modulo bias). */
object PasswordGenerator {

    private val rng = SecureRandom()
    private const val LOWER = "abcdefghijklmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    private const val DIGITS = "0123456789"
    private const val SYMBOLS = "!@#$%^&*()-_=+[]{}<>?.,;:"
    private val AMBIGUOUS = setOf('I', 'l', '1', 'O', '0', 'o', '|', '`', '\'', '"')

    private val WORDS = (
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
        ).split(' ')

    fun generate(
        length: Int = 20,
        lowercase: Boolean = true,
        uppercase: Boolean = true,
        digits: Boolean = true,
        symbols: Boolean = true,
        excludeAmbiguous: Boolean = false,
    ): String {
        fun clean(s: String) = if (excludeAmbiguous) s.filter { it !in AMBIGUOUS } else s
        val sets = mutableListOf<String>()
        if (lowercase) sets.add(clean(LOWER))
        if (uppercase) sets.add(clean(UPPER))
        if (digits) sets.add(clean(DIGITS))
        if (symbols) sets.add(clean(SYMBOLS))
        sets.removeAll { it.isEmpty() }
        if (sets.isEmpty()) sets.add(clean(LOWER))

        val pool = sets.joinToString("")
        val len = length.coerceIn(1, 128)
        val out = CharArray(len)
        var pos = 0
        if (len >= sets.size) {
            for (s in sets) out[pos++] = s[rng.nextInt(s.length)]
        }
        while (pos < len) out[pos++] = pool[rng.nextInt(pool.length)]
        for (i in len - 1 downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = out[i]; out[i] = out[j]; out[j] = tmp
        }
        return String(out)
    }

    fun generatePassphrase(
        words: Int = 5,
        separator: String = "-",
        capitalize: Boolean = true,
        includeNumber: Boolean = true,
    ): String {
        val count = words.coerceIn(3, 10)
        val picked = MutableList(count) {
            val w = WORDS[rng.nextInt(WORDS.size)]
            if (capitalize) w.replaceFirstChar { it.uppercaseChar() } else w
        }
        if (includeNumber) {
            val idx = rng.nextInt(picked.size)
            picked[idx] += rng.nextInt(100).toString()
        }
        return picked.joinToString(separator)
    }
}

data class PasswordStrength(val score: Int, val bits: Int) {
    companion object {
        fun evaluate(password: String): PasswordStrength {
            if (password.isEmpty()) return PasswordStrength(0, 0)
            var pool = 0
            if (password.any { it in 'a'..'z' }) pool += 26
            if (password.any { it in 'A'..'Z' }) pool += 26
            if (password.any { it in '0'..'9' }) pool += 10
            if (password.any { !(it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9') }) pool += 32
            val unique = password.toSet().size.toDouble()
            val effLen = min(password.length.toDouble(), unique * 1.5)
            val bits = (effLen * log2(pool.coerceAtLeast(1).toDouble())).roundToInt()
            val score = when {
                password.length < 8 || bits < 32 -> 0
                bits < 48 -> 1
                bits < 64 -> 2
                bits < 88 -> 3
                else -> 4
            }
            return PasswordStrength(score, bits)
        }
    }
}

data class SecurityAuditReport(
    val totalLogins: Int,
    val weakIds: List<String>,
    val reusedIds: List<String>,
    val noTotpIds: List<String>,
) {
    val issueCount: Int get() = (weakIds + reusedIds).toSet().size

    companion object {
        fun analyze(items: List<Pair<String, ItemData>>): SecurityAuditReport {
            val logins = items.filter { it.second.isLogin }
            val weak = mutableListOf<String>()
            val noTotp = mutableListOf<String>()
            val byPw = HashMap<String, MutableList<String>>()
            for ((id, d) in logins) {
                if (d.password.isNotEmpty()) {
                    if (PasswordStrength.evaluate(d.password).score <= 1) weak.add(id)
                    byPw.getOrPut(d.password) { mutableListOf() }.add(id)
                }
                if (!d.hasTotp && !d.hasPasskey) noTotp.add(id)
            }
            val reusedSet = byPw.values.filter { it.size > 1 }.flatten().toSet()
            val reused = logins.map { it.first }.filter { it in reusedSet }
            return SecurityAuditReport(logins.size, weak, reused, noTotp)
        }
    }
}

object SsoCallback {
    fun extractTokenFromFragment(fragment: String?): String? {
        if (fragment.isNullOrBlank()) return null
        for (part in fragment.split('&')) {
            val eq = part.indexOf('=')
            if (eq > 0 && part.substring(0, eq) == "sso") {
                return runCatching { URLDecoder.decode(part.substring(eq + 1), "UTF-8") }.getOrNull()
                    ?.takeIf { it.isNotBlank() }
            }
        }
        return null
    }
}
