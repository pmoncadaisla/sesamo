package com.maspassword.core

import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** RFC 6238 TOTP (HMAC-SHA1), accepting raw Base32 secrets or `otpauth://` URIs. */
object Totp {

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    const val DEFAULT_PERIOD_SECONDS = 30
    const val DEFAULT_DIGITS = 6

    data class Config(val secret: String, val periodSeconds: Int = DEFAULT_PERIOD_SECONDS, val digits: Int = DEFAULT_DIGITS)

    data class Code(val code: String, val remainingSeconds: Int)

    fun parseInput(raw: String): Config? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith("otpauth://", ignoreCase = true)) {
            val query = runCatching { URI(trimmed).rawQuery }.getOrNull() ?: return null
            val params = HashMap<String, String>()
            for (part in query.split('&')) {
                val eq = part.indexOf('=')
                if (eq > 0) {
                    val k = part.substring(0, eq).lowercase()
                    val v = runCatching { URLDecoder.decode(part.substring(eq + 1), "UTF-8") }.getOrDefault("")
                    params[k] = v.trim()
                }
            }
            val secret = params["secret"].orEmpty()
            if (secret.isEmpty()) return null
            val period = params["period"]?.toIntOrNull()?.takeIf { it > 0 } ?: DEFAULT_PERIOD_SECONDS
            val digits = params["digits"]?.toIntOrNull()?.takeIf { it in 6..8 } ?: DEFAULT_DIGITS
            return Config(secret, period, digits)
        }
        return Config(trimmed)
    }

    fun base32Decode(secret: String): ByteArray {
        val out = ByteArrayOutputStream()
        var buffer = 0
        var bitCount = 0
        for (raw in secret.uppercase()) {
            if (raw.isWhitespace() || raw == '=' || raw == '-') continue
            val value = ALPHABET.indexOf(raw)
            if (value < 0) continue
            buffer = (buffer shl 5) or value
            bitCount += 5
            if (bitCount >= 8) {
                bitCount -= 8
                out.write((buffer ushr bitCount) and 0xFF)
            }
        }
        return out.toByteArray()
    }

    @JvmOverloads
    fun generate(
        secret: String,
        unixSeconds: Long = System.currentTimeMillis() / 1000,
        periodSeconds: Int = DEFAULT_PERIOD_SECONDS,
        digits: Int = DEFAULT_DIGITS,
    ): Code {
        val trimmed = secret.trim()
        val effSecret: String
        val effPeriod: Int
        val effDigits: Int
        if (trimmed.startsWith("otpauth://", ignoreCase = true)) {
            val cfg = parseInput(trimmed) ?: throw IllegalArgumentException("invalid otpauth URI")
            effSecret = cfg.secret
            effPeriod = if (periodSeconds == DEFAULT_PERIOD_SECONDS) cfg.periodSeconds else periodSeconds
            effDigits = if (digits == DEFAULT_DIGITS) cfg.digits else digits
        } else {
            effSecret = trimmed
            effPeriod = periodSeconds
            effDigits = digits
        }

        require(effPeriod > 0) { "period must be positive" }
        require(effDigits in 6..8) { "digits must be 6..8" }
        val keyBytes = base32Decode(effSecret)
        if (keyBytes.isEmpty()) throw IllegalArgumentException("TOTP secret decodes to zero bytes")

        val counter = unixSeconds / effPeriod
        val remaining = (effPeriod - (unixSeconds % effPeriod)).toInt()

        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(keyBytes, "RAW"))
        val hmac = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array())

        val offset = hmac[hmac.size - 1].toInt() and 0x0f
        val binary = ((hmac[offset].toInt() and 0x7f) shl 24) or
            ((hmac[offset + 1].toInt() and 0xff) shl 16) or
            ((hmac[offset + 2].toInt() and 0xff) shl 8) or
            (hmac[offset + 3].toInt() and 0xff)

        var modulus = 1
        repeat(effDigits) { modulus *= 10 }
        val code = (binary % modulus).toString().padStart(effDigits, '0')
        return Code(code, remaining)
    }
}
