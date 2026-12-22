package com.maspassword.core

import org.json.JSONArray
import org.json.JSONObject
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.RSAPrivateKey
import java.time.Instant
import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * What a user creates so the sesamo CLI, the REST gateway or an MCP client can
 * open some of their vaults. One secret, "ssk_<uuid>_<base64url(32 bytes)>",
 * generated here and split with HKDF: the auth half identifies the key to the
 * server, which stores only its hash; the encryption half wraps the granted
 * vault keys and is never sent. Mirrors web/integration-key.js; the reference
 * is pkg/sesamo/crypto.go.
 */
class IntegrationKey(token: String) {
    val id: String
    val credential: String
    val authHash: String
    val encKey: SecretKey

    init {
        val m = FORMAT.matchEntire(token) ?: throw IllegalArgumentException("invalid integration key")
        val secret = Base64.getUrlDecoder().decode(m.groupValues[2])
        id = m.groupValues[1]
        credential = "ssa_${id}_" + b64url(hkdf(secret, "sesamo:integration-key:auth:v1"))
        authHash = MessageDigest.getInstance("SHA-256").digest(credential.toByteArray())
            .joinToString("") { "%02x".format(it) }
        encKey = SecretKeySpec(hkdf(secret, "sesamo:integration-key:enc:v1"), "AES")
    }

    companion object {
        private val FORMAT = Regex("ssk_([0-9a-f-]{36})_([A-Za-z0-9_-]{43})")
        private val random = SecureRandom()

        fun generateToken(): String = "ssk_${UUID.randomUUID()}_" + b64url(randomBytes())

        internal fun randomBytes() = ByteArray(32).also { random.nextBytes(it) }

        private fun b64url(b: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(b)

        /** HKDF-SHA256 with an empty salt and 32 bytes out: a single expand block. */
        private fun hkdf(secret: ByteArray, info: String): ByteArray {
            fun hmac(key: ByteArray, data: ByteArray) =
                Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)
            return hmac(hmac(ByteArray(32), secret), info.toByteArray() + 1)
        }
    }
}

/** An API error that carries the server's error code. */
interface CodedError {
    val code: String
}

/** Creates integration keys with the unlocked account's keys. */
class IntegrationKeyIssuer(
    private val userId: String,
    private val masterKey: SecretKey,
    private val privateKey: RSAPrivateKey,
    private val api: Api,
) {
    fun interface Api {
        fun call(method: String, path: String, body: String?): String
    }

    /** Returns the secret, which is not stored anywhere: show it now or never. */
    fun create(name: String, canWrite: Boolean, expiresAt: Instant?, vaults: List<ApiModels.VaultSummary>): String {
        val token = IntegrationKey.generateToken()
        val key = IntegrationKey(token)
        val grants = JSONArray()
        for (v in vaults) {
            val vaultKey = if (v.usesOwnKey) {
                val wrapped = ApiModels.parseVaultKey(api.call("GET", "/api/vaults/${v.id}/key", null))
                RsaKeys.unwrapVaultKey(privateKey, wrapped)
            } else {
                rekey(v.id)
            }
            grants.put(
                JSONObject().put("vault_id", v.id)
                    .put("encrypted_vault_key", VaultCrypto.encrypt(key.encKey, b64(vaultKey))),
            )
        }
        val body = JSONObject().put("id", key.id).put("name", name).put("auth_hash", key.authHash)
            .put("access", if (canWrite) "write" else "read")
            .put("expires_at", expiresAt?.toString() ?: JSONObject.NULL)
            .put("vaults", grants)
        api.call("POST", "/api/integration-keys", body.toString())
        return token
    }

    /**
     * Gives a personal vault its own key and returns it. Everything is
     * re-encrypted here and swapped by the server in one transaction; if the
     * vault changes meanwhile the server refuses and this starts over.
     */
    internal fun rekey(vaultId: String): SecretKey {
        val publicKey = JSONObject(api.call("GET", "/api/users/$userId/public-key", null)).getString("public_key")
        var attempt = 1
        while (true) {
            val current = JSONObject(api.call("GET", "/api/vaults/$vaultId/rekey", null))
            val vaultKey = SecretKeySpec(IntegrationKey.randomBytes(), "AES")
            val wrapped = RsaKeys.rsaOaepEncrypt(publicKey, b64(vaultKey))
            // If the published key were not ours, the vault would be lost: prove
            // we can open what we are about to store before replacing anything.
            if (RsaKeys.unwrapVaultKey(privateKey, wrapped) != vaultKey) throw CryptoException("public key mismatch")

            fun move(o: JSONObject, field: String) =
                VaultCrypto.encrypt(vaultKey, VaultCrypto.decrypt(masterKey, o.getString(field)))

            val items = JSONArray()
            for (o in objects(current.getJSONArray("items"))) {
                items.put(
                    JSONObject().put("id", o.getString("id")).put("version", o.getInt("version"))
                        .put("data_encrypted", move(o, "data_encrypted")),
                )
            }
            val history = JSONArray()
            for (o in objects(current.getJSONArray("history"))) {
                // An old version nobody can read any more stays as it was.
                val data = try { move(o, "data_encrypted") } catch (e: CryptoException) { o.getString("data_encrypted") }
                history.put(JSONObject().put("id", o.getString("id")).put("data_encrypted", data))
            }
            val body = JSONObject().put("encrypted_vault_key", wrapped)
                .put("name_encrypted", move(current, "name_encrypted"))
                .put("items", items).put("history", history)
            try {
                api.call("POST", "/api/vaults/$vaultId/rekey", body.toString())
                return vaultKey
            } catch (e: Exception) {
                if ((e as? CodedError)?.code != "VERSION_CONFLICT" || attempt == REKEY_ATTEMPTS) throw e
                attempt++
            }
        }
    }

    private fun b64(key: SecretKey) = Base64.getEncoder().encodeToString(key.encoded)
    private fun objects(a: JSONArray) = (0 until a.length()).map { a.getJSONObject(it) }

    private companion object {
        const val REKEY_ATTEMPTS = 3
    }
}
