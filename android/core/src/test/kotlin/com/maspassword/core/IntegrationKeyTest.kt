package com.maspassword.core

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import javax.crypto.spec.SecretKeySpec

class IntegrationKeyTest {

    /** Same vector as pkg/sesamo/sesamo_test.go and web/tests/integrations.test.js. */
    @Test
    fun derivationMatchesTheOtherClients() {
        val token = "ssk_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val key = IntegrationKey(token)
        assertEquals("ssa_3f2b8c1e-5d47-4a90-9b1c-7e6f5a4d3c2b_SomTtHYvJZ1tQKea7kugRncjmo2zF_wInII_-Peiu38", key.credential)
        assertEquals("6eda415816008399245ddf9bf4f19645d486fbf43c060b9be40454130ea009d2", key.authHash)
        assertEquals("c7b9e67dc218a2411700b758fb2489f39ddfac45d1e97855b06a00661e8141ff",
            key.encKey.encoded.joinToString("") { "%02x".format(it) })
        assertThrows(IllegalArgumentException::class.java) { IntegrationKey(token.dropLast(1)) }
        IntegrationKey(IntegrationKey.generateToken())
    }

    @Test
    fun parsesKeysAndConvertedVaults() {
        val keys = ApiModels.parseIntegrationKeys(
            """[{"id":"a","name":"CI","access":"write","vault_ids":["v1"],"last_used_at":"2026-12-22T10:00:00.123456Z","expires_at":"2027-01-01T00:00:00Z","revoked_at":null},
                {"id":"b","name":"old","access":"read","vault_ids":[],"last_used_at":null,"expires_at":null,"revoked_at":"2026-12-22T10:00:00+01:00"}]""",
        )
        assertTrue(keys[0].canWrite)
        assertTrue(keys[0].isActive(Instant.parse("2026-12-31T23:59:59Z")))
        assertFalse(keys[0].isActive(Instant.parse("2027-01-01T00:00:00Z")))
        assertFalse(keys[1].isActive())
        val v = ApiModels.parseVaults("""[{"id":"v","team_id":null,"has_own_key":true},{"id":"w","team_id":null},{"id":"x","team_id":"t"}]""")
        assertEquals(listOf(true, false, true), v.map { it.usesOwnKey })
        assertNull(v[0].teamId)
    }

    private class Conflict : Exception(), CodedError { override val code = "VERSION_CONFLICT" }

    /** Keeps just enough state to exercise the client side. */
    private class FakeServer {
        val masterKey = SecretKeySpec(ByteArray(32) { 1 }, "AES")
        private val jwk = VaultCrypto.decrypt(VaultCrypto.deriveKey(WebVectors.PASSWORD, WebVectors.EMAIL), WebVectors.ENC_PRIVATE_KEY)
        var publicJwk = jwk
        var conflicts = 0
        var rekeyed: JSONObject? = null
        var created: JSONObject? = null
        val snapshot: JSONObject = JSONObject()
            .put("name_encrypted", VaultCrypto.encrypt(masterKey, "Personal"))
            .put("items", JSONArray().put(JSONObject().put("id", "i1").put("version", 3).put("data_encrypted", VaultCrypto.encrypt(masterKey, "ñ"))))
            .put("history", JSONArray()
                .put(JSONObject().put("id", "h1").put("data_encrypted", VaultCrypto.encrypt(masterKey, "old")))
                .put(JSONObject().put("id", "h2").put("data_encrypted", GARBAGE)))

        val issuer = IntegrationKeyIssuer("u", masterKey, RsaKeys.privateKeyFromJwk(jwk)) { method, path, body ->
            when ("$method $path") {
                "GET /api/users/u/public-key" -> JSONObject().put("public_key", publicJwk).toString()
                "GET /api/vaults/mine/rekey" -> snapshot.toString()
                "POST /api/vaults/mine/rekey" -> {
                    if (conflicts-- > 0) throw Conflict()
                    rekeyed = JSONObject(body!!)
                    ""
                }
                "GET /api/vaults/team/key" -> JSONObject().put("encrypted_vault_key", WebVectors.ENC_VAULT_KEY).toString()
                "POST /api/integration-keys" -> { created = JSONObject(body!!); "{}" }
                else -> throw IllegalStateException(path)
            }
        }
    }

    @Test
    fun createGrantsTheChosenVaultsAndConvertsPersonalOnes() {
        val s = FakeServer().apply { conflicts = 1 }
        val key = IntegrationKey(s.issuer.create("ci", false, null,
            listOf(ApiModels.VaultSummary("team", "", "t"), ApiModels.VaultSummary("mine", "", null))))
        val created = s.created!!
        assertEquals(key.authHash, created.getString("auth_hash"))
        assertEquals("read", created.getString("access"))
        assertTrue(created.isNull("expires_at"))
        val grants = created.getJSONArray("vaults")
        assertEquals("team", grants.getJSONObject(0).getString("vault_id"))
        assertEquals(WebVectors.VAULT_KEY_B64, VaultCrypto.decrypt(key.encKey, grants.getJSONObject(0).getString("encrypted_vault_key")))

        val mine = VaultCrypto.importVaultKey(VaultCrypto.decrypt(key.encKey, grants.getJSONObject(1).getString("encrypted_vault_key")))
        val r = s.rekeyed!!
        assertEquals("Personal", VaultCrypto.decrypt(mine, r.getString("name_encrypted")))
        val item = r.getJSONArray("items").getJSONObject(0)
        assertEquals(3, item.getInt("version"))
        assertEquals("ñ", VaultCrypto.decrypt(mine, item.getString("data_encrypted")))
        assertEquals("old", VaultCrypto.decrypt(mine, r.getJSONArray("history").getJSONObject(0).getString("data_encrypted")))
        assertEquals(GARBAGE, r.getJSONArray("history").getJSONObject(1).getString("data_encrypted"))
    }

    @Test
    fun rekeyReplacesNothingWhenItCannotBeSafe() {
        val broken = FakeServer().apply { snapshot.getJSONArray("items").getJSONObject(0).put("data_encrypted", GARBAGE) }
        val foreign = FakeServer().apply {
            val pair = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            val pub = pair.public as java.security.interfaces.RSAPublicKey
            fun b64(n: java.math.BigInteger) = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(n.toByteArray())
            publicJwk = JSONObject().put("kty", "RSA").put("n", b64(pub.modulus)).put("e", b64(pub.publicExponent)).toString()
        }
        val busy = FakeServer().apply { conflicts = 99 }
        for (s in listOf(broken, foreign, busy)) {
            assertThrows(Exception::class.java) { s.issuer.rekey("mine") }
            assertNull(s.rekeyed)
        }
        assertEquals(96, busy.conflicts)
    }

    private companion object {
        const val GARBAGE = "bm90IGRlY3J5cHRhYmxl"
    }
}
