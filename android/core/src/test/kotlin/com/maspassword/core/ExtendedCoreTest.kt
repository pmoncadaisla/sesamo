package com.maspassword.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExtendedCoreTest {

    @Test
    fun `toJson merges edits and preserves unknown fields and passkey`() {
        val raw = """
            {"type":"login","title":"GitHub","username":"alice","password":"old",
             "customFlag":"keep","passkey":{"rpId":"github.com","userName":"alice","privateKey":{"d":"SECRET"}}}
        """.trimIndent()
        val parsed = ItemData.fromJson(raw)
        assertEquals("github.com", parsed.passkey?.rpId)
        val updated = parsed.copy(password = "new-strong", favorite = true, tags = listOf("dev"))
        val encoded = updated.toJson(previousPassword = "old", nowMillis = 1_700_000_000_000L)
        assertTrue(encoded.contains("keep"))
        assertTrue(encoded.contains("SECRET"))
        assertTrue(encoded.contains("1700000000000"))

        val back = ItemData.fromJson(encoded)
        assertEquals("new-strong", back.password)
        assertTrue(back.favorite)
        assertEquals(listOf("dev"), back.tags)
    }

    @Test
    fun `card and identity round trip`() {
        val card = ItemData(
            type = ItemData.TYPE_CARD, title = "Visa",
            cardHolder = "Ana", cardNumber = "4111 1111 1111 4242",
            cardBrand = "Visa", cardExp = "08/29", cardCvv = "123",
        )
        val back = ItemData.fromJson(card.toJson())
        assertEquals("4242", back.cardLast4)
        assertTrue(back.matchesQuery("ana"))
        assertFalse(back.matchesQuery("123"))

        val id = ItemData(type = ItemData.TYPE_IDENTITY, title = "Me", idFullname = "Ana Perez", idCompany = "Acme")
        assertEquals("Acme", ItemData.fromJson(id.toJson()).idCompany)
    }

    @Test
    fun `totp parses otpauth uri`() {
        val uri = "otpauth://totp/Acme:a?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30"
        assertEquals("94287082", Totp.generate(uri, unixSeconds = 59).code)
    }

    @Test
    fun `generator, passphrase, strength and audit`() {
        repeat(10) {
            val pw = PasswordGenerator.generate(length = 24, excludeAmbiguous = true)
            assertEquals(24, pw.length)
            assertFalse(pw.contains('0'))
            assertTrue(PasswordStrength.evaluate(pw).score >= 3)
        }
        assertEquals(6, PasswordGenerator.generatePassphrase(words = 6, separator = "-").split('-').size)

        val report = SecurityAuditReport.analyze(
            listOf(
                "1" to ItemData(title = "A", password = "123"),
                "2" to ItemData(title = "B", password = "SamePassword!123456"),
                "3" to ItemData(title = "C", password = "SamePassword!123456", totpSecret = "JBSWY3DPEHPK3PXP"),
            ),
        )
        assertEquals(listOf("1"), report.weakIds)
        assertEquals(listOf("2", "3"), report.reusedIds)
        assertEquals(3, report.issueCount)
    }

    @Test
    fun `auth mode and sso callback`() {
        val mode = ApiModels.parseAuthMode("""{"native_sso":true,"sso_providers":[{"id":"google","name":"Google"}]}""")
        assertTrue(mode.nativeSso)
        assertEquals("google", mode.ssoProviders.first().id)
        assertEquals("tok.1.2", SsoCallback.extractTokenFromFragment("sso=tok.1.2&x=1"))
        assertNull(SsoCallback.extractTokenFromFragment("other=1"))
    }
}
