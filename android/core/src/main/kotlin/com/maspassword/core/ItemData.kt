package com.maspassword.core

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** [kind] says what the value is (see web/fieldkinds.js); empty for plain text. */
data class CustomField(val label: String, val value: String, val hidden: Boolean, val kind: String = "")

data class Attachment(val name: String, val type: String, val size: Long, val data: String)

data class PasskeyInfo(
    val rpId: String,
    val userName: String = "",
    val userDisplayName: String = "",
    val createdAt: Long? = null,
)

/**
 * Decrypted item JSON, matching `saveItem` in `web/app.js`.
 * Supports read and write across all 4 types (`login`, `card`, `note`,
 * `identity`). [toJson] merges over [raw] so unknown fields and passkey
 * private JWKs survive edits untouched.
 */
data class ItemData(
    val type: String = TYPE_LOGIN,
    val title: String = "",
    val username: String = "",
    val password: String = "",
    val url: String = "",
    val notes: String = "",
    val totpSecret: String = "",
    val tags: List<String> = emptyList(),
    val favorite: Boolean = false,
    val customFields: List<CustomField> = emptyList(),
    val attachments: List<Attachment> = emptyList(),
    val raw: String = "",
    val icon: String = "",
    val pwChangedAt: Long? = null,
    val passkey: PasskeyInfo? = null,
    val cardHolder: String = "",
    val cardNumber: String = "",
    val cardBrand: String = "",
    val cardExp: String = "",
    val cardCvv: String = "",
    val cardPin: String = "",
    val idFullname: String = "",
    val idEmail: String = "",
    val idPhone: String = "",
    val idAddress: String = "",
    val idCompany: String = "",
) {
    val isLogin: Boolean get() = type == TYPE_LOGIN
    val isCard: Boolean get() = type == TYPE_CARD
    val isNote: Boolean get() = type == TYPE_NOTE
    val isIdentity: Boolean get() = type == TYPE_IDENTITY
    val hasTotp: Boolean get() = totpSecret.isNotBlank()
    val hasPasskey: Boolean get() = !passkey?.rpId.isNullOrBlank()
    val cardLast4: String get() = cardNumber.filter { it.isDigit() }.takeLast(4)

    val subtitle: String
        get() = when (type) {
            TYPE_CARD -> listOf(cardBrand, if (cardLast4.isNotEmpty()) "•••• $cardLast4" else "", cardHolder)
                .filter { it.isNotBlank() }.joinToString(" · ")
            TYPE_IDENTITY -> idFullname.ifBlank { idEmail.ifBlank { idCompany } }
            TYPE_NOTE -> notes.lineSequence().firstOrNull().orEmpty().take(60)
            else -> username.ifBlank { url }
        }

    fun toJson(previousPassword: String? = null, nowMillis: Long = System.currentTimeMillis()): String {
        val o = if (raw.isNotBlank()) runCatching { JSONObject(raw) }.getOrElse { JSONObject() } else JSONObject()
        val normType = if (type in KNOWN_TYPES) type else TYPE_LOGIN
        o.put("type", normType)
        o.put("title", title)
        o.put("favorite", favorite)
        o.put("notes", notes)

        val cleanTags = tags.map { it.trim() }.filter { it.isNotEmpty() }
        if (cleanTags.isEmpty()) o.remove("tags") else o.put("tags", JSONArray(cleanTags))

        val cleanIcon = icon.trim()
        if (cleanIcon.isEmpty()) o.remove("icon") else o.put("icon", cleanIcon.take(4))

        when (normType) {
            TYPE_LOGIN -> {
                o.put("username", username)
                o.put("password", password)
                o.put("url", url)
                val cleanTotp = totpSecret.trim()
                if (cleanTotp.isEmpty()) o.remove("totp_secret") else o.put("totp_secret", cleanTotp)
                if (password.isNotEmpty() && previousPassword != null && password != previousPassword) {
                    o.put("pwChangedAt", nowMillis)
                } else if (pwChangedAt != null) {
                    o.put("pwChangedAt", pwChangedAt)
                } else if (password.isNotEmpty() && previousPassword == null) {
                    o.put("pwChangedAt", nowMillis)
                }
            }
            TYPE_CARD -> {
                o.put("card_holder", cardHolder)
                o.put("card_number", cardNumber)
                o.put("card_brand", cardBrand)
                o.put("card_exp", cardExp)
                o.put("card_cvv", cardCvv)
                o.put("card_pin", cardPin)
            }
            TYPE_IDENTITY -> {
                o.put("id_fullname", idFullname)
                o.put("id_email", idEmail)
                o.put("id_phone", idPhone)
                o.put("id_address", idAddress)
                o.put("id_company", idCompany)
            }
        }

        val cleanCf = customFields.filter { it.label.isNotEmpty() || it.value.isNotEmpty() }
        if (cleanCf.isEmpty()) {
            o.remove("customFields")
        } else {
            val arr = JSONArray()
            for (cf in cleanCf) {
                val f = JSONObject().put("label", cf.label).put("value", cf.value).put("hidden", cf.hidden)
                if (cf.kind.isNotEmpty()) f.put("kind", cf.kind)
                arr.put(f)
            }
            o.put("customFields", arr)
        }
        return o.toString()
    }

    /** Case-insensitive search across display fields (never searches password/CVV/PIN). */
    fun matchesQuery(query: String): Boolean {
        if (query.isBlank()) return true
        val q = query.trim().lowercase()
        return title.lowercase().contains(q) ||
            username.lowercase().contains(q) ||
            url.lowercase().contains(q) ||
            notes.lowercase().contains(q) ||
            cardHolder.lowercase().contains(q) ||
            cardBrand.lowercase().contains(q) ||
            idFullname.lowercase().contains(q) ||
            idEmail.lowercase().contains(q) ||
            idCompany.lowercase().contains(q) ||
            tags.any { it.lowercase().contains(q) }
    }

    companion object {
        const val TYPE_LOGIN = "login"
        const val TYPE_CARD = "card"
        const val TYPE_NOTE = "note"
        const val TYPE_IDENTITY = "identity"
        const val TYPE_API_KEY = "api_token"

        /** Types whose data is in custom fields, the first of that kind (testdata/field-kinds.json). */
        val KIND_TYPES = listOf(
            "file", "image", "json", "env", "certificate",
            "gcp_service_account", "aws_credentials", "azure_credentials", "kubeconfig",
            TYPE_API_KEY, "ssh_private_key", "ssh_public_key", "private_key", "pgp_key", "jwt", "connection_string",
            "iban", "wifi", "seed_phrase",
        )
        val KNOWN_TYPES = setOf(TYPE_LOGIN, TYPE_CARD, TYPE_NOTE, TYPE_IDENTITY) + KIND_TYPES

        fun fromJson(json: String): ItemData {
            val o = try {
                JSONObject(json)
            } catch (e: JSONException) {
                throw IllegalArgumentException("item data is not a JSON object", e)
            }
            fun str(name: String): String = if (o.isNull(name)) "" else o.optString(name)

            val rawType = str("type")
            val type = if (rawType in KNOWN_TYPES) rawType else TYPE_LOGIN

            val tags = mutableListOf<String>()
            o.optJSONArray("tags")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val t = if (arr.isNull(i)) "" else arr.optString(i)
                    if (t.isNotBlank()) tags.add(t)
                }
            }

            val customFields = mutableListOf<CustomField>()
            o.optJSONArray("customFields")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val cf = arr.optJSONObject(i) ?: continue
                    customFields.add(
                        CustomField(
                            label = if (cf.isNull("label")) "" else cf.optString("label"),
                            value = if (cf.isNull("value")) "" else cf.optString("value"),
                            hidden = cf.optBoolean("hidden", false),
                            kind = if (cf.isNull("kind")) "" else cf.optString("kind"),
                        ),
                    )
                }
            }

            val attachments = mutableListOf<Attachment>()
            o.optJSONArray("attachments")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val a = arr.optJSONObject(i) ?: continue
                    attachments.add(
                        Attachment(
                            name = if (a.isNull("name")) "file" else a.optString("name", "file"),
                            type = if (a.isNull("type")) "" else a.optString("type"),
                            size = a.optLong("size", 0L),
                            data = if (a.isNull("data")) "" else a.optString("data"),
                        ),
                    )
                }
            }

            val passkey = o.optJSONObject("passkey")?.let { pk ->
                val rpId = if (pk.isNull("rpId")) "" else pk.optString("rpId")
                if (rpId.isBlank()) null else PasskeyInfo(
                    rpId = rpId,
                    userName = if (pk.isNull("userName")) "" else pk.optString("userName"),
                    userDisplayName = if (pk.isNull("userDisplayName")) "" else pk.optString("userDisplayName"),
                    createdAt = pk.optLong("createdAt", 0L).takeIf { it > 0L },
                )
            }

            val pwChanged = o.optLong("pwChangedAt", 0L).takeIf { it > 0L }

            return ItemData(
                type = type,
                title = str("title"),
                username = str("username"),
                password = str("password"),
                url = str("url"),
                notes = str("notes"),
                totpSecret = str("totp_secret"),
                tags = tags,
                favorite = o.optBoolean("favorite", false),
                customFields = customFields,
                attachments = attachments,
                raw = json,
                icon = str("icon"),
                pwChangedAt = pwChanged,
                passkey = passkey,
                cardHolder = str("card_holder"),
                cardNumber = str("card_number"),
                cardBrand = str("card_brand"),
                cardExp = str("card_exp"),
                cardCvv = str("card_cvv"),
                cardPin = str("card_pin"),
                idFullname = str("id_fullname"),
                idEmail = str("id_email"),
                idPhone = str("id_phone"),
                idAddress = str("id_address"),
                idCompany = str("id_company"),
            )
        }
    }
}
