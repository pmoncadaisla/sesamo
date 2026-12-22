package com.maspassword.app

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.security.MessageDigest

data class LinkedAccount(
    val serverUrl: String,
    val email: String,
    val deviceToken: String,
    val deviceId: String? = null,
    val displayName: String = "",
) {
    val id: String
        get() = "${serverUrl.trimEnd('/').lowercase()}|${email.trim().lowercase()}"

    val storageKey: String
        get() {
            val digest = MessageDigest.getInstance("SHA-256").digest(id.toByteArray(Charsets.UTF_8))
            return digest.take(8).joinToString("") { "%02x".format(it) }
        }

    val hostLabel: String
        get() = runCatching { URI(serverUrl).host?.removePrefix("www.") }.getOrNull() ?: serverUrl
}

/**
 * Multi-account persistent link state in EncryptedSharedPreferences.
 * Automatically migrates legacy single-account preferences.
 */
class SecureStore(context: Context) {

    private val prefs: SharedPreferences = run {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context,
            "maspassword_link",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    fun loadAccounts(): List<LinkedAccount> {
        val raw = prefs.getString(KEY_ACCOUNTS, null)
        if (!raw.isNullOrBlank()) {
            return runCatching {
                val arr = JSONArray(raw)
                val out = ArrayList<LinkedAccount>()
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val srv = o.optString("serverUrl").trimEnd('/')
                    val tok = o.optString("deviceToken")
                    val email = o.optString("email")
                    if (srv.isNotEmpty() && tok.isNotEmpty() && email.isNotEmpty()) {
                        out.add(
                            LinkedAccount(
                                serverUrl = srv,
                                email = email,
                                deviceToken = tok,
                                deviceId = if (o.isNull("deviceId")) null else o.optString("deviceId").ifEmpty { null },
                                displayName = o.optString("displayName"),
                            ),
                        )
                    }
                }
                out
            }.getOrDefault(emptyList())
        }
        // Migrate legacy single-account record if present.
        val srv = prefs.getString(KEY_SERVER, null)?.trimEnd('/')
        val tok = prefs.getString(KEY_TOKEN, null)
        val email = prefs.getString(KEY_EMAIL, null)
        if (!srv.isNullOrEmpty() && !tok.isNullOrEmpty() && !email.isNullOrEmpty()) {
            val migrated = LinkedAccount(srv, email, tok, prefs.getString(KEY_DEVICE_ID, null), prefs.getString(KEY_DISPLAY_NAME, "").orEmpty())
            saveAccounts(listOf(migrated))
            val legacyBio = prefs.getString(KEY_BIO_BLOB_LEGACY, null)
            if (!legacyBio.isNullOrEmpty()) {
                setBiometricKeyBlob(migrated.storageKey, legacyBio)
            }
            prefs.edit {
                remove(KEY_SERVER); remove(KEY_TOKEN); remove(KEY_EMAIL)
                remove(KEY_DEVICE_ID); remove(KEY_DISPLAY_NAME); remove(KEY_BIO_BLOB_LEGACY)
            }
            return listOf(migrated)
        }
        return emptyList()
    }

    fun saveAccounts(accounts: List<LinkedAccount>) {
        val arr = JSONArray()
        for (a in accounts) {
            arr.put(
                JSONObject()
                    .put("serverUrl", a.serverUrl.trimEnd('/'))
                    .put("email", a.email)
                    .put("deviceToken", a.deviceToken)
                    .put("deviceId", a.deviceId ?: JSONObject.NULL)
                    .put("displayName", a.displayName),
            )
        }
        prefs.edit { putString(KEY_ACCOUNTS, arr.toString()) }
    }

    fun upsertAccount(account: LinkedAccount): List<LinkedAccount> {
        val list = loadAccounts().toMutableList()
        val idx = list.indexOfFirst { it.id == account.id }
        if (idx >= 0) list[idx] = account else list.add(account)
        saveAccounts(list)
        selectedAccountId = account.id
        return list
    }

    fun deleteAccount(id: String): List<LinkedAccount> {
        val list = loadAccounts().toMutableList()
        val removed = list.firstOrNull { it.id == id }
        list.removeAll { it.id == id }
        saveAccounts(list)
        if (removed != null) clearBiometric(removed.storageKey)
        if (selectedAccountId == id || (selectedAccountId == ALL_ACCOUNTS_ID && list.size <= 1)) {
            selectedAccountId = list.firstOrNull()?.id
        }
        return list
    }

    fun findAccount(id: String?): LinkedAccount? =
        if (id == null) null else loadAccounts().firstOrNull { it.id == id }

    val isLinked: Boolean get() = loadAccounts().isNotEmpty()
    val hasMultipleAccounts: Boolean get() = loadAccounts().size > 1
    val hasMultipleServers: Boolean get() = loadAccounts().map { it.serverUrl.lowercase() }.toSet().size > 1

    var selectedAccountId: String?
        get() = prefs.getString(KEY_SELECTED_ACCOUNT, null)
        set(value) = prefs.edit {
            if (value == null) remove(KEY_SELECTED_ACCOUNT) else putString(KEY_SELECTED_ACCOUNT, value)
        }

    fun activeAccount(): LinkedAccount? {
        val all = loadAccounts()
        val sel = selectedAccountId
        if (sel != null && sel != ALL_ACCOUNTS_ID) {
            all.firstOrNull { it.id == sel }?.let { return it }
        }
        return all.firstOrNull()
    }

    fun biometricKeyBlob(storageKey: String): String? =
        prefs.getString("bio_blob_$storageKey", null)

    fun setBiometricKeyBlob(storageKey: String, blob: String?) {
        prefs.edit {
            if (blob == null) remove("bio_blob_$storageKey") else putString("bio_blob_$storageKey", blob)
        }
    }

    fun isBiometricEnabled(storageKey: String): Boolean = !biometricKeyBlob(storageKey).isNullOrEmpty()

    fun clearBiometric(storageKey: String) {
        BiometricKeyStore.deleteKey(storageKey)
        setBiometricKeyBlob(storageKey, null)
    }

    var autoLockMinutes: Int
        get() = prefs.getInt(KEY_AUTO_LOCK, 5)
        set(value) = prefs.edit { putInt(KEY_AUTO_LOCK, value) }

    var autoCopyTotp: Boolean
        get() = prefs.getBoolean(KEY_AUTO_TOTP, true)
        set(value) = prefs.edit { putBoolean(KEY_AUTO_TOTP, value) }

    companion object {
        const val DEFAULT_SERVER_URL = "https://opensesamo.com"
        const val SSO_CALLBACK_URL = "sesamo://auth/callback"
        const val ALL_ACCOUNTS_ID = "__all__"
        private const val KEY_ACCOUNTS = "accounts_v2"
        private const val KEY_SELECTED_ACCOUNT = "selected_account_id"
        private const val KEY_SERVER = "server_url"
        private const val KEY_EMAIL = "email"
        private const val KEY_TOKEN = "device_token"
        private const val KEY_DEVICE_ID = "device_id"
        private const val KEY_DISPLAY_NAME = "display_name"
        private const val KEY_BIO_BLOB_LEGACY = "biometric_key_blob"
        private const val KEY_AUTO_LOCK = "auto_lock_minutes"
        private const val KEY_AUTO_TOTP = "auto_copy_totp"
    }
}
