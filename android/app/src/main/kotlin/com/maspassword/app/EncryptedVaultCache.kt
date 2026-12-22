package com.maspassword.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Per-account offline ciphertext-only vault cache under `filesDir`. */
class EncryptedVaultCache(private val context: Context) {

    data class CachedVault(
        val id: String,
        val nameEncrypted: String,
        val teamId: String?,
        val encryptedVaultKey: String?,
        val hasOwnKey: Boolean = false,
    ) {
        val usesOwnKey: Boolean get() = teamId != null || hasOwnKey
    }

    data class CachedItem(
        val id: String,
        val vaultId: String,
        val dataEncrypted: String,
        val version: Int,
    )

    data class VaultCache(
        val fetchedAtMillis: Long,
        val email: String,
        val encryptedPrivateKey: String,
        val vaults: List<CachedVault>,
        val items: List<CachedItem>,
    )

    private fun fileFor(storageKey: String): File = File(context.filesDir, "vault-cache-$storageKey.json")
    private fun legacyFile(): File = File(context.filesDir, "vault-cache.json")

    @Synchronized
    fun load(storageKey: String, expectedEmail: String? = null): VaultCache? {
        readFile(fileFor(storageKey))?.let { return it }
        val legacy = readFile(legacyFile()) ?: return null
        if (!expectedEmail.isNullOrBlank() && !legacy.email.equals(expectedEmail, ignoreCase = true)) {
            return null
        }
        return legacy
    }

    private fun readFile(file: File): VaultCache? {
        if (!file.exists()) return null
        return runCatching {
            val o = JSONObject(file.readText(Charsets.UTF_8))
            val vaults = mutableListOf<CachedVault>()
            o.optJSONArray("vaults")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val v = arr.getJSONObject(i)
                    vaults.add(
                        CachedVault(
                            id = v.getString("id"),
                            nameEncrypted = v.getString("nameEncrypted"),
                            teamId = if (v.isNull("teamId")) null else v.optString("teamId").ifEmpty { null },
                            encryptedVaultKey = if (v.isNull("encryptedVaultKey")) null else v.optString("encryptedVaultKey").ifEmpty { null },
                            hasOwnKey = v.optBoolean("hasOwnKey", false),
                        ),
                    )
                }
            }
            val items = mutableListOf<CachedItem>()
            o.optJSONArray("items")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val it = arr.getJSONObject(i)
                    items.add(
                        CachedItem(
                            id = it.getString("id"),
                            vaultId = it.getString("vaultId"),
                            dataEncrypted = it.getString("dataEncrypted"),
                            version = it.optInt("version", 1),
                        ),
                    )
                }
            }
            VaultCache(
                fetchedAtMillis = o.optLong("fetchedAtMillis", 0L),
                email = o.optString("email"),
                encryptedPrivateKey = o.optString("encryptedPrivateKey"),
                vaults = vaults,
                items = items,
            )
        }.getOrNull()
    }

    @Synchronized
    fun save(storageKey: String, cache: VaultCache) {
        val vaultsArr = JSONArray()
        for (v in cache.vaults) {
            vaultsArr.put(
                JSONObject()
                    .put("id", v.id)
                    .put("nameEncrypted", v.nameEncrypted)
                    .put("teamId", v.teamId ?: JSONObject.NULL)
                    .put("encryptedVaultKey", v.encryptedVaultKey ?: JSONObject.NULL)
                    .put("hasOwnKey", v.hasOwnKey),
            )
        }
        val itemsArr = JSONArray()
        for (it in cache.items) {
            itemsArr.put(
                JSONObject()
                    .put("id", it.id)
                    .put("vaultId", it.vaultId)
                    .put("dataEncrypted", it.dataEncrypted)
                    .put("version", it.version),
            )
        }
        val root = JSONObject()
            .put("fetchedAtMillis", cache.fetchedAtMillis)
            .put("email", cache.email)
            .put("encryptedPrivateKey", cache.encryptedPrivateKey)
            .put("vaults", vaultsArr)
            .put("items", itemsArr)
        val target = fileFor(storageKey)
        val tmp = File(context.filesDir, "vault-cache-$storageKey.json.tmp")
        tmp.writeText(root.toString(), Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(root.toString(), Charsets.UTF_8)
            tmp.delete()
        }
        val legacy = readFile(legacyFile())
        if (legacy != null && legacy.email.equals(cache.email, ignoreCase = true)) {
            legacyFile().delete()
        }
    }

    @Synchronized
    fun clear(storageKey: String) {
        fileFor(storageKey).delete()
    }
}
