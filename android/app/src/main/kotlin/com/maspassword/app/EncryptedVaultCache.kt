package com.maspassword.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Offline ciphertext-only vault cache stored in `filesDir/vault-cache.json`.
 * Mirrors `SharedCache.swift` on iOS/macOS: every vault name, item blob and
 * wrapped shared-vault key stays encrypted byte-for-byte as stored on the server.
 */
class EncryptedVaultCache(context: Context) {

    data class CachedVault(
        val id: String,
        val nameEncrypted: String,
        val teamId: String?,
        val encryptedVaultKey: String?,
    )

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

    private val file = File(context.filesDir, "vault-cache.json")

    @Synchronized
    fun load(): VaultCache? {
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
    fun save(cache: VaultCache) {
        val vaultsArr = JSONArray()
        for (v in cache.vaults) {
            vaultsArr.put(
                JSONObject()
                    .put("id", v.id)
                    .put("nameEncrypted", v.nameEncrypted)
                    .put("teamId", v.teamId ?: JSONObject.NULL)
                    .put("encryptedVaultKey", v.encryptedVaultKey ?: JSONObject.NULL),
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
        val tmp = File(file.parentFile, "vault-cache.json.tmp")
        tmp.writeText(root.toString(), Charsets.UTF_8)
        if (!tmp.renameTo(file)) {
            file.writeText(root.toString(), Charsets.UTF_8)
            tmp.delete()
        }
    }

    @Synchronized
    fun clear() {
        file.delete()
    }
}
