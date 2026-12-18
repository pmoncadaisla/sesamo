package com.maspassword.app

import com.maspassword.core.ItemData
import java.security.interfaces.RSAPrivateKey
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.SecretKey

/**
 * In-memory unlocked session. Dropped completely on [lock] or process death.
 */
class Session {

    data class UnlockedVault(
        val id: String,
        val name: String,
        val isShared: Boolean,
    )

    data class DecryptedItem(
        val vaultId: String,
        val vaultName: String,
        val itemId: String,
        val version: Int,
        val data: ItemData,
    )

    data class Snapshot(
        val vaults: List<UnlockedVault>,
        val vaultNames: Map<String, String>,
        val items: List<DecryptedItem>,
        val loadedAtMillis: Long,
    )

    @Volatile var derivedKey: SecretKey? = null; private set
    @Volatile var privateKey: RSAPrivateKey? = null; private set
    @Volatile var accountEmail: String? = null; private set
    @Volatile var snapshot: Snapshot? = null
    @Volatile var backgroundedAtMillis: Long = 0L

    private val vaultKeys = ConcurrentHashMap<String, SecretKey>()

    val isUnlocked: Boolean get() = derivedKey != null && privateKey != null

    fun unlock(derived: SecretKey, rsa: RSAPrivateKey, email: String) {
        derivedKey = derived
        privateKey = rsa
        accountEmail = email
        backgroundedAtMillis = 0L
    }

    fun cachedVaultKey(vaultId: String): SecretKey? = vaultKeys[vaultId]

    fun cacheVaultKey(vaultId: String, key: SecretKey) {
        vaultKeys[vaultId] = key
    }

    fun keyForVault(vaultId: String): SecretKey? {
        vaultKeys[vaultId]?.let { return it }
        val vault = snapshot?.vaults?.firstOrNull { it.id == vaultId }
        if (vault != null && !vault.isShared) return derivedKey
        return null
    }

    fun findItem(itemId: String): DecryptedItem? =
        snapshot?.items?.firstOrNull { it.itemId == itemId }

    fun defaultPersonalVault(): UnlockedVault? =
        snapshot?.vaults?.firstOrNull { !it.isShared } ?: snapshot?.vaults?.firstOrNull()

    fun checkAutoLock(autoLockMinutes: Int): Boolean {
        if (!isUnlocked || autoLockMinutes <= 0) return false
        val since = backgroundedAtMillis
        if (since <= 0L) return false
        if (System.currentTimeMillis() - since >= autoLockMinutes * 60_000L) {
            lock()
            return true
        }
        return false
    }

    fun lock() {
        derivedKey = null
        privateKey = null
        accountEmail = null
        snapshot = null
        vaultKeys.clear()
        backgroundedAtMillis = 0L
    }
}
