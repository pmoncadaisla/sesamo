package com.maspassword.app

import com.maspassword.core.ItemData
import java.security.interfaces.RSAPrivateKey
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.SecretKey

/**
 * Multi-account in-memory unlocked sessions. Multiple accounts remain unlocked
 * simultaneously until [lockAccount], [lockAll], or process death.
 */
class Session {

    data class UnlockedVault(
        val id: String,
        val accountId: String,
        val accountEmail: String,
        val name: String,
        val isShared: Boolean,
    )

    data class DecryptedItem(
        val vaultId: String,
        val vaultName: String,
        val accountId: String,
        val accountEmail: String,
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

    class AccountSession(
        val accountId: String,
        val email: String,
        val derivedKey: SecretKey,
        val privateKey: RSAPrivateKey,
    ) {
        @Volatile var snapshot: Snapshot? = null
        private val vaultKeys = ConcurrentHashMap<String, SecretKey>()

        fun cachedVaultKey(vaultId: String): SecretKey? = vaultKeys[vaultId]
        fun cacheVaultKey(vaultId: String, key: SecretKey) { vaultKeys[vaultId] = key }
        fun keyForVault(vaultId: String): SecretKey? {
            vaultKeys[vaultId]?.let { return it }
            val v = snapshot?.vaults?.firstOrNull { it.id == vaultId }
            if (v != null && !v.isShared) return derivedKey
            return null
        }
    }

    private val accounts = ConcurrentHashMap<String, AccountSession>()
    @Volatile var backgroundedAtMillis: Long = 0L

    val anyUnlocked: Boolean get() = accounts.isNotEmpty()
    val unlockedCount: Int get() = accounts.size
    fun unlockedIds(): Set<String> = accounts.keys.toSet()
    fun isUnlocked(accountId: String?): Boolean = accountId != null && accounts.containsKey(accountId)
    fun get(accountId: String?): AccountSession? = if (accountId == null) null else accounts[accountId]

    fun isShowingAll(store: SecureStore): Boolean =
        store.selectedAccountId == SecureStore.ALL_ACCOUNTS_ID && store.hasMultipleAccounts

    fun isSelectionUnlocked(store: SecureStore): Boolean =
        if (isShowingAll(store)) anyUnlocked
        else isUnlocked(store.activeAccount()?.id)

    fun unlock(accountId: String, email: String, derived: SecretKey, rsa: RSAPrivateKey) {
        accounts[accountId] = AccountSession(accountId, email, derived, rsa)
        backgroundedAtMillis = 0L
    }

    fun visibleVaults(store: SecureStore): List<UnlockedVault> =
        visibleSessions(store).flatMap { it.snapshot?.vaults.orEmpty() }

    fun visibleItems(store: SecureStore): List<DecryptedItem> =
        visibleSessions(store).flatMap { it.snapshot?.items.orEmpty() }
            .sortedWith(compareByDescending<DecryptedItem> { it.data.favorite }.thenBy { it.data.title.lowercase() })

    fun allUnlockedItems(): List<DecryptedItem> =
        accounts.values.flatMap { it.snapshot?.items.orEmpty() }
            .sortedWith(compareByDescending<DecryptedItem> { it.data.favorite }.thenBy { it.data.title.lowercase() })

    fun findItem(itemId: String, accountId: String? = null): DecryptedItem? {
        if (accountId != null) return accounts[accountId]?.snapshot?.items?.firstOrNull { it.itemId == itemId }
        for (s in accounts.values) {
            s.snapshot?.items?.firstOrNull { it.itemId == itemId }?.let { return it }
        }
        return null
    }

    fun findVault(vaultId: String): UnlockedVault? {
        for (s in accounts.values) {
            s.snapshot?.vaults?.firstOrNull { it.id == vaultId }?.let { return it }
        }
        return null
    }

    fun defaultPersonalVault(store: SecureStore): UnlockedVault? {
        val vaults = visibleVaults(store).ifEmpty { accounts.values.flatMap { it.snapshot?.vaults.orEmpty() } }
        return vaults.firstOrNull { !it.isShared } ?: vaults.firstOrNull()
    }

    private fun visibleSessions(store: SecureStore): List<AccountSession> {
        if (isShowingAll(store)) return store.loadAccounts().mapNotNull { accounts[it.id] }
        val active = store.activeAccount() ?: return emptyList()
        return listOfNotNull(accounts[active.id])
    }

    fun checkAutoLock(autoLockMinutes: Int): Boolean {
        if (!anyUnlocked || autoLockMinutes <= 0) return false
        val since = backgroundedAtMillis
        if (since <= 0L) return false
        if (System.currentTimeMillis() - since >= autoLockMinutes * 60_000L) {
            lockAll()
            return true
        }
        return false
    }

    fun lockAccount(accountId: String) {
        accounts.remove(accountId)
        if (accounts.isEmpty()) backgroundedAtMillis = 0L
    }

    fun lockAll() {
        accounts.clear()
        backgroundedAtMillis = 0L
    }
}
