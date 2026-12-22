package com.maspassword.app.net

import android.os.Build
import com.maspassword.app.EncryptedVaultCache
import com.maspassword.app.LinkedAccount
import com.maspassword.app.SecureStore
import com.maspassword.app.Session
import com.maspassword.core.ApiModels
import com.maspassword.core.CryptoException
import com.maspassword.core.Domains
import com.maspassword.core.IntegrationKeyIssuer
import com.maspassword.core.ItemData
import com.maspassword.core.RsaKeys
import com.maspassword.core.VaultCrypto
import org.json.JSONObject
import java.time.Instant
import javax.crypto.SecretKey

class WrongPasswordException : Exception("wrong master password")

class EncryptionNotSetUpException :
    Exception("this account has no encryption keys yet — sign in to the web vault once first")

/** Multi-account repository orchestrating API calls, crypto and per-account encrypted cache. */
class VaultRepository(
    private val store: SecureStore,
    private val cache: EncryptedVaultCache,
    val session: Session,
) {
    private fun clientFor(account: LinkedAccount): ApiClient = ApiClient(account.serverUrl, account.deviceToken)

    fun fetchAuthMode(serverUrl: String): ApiModels.AuthMode =
        ApiModels.parseAuthMode(ApiClient(serverUrl).get("/auth/mode"))

    fun fetchSessionWithJwt(serverUrl: String, jwt: String): ApiModels.SessionInfo =
        ApiModels.parseSession(ApiClient(serverUrl, jwt).get("/api/auth/session"))

    fun completeSSOLink(serverUrl: String, jwt: String, masterPassword: String) {
        val clean = serverUrl.trimEnd('/')
        val jwtApi = ApiClient(clean, jwt)
        val info = ApiModels.parseSession(jwtApi.get("/api/auth/session"))
        if (!info.encryptionSetup || info.encryptedPrivateKey.isEmpty()) throw EncryptionNotSetUpException()

        val derived = VaultCrypto.deriveKey(masterPassword, info.email)
        val rsa = try { RsaKeys.decryptPrivateKey(derived, info.encryptedPrivateKey) }
        catch (e: CryptoException) { throw WrongPasswordException() }

        val deviceName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android" }.take(60)
        val created = ApiModels.parseCreatedDevice(
            jwtApi.post("/api/devices", JSONObject().put("name", deviceName).toString()),
        )
        val account = LinkedAccount(clean, info.email, created.token, created.id, info.displayName)
        val built = downloadCache(account, info.email, info.encryptedPrivateKey)
        cache.save(account.storageKey, built)
        store.upsertAccount(account)
        session.unlock(account.id, account.email, derived, rsa)
        applyCache(account, built)
    }

    fun linkAndUnlock(serverUrl: String, deviceToken: String, masterPassword: String) {
        val clean = serverUrl.trimEnd('/')
        val api = ApiClient(clean, deviceToken)
        val info = ApiModels.parseSession(api.get("/api/auth/session"))
        if (!info.encryptionSetup || info.encryptedPrivateKey.isEmpty()) throw EncryptionNotSetUpException()

        val derived = VaultCrypto.deriveKey(masterPassword, info.email)
        val rsa = try { RsaKeys.decryptPrivateKey(derived, info.encryptedPrivateKey) }
        catch (e: CryptoException) { throw WrongPasswordException() }

        val account = LinkedAccount(clean, info.email, deviceToken, null, info.displayName)
        val built = downloadCache(account, info.email, info.encryptedPrivateKey)
        cache.save(account.storageKey, built)
        store.upsertAccount(account)
        session.unlock(account.id, account.email, derived, rsa)
        applyCache(account, built)
    }

    fun unlock(account: LinkedAccount, masterPassword: String) {
        val cached = cache.load(account.storageKey, account.email)
        if (cached != null && cached.encryptedPrivateKey.isNotEmpty() && cached.email.isNotEmpty()) {
            val derived = VaultCrypto.deriveKey(masterPassword, cached.email)
            val rsa = try { RsaKeys.decryptPrivateKey(derived, cached.encryptedPrivateKey) }
            catch (e: CryptoException) { throw WrongPasswordException() }
            session.unlock(account.id, account.email, derived, rsa)
            applyCache(account, cached)
            return
        }
        val info = ApiModels.parseSession(clientFor(account).get("/api/auth/session"))
        if (!info.encryptionSetup || info.encryptedPrivateKey.isEmpty()) throw EncryptionNotSetUpException()
        val derived = VaultCrypto.deriveKey(masterPassword, info.email)
        val rsa = try { RsaKeys.decryptPrivateKey(derived, info.encryptedPrivateKey) }
        catch (e: CryptoException) { throw WrongPasswordException() }
        val built = downloadCache(account, info.email, info.encryptedPrivateKey)
        cache.save(account.storageKey, built)
        session.unlock(account.id, account.email, derived, rsa)
        applyCache(account, built)
    }

    fun unlockWithDerivedKey(account: LinkedAccount, derivedKey: SecretKey) {
        val cached = cache.load(account.storageKey, account.email)
        if (cached != null && cached.encryptedPrivateKey.isNotEmpty()) {
            val rsa = try { RsaKeys.decryptPrivateKey(derivedKey, cached.encryptedPrivateKey) }
            catch (e: CryptoException) { throw WrongPasswordException() }
            session.unlock(account.id, account.email, derivedKey, rsa)
            applyCache(account, cached)
            return
        }
        val info = ApiModels.parseSession(clientFor(account).get("/api/auth/session"))
        val rsa = try { RsaKeys.decryptPrivateKey(derivedKey, info.encryptedPrivateKey) }
        catch (e: CryptoException) { throw WrongPasswordException() }
        val built = downloadCache(account, info.email, info.encryptedPrivateKey)
        cache.save(account.storageKey, built)
        session.unlock(account.id, account.email, derivedKey, rsa)
        applyCache(account, built)
    }

    private fun applyCache(account: LinkedAccount, cached: EncryptedVaultCache.VaultCache): Session.Snapshot {
        val s = session.get(account.id) ?: throw IllegalStateException("locked")
        val vaults = ArrayList<Session.UnlockedVault>()
        val names = LinkedHashMap<String, String>()
        val items = ArrayList<Session.DecryptedItem>()

        for (v in cached.vaults) {
            val key = if (!v.usesOwnKey) {
                s.derivedKey
            } else {
                s.cachedVaultKey(v.id) ?: run {
                    val wrapped = v.encryptedVaultKey ?: return@run null
                    val unwrapped = runCatching { RsaKeys.unwrapVaultKey(s.privateKey, wrapped) }.getOrNull() ?: return@run null
                    s.cacheVaultKey(v.id, unwrapped)
                    unwrapped
                } ?: continue
            }
            val name = runCatching { VaultCrypto.decrypt(key, v.nameEncrypted) }.getOrDefault("(vault)")
            names[v.id] = name
            vaults.add(Session.UnlockedVault(v.id, account.id, account.email, name, v.teamId != null, v.usesOwnKey))
        }
        vaults.sortWith(compareBy<Session.UnlockedVault> { it.isShared }.thenBy { it.name.lowercase() })

        for (it in cached.items) {
            val owner = vaults.firstOrNull { v -> v.id == it.vaultId } ?: continue
            val key = if (owner.usesOwnKey) s.cachedVaultKey(it.vaultId) else s.derivedKey
            if (key == null) continue
            runCatching {
                val data = ItemData.fromJson(VaultCrypto.decrypt(key, it.dataEncrypted))
                items.add(Session.DecryptedItem(it.vaultId, owner.name, account.id, account.email, it.id, it.version, data))
            }
        }
        items.sortWith(compareByDescending<Session.DecryptedItem> { it.data.favorite }.thenBy { it.data.title.lowercase() })
        val snap = Session.Snapshot(vaults, names, items, cached.fetchedAtMillis)
        s.snapshot = snap
        return snap
    }

    private fun downloadCache(account: LinkedAccount, email: String, encPriv: String): EncryptedVaultCache.VaultCache {
        val api = clientFor(account)
        val rawVaults = ApiModels.parseVaults(api.get("/api/vaults"))
        val cachedVaults = ArrayList<EncryptedVaultCache.CachedVault>()
        val cachedItems = ArrayList<EncryptedVaultCache.CachedItem>()
        for (v in rawVaults) {
            val wrapped = if (v.usesOwnKey) {
                runCatching { ApiModels.parseVaultKey(api.get("/api/vaults/${v.id}/key")) }.getOrNull() ?: continue
            } else null
            cachedVaults.add(EncryptedVaultCache.CachedVault(v.id, v.nameEncrypted, v.teamId, wrapped, v.hasOwnKey))
            for (it in ApiModels.parseItems(api.get("/api/vaults/${v.id}/items"))) {
                cachedItems.add(EncryptedVaultCache.CachedItem(it.id, v.id, it.dataEncrypted, it.version))
            }
        }
        return EncryptedVaultCache.VaultCache(System.currentTimeMillis(), email, encPriv, cachedVaults, cachedItems)
    }

    fun loadAllUnlocked(forceRefresh: Boolean = false) {
        for (acct in store.loadAccounts()) {
            val s = session.get(acct.id) ?: continue
            val existing = s.snapshot
            if (!forceRefresh && existing != null && System.currentTimeMillis() - existing.loadedAtMillis < CACHE_TTL_MS) {
                continue
            }
            try {
                syncAccount(acct)
            } catch (e: ApiException) {
                if (e.isUnauthorized) unlink(acct)
            } catch (_: Exception) {
                if (existing == null) {
                    cache.load(acct.storageKey, acct.email)?.let { applyCache(acct, it) }
                }
            }
        }
    }

    fun syncAccount(account: LinkedAccount): Session.Snapshot {
        val prev = cache.load(account.storageKey, account.email)
        val encPriv = runCatching {
            ApiModels.parseSession(clientFor(account).get("/api/auth/session")).encryptedPrivateKey
        }.getOrDefault("").ifEmpty { prev?.encryptedPrivateKey.orEmpty() }
        val built = downloadCache(account, account.email, encPriv)
        cache.save(account.storageKey, built)
        return applyCache(account, built)
    }

    // --- CRUD ---

    fun createItem(vaultId: String, data: ItemData): Session.DecryptedItem {
        val vault = session.findVault(vaultId) ?: throw IllegalStateException("vault not found")
        val acct = store.findAccount(vault.accountId) ?: throw IllegalStateException("account not found")
        val (enc, created) = writeItem(acct, vaultId, data.toJson()) { body ->
            clientFor(acct).post("/api/vaults/$vaultId/items", body.toString())
        }
        mutateCache(acct) { c ->
            c.copy(items = c.items + EncryptedVaultCache.CachedItem(created.id, vaultId, enc, created.version))
        }
        return session.findItem(created.id, acct.id)
            ?: Session.DecryptedItem(vaultId, vault.name, acct.id, acct.email, created.id, created.version, data)
    }

    fun updateItem(existing: Session.DecryptedItem, data: ItemData): Session.DecryptedItem {
        val acct = store.findAccount(existing.accountId) ?: throw IllegalStateException("account not found")
        val json = data.toJson(previousPassword = existing.data.password)
        val (enc, updated) = writeItem(acct, existing.vaultId, json) { body ->
            // Giving a vault its own key bumps every version: after a sync, use
            // the new one unless somebody also edited the item.
            val current = session.findItem(existing.itemId, acct.id) ?: existing
            val version = if (current.data == existing.data) current.version else existing.version
            clientFor(acct).put("/api/vaults/${existing.vaultId}/items/${existing.itemId}", body.put("version", version).toString())
        }
        mutateCache(acct) { c ->
            c.copy(items = c.items.map {
                if (it.id == existing.itemId) it.copy(dataEncrypted = enc, version = updated.version) else it
            })
        }
        return session.findItem(existing.itemId, acct.id) ?: existing.copy(version = updated.version, data = data)
    }

    /**
     * Encrypts and sends an item, stating which key encrypted it. If the vault
     * got its own key since we last synced, the server refuses the old one:
     * sync and try once more.
     */
    private fun writeItem(
        acct: LinkedAccount, vaultId: String, json: String, send: (JSONObject) -> String,
    ): Pair<String, ApiModels.EncryptedItem> {
        fun attempt(): Pair<String, ApiModels.EncryptedItem> {
            val s = session.get(acct.id) ?: throw IllegalStateException("locked")
            val vault = s.snapshot?.vaults?.firstOrNull { it.id == vaultId } ?: throw IllegalStateException("vault not found")
            val key = s.keyForVault(vaultId) ?: throw IllegalStateException("missing vault key")
            val enc = VaultCrypto.encrypt(key, json)
            val body = JSONObject().put("data_encrypted", enc).put("own_key", vault.usesOwnKey)
            return enc to ApiModels.parseItem(send(body))
        }
        return try {
            attempt()
        } catch (e: ApiException) {
            if (e.code != "STALE_VAULT_KEY") throw e
            syncAccount(acct)
            attempt()
        }
    }

    // --- Integration keys (CLI, REST gateway, MCP) ---

    /** null when the account's server predates integration keys. */
    fun integrationKeys(account: LinkedAccount): List<ApiModels.IntegrationKeyInfo>? = try {
        ApiModels.parseIntegrationKeys(clientFor(account).get("/api/integration-keys"))
    } catch (e: ApiException) {
        if (e.code != "IAP_BLOCKED") throw e
        null // an old server answers unknown routes with the web app
    }

    /** Returns the key's secret, which cannot be read again. */
    fun createIntegrationKey(
        account: LinkedAccount, name: String, canWrite: Boolean, expiresAt: Instant?, vaultIds: Set<String>,
    ): String {
        val s = session.get(account.id) ?: throw IllegalStateException("locked")
        val api = clientFor(account)
        val userId = ApiModels.parseSession(api.get("/api/auth/session")).userId
        // Which vaults have their own key must be current.
        val vaults = ApiModels.parseVaults(api.get("/api/vaults")).filter { it.id in vaultIds }
        try {
            return IntegrationKeyIssuer(userId, s.derivedKey, s.privateKey, api::request)
                .create(name, canWrite, expiresAt, vaults)
        } finally {
            // Personal vaults may have a new key now, even if a later step failed.
            runCatching { syncAccount(account) }
        }
    }

    fun revokeIntegrationKey(account: LinkedAccount, id: String) {
        clientFor(account).delete("/api/integration-keys/$id")
    }

    fun deleteItem(item: Session.DecryptedItem) {
        val acct = store.findAccount(item.accountId) ?: throw IllegalStateException("account not found")
        clientFor(acct).delete("/api/vaults/${item.vaultId}/items/${item.itemId}")
        mutateCache(acct) { c -> c.copy(items = c.items.filterNot { it.id == item.itemId }) }
    }

    fun createVault(name: String, account: LinkedAccount): Session.UnlockedVault {
        val s = session.get(account.id) ?: throw IllegalStateException("locked")
        val enc = VaultCrypto.encrypt(s.derivedKey, name)
        val created = ApiModels.parseVault(
            clientFor(account).post("/api/vaults", JSONObject().put("name_encrypted", enc).toString()),
        )
        mutateCache(account) { c ->
            c.copy(vaults = c.vaults + EncryptedVaultCache.CachedVault(created.id, enc, null, null))
        }
        return session.findVault(created.id)
            ?: Session.UnlockedVault(created.id, account.id, account.email, name, isShared = false, usesOwnKey = false)
    }

    fun saveAutofillCredential(webDomain: String?, packageName: String?, username: String, password: String) {
        if (password.isBlank() || !session.anyUnlocked) throw IllegalStateException("locked")
        val domain = webDomain?.takeIf { it.isNotBlank() }
        val url = domain?.let { "https://$it" } ?: ""
        val existing = if (domain != null) matchesForDomain(domain).firstOrNull { it.data.username == username } else null
        if (existing != null) {
            if (existing.data.password == password) return
            updateItem(existing, existing.data.copy(password = password))
        } else {
            val vault = session.defaultPersonalVault(store) ?: throw IllegalStateException("no vault")
            val title = domain?.removePrefix("www.")?.split('.')?.firstOrNull()?.replaceFirstChar { it.uppercaseChar() }
                ?: packageName?.substringAfterLast('.')?.replaceFirstChar { it.uppercaseChar() }
                ?: "Login"
            createItem(vault.id, ItemData(type = ItemData.TYPE_LOGIN, title = title, username = username, password = password, url = url))
        }
    }

    fun unlink(account: LinkedAccount) {
        val devId = account.deviceId
        if (!devId.isNullOrEmpty()) {
            runCatching { clientFor(account).delete("/api/devices/$devId") }
        }
        session.lockAccount(account.id)
        cache.clear(account.storageKey)
        store.deleteAccount(account.id)
    }

    fun reportAudit(accountId: String, action: String, vaultId: String, itemId: String, field: String) {
        val acct = store.findAccount(accountId) ?: return
        runCatching {
            val body = JSONObject().put("action", action).put("vault_id", vaultId).put("item_id", itemId).put("field", field).toString()
            clientFor(acct).post("/api/audit", body)
        }
    }

    private fun mutateCache(account: LinkedAccount, fn: (EncryptedVaultCache.VaultCache) -> EncryptedVaultCache.VaultCache) {
        val cur = cache.load(account.storageKey, account.email) ?: return
        val next = fn(cur).copy(fetchedAtMillis = System.currentTimeMillis())
        cache.save(account.storageKey, next)
        applyCache(account, next)
    }

    /** Matches across ALL currently unlocked accounts for seamless multi-account autofill. */
    fun matchesForDomain(webDomain: String?): List<Session.DecryptedItem> {
        if (webDomain.isNullOrBlank()) return emptyList()
        return session.allUnlockedItems().filter { it.data.isLogin && Domains.autofillMatch(webDomain, it.data.url) }
    }

    fun cards(): List<Session.DecryptedItem> =
        session.allUnlockedItems().filter { it.data.isCard }

    private companion object {
        const val CACHE_TTL_MS = 60_000L
    }
}
