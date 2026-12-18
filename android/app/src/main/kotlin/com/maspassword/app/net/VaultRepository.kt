package com.maspassword.app.net

import android.os.Build
import com.maspassword.app.EncryptedVaultCache
import com.maspassword.app.SecureStore
import com.maspassword.app.Session
import com.maspassword.core.ApiModels
import com.maspassword.core.CryptoException
import com.maspassword.core.Domains
import com.maspassword.core.ItemData
import com.maspassword.core.RsaKeys
import com.maspassword.core.VaultCrypto
import org.json.JSONObject
import javax.crypto.SecretKey

class WrongPasswordException : Exception("wrong master password")

class EncryptionNotSetUpException :
    Exception("this account has no encryption keys yet — sign in to the web vault once first")

/**
 * Orchestrates server API calls, client-side AES-GCM/RSA-OAEP crypto, and the
 * offline ciphertext cache. All methods are blocking — invoke via [com.maspassword.app.Bg].
 */
class VaultRepository(
    private val store: SecureStore,
    private val cache: EncryptedVaultCache,
    val session: Session,
) {
    private fun client(): ApiClient {
        val server = store.serverUrl ?: throw IllegalStateException("device not linked")
        val token = store.deviceToken ?: throw IllegalStateException("device not linked")
        return ApiClient(server, token)
    }

    fun fetchAuthMode(serverUrl: String): ApiModels.AuthMode =
        ApiModels.parseAuthMode(ApiClient(serverUrl).get("/auth/mode"))

    fun fetchSessionWithJwt(serverUrl: String, jwt: String): ApiModels.SessionInfo =
        ApiModels.parseSession(ApiClient(serverUrl, jwt).get("/api/auth/session"))

    /** Exchange an SSO JWT for a revocable `mpd_...` device token after verifying master password. */
    fun completeSSOLink(serverUrl: String, jwt: String, masterPassword: String) {
        val clean = serverUrl.trimEnd('/')
        val jwtApi = ApiClient(clean, jwt)
        val info = ApiModels.parseSession(jwtApi.get("/api/auth/session"))
        if (!info.encryptionSetup || info.encryptedPrivateKey.isEmpty()) throw EncryptionNotSetUpException()

        val derived = VaultCrypto.deriveKey(masterPassword, info.email)
        val rsa = try {
            RsaKeys.decryptPrivateKey(derived, info.encryptedPrivateKey)
        } catch (e: CryptoException) {
            throw WrongPasswordException()
        }
        val deviceName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android" }.take(60)
        val created = ApiModels.parseCreatedDevice(
            jwtApi.post("/api/devices", JSONObject().put("name", deviceName).toString()),
        )
        session.unlock(derived, rsa, info.email)
        store.saveLink(clean, info.email, created.token, created.id, info.displayName)
        runCatching { syncNow(info.email, info.encryptedPrivateKey) }
    }

    fun linkAndUnlock(serverUrl: String, deviceToken: String, masterPassword: String) {
        val clean = serverUrl.trimEnd('/')
        val api = ApiClient(clean, deviceToken)
        val info = ApiModels.parseSession(api.get("/api/auth/session"))
        if (!info.encryptionSetup || info.encryptedPrivateKey.isEmpty()) throw EncryptionNotSetUpException()

        val derived = VaultCrypto.deriveKey(masterPassword, info.email)
        val rsa = try {
            RsaKeys.decryptPrivateKey(derived, info.encryptedPrivateKey)
        } catch (e: CryptoException) {
            throw WrongPasswordException()
        }
        session.unlock(derived, rsa, info.email)
        store.saveLink(clean, info.email, deviceToken, null, info.displayName)
        runCatching { syncNow(info.email, info.encryptedPrivateKey) }
    }

    /** Offline-first unlock using master password (falls back to network if no cache yet). */
    fun unlock(masterPassword: String) {
        val cached = cache.load()
        if (cached != null && cached.encryptedPrivateKey.isNotEmpty() && cached.email.isNotEmpty()) {
            val derived = VaultCrypto.deriveKey(masterPassword, cached.email)
            unlockFromCache(derived, cached)
            return
        }
        val info = ApiModels.parseSession(client().get("/api/auth/session"))
        if (!info.encryptionSetup || info.encryptedPrivateKey.isEmpty()) throw EncryptionNotSetUpException()
        val derived = VaultCrypto.deriveKey(masterPassword, info.email)
        val rsa = try {
            RsaKeys.decryptPrivateKey(derived, info.encryptedPrivateKey)
        } catch (e: CryptoException) {
            throw WrongPasswordException()
        }
        session.unlock(derived, rsa, info.email)
        runCatching { syncNow(info.email, info.encryptedPrivateKey) }
    }

    /** Offline-first unlock using the biometric-unwrapped 32-byte derived key. */
    fun unlockWithDerivedKey(derivedKey: SecretKey) {
        val cached = cache.load()
        if (cached != null && cached.encryptedPrivateKey.isNotEmpty() && cached.email.isNotEmpty()) {
            unlockFromCache(derivedKey, cached)
            return
        }
        val info = ApiModels.parseSession(client().get("/api/auth/session"))
        val rsa = try {
            RsaKeys.decryptPrivateKey(derivedKey, info.encryptedPrivateKey)
        } catch (e: CryptoException) {
            throw WrongPasswordException()
        }
        session.unlock(derivedKey, rsa, info.email)
        runCatching { syncNow(info.email, info.encryptedPrivateKey) }
    }

    private fun unlockFromCache(derivedKey: SecretKey, cached: EncryptedVaultCache.VaultCache) {
        val rsa = try {
            RsaKeys.decryptPrivateKey(derivedKey, cached.encryptedPrivateKey)
        } catch (e: CryptoException) {
            throw WrongPasswordException()
        }
        session.unlock(derivedKey, rsa, cached.email)
        applyCache(cached)
    }

    private fun applyCache(cached: EncryptedVaultCache.VaultCache): Session.Snapshot {
        val derived = session.derivedKey ?: throw IllegalStateException("locked")
        val rsa = session.privateKey ?: throw IllegalStateException("locked")
        val vaults = ArrayList<Session.UnlockedVault>()
        val names = LinkedHashMap<String, String>()
        val items = ArrayList<Session.DecryptedItem>()

        for (v in cached.vaults) {
            val key = if (v.teamId == null) {
                derived
            } else {
                session.cachedVaultKey(v.id) ?: run {
                    val wrapped = v.encryptedVaultKey ?: return@run null
                    val unwrapped = runCatching { RsaKeys.unwrapVaultKey(rsa, wrapped) }.getOrNull() ?: return@run null
                    session.cacheVaultKey(v.id, unwrapped)
                    unwrapped
                } ?: continue
            }
            val name = runCatching { VaultCrypto.decrypt(key, v.nameEncrypted) }.getOrDefault("(vault)")
            names[v.id] = name
            vaults.add(Session.UnlockedVault(v.id, name, v.teamId != null))
        }
        vaults.sortWith(compareBy<Session.UnlockedVault> { it.isShared }.thenBy { it.name.lowercase() })

        for (it in cached.items) {
            val key = session.keyForVault(it.vaultId)
                ?: (if (vaults.any { v -> v.id == it.vaultId && !v.isShared }) derived else null)
                ?: continue
            runCatching {
                val data = ItemData.fromJson(VaultCrypto.decrypt(key, it.dataEncrypted))
                items.add(Session.DecryptedItem(it.vaultId, names[it.vaultId].orEmpty(), it.id, it.version, data))
            }
        }
        items.sortWith(compareByDescending<Session.DecryptedItem> { it.data.favorite }.thenBy { it.data.title.lowercase() })
        val snapshot = Session.Snapshot(vaults, names, items, cached.fetchedAtMillis)
        session.snapshot = snapshot
        return snapshot
    }

    fun loadAll(forceRefresh: Boolean = false): Session.Snapshot {
        session.snapshot?.let {
            if (!forceRefresh && System.currentTimeMillis() - it.loadedAtMillis < CACHE_TTL_MS) return it
        }
        return try {
            syncNow()
        } catch (e: Exception) {
            if (e is ApiException && e.isUnauthorized) throw e
            val cached = cache.load()
            if (cached != null) applyCache(cached) else throw e
        }
    }

    fun syncNow(knownEmail: String? = null, knownEncPriv: String? = null): Session.Snapshot {
        val api = client()
        val prev = cache.load()
        val email = knownEmail ?: session.accountEmail ?: prev?.email ?: store.email.orEmpty()
        val encPriv = knownEncPriv ?: runCatching {
            ApiModels.parseSession(api.get("/api/auth/session")).encryptedPrivateKey
        }.getOrDefault("").ifEmpty { prev?.encryptedPrivateKey.orEmpty() }

        val rawVaults = ApiModels.parseVaults(api.get("/api/vaults"))
        val cachedVaults = ArrayList<EncryptedVaultCache.CachedVault>()
        val cachedItems = ArrayList<EncryptedVaultCache.CachedItem>()
        for (v in rawVaults) {
            val wrapped = if (v.teamId != null) {
                runCatching { ApiModels.parseVaultKey(api.get("/api/vaults/${v.id}/key")) }.getOrNull() ?: continue
            } else null
            cachedVaults.add(EncryptedVaultCache.CachedVault(v.id, v.nameEncrypted, v.teamId, wrapped))
            for (it in ApiModels.parseItems(api.get("/api/vaults/${v.id}/items"))) {
                cachedItems.add(EncryptedVaultCache.CachedItem(it.id, v.id, it.dataEncrypted, it.version))
            }
        }
        val next = EncryptedVaultCache.VaultCache(System.currentTimeMillis(), email, encPriv, cachedVaults, cachedItems)
        cache.save(next)
        return applyCache(next)
    }

    // --- CRUD ---

    fun createItem(vaultId: String, data: ItemData): Session.DecryptedItem {
        val key = session.keyForVault(vaultId) ?: throw IllegalStateException("locked or missing vault key")
        val enc = VaultCrypto.encrypt(key, data.toJson())
        val created = ApiModels.parseItem(
            client().post("/api/vaults/$vaultId/items", JSONObject().put("data_encrypted", enc).toString()),
        )
        mutateCache { c ->
            c.copy(items = c.items + EncryptedVaultCache.CachedItem(created.id, vaultId, enc, created.version))
        }
        return session.findItem(created.id)
            ?: Session.DecryptedItem(vaultId, session.snapshot?.vaultNames?.get(vaultId).orEmpty(), created.id, created.version, data)
    }

    fun updateItem(existing: Session.DecryptedItem, data: ItemData): Session.DecryptedItem {
        val key = session.keyForVault(existing.vaultId) ?: throw IllegalStateException("locked or missing vault key")
        val enc = VaultCrypto.encrypt(key, data.toJson(previousPassword = existing.data.password))
        val body = JSONObject().put("data_encrypted", enc).put("version", existing.version).toString()
        val updated = ApiModels.parseItem(
            client().put("/api/vaults/${existing.vaultId}/items/${existing.itemId}", body),
        )
        mutateCache { c ->
            c.copy(items = c.items.map {
                if (it.id == existing.itemId) it.copy(dataEncrypted = enc, version = updated.version) else it
            })
        }
        return session.findItem(existing.itemId) ?: existing.copy(version = updated.version, data = data)
    }

    fun deleteItem(item: Session.DecryptedItem) {
        client().delete("/api/vaults/${item.vaultId}/items/${item.itemId}")
        mutateCache { c -> c.copy(items = c.items.filterNot { it.id == item.itemId }) }
    }

    fun createVault(name: String): Session.UnlockedVault {
        val derived = session.derivedKey ?: throw IllegalStateException("locked")
        val enc = VaultCrypto.encrypt(derived, name)
        val created = ApiModels.parseVault(
            client().post("/api/vaults", JSONObject().put("name_encrypted", enc).toString()),
        )
        mutateCache { c ->
            c.copy(vaults = c.vaults + EncryptedVaultCache.CachedVault(created.id, enc, null, null))
        }
        return session.snapshot?.vaults?.firstOrNull { it.id == created.id }
            ?: Session.UnlockedVault(created.id, name, false)
    }

    fun saveAutofillCredential(webDomain: String?, packageName: String?, username: String, password: String) {
        if (password.isBlank()) return
        if (!session.isUnlocked) throw IllegalStateException("locked")
        val domain = webDomain?.takeIf { it.isNotBlank() }
        val url = domain?.let { "https://$it" } ?: ""
        val existing = if (domain != null) {
            matchesForDomain(domain).firstOrNull { it.data.username == username }
        } else null

        if (existing != null) {
            if (existing.data.password == password) return
            updateItem(existing, existing.data.copy(password = password))
        } else {
            val vault = session.defaultPersonalVault() ?: throw IllegalStateException("no vault")
            val title = domain?.removePrefix("www.")?.split('.')?.firstOrNull()?.replaceFirstChar { it.uppercaseChar() }
                ?: packageName?.substringAfterLast('.')?.replaceFirstChar { it.uppercaseChar() }
                ?: "Login"
            createItem(
                vault.id,
                ItemData(
                    type = ItemData.TYPE_LOGIN,
                    title = title,
                    username = username,
                    password = password,
                    url = url,
                ),
            )
        }
    }

    fun unlink() {
        val devId = store.deviceId
        if (!devId.isNullOrEmpty() && store.isLinked) {
            runCatching { client().delete("/api/devices/$devId") }
        }
        session.lock()
        cache.clear()
        store.clearLink()
    }

    fun reportAudit(action: String, vaultId: String, itemId: String, field: String) {
        runCatching {
            val body = JSONObject()
                .put("action", action)
                .put("vault_id", vaultId)
                .put("item_id", itemId)
                .put("field", field)
                .toString()
            client().post("/api/audit", body)
        }
    }

    private fun mutateCache(fn: (EncryptedVaultCache.VaultCache) -> EncryptedVaultCache.VaultCache) {
        val cur = cache.load() ?: return
        val next = fn(cur).copy(fetchedAtMillis = System.currentTimeMillis())
        cache.save(next)
        applyCache(next)
    }

    fun matchesForDomain(webDomain: String?): List<Session.DecryptedItem> {
        val snap = session.snapshot ?: return emptyList()
        if (webDomain.isNullOrBlank()) return emptyList()
        return snap.items.filter { it.data.isLogin && Domains.autofillMatch(webDomain, it.data.url) }
    }

    fun cards(): List<Session.DecryptedItem> =
        session.snapshot?.items.orEmpty().filter { it.data.isCard }

    private companion object {
        const val CACHE_TTL_MS = 60_000L
    }
}
