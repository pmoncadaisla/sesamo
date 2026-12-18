package com.maspassword.app

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Persistent link state and preferences in EncryptedSharedPreferences.
 * The master password is NEVER stored here. When biometric unlock is opted-in,
 * [biometricKeyBlob] holds the derived key wrapped under a Keystore key that
 * itself requires biometric authentication via `BiometricPrompt.CryptoObject`.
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

    val serverUrl: String? get() = prefs.getString(KEY_SERVER, null)
    val email: String? get() = prefs.getString(KEY_EMAIL, null)
    val deviceToken: String? get() = prefs.getString(KEY_TOKEN, null)
    val deviceId: String? get() = prefs.getString(KEY_DEVICE_ID, null)
    val displayName: String? get() = prefs.getString(KEY_DISPLAY_NAME, null)

    val isLinked: Boolean
        get() = !serverUrl.isNullOrEmpty() && !deviceToken.isNullOrEmpty()

    var biometricKeyBlob: String?
        get() = prefs.getString(KEY_BIO_BLOB, null)
        set(value) = prefs.edit {
            if (value == null) remove(KEY_BIO_BLOB) else putString(KEY_BIO_BLOB, value)
        }

    val biometricEnabled: Boolean
        get() = !biometricKeyBlob.isNullOrEmpty()

    var autoLockMinutes: Int
        get() = prefs.getInt(KEY_AUTO_LOCK, 5)
        set(value) = prefs.edit { putInt(KEY_AUTO_LOCK, value) }

    var autoCopyTotp: Boolean
        get() = prefs.getBoolean(KEY_AUTO_TOTP, true)
        set(value) = prefs.edit { putBoolean(KEY_AUTO_TOTP, value) }

    fun saveLink(serverUrl: String, email: String, deviceToken: String, deviceId: String? = null, displayName: String = "") {
        prefs.edit {
            putString(KEY_SERVER, serverUrl.trimEnd('/'))
            putString(KEY_EMAIL, email)
            putString(KEY_TOKEN, deviceToken)
            if (deviceId != null) putString(KEY_DEVICE_ID, deviceId) else remove(KEY_DEVICE_ID)
            putString(KEY_DISPLAY_NAME, displayName)
        }
    }

    fun clearBiometric() {
        BiometricKeyStore.deleteKey()
        biometricKeyBlob = null
    }

    fun clearLink() {
        BiometricKeyStore.deleteKey()
        prefs.edit { clear() }
    }

    companion object {
        const val DEFAULT_SERVER_URL = "https://opensesamo.com"
        const val SSO_CALLBACK_URL = "sesamo://auth/callback"
        private const val KEY_SERVER = "server_url"
        private const val KEY_EMAIL = "email"
        private const val KEY_TOKEN = "device_token"
        private const val KEY_DEVICE_ID = "device_id"
        private const val KEY_DISPLAY_NAME = "display_name"
        private const val KEY_BIO_BLOB = "biometric_key_blob"
        private const val KEY_AUTO_LOCK = "auto_lock_minutes"
        private const val KEY_AUTO_TOTP = "auto_copy_totp"
    }
}
