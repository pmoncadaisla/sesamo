package com.maspassword.app

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Per-account Android Keystore-bound wrapping for OPTIONAL biometric unlock
 * of the 32-byte PBKDF2 derived key. Master password is NEVER stored anywhere.
 */
object BiometricKeyStore {

    private const val PROVIDER = "AndroidKeyStore"
    private const val LEGACY_ALIAS = "com.maspassword.biometric_wrap_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    private fun alias(storageKey: String): String =
        if (storageKey.isEmpty()) LEGACY_ALIAS else "com.maspassword.biometric_wrap_v1_$storageKey"

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun deleteKey(storageKey: String) {
        runCatching {
            val ks = keyStore()
            val a = alias(storageKey)
            if (ks.containsAlias(a)) ks.deleteEntry(a)
        }
    }

    private fun createOrReplaceKey(storageKey: String): SecretKey {
        deleteKey(storageKey)
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            alias(storageKey),
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        gen.init(builder.build())
        return gen.generateKey()
    }

    fun encryptCipher(storageKey: String): Cipher {
        val key = createOrReplaceKey(storageKey)
        return Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    fun decryptCipher(storageKey: String, wrappedBlob: String): Cipher? {
        val raw = runCatching { Base64.decode(wrappedBlob, Base64.NO_WRAP) }.getOrNull() ?: return null
        if (raw.size <= IV_BYTES + 16) return null
        val iv = raw.copyOfRange(0, IV_BYTES)
        val ks = keyStore()
        val key = (ks.getKey(alias(storageKey), null) as? SecretKey)
            ?: (ks.getKey(LEGACY_ALIAS, null) as? SecretKey)
            ?: return null
        return try {
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteKey(storageKey)
            null
        } catch (e: Exception) {
            null
        }
    }

    fun wrap(cipher: Cipher, derivedKey: SecretKey): String {
        val ct = cipher.doFinal(derivedKey.encoded)
        return Base64.encodeToString(cipher.iv + ct, Base64.NO_WRAP)
    }

    fun unwrap(cipher: Cipher, wrappedBlob: String): SecretKey? = runCatching {
        val raw = Base64.decode(wrappedBlob, Base64.NO_WRAP)
        val plain = cipher.doFinal(raw.copyOfRange(IV_BYTES, raw.size))
        if (plain.size != 32) return null
        SecretKeySpec(plain, "AES")
    }.getOrNull()
}
