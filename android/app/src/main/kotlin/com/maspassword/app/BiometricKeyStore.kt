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
 * Real Android Keystore-bound wrapping for the OPTIONAL biometric unlock of the
 * 32-byte PBKDF2 derived key. The master password is NEVER stored anywhere.
 *
 * The wrapping key lives in AndroidKeyStore with:
 *  - `setUserAuthenticationRequired(true)` (must be unlocked via BiometricPrompt CryptoObject)
 *  - `setInvalidatedByBiometricEnrollment(true)` (enrolling a new finger invalidates it)
 */
object BiometricKeyStore {

    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS = "com.maspassword.biometric_wrap_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun deleteKey() {
        runCatching {
            val ks = keyStore()
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
        }
    }

    private fun createOrReplaceKey(): SecretKey {
        deleteKey()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            ALIAS,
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

    private fun existingKey(): SecretKey? {
        val ks = keyStore()
        return (ks.getKey(ALIAS, null) as? SecretKey)
    }

    /** Create an initialized ENCRYPT cipher to pass to BiometricPrompt.CryptoObject. */
    fun encryptCipher(): Cipher {
        val key = createOrReplaceKey()
        return Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, key)
        }
    }

    /** Create an initialized DECRYPT cipher from the stored `base64(iv || ct || tag)`. */
    fun decryptCipher(wrappedBlob: String): Cipher? {
        val raw = runCatching { Base64.decode(wrappedBlob, Base64.NO_WRAP) }.getOrNull() ?: return null
        if (raw.size <= IV_BYTES + 16) return null
        val iv = raw.copyOfRange(0, IV_BYTES)
        val key = existingKey() ?: return null
        return try {
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteKey()
            null
        } catch (e: Exception) {
            null
        }
    }

    /** Wrap the 32-byte derived key using the authenticated encrypt cipher. */
    fun wrap(cipher: Cipher, derivedKey: SecretKey): String {
        val ct = cipher.doFinal(derivedKey.encoded)
        val combined = cipher.iv + ct
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    /** Unwrap the stored blob using the authenticated decrypt cipher. */
    fun unwrap(cipher: Cipher, wrappedBlob: String): SecretKey? {
        return runCatching {
            val raw = Base64.decode(wrappedBlob, Base64.NO_WRAP)
            val ct = raw.copyOfRange(IV_BYTES, raw.size)
            val plain = cipher.doFinal(ct)
            if (plain.size != 32) return null
            SecretKeySpec(plain, "AES")
        }.getOrNull()
    }
}
