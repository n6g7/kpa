package fr.gnab.kpa

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.provider.Settings
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.CompletableFuture
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import uniffi.kpa_android.DialogEnd
import uniffi.kpa_android.Keystore
import uniffi.kpa_android.KeystoreException

/**
 * Quick unlock's Keystore and biometric dialog (docs/android.md § 5.2), which
 * Rust calls. Each database has an RSA key pair under an alias Rust gives. The
 * private half is in StrongBox where the phone has it, opens only after a
 * strong biometric, once for each use, and is invalidated when a finger or
 * face is enrolled. Rust seals the password under an AES key of its own; this
 * wraps that key with the public half and unwraps it in the dialog, so the
 * password itself never comes here.
 */
class QuickUnlock(private val context: Context) : Keystore {
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    // The system shows one dialog at a time.
    private val dialogs = ReentrantLock()

    // The dialog that is up, and whether Rust closed one before it was up. Both under `closing`.
    private val closing = Any()
    private var up: Up? = null
    private var closeBeforeUp = false

    private class Up(val signal: CancellationSignal) {
        @Volatile var closedByRust = false
    }

    /**
     * Android's count of boots, which tells a boot's sealed passwords from an
     * earlier one's; negative if Android doesn't say, and Rust keeps nothing then.
     */
    fun bootCount(): Long = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1).toLong()

    override fun createKey(alias: String) {
        try {
            try {
                generate(alias, strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE))
            } catch (e: StrongBoxUnavailableException) {
                generate(alias, strongBox = false)
            }
        } catch (e: java.security.InvalidAlgorithmParameterException) {
            // No strong biometric is enrolled: Keystore won't make a key that needs one.
            throw KeystoreException.NoBiometric()
        } catch (e: IllegalStateException) {
            // No secure screen lock.
            throw KeystoreException.NoBiometric()
        } catch (e: java.security.GeneralSecurityException) {
            throw KeystoreException.Failed()
        }
    }

    private fun generate(alias: String, strongBox: Boolean) {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, ANDROID_KEYSTORE).apply {
            initialize(spec)
            generateKeyPair()
        }
    }

    override fun deleteKey(alias: String) {
        try {
            keyStore.deleteEntry(alias)
        } catch (_: java.security.KeyStoreException) {
            // Nothing to delete.
        }
    }

    override fun wrap(alias: String, key: ByteArray): ByteArray {
        try {
            // A key pair Android invalidated, or that is gone, is made again: sealing asks nothing.
            if (decryptCipher(alias) == null) createKey(alias)
            val certificate = keyStore.getCertificate(alias) ?: throw KeystoreException.Failed()
            // Keystore's own public key object can't be used with the software cipher.
            val publicKey = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_RSA)
                .generatePublic(X509EncodedKeySpec(certificate.publicKey.encoded))
            return Cipher.getInstance(TRANSFORMATION).run {
                init(Cipher.ENCRYPT_MODE, publicKey, OAEP)
                doFinal(key)
            }
        } catch (e: java.security.GeneralSecurityException) {
            throw KeystoreException.Failed()
        } finally {
            key.fill(0)
        }
    }

    /** A cipher ready to decrypt with the private key, or null if the key is invalidated or gone. */
    private fun decryptCipher(alias: String): Cipher? = try {
        val key = keyStore.getKey(alias, null) as? PrivateKey
        key?.let { Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.DECRYPT_MODE, it, OAEP) } }
    } catch (_: KeyPermanentlyInvalidatedException) {
        null
    } catch (_: java.security.UnrecoverableKeyException) {
        null
    }

    override fun unwrapInDialog(alias: String, wrapped: ByteArray, reason: String): DialogEnd {
        val cipher = try {
            decryptCipher(alias)
        } catch (_: java.security.GeneralSecurityException) {
            null
        } ?: return DialogEnd.KeyInvalidated
        // A close that came for an earlier dialog is no close of this one.
        synchronized(closing) { closeBeforeUp = false }
        dialogs.lock()
        try {
            val ended = CompletableFuture<DialogEnd>()
            val shown = Up(CancellationSignal())
            synchronized(closing) {
                // Rust closed the dialog while this waited for another, or before it was up.
                if (closeBeforeUp) return DialogEnd.Closed
                up = shown
            }
            val executor = context.mainExecutor
            val prompt = BiometricPrompt.Builder(context)
                .setTitle("kpa")
                .setSubtitle(reason)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                // The one other way out.
                .setNegativeButton("Cancel", executor) { _, _ ->
                    ended.complete(DialogEnd.Error(ERROR_NEGATIVE_BUTTON))
                }
                .build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(cipher),
                shown.signal,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        ended.complete(
                            try {
                                DialogEnd.Unwrapped(result.cryptoObject!!.cipher!!.doFinal(wrapped))
                            } catch (_: Exception) {
                                DialogEnd.DecryptFailed
                            }
                        )
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        // Rust's own cancel comes back as the system's.
                        ended.complete(if (shown.closedByRust) DialogEnd.Closed else DialogEnd.Error(errorCode))
                    }

                    // A finger or face that doesn't match is no end: the dialog asks again.
                    override fun onAuthenticationFailed() {}
                },
            )
            // Closed between `up` and `authenticate`: the system calls nothing back for a signal that was cancelled already.
            if (shown.signal.isCanceled) ended.complete(DialogEnd.Closed)
            return ended.get()
        } finally {
            synchronized(closing) { up = null }
            dialogs.unlock()
        }
    }

    override fun closeDialog() {
        synchronized(closing) {
            val shown = up
            if (shown == null) {
                closeBeforeUp = true
            } else {
                shown.closedByRust = true
                shown.signal.cancel()
            }
        }
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"

        // BiometricPrompt's error for the negative button, which the platform class has no constant for.
        const val ERROR_NEGATIVE_BUTTON = 13
        const val TRANSFORMATION = "RSA/ECB/OAEPPadding"

        // Keystore's OAEP uses SHA-1 for the mask whatever the digest, and the software cipher must agree.
        val OAEP = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)
    }
}
