package app.fluxshare.security.android

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.fluxshare.security.IntegrityProtector
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * The Android Keystore could not make or use the integrity key.
 *
 * Short and safe to show: the message names the step that failed, never key
 * material.
 */
class KeystoreIntegrityException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/**
 * [IntegrityProtector] whose HMAC-SHA256 key is generated in, and never leaves,
 * the Android Keystore.
 *
 * The key is an HMAC-SHA256 key with `PURPOSE_SIGN`, not exportable (the
 * default) and not requiring StrongBox, so it works on every device with API 26
 * or newer. [mac] is `Mac.getInstance("HmacSHA256")` initialised with that
 * Keystore key: the platform provider hands the key to the MAC without
 * exporting it.
 *
 * The key is loaded (and on first use created) in the constructor, so a broken
 * Keystore fails at startup with a clear exception instead of at the first
 * write.
 *
 * An existing alias is reused, so the tag stays valid across app restarts. If
 * the alias is gone while a tagged `trusted-peers.bin` still exists (clearing
 * only the Keystore, which a reinstall does not do), that file fails
 * verification and [app.fluxshare.security.FilePeerTrustStore] moves it aside
 * and asks for pairing again.
 *
 * **No fallback.** Any failure throws [KeystoreIntegrityException]; this class
 * never uses a software key instead, because that would hide a broken Keystore
 * behind a tag the tester thinks is hardware backed.
 */
class AndroidKeystoreIntegrityProtector(
    private val alias: String = DEFAULT_ALIAS,
) : IntegrityProtector {

    private val key: SecretKey = loadOrCreateKey()

    override fun mac(data: ByteArray): ByteArray {
        val tag = try {
            val mac = Mac.getInstance(ALGORITHM)
            mac.init(key)
            mac.doFinal(data)
        } catch (e: KeystoreIntegrityException) {
            throw e
        } catch (e: Exception) {
            throw KeystoreIntegrityException(
                "The Android Keystore could not sign the trusted-devices list " +
                    "(${e.javaClass.simpleName}).",
                e,
            )
        }
        if (tag.size != IntegrityProtector.MAC_BYTES) {
            throw KeystoreIntegrityException(
                "The Android Keystore returned a ${tag.size}-byte tag instead of " +
                    "${IntegrityProtector.MAC_BYTES}.",
            )
        }
        return tag
    }

    /** Reuses the key at [alias], or creates it when the alias is free. */
    private fun loadOrCreateKey(): SecretKey {
        try {
            val store = KeyStore.getInstance(AndroidKeystoreIdentityStore.PROVIDER)
            store.load(null, null)
            val existing = store.getKey(alias, null)
            if (existing is SecretKey) return existing
            if (existing != null) runCatching { store.deleteEntry(alias) }
            val generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
                AndroidKeystoreIdentityStore.PROVIDER,
            )
            generator.init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(false)
                    .build(),
            )
            return generator.generateKey()
        } catch (e: KeystoreIntegrityException) {
            throw e
        } catch (e: Exception) {
            throw KeystoreIntegrityException(
                "The Android Keystore integrity key is not available on this device " +
                    "(${e.javaClass.simpleName}).",
                e,
            )
        }
    }

    companion object {
        /** MAC algorithm, as `Mac.getInstance` expects it. */
        const val ALGORITHM: String = "HmacSHA256"

        /** Alias of the single integrity key; fixed, so the tag stays valid. */
        const val DEFAULT_ALIAS: String = "fluxshare-trust-integrity"
    }
}
