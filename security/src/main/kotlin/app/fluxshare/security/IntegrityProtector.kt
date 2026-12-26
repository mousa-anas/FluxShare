package app.fluxshare.security

import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * Adds a keyed integrity tag to a trust store file, so a local edit is detected.
 *
 * The tag is HMAC-SHA256 and always [MAC_BYTES] long. The key never leaves the
 * caller: a JVM build passes a software key, Android passes one the Android
 * Keystore holds and will not export.
 *
 * This protects against a local file edit, not against malware that can ask the
 * Keystore to sign. That is enough to catch a hand-edited pin, which is the
 * realistic attack on app-private storage.
 */
fun interface IntegrityProtector {
    /** The tag over [data]; exactly [MAC_BYTES] bytes. */
    fun mac(data: ByteArray): ByteArray

    companion object {
        /** Length of every tag: HMAC-SHA256. */
        const val MAC_BYTES: Int = 32
    }
}

/**
 * Software HMAC-SHA256 over [key], for JVM tests and any platform that hands in
 * its own [SecretKey].
 *
 * Deliberately not Bouncy Castle: `Mac` is in the JDK and needs no provider.
 */
class HmacIntegrityProtector(private val key: SecretKey) : IntegrityProtector {
    override fun mac(data: ByteArray): ByteArray {
        val mac = Mac.getInstance(ALGORITHM)
        mac.init(key)
        return mac.doFinal(data)
    }

    companion object {
        /** MAC algorithm name, as `Mac.getInstance` expects it. */
        const val ALGORITHM: String = "HmacSHA256"
    }
}
