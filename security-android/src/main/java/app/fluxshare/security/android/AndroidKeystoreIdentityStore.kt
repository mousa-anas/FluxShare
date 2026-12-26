package app.fluxshare.security.android

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareResult
import app.fluxshare.security.CertificateSigner
import app.fluxshare.security.DeviceIdentity
import app.fluxshare.security.IdentityStore
import app.fluxshare.security.Identities
import app.fluxshare.security.KeyStoreDeviceIdentity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.util.Date

/**
 * The identity could not be read from or written to the Android Keystore.
 *
 * Short and safe to show: the message names the step that failed, never key
 * material.
 */
class KeystoreIdentityException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/**
 * [IdentityStore] whose private key is generated in, and never leaves, the
 * Android Keystore.
 *
 * The key is an EC P-256 key with `PURPOSE_SIGN` and the digests `DIGEST_NONE`
 * and `DIGEST_SHA256`, not exportable (the default) and not requiring
 * StrongBox, so it works on every device with API 26 or newer. `DIGEST_NONE` is
 * allowed because a TLS stack signs a digest it already computed, with
 * `NONEwithECDSA`. The key cannot leave the Keystore and only this app uses it,
 * so a raw digest signature breaks no rule that we rely on. The certificate is
 * the same self-signed `SHA256withECDSA` certificate the JVM store builds
 * ([Identities.createCertificate]),
 * signed here by the Keystore key through the default provider, not Bouncy
 * Castle.
 *
 * An existing alias with a usable key and certificate is reused, so the Device
 * ID survives an app restart. The identity changes only when the alias is gone:
 * a reinstall, clearing app data or a factory reset.
 *
 * **No fallback.** A failure throws [KeystoreIdentityException]; this store never
 * silently creates a software key instead, because that would hide a broken
 * Keystore behind an identity the tester thinks is hardware backed.
 *
 * @param deviceId used only when the identity is first created; afterwards the
 * identifier is read back from the stored certificate.
 * @param alias Keystore alias of the single key entry.
 */
class AndroidKeystoreIdentityStore(
    private val deviceId: DeviceId,
    private val alias: String = DEFAULT_ALIAS,
    private val validity: Duration = Identities.DEFAULT_VALIDITY,
    private val clockMillis: () -> Long = System::currentTimeMillis,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : IdentityStore {

    private val mutex = Mutex()
    private var cached: DeviceIdentity? = null

    /** True when the last [loadOrCreate] generated the identity instead of reusing one. */
    @Volatile
    var createdOnLastLoad: Boolean = false
        private set

    /** Milliseconds the last [loadOrCreate] spent opening the Keystore. */
    @Volatile
    var lastOpenMillis: Long = 0L
        private set

    /** Milliseconds the last [loadOrCreate] spent reading or creating the identity. */
    @Volatile
    var lastLoadMillis: Long = 0L
        private set

    override suspend fun loadOrCreate(): FluxShareResult<DeviceIdentity> =
        withContext(ioDispatcher) {
            mutex.withLock {
                cached?.let { return@withContext FluxShareResult.Success(it) }
                val openStarted = System.nanoTime()
                val store = openKeyStore()
                lastOpenMillis = (System.nanoTime() - openStarted) / NANOS_PER_MILLI
                val loadStarted = System.nanoTime()
                val stored = try {
                    existing(store)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    throw KeystoreIdentityException(
                        "The Android Keystore entry $alias could not be read " +
                            "(${e.javaClass.simpleName}).",
                        e,
                    )
                }
                val identity = stored ?: try {
                    create(store)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: KeystoreIdentityException) {
                    throw e
                } catch (e: Exception) {
                    throw KeystoreIdentityException(
                        "The Android Keystore identity could not be created " +
                            "(${e.javaClass.simpleName}).",
                        e,
                    )
                }
                createdOnLastLoad = stored == null
                lastLoadMillis = (System.nanoTime() - loadStarted) / NANOS_PER_MILLI
                cached = identity
                FluxShareResult.Success(identity)
            }
        }

    private fun openKeyStore(): KeyStore = try {
        KeyStore.getInstance(PROVIDER).apply { load(null, null) }
    } catch (e: Exception) {
        throw KeystoreIdentityException("The Android Keystore is not available on this device.", e)
    }

    /** A reusable identity, or `null` after a broken entry was removed. */
    private fun existing(store: KeyStore): DeviceIdentity? {
        val certificate = store.getCertificate(alias) as? X509Certificate ?: return null
        val key = store.getKey(alias, null) as? PrivateKey ?: return discard(store)
        if (key.algorithm != KeyProperties.KEY_ALGORITHM_EC) return discard(store)
        val storedId = Identities.deviceIdOf(certificate) ?: return discard(store)
        if (!isP256(certificate)) return discard(store)
        return try {
            certificate.checkValidity(Date(clockMillis()))
            // Self-signed: the certificate must verify against its own key.
            certificate.verify(certificate.publicKey)
            KeyStoreDeviceIdentity(storedId, store, null, alias)
        } catch (e: Exception) {
            discard(store)
        }
    }

    /** Removes an entry that cannot be used, so a fresh key can replace it. */
    private fun discard(store: KeyStore): DeviceIdentity? {
        runCatching { store.deleteEntry(alias) }
        return null
    }

    private fun create(store: KeyStore): DeviceIdentity {
        runCatching { store.deleteEntry(alias) }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        generator.initialize(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec(CURVE))
                .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
                .build(),
        )
        val keyPair = generator.generateKeyPair()
        val certificate = Identities.createCertificate(
            deviceId = deviceId,
            publicKey = keyPair.public,
            signer = keystoreSigner(keyPair.private),
            nowMillis = clockMillis(),
            validity = validity,
        )
        store.setKeyEntry(alias, keyPair.private, null, arrayOf(certificate))
        return KeyStoreDeviceIdentity(deviceId, store, null, alias)
    }

    /**
     * Signer that uses the Keystore key through the default provider.
     *
     * Deliberately not Bouncy Castle: only the platform provider can hand a
     * non-exportable Keystore key to a signature operation.
     */
    private fun keystoreSigner(privateKey: PrivateKey): CertificateSigner =
        object : CertificateSigner {
            override val algorithm: String = Identities.SIGNATURE_ALGORITHM

            override fun sign(tbs: ByteArray): ByteArray {
                val signature = Signature.getInstance(Identities.SIGNATURE_ALGORITHM)
                signature.initSign(privateKey)
                signature.update(tbs)
                return signature.sign()
            }
        }

    private fun isP256(certificate: X509Certificate): Boolean {
        val key = certificate.publicKey as? ECPublicKey ?: return false
        return key.params?.curve?.field?.fieldSize == P256_FIELD_BITS
    }

    companion object {
        /** Keystore provider name. */
        const val PROVIDER: String = "AndroidKeyStore"

        /** Alias of the single identity key; fixed, so the Device ID is stable. */
        const val DEFAULT_ALIAS: String = "fluxshare-identity-keystore"

        private const val CURVE = "secp256r1"

        private const val P256_FIELD_BITS = 256

        private const val NANOS_PER_MILLI = 1_000_000L
    }
}
