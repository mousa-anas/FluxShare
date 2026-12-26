package app.fluxshare.android.transfer

import android.content.Context
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.fluxshare.core.DeviceId
import app.fluxshare.core.DevicePlatform
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.core.PeerDevice
import app.fluxshare.security.DefaultSessionSecurity
import app.fluxshare.security.DeviceIdentity
import app.fluxshare.security.FilePeerTrustStore
import app.fluxshare.security.PairingCode
import app.fluxshare.security.PairingReason
import app.fluxshare.security.PeerTrustStore
import app.fluxshare.security.SecurityLog
import app.fluxshare.security.android.AndroidKeystoreIdentityStore
import app.fluxshare.security.android.AndroidKeystoreIntegrityProtector
import app.fluxshare.security.android.KeystoreIdentityException
import app.fluxshare.security.android.KeystoreIntegrityException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLContext

/**
 * One pairing prompt waiting for the user, shown by whichever lab screen is open.
 *
 * [requestId] identifies this one asking. A late answer from a dialog that the
 * screen already replaced carries the old id and cannot answer a newer prompt.
 */
data class PairingPrompt(
    val deviceId: DeviceId,
    val code: PairingCode,
    val reason: PairingReason,
    val requestId: Long,
)

/**
 * Bridges [DefaultSessionSecurity]'s suspend `confirmPairing` callback to a
 * Compose dialog.
 *
 * The security layer asks one question and waits; the screen observes
 * [prompt], renders the code and calls [answer]. A second concurrent question is
 * refused (the security layer never asks two at once anyway).
 */
class PairingGate {
    var prompt: PairingPrompt? by mutableStateOf(null)
        private set

    private val lock = Any()
    private var pending: CompletableDeferred<Boolean>? = null
    private var pendingRequestId: Long = 0L
    private var lastRequestId: Long = 0L

    suspend fun ask(deviceId: DeviceId, code: PairingCode, reason: PairingReason): Boolean {
        val answer = CompletableDeferred<Boolean>()
        var requestId = 0L
        synchronized(lock) {
            if (pending != null) return false
            requestId = ++lastRequestId
            pending = answer
            pendingRequestId = requestId
            prompt = PairingPrompt(deviceId, code, reason, requestId)
        }
        return try {
            answer.await()
        } finally {
            synchronized(lock) {
                // Only clear this request's state: a stale answer must never
                // release the prompt of a newer request.
                if (pendingRequestId == requestId) {
                    pending = null
                    pendingRequestId = 0L
                    prompt = null
                }
            }
        }
    }

    /**
     * Answers prompt [requestId]; "do not match" is a decline.
     *
     * An answer with no matching pending request does nothing, so a dialog that
     * outlived its prompt cannot answer a later one.
     */
    fun answer(requestId: Long, matches: Boolean) {
        val answer = synchronized(lock) {
            if (pending != null && pendingRequestId == requestId) pending else null
        } ?: return
        answer.complete(matches)
    }
}

/**
 * App-process-wide singletons for the Transfer Lab, so pairing happens once per
 * process and a second screen does not create a second identity.
 *
 * **DEV ONLY.** The identity is an EC P-256 key in the Android Keystore
 * ([AndroidKeystoreIdentityStore]); the private key never leaves it and TLS uses
 * it through the key manager. The Device ID and fingerprint change only on
 * reinstall, clear data or factory reset. The trust store is a
 * [FilePeerTrustStore] over `trusted-peers.bin` in `context.filesDir`
 * (app-private storage), so pairing survives an app restart. The file carries
 * an HMAC-SHA256 tag from a key the Android Keystore holds
 * ([AndroidKeystoreIntegrityProtector]), so a local edit is detected and the
 * list is moved aside.
 */
class TransferLabServices private constructor(
    val identity: DeviceIdentity,
    val trustStore: PeerTrustStore,
    val pairing: PairingGate,
    /** True when this load generated the Keystore identity instead of reusing it. */
    val identityCreated: Boolean,
    /** True on the first run that replaced the old PKCS#12 identity. */
    val identityMigrated: Boolean,
    /**
     * Why the trusted-devices list was reset at startup, or `null`.
     *
     * The screen shows it so a failed verification reads as "pair again", not
     * as a silently empty list.
     */
    val trustResetReason: String?,
    /** One line per startup step, in milliseconds, for the screen log. */
    val startupTimings: List<String>,
    sslContext: SSLContext,
) {
    /** This phone as announced in `HELLO`; the display name is [Build.MODEL]. */
    val localDevice: PeerDevice = PeerDevice(
        id = identity.deviceId,
        displayName = Build.MODEL?.takeIf { it.isNotBlank() } ?: "Android device",
        platform = DevicePlatform.ANDROID,
    )

    /** Screen log sink; the identity exists before the first screen does. */
    private val logSink = AtomicReference<((String) -> Unit)?>(null)

    /**
     * TLS layer with a diagnostics sink.
     *
     * The sink forwards to whoever owns the screen log, so the handshake lines
     * (protocol version and cipher suite) land in the run's `.log.txt` file.
     */
    val security: DefaultSessionSecurity = DefaultSessionSecurity(
        identity = identity,
        trustStore = trustStore,
        confirmPairing = { deviceId, code, reason -> pairing.ask(deviceId, code, reason) },
        sslContext = sslContext,
        log = SecurityLog { line -> logSink.get()?.invoke(line) },
    )

    /** Attaches (or detaches, with `null`) the screen log that receives TLS lines. */
    fun setLogSink(sink: ((String) -> Unit)?) {
        logSink.set(sink)
    }

    companion object {
        private const val PREFERENCES = "fluxshare_transfer_lab"

        /** Names of the old PKCS#12 identity scheme; removed on the first run. */
        private const val KEY_LEGACY_IDENTITY_PASSWORD = "identity_password"
        private const val KEY_LEGACY_DEVICE_ID = "device_id"

        /** Set once the Keystore identity exists, so the cleanup runs only once. */
        private const val KEY_KEYSTORE_IDENTITY = "keystore_identity"
        private const val IDENTITY_FILE = "transfer-lab-identity.p12"
        private const val TRUST_FILE = "trusted-peers.bin"

        private const val NANOS_PER_MILLI = 1_000_000L

        private val loadLock = Mutex()

        @Volatile
        private var instance: TransferLabServices? = null

        /**
         * Short reason the last [get] failed, or `null`.
         *
         * The screen shows it so a broken Keystore is visible as an error instead
         * of a generic "security failure".
         */
        @Volatile
        var lastLoadError: String? = null
            private set

        /** Loads (and on first use creates) the process-wide lab singletons. */
        suspend fun get(context: Context): FluxShareResult<TransferLabServices> {
            instance?.let { return FluxShareResult.Success(it) }
            val appContext = context.applicationContext ?: context
            return loadLock.withLock {
                instance?.let { return@withLock FluxShareResult.Success(it) }
                try {
                    val created = create(appContext)
                    instance = created
                    lastLoadError = null
                    FluxShareResult.Success(created)
                } catch (e: CancellationException) {
                    // Cancelling the caller is not a load failure: rethrow it so
                    // the coroutine really stops.
                    throw e
                } catch (e: KeystoreIdentityException) {
                    // No software fallback: the caller must see the Keystore
                    // failure, and the screen shows this message.
                    lastLoadError = e.message ?: "The Android Keystore identity is not available."
                    FluxShareResult.Failure(FluxShareError.SecurityFailure)
                } catch (e: KeystoreIntegrityException) {
                    // Same rule for the integrity key: the tag must come from
                    // the Keystore, so the screen shows why it did not.
                    lastLoadError = e.message ?: "The Android Keystore integrity key is not available."
                    FluxShareResult.Failure(FluxShareError.SecurityFailure)
                } catch (e: Exception) {
                    lastLoadError = "${e.javaClass.simpleName}: ${e.message}"
                    FluxShareResult.Failure(FluxShareError.SecurityFailure)
                }
            }
        }

        /**
         * Builds the singletons and records how long each step took.
         *
         * The numbers go to the screen log only; nothing here waits, retries or
         * changes behaviour based on them.
         */
        private suspend fun create(context: Context): TransferLabServices {
            val started = System.nanoTime()
            val timings = mutableListOf<String>()
            fun step(name: String, millis: Long) {
                timings += "Startup $name: $millis ms"
            }
            fun since(mark: Long): Long = (System.nanoTime() - mark) / NANOS_PER_MILLI
            val preferences = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
            val identityFile = File(context.filesDir, IDENTITY_FILE)
            val trustFile = File(context.filesDir, TRUST_FILE)
            // First run with the Keystore identity. The new certificate is a new
            // identity, so the old PKCS#12 file, its password and every pin go:
            // peers pair with the new Device ID and fingerprint once.
            val migrated = !preferences.getBoolean(KEY_KEYSTORE_IDENTITY, false)
            if (migrated) {
                runCatching { identityFile.delete() }
                runCatching { trustFile.delete() }
                preferences.edit()
                    .remove(KEY_LEGACY_IDENTITY_PASSWORD)
                    .remove(KEY_LEGACY_DEVICE_ID)
                    .apply()
            }
            // A fresh Device ID is used only if the Keystore alias is empty; an
            // existing identity keeps the identifier from its certificate.
            val store = AndroidKeystoreIdentityStore(deviceId = DeviceId("android-" + UUID.randomUUID()))
            val identity = when (val loaded = store.loadOrCreate()) {
                is FluxShareResult.Success -> loaded.value
                is FluxShareResult.Failure -> throw loaded.error
            }
            step("Keystore open", store.lastOpenMillis)
            step("identity load/create", store.lastLoadMillis)
            if (migrated) {
                preferences.edit().putBoolean(KEY_KEYSTORE_IDENTITY, true).apply()
            }

            // The key is loaded in the constructor, so a broken Keystore fails
            // here, before any pairing.
            val integrityStarted = System.nanoTime()
            val protector = AndroidKeystoreIntegrityProtector()
            step("HMAC key load", since(integrityStarted))

            // Reading now makes a tamper reset visible on the screen at startup,
            // before the tester tries to connect.
            val trustStarted = System.nanoTime()
            val trustStore = FilePeerTrustStore(trustFile.toPath(), protector)
            trustStore.trustedPeers()
            val trustResetReason = trustStore.takeResetReason()
            step("trust store load", since(trustStarted))

            val sslStarted = System.nanoTime()
            val sslContext = DefaultSessionSecurity.createSslContext(identity)
            step("SSLContext creation", since(sslStarted))
            step("total", since(started))

            return TransferLabServices(
                identity = identity,
                trustStore = trustStore,
                pairing = PairingGate(),
                identityCreated = store.createdOnLastLoad,
                identityMigrated = migrated,
                trustResetReason = trustResetReason,
                startupTimings = timings.toList(),
                sslContext = sslContext,
            )
        }
    }
}

/** One local IPv4 address a peer could dial, with the interface that carries it. */
data class LocalAddress(val interfaceName: String, val address: String)

/**
 * Every non-loopback IPv4 address of this phone, for the "connect to
 * IP:port" line on the receiving screen.
 */
fun localIpv4Addresses(): List<LocalAddress> = try {
    val found = mutableListOf<LocalAddress>()
    val interfaces = NetworkInterface.getNetworkInterfaces()
    if (interfaces == null) {
        emptyList()
    } else {
        for (networkInterface in interfaces) {
            if (!networkInterface.isUp || networkInterface.isLoopback) continue
            for (interfaceAddress in networkInterface.interfaceAddresses) {
                val address = interfaceAddress.address
                if (address is Inet4Address && !address.isLoopbackAddress) {
                    val host = address.hostAddress ?: continue
                    found += LocalAddress(networkInterface.name, host)
                }
            }
        }
        found
    }
} catch (e: Exception) {
    emptyList()
}

/** `abcdef0123456789` → `abcd ef01 2345 6789`, for reading out loud. */
fun shortFingerprint(hex: String): String {
    val head = hex.take(16)
    return head.chunked(4).joinToString(" ")
}
