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
import app.fluxshare.security.Pkcs12IdentityStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.SecureRandom
import java.util.UUID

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
 * **DEV ONLY.** The identity is a PKCS#12 file in `context.filesDir` protected by
 * a random password kept in `SharedPreferences`. That is not the production
 * identity: milestone M5 wraps the key in the Android Keystore. The trust store
 * is a [FilePeerTrustStore] over `trusted-peers.bin` in `context.filesDir`
 * (app-private storage), so pairing survives an app restart. Tamper protection
 * with a Keystore key is planned for M5b.
 */
class TransferLabServices private constructor(
    val identity: DeviceIdentity,
    val trustStore: PeerTrustStore,
    val security: DefaultSessionSecurity,
    val pairing: PairingGate,
) {
    /** This phone as announced in `HELLO`; the display name is [Build.MODEL]. */
    val localDevice: PeerDevice = PeerDevice(
        id = identity.deviceId,
        displayName = Build.MODEL?.takeIf { it.isNotBlank() } ?: "Android device",
        platform = DevicePlatform.ANDROID,
    )

    companion object {
        private const val PREFERENCES = "fluxshare_transfer_lab"
        private const val KEY_IDENTITY_PASSWORD = "identity_password"
        private const val KEY_DEVICE_ID = "device_id"
        private const val IDENTITY_FILE = "transfer-lab-identity.p12"
        private const val TRUST_FILE = "trusted-peers.bin"

        private val loadLock = Mutex()

        @Volatile
        private var instance: TransferLabServices? = null

        /** Loads (and on first use creates) the process-wide lab singletons. */
        suspend fun get(context: Context): FluxShareResult<TransferLabServices> {
            instance?.let { return FluxShareResult.Success(it) }
            val appContext = context.applicationContext ?: context
            return loadLock.withLock {
                instance?.let { return@withLock FluxShareResult.Success(it) }
                try {
                    val created = create(appContext)
                    instance = created
                    FluxShareResult.Success(created)
                } catch (e: CancellationException) {
                    // Cancelling the caller is not a load failure: rethrow it so
                    // the coroutine really stops.
                    throw e
                } catch (e: Exception) {
                    FluxShareResult.Failure(FluxShareError.SecurityFailure)
                }
            }
        }

        private suspend fun create(context: Context): TransferLabServices {
            // DEV ONLY: file + password in SharedPreferences, not the Keystore.
            val preferences = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
            val password = preferences.getString(KEY_IDENTITY_PASSWORD, null)
                ?: randomPassword().also { generated ->
                    preferences.edit().putString(KEY_IDENTITY_PASSWORD, generated).apply()
                }
            // The PKCS#12 store reads the id back from the certificate once it
            // exists; this value is only used the first time.
            val deviceIdText = preferences.getString(KEY_DEVICE_ID, null)
                ?: DeviceId("android-" + UUID.randomUUID()).value.also { generated ->
                    preferences.edit().putString(KEY_DEVICE_ID, generated).apply()
                }
            val store = Pkcs12IdentityStore(
                file = File(context.filesDir, IDENTITY_FILE).toPath(),
                password = password.toCharArray(),
                deviceId = DeviceId(deviceIdText),
            )
            val identity = when (val loaded = store.loadOrCreate()) {
                is FluxShareResult.Success -> loaded.value
                is FluxShareResult.Failure -> throw loaded.error
            }
            val trustStore = FilePeerTrustStore(File(context.filesDir, TRUST_FILE).toPath())
            val pairing = PairingGate()
            val security = DefaultSessionSecurity(
                identity = identity,
                trustStore = trustStore,
                confirmPairing = { deviceId, code, reason -> pairing.ask(deviceId, code, reason) },
            )
            return TransferLabServices(identity, trustStore, security, pairing)
        }

        private fun randomPassword(): String {
            val bytes = ByteArray(24).also { SecureRandom().nextBytes(it) }
            val builder = StringBuilder(bytes.size * 2)
            for (byte in bytes) {
                val value = byte.toInt() and 0xFF
                builder.append("0123456789abcdef"[value ushr 4])
                builder.append("0123456789abcdef"[value and 0x0F])
            }
            return builder.toString()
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
