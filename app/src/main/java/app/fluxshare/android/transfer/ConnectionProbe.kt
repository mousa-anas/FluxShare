package app.fluxshare.android.transfer

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

/** How long one address gets to accept a TCP connection. */
const val PROBE_TIMEOUT_MILLIS = 2_000

/** What a probe of one address found. */
data class ProbeAttempt(val host: String, val outcome: String) {
    val connected: Boolean get() = outcome == CONNECTED
}

/** The first address that answered, and what happened to each address tried. */
data class ProbeReport(
    val reachableHost: String?,
    val attempts: List<ProbeAttempt>,
)

private const val CONNECTED = "connected"

/**
 * Dials each address in order with a plain TCP connect and stops at the first
 * one that answers, so the sender fills in an address that is actually reachable.
 *
 * Nothing is sent: the socket is opened and closed immediately, and the receiver
 * treats a connection that sends no bytes as a dropped connection. Only the
 * addresses up to (and including) the first success appear in the report.
 *
 * Every address comes from [app.fluxshare.discovery.ConnectionLink], which
 * accepts dotted-quad IPv4 literals only, so no name resolution can happen here.
 * Runs on [Dispatchers.IO]: `Socket.connect` blocks for up to
 * [PROBE_TIMEOUT_MILLIS] per address.
 */
suspend fun probeHosts(
    hosts: List<String>,
    port: Int,
    timeoutMillis: Int = PROBE_TIMEOUT_MILLIS,
): ProbeReport = withContext(Dispatchers.IO) {
    val attempts = ArrayList<ProbeAttempt>(hosts.size)
    var reachable: String? = null
    for (host in hosts) {
        val outcome = try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), timeoutMillis)
            }
            CONNECTED
        } catch (e: Exception) {
            e.javaClass.simpleName
        }
        attempts += ProbeAttempt(host, outcome)
        if (outcome == CONNECTED) {
            reachable = host
            break
        }
    }
    ProbeReport(reachable, attempts)
}
