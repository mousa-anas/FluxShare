package app.fluxshare.android.diagnostics

import android.content.ContentResolver
import android.net.Uri
import android.os.SystemClock
import app.fluxshare.core.FluxShareResult
import app.fluxshare.storage.TransferFile
import app.fluxshare.storage.android.SafFileSink
import app.fluxshare.storage.android.SafStorageProvider
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.Random
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

/**
 * The three DEV TOOL measurements of the Transfer Lab.
 *
 * They isolate the three things that can make a phone-to-phone transfer stall:
 *
 * - **Network** (A1): a plain TCP byte hose with no TLS, no FluxShare framing
 *   and no files. If this also collapses at ~100 MB, the Wi-Fi link or the
 *   phone's TCP stack is the cause, not the app.
 * - **CPU and crypto** (A2): SHA-256 and AES-128-GCM over a reused buffer, the
 *   two CPU-heavy steps of a real transfer. If this cannot sustain the observed
 *   link rate, the old phone's CPU is the bottleneck.
 * - **Disk** (A3): random bytes written through the same SAF sink the receiver
 *   uses, then aborted. If the link is fine but this crawls, the document
 *   provider or the storage path is the cause.
 *
 * Each function is a suspend function that runs on [Dispatchers.IO], reports
 * progress through callbacks and records one throughput sample per second
 * through the caller's [ThroughputSeries]. Cancellation is honoured between
 * chunks, and blocking sockets are released through [TestIo.close], which the
 * Stop buttons call before cancelling the job.
 */
internal object DiagnosticTests {

    /** TCP port of the raw network test; separate from the lab's 48484. */
    const val NETWORK_TEST_PORT = 48485

    /** Sizes offered for the network and disk tests, in MiB. */
    val SIZE_OPTIONS_MIB = listOf(100L, 512L, 1024L)

    /** Fixed size of each CPU/crypto phase, in MiB. */
    const val CPU_PHASE_MIB = 256L

    private const val CHUNK_BYTES = 256 * 1024
    private const val READ_CHUNK_BYTES = 64 * 1024
    private const val IDLE_TIMEOUT_MILLIS = 30_000
    private const val CONNECT_TIMEOUT_MILLIS = 10_000

    /** The receiver never counts more than this, even if the sender misbehaves. */
    private const val MAX_TEST_BYTES = 4L * 1024L * 1024L * 1024L

    private const val MEBIBYTE = 1024L * 1024L

    fun mebibytes(count: Long): Long = count * MEBIBYTE

    // ------------------------------------------------------- A1: raw network

    /**
     * Listens on [port], accepts one connection, discards everything until the
     * sender closes, then replies with the byte count as a big-endian long.
     *
     * @return the bytes received, or -1 when the test failed.
     */
    suspend fun runNetworkServer(
        port: Int,
        io: TestIo,
        log: (String) -> Unit,
        throughput: ThroughputSeries,
        onState: (String) -> Unit,
        onProgress: (Long) -> Unit,
    ): Long = withContext(Dispatchers.IO) {
        var server: ServerSocket? = null
        var socket: Socket? = null
        try {
            val listener = ServerSocket(port)
            server = listener
            listener.soTimeout = IDLE_TIMEOUT_MILLIS
            io.server = listener
            log("Network test server listening on TCP port $port (no TLS, no protocol).")
            onState("Waiting for the sender")
            val accepted = listener.accept()
            socket = accepted
            io.socket = accepted
            accepted.soTimeout = IDLE_TIMEOUT_MILLIS
            log(
                "Sender connected from ${accepted.inetAddress?.hostAddress}; " +
                    "buffers SO_SNDBUF ${accepted.sendBufferSize} B, " +
                    "SO_RCVBUF ${accepted.receiveBufferSize} B (defaults, not tuned).",
            )
            onState("Receiving")
            throughput.begin()
            val buffer = ByteArray(READ_CHUNK_BYTES)
            val input = accepted.getInputStream()
            var total = 0L
            while (total < MAX_TEST_BYTES) {
                currentCoroutineContext().ensureActive()
                val limit = minOf(buffer.size.toLong(), MAX_TEST_BYTES - total).toInt()
                val read = input.read(buffer, 0, limit)
                if (read < 0) break
                total += read
                throughput.set(total)
                onProgress(total)
            }
            log("Sender closed its side after ${labBytes(total)}.")
            val output = DataOutputStream(accepted.getOutputStream())
            output.writeLong(total)
            output.flush()
            log("Replied with the byte count as an 8-byte big-endian long.")
            onState("Replied")
            total
        } catch (e: CancellationException) {
            log("Network test server stopped by the user.")
            throw e
        } catch (e: Exception) {
            log("Network test server failed: ${e.javaClass.simpleName}: ${e.message}")
            -1L
        } finally {
            runCatching { socket?.close() }
            runCatching { server?.close() }
            io.clear()
        }
    }

    /**
     * Sends [totalBytes] from one reused 256 KiB buffer, closes the output
     * side, reads the receiver's 8-byte count and compares the two.
     *
     * @return true when both sides agree on the number of bytes.
     */
    suspend fun runNetworkClient(
        host: String,
        port: Int,
        totalBytes: Long,
        io: TestIo,
        log: (String) -> Unit,
        throughput: ThroughputSeries,
        onState: (String) -> Unit,
        onProgress: (Long) -> Unit,
    ): Boolean = withContext(Dispatchers.IO) {
        var socket: Socket? = null
        try {
            val connected = Socket()
            socket = connected
            io.socket = connected
            onState("Connecting")
            connected.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MILLIS)
            connected.soTimeout = IDLE_TIMEOUT_MILLIS
            log(
                "Connected to $host:$port; buffers SO_SNDBUF ${connected.sendBufferSize} B, " +
                    "SO_RCVBUF ${connected.receiveBufferSize} B (defaults, not tuned).",
            )
            val buffer = ByteArray(CHUNK_BYTES)
            Random().nextBytes(buffer)
            onState("Sending")
            throughput.begin()
            val output = connected.getOutputStream()
            var sent = 0L
            while (sent < totalBytes) {
                currentCoroutineContext().ensureActive()
                val length = minOf(buffer.size.toLong(), totalBytes - sent).toInt()
                output.write(buffer, 0, length)
                sent += length
                throughput.set(sent)
                onProgress(sent)
            }
            output.flush()
            connected.shutdownOutput()
            log("Sent ${labBytes(sent)}; waiting for the receiver's count.")
            onState("Waiting for the reply")
            val received = DataInputStream(connected.getInputStream()).readLong()
            val matched = received == sent
            log(
                "Receiver counted ${labBytes(received)}, sender sent ${labBytes(sent)}: " +
                    if (matched) "match." else "MISMATCH.",
            )
            onState("Compared")
            matched
        } catch (e: CancellationException) {
            log("Network test cancelled by the user.")
            throw e
        } finally {
            runCatching { socket?.close() }
            io.clear()
        }
    }

    // ---------------------------------------------------- A2: CPU and crypto

    /**
     * Measures SHA-256 and AES-128-GCM over a reused 256 KiB buffer.
     *
     * Both phases hash or encrypt [CPU_PHASE_MIB] MiB in total, so the progress
     * bar covers twice that. The digest and ciphertext are never stored: the
     * point is the time, not the output.
     */
    suspend fun runCpuCryptoTest(
        log: (String) -> Unit,
        throughput: ThroughputSeries,
        onState: (String) -> Unit,
        onProgress: (Long) -> Unit,
    ) {
        val phaseBytes = mebibytes(CPU_PHASE_MIB)
        val buffer = ByteArray(CHUNK_BYTES)
        Random().nextBytes(buffer)
        withContext(Dispatchers.IO) {
            throughput.begin()

            // (a) SHA-256, the integrity step of every transfer.
            onState("SHA-256")
            log("CPU test: SHA-256 over $CHUNK_BYTES-byte chunks, ${labBytes(phaseBytes)} total.")
            val digest = MessageDigest.getInstance("SHA-256")
            var shaBytes = 0L
            val shaStart = SystemClock.elapsedRealtime()
            while (shaBytes < phaseBytes) {
                currentCoroutineContext().ensureActive()
                digest.update(buffer)
                shaBytes += buffer.size
                throughput.set(shaBytes)
                onProgress(shaBytes)
            }
            val hash = digest.digest()
            val shaMillis = SystemClock.elapsedRealtime() - shaStart
            log(
                "SHA-256: ${labBytes(shaBytes)} in ${labSeconds(shaMillis)} = " +
                    "${labSpeed(rate(shaBytes, shaMillis))} (digest ${toHex(hash)})",
            )

            // (b) AES-128-GCM with a fresh 12-byte IV per chunk, the shape of a
            // real TLS record. A new Cipher.init() per chunk is deliberate: a
            // real session pays that cost for every record.
            onState("AES-128-GCM")
            log("CPU test: AES-128-GCM encrypt, fresh 12-byte IV per $CHUNK_BYTES-byte chunk.")
            val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val random = SecureRandom()
            val iv = ByteArray(12)
            var aesBytes = 0L
            var producedBytes = 0L
            val aesStart = SystemClock.elapsedRealtime()
            while (aesBytes < phaseBytes) {
                currentCoroutineContext().ensureActive()
                random.nextBytes(iv)
                cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
                producedBytes += cipher.doFinal(buffer).size
                aesBytes += buffer.size
                throughput.set(shaBytes + aesBytes)
                onProgress(shaBytes + aesBytes)
            }
            val aesMillis = SystemClock.elapsedRealtime() - aesStart
            log(
                "AES-128-GCM: ${labBytes(aesBytes)} in ${labSeconds(aesMillis)} = " +
                    "${labSpeed(rate(aesBytes, aesMillis))} " +
                    "(${labBytes(producedBytes)} of ciphertext and tags).",
            )
            onState("Done")
        }
    }

    // ------------------------------------------------------------- A3: disk

    /**
     * Writes [totalBytes] of random data through the receiver's SAF sink in
     * 256 KiB chunks, then aborts it and checks the folder is unchanged.
     *
     * @return true when the abort left no new document behind.
     */
    suspend fun runDiskWriteTest(
        resolver: ContentResolver,
        treeUri: Uri,
        totalBytes: Long,
        log: (String) -> Unit,
        throughput: ThroughputSeries,
        onState: (String) -> Unit,
        onProgress: (Long) -> Unit,
    ): Boolean {
        val provider = SafStorageProvider(resolver, treeUri)
        val before = folderNames(provider)
        if (before == null) {
            log("Disk test: could not list the destination folder; check the folder permission.")
            return false
        }
        val name = "fluxshare-disk-test.bin"
        val sink = when (val created = provider.createSink(
            TransferFile(handle = name, name = name, sizeBytes = totalBytes),
        )) {
            is FluxShareResult.Success -> created.value
            is FluxShareResult.Failure -> {
                log("Disk test: the destination folder refused a new document.")
                return false
            }
        }
        val strategy = (sink as? SafFileSink)?.strategy?.toString() ?: "unknown"
        log(
            "Disk test: writing ${labBytes(totalBytes)} in $CHUNK_BYTES-byte chunks through " +
                "the SAF sink (commit strategy $strategy, document \\\"${sink.file.name}\\\").",
        )
        var written = 0L
        try {
            val buffer = ByteArray(CHUNK_BYTES)
            Random().nextBytes(buffer)
            onState("Writing")
            throughput.begin()
            while (written < totalBytes) {
                currentCoroutineContext().ensureActive()
                val length = minOf(buffer.size.toLong(), totalBytes - written).toInt()
                sink.write(buffer, 0, length)
                written += length
                throughput.set(written)
                onProgress(written)
            }
            onState("Aborting")
            log("Disk test: wrote ${labBytes(written)}; aborting the sink.")
        } finally {
            sink.abort()
        }
        val after = folderNames(provider)
        if (after == null) {
            log("Disk test: could not list the folder after the abort, so leftovers are unknown.")
            return false
        }
        val leftover = after - before
        val clean = leftover.isEmpty()
        log(
            if (clean) {
                "Disk test: abort left no new document in the folder (checked ${after.size} entries)."
            } else {
                "Disk test: abort LEFT ${leftover.size} document(s) behind: ${leftover.joinToString(", ")}"
            },
        )
        onState("Aborted")
        return clean
    }

    /** Child names of the destination folder, or `null` when it cannot be listed. */
    private suspend fun folderNames(provider: SafStorageProvider): Set<String>? =
        when (val listed = provider.listChildren()) {
            is FluxShareResult.Success -> listed.value.map { it.name }.toSet()
            is FluxShareResult.Failure -> null
        }

    private fun rate(bytes: Long, millis: Long): Double =
        if (millis <= 0L) 0.0 else bytes * 1000.0 / millis

    private fun toHex(bytes: ByteArray): String {
        val builder = StringBuilder(bytes.size * 2)
        for (byte in bytes) {
            builder.append(String.format(Locale.US, "%02x", byte))
        }
        return builder.toString()
    }
}

/**
 * The blocking socket a test is using, so a Stop button can close it: cancelling
 * a coroutine does not interrupt a thread blocked in `read()` or `write()`.
 */
internal class TestIo {
    @Volatile
    var server: ServerSocket? = null

    @Volatile
    var socket: Socket? = null

    fun close() {
        runCatching { server?.close() }
        runCatching { socket?.close() }
    }

    fun clear() {
        server = null
        socket = null
    }
}
