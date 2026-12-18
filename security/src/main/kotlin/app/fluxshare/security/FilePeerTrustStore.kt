package app.fluxshare.security

import app.fluxshare.core.DeviceId
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions

/**
 * [PeerTrustStore] that keeps pinned peers in one binary file.
 *
 * The file starts with the magic `FXTS`, a version byte and the entry count,
 * followed by one `writeUTF(deviceId)` and `writeUTF(fingerprint hex)` pair per
 * entry. It is loaded lazily on first use and guarded by a [Mutex].
 *
 * Every [trust] and [revoke] rewrites the whole file atomically: a temporary
 * file in the same directory is flushed and synced, then moved over the target
 * (`ATOMIC_MOVE`, `REPLACE_EXISTING`, with a plain replace when the file system
 * does not support atomic moves). A failed write leaves the previous file and
 * the in-memory map unchanged and rethrows the error.
 *
 * A file that is larger than 4 MiB, has more than 10,000 entries, has a wrong
 * magic or version, is truncated, or holds an invalid entry is treated as
 * corrupt: it is moved to `<name>.corrupt` (replacing an older one) and the
 * store starts empty without throwing. Pairing is then asked again, which is
 * safe.
 *
 * On Android the path is `trusted-peers.bin` in app-private `context.filesDir`.
 * The file is not yet tamper-protected by a Keystore key; that is planned for
 * M5b.
 */
class FilePeerTrustStore(path: Path) : PeerTrustStore {

    private val target: Path = path.toAbsolutePath().normalize()
    private val mutex = Mutex()
    private var loaded = false
    private var peers: LinkedHashMap<DeviceId, CertificateFingerprint> = LinkedHashMap()

    override suspend fun fingerprintFor(deviceId: DeviceId): CertificateFingerprint? =
        mutex.withLock {
            ensureLoaded()
            peers[deviceId]
        }

    override suspend fun trust(deviceId: DeviceId, fingerprint: CertificateFingerprint) {
        mutex.withLock {
            ensureLoaded()
            val updated = LinkedHashMap(peers)
            updated[deviceId] = fingerprint
            persist(updated)
            peers = updated
        }
    }

    override suspend fun revoke(deviceId: DeviceId): Boolean =
        mutex.withLock {
            ensureLoaded()
            if (!peers.containsKey(deviceId)) return@withLock false
            val updated = LinkedHashMap(peers)
            updated.remove(deviceId)
            persist(updated)
            peers = updated
            true
        }

    override suspend fun trustedPeers(): Map<DeviceId, CertificateFingerprint> =
        mutex.withLock {
            ensureLoaded()
            peers.toMap()
        }

    private fun ensureLoaded() {
        if (loaded) return
        if (!Files.exists(target)) {
            peers = LinkedHashMap()
            loaded = true
            return
        }
        val parsed = try {
            if (!Files.isRegularFile(target) || Files.size(target) > MAX_FILE_BYTES) {
                null
            } else {
                DataInputStream(BufferedInputStream(Files.newInputStream(target))).use { input ->
                    readEntries(input)
                }
            }
        } catch (e: IOException) {
            null
        } catch (e: IllegalArgumentException) {
            null
        }
        peers = if (parsed == null) quarantineCorruptFile() else parsed
        loaded = true
    }

    /** Returns null when the stream does not hold one valid file. */
    private fun readEntries(input: DataInputStream): LinkedHashMap<DeviceId, CertificateFingerprint>? {
        val magic = ByteArray(MAGIC.size)
        input.readFully(magic)
        if (!magic.contentEquals(MAGIC)) return null
        if (input.readUnsignedByte() != VERSION) return null
        val count = input.readInt()
        if (count < 0 || count > MAX_ENTRIES) return null
        val entries = LinkedHashMap<DeviceId, CertificateFingerprint>()
        repeat(count) {
            val idText = input.readUTF()
            val fingerprintText = input.readUTF()
            if (idText.isBlank()) return null
            val fingerprint = CertificateFingerprint.parseOrNull(fingerprintText) ?: return null
            entries[DeviceId(idText)] = fingerprint
        }
        if (input.read() != -1) return null
        return entries
    }

    private fun quarantineCorruptFile(): LinkedHashMap<DeviceId, CertificateFingerprint> {
        val corrupt = target.resolveSibling(target.fileName.toString() + CORRUPT_SUFFIX)
        try {
            moveReplacing(target, corrupt)
        } catch (e: IOException) {
            // The corrupt file could not be moved aside. The store still starts
            // empty; the next successful write replaces the target atomically.
        }
        return LinkedHashMap()
    }

    private fun persist(entries: Map<DeviceId, CertificateFingerprint>) {
        val parent = target.parent
            ?: throw IOException("The trust store path has no parent directory: $target")
        Files.createDirectories(parent)
        val temporary = Files.createTempFile(parent, "fluxshare-trust", ".tmp")
        try {
            FileOutputStream(temporary.toFile()).use { stream ->
                DataOutputStream(BufferedOutputStream(stream)).use { output ->
                    output.write(MAGIC)
                    output.writeByte(VERSION)
                    output.writeInt(entries.size)
                    for ((deviceId, fingerprint) in entries) {
                        output.writeUTF(deviceId.value)
                        output.writeUTF(fingerprint.hex)
                    }
                    output.flush()
                    stream.fd.sync()
                }
            }
            moveReplacing(temporary, target)
            runCatching {
                Files.setPosixFilePermissions(
                    target,
                    PosixFilePermissions.fromString("rw-------"),
                )
            }
        } finally {
            runCatching { Files.deleteIfExists(temporary) }
        }
    }

    private fun moveReplacing(source: Path, destination: Path) {
        try {
            Files.move(
                source,
                destination,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (e: AtomicMoveNotSupportedException) {
            Files.move(source, destination, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private companion object {
        val MAGIC: ByteArray = "FXTS".toByteArray(Charsets.US_ASCII)

        const val VERSION: Int = 1

        const val MAX_ENTRIES: Int = 10_000

        const val MAX_FILE_BYTES: Long = 4L * 1024L * 1024L

        const val CORRUPT_SUFFIX: String = ".corrupt"
    }
}
