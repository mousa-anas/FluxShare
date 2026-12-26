package app.fluxshare.security

import app.fluxshare.core.DeviceId
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest

/**
 * [PeerTrustStore] that keeps pinned peers in one binary file.
 *
 * The file starts with the magic `FXTS` and a version byte, then the entry
 * count, followed by one `writeUTF(deviceId)` and `writeUTF(fingerprint hex)`
 * pair per entry. Version 2 adds a 32-byte HMAC-SHA256 tag over every byte
 * before it, from an [IntegrityProtector]; version 1 has no tag. It is loaded
 * lazily on first use and guarded by a [Mutex].
 *
 * **Reading.**
 * - A version 2 file loads only when its tag matches, compared with
 *   [MessageDigest.isEqual] so the check takes the same time for a wrong and a
 *   right tag.
 * - A version 1 file loads once when a protector is configured, and is then
 *   rewritten atomically as version 2.
 * - A version 2 file with a wrong or missing tag, a truncated file, a file over
 *   4 MiB, more than 10,000 entries, a wrong magic, or an invalid entry is
 *   treated as corrupt: it is moved to `<name>.corrupt` (replacing an older
 *   one), the store starts empty, and [resetReason] says why. Pairing is then
 *   asked again, which is safe.
 * - Without a protector the store keeps the version 1 format and behaviour, so
 *   older callers and tests are unchanged.
 *
 * Every [trust] and [revoke] rewrites the whole file atomically: a temporary
 * file in the same directory is flushed and synced, then moved over the target
 * (`ATOMIC_MOVE`, `REPLACE_EXISTING`, with a plain replace when the file system
 * does not support atomic moves). A failed write leaves the previous file and
 * the in-memory map unchanged and rethrows the error.
 *
 * On Android the path is `trusted-peers.bin` in app-private `context.filesDir`,
 * and the protector is [app.fluxshare.security.android.AndroidKeystoreIntegrityProtector]
 * whose key the Android Keystore holds.
 *
 * @param path the store file; created on the first write.
 * @param protector the tamper check, or `null` to keep the untagged version 1
 * format.
 */
class FilePeerTrustStore(
    path: Path,
    private val protector: IntegrityProtector? = null,
) : PeerTrustStore {

    private val target: Path = path.toAbsolutePath().normalize()
    private val mutex = Mutex()
    private var loaded = false
    private var peers: LinkedHashMap<DeviceId, CertificateFingerprint> = LinkedHashMap()

    /**
     * Why the last load moved the file aside, or `null` when it loaded.
     *
     * One shot: read it with [takeResetReason], which clears it, so a screen
     * open later does not repeat an old message.
     */
    @Volatile
    var resetReason: String? = null
        private set

    /** Returns [resetReason] and clears it. */
    fun takeResetReason(): String? {
        val reason = resetReason
        resetReason = null
        return reason
    }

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
                readFile(Files.readAllBytes(target))
            }
        } catch (e: Exception) {
            // IOException, EOFException and a protector that refuses to sign all
            // mean the same thing: this file cannot be trusted.
            null
        }
        peers = if (parsed == null) {
            quarantineCorruptFile()
        } else {
            // A version 1 file has no tag to check, so it is rewritten as
            // version 2 now: from the next load on, an edit is detected.
            if (parsed.needsMigration) runCatching { persist(parsed.entries) }
            parsed.entries
        }
        loaded = true
    }

    /** The entries of a readable file, and whether it still used the old format. */
    private class ParsedFile(
        val entries: LinkedHashMap<DeviceId, CertificateFingerprint>,
        val needsMigration: Boolean,
    )

    /** Returns null when [bytes] do not hold one valid file. */
    private fun readFile(bytes: ByteArray): ParsedFile? {
        if (bytes.size < HEADER_BYTES) return null
        if (!bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) return null
        return when (val version = bytes[MAGIC.size].toInt() and 0xFF) {
            VERSION_LEGACY -> {
                val entries = readEntries(bytes, bytes.size, VERSION_LEGACY) ?: return null
                ParsedFile(entries, needsMigration = protector != null)
            }

            VERSION_PROTECTED -> {
                val protector = protector ?: return null
                if (bytes.size < HEADER_BYTES + IntegrityProtector.MAC_BYTES) return null
                val bodyEnd = bytes.size - IntegrityProtector.MAC_BYTES
                val stored = bytes.copyOfRange(bodyEnd, bytes.size)
                val actual = protector.mac(bytes.copyOfRange(0, bodyEnd))
                if (actual.size != IntegrityProtector.MAC_BYTES) return null
                // Constant time: a wrong tag must not leak how wrong it is.
                if (!MessageDigest.isEqual(actual, stored)) return null
                ParsedFile(
                    readEntries(bytes, bodyEnd, VERSION_PROTECTED) ?: return null,
                    needsMigration = false,
                )
            }

            else -> null
        }
    }

    /**
     * Reads the entries in `bytes[0, end)` of file [version].
     *
     * Returns null when the stream does not hold exactly one valid file.
     */
    private fun readEntries(
        bytes: ByteArray,
        end: Int,
        version: Int,
    ): LinkedHashMap<DeviceId, CertificateFingerprint>? {
        if (end < HEADER_BYTES) return null
        if (!bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) return null
        if ((bytes[MAGIC.size].toInt() and 0xFF) != version) return null
        // The stream starts at the entry count, which sits at COUNT_OFFSET.
        val input = DataInputStream(bytes.inputStream(COUNT_OFFSET, end - COUNT_OFFSET))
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
        if (protector != null) resetReason = RESET_REASON_INTEGRITY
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
        val body = ByteArrayOutputStream()
        DataOutputStream(BufferedOutputStream(body)).use { output ->
            output.write(MAGIC)
            output.writeByte(if (protector == null) VERSION_LEGACY else VERSION_PROTECTED)
            output.writeInt(entries.size)
            for ((deviceId, fingerprint) in entries) {
                output.writeUTF(deviceId.value)
                output.writeUTF(fingerprint.hex)
            }
        }
        val bodyBytes = body.toByteArray()
        val tag = protector?.mac(bodyBytes)
        if (tag != null && tag.size != IntegrityProtector.MAC_BYTES) {
            throw IOException(
                "The integrity protector returned ${tag.size} bytes, not ${IntegrityProtector.MAC_BYTES}.",
            )
        }
        val temporary = Files.createTempFile(parent, "fluxshare-trust", ".tmp")
        try {
            FileOutputStream(temporary.toFile()).use { stream ->
                stream.write(bodyBytes)
                if (tag != null) stream.write(tag)
                stream.flush()
                stream.fd.sync()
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

    companion object {
        /** `FXTS`, the file magic. */
        internal val MAGIC: ByteArray = "FXTS".toByteArray(Charsets.US_ASCII)

        /** Entries only, no tag; read once and rewritten as version 2. */
        internal const val VERSION_LEGACY: Int = 1

        /** Entries plus a 32-byte HMAC-SHA256 tag. */
        internal const val VERSION_PROTECTED: Int = 2

        /** Magic, version byte and entry count: the smallest valid header. */
        internal const val HEADER_BYTES: Int = 4 + 1 + 4

        /** Offset of the entry count, right after the magic and version byte. */
        internal val COUNT_OFFSET: Int = MAGIC.size + 1

        /** Shown when a tagged file did not verify and was moved aside. */
        internal const val RESET_REASON_INTEGRITY: String =
            "The trusted-devices list failed verification and was reset; pair again."

        const val MAX_ENTRIES: Int = 10_000

        const val MAX_FILE_BYTES: Long = 4L * 1024L * 1024L

        const val CORRUPT_SUFFIX: String = ".corrupt"
    }
}
