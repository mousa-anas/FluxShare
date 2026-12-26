package app.fluxshare.security

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.Comparator
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The tamper check on `trusted-peers.bin`: the version 2 format, the version 1
 * migration, and the reset path that follows a failed verification.
 */
class TrustIntegrityTest {

    private val key = SecretKeySpec(ByteArray(32) { index -> (index * 7 + 3).toByte() }, "HmacSHA256")

    private fun protector(): IntegrityProtector = HmacIntegrityProtector(key)

    @Test
    fun `a valid tagged file round trips with its tags`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-integrity-round-trip")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val first = DeviceId("tagged-one")
            val second = DeviceId("tagged-two")
            val firstFingerprint = fingerprint(1)
            val secondFingerprint = fingerprint(2)

            val store = FilePeerTrustStore(file, protector())
            store.trust(first, firstFingerprint)
            store.trust(second, secondFingerprint)
            assertEquals(VERSION_PROTECTED, versionOf(file))
            assertNull(store.resetReason)

            val reloaded = FilePeerTrustStore(file, protector())
            assertEquals(firstFingerprint, reloaded.fingerprintFor(first))
            assertEquals(secondFingerprint, reloaded.fingerprintFor(second))
            assertNull(reloaded.resetReason)
            assertFalse(Files.exists(corruptOf(file)))
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `a version one file loads once and is rewritten as version two`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-integrity-migration")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val deviceId = DeviceId("legacy-peer")
            val pinned = fingerprint(3)
            writeRaw(file, legacyBytes(listOf(deviceId.value to pinned.hex)))
            assertEquals(VERSION_LEGACY, versionOf(file))

            val store = FilePeerTrustStore(file, protector())
            assertEquals(pinned, store.fingerprintFor(deviceId))
            // Rewritten straight away, atomically, so the next load is checked.
            assertEquals(VERSION_PROTECTED, versionOf(file))
            assertNull(store.resetReason)
            assertFalse(Files.exists(corruptOf(file)))

            val reloaded = FilePeerTrustStore(file, protector())
            assertEquals(pinned, reloaded.fingerprintFor(deviceId))
            assertNull(reloaded.resetReason)
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `a flipped byte in the entries is rejected and the file is moved aside`() =
        assertRejected("flipped-entry") { bytes ->
            // The last byte of the entries: right before the tag.
            val index = bytes.size - IntegrityProtector.MAC_BYTES - 1
            bytes[index] = (bytes[index].toInt() xor 0x01).toByte()
            bytes
        }

    @Test
    fun `a flipped byte in the tag is rejected and the file is moved aside`() =
        assertRejected("flipped-tag") { bytes ->
            bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0x01).toByte()
            bytes
        }

    @Test
    fun `a truncated tagged file is rejected and the file is moved aside`() =
        assertRejected("truncated") { bytes ->
            bytes.copyOf(bytes.size - 5)
        }

    @Test
    fun `a tagged file without a matching key is rejected`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-integrity-wrong-key")
        try {
            val file = directory.resolve("trusted-peers.bin")
            FilePeerTrustStore(file, protector()).trust(DeviceId("key-peer"), fingerprint(4))
            val otherKey = SecretKeySpec(ByteArray(32) { 9 }, "HmacSHA256")
            val store = FilePeerTrustStore(file, HmacIntegrityProtector(otherKey))
            assertTrue(store.trustedPeers().isEmpty())
            assertEquals(FilePeerTrustStore.RESET_REASON_INTEGRITY, store.resetReason)
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `without a protector the store keeps the version one format`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-integrity-legacy-format")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val deviceId = DeviceId("plain-peer")
            val pinned = fingerprint(5)
            val store = FilePeerTrustStore(file)
            store.trust(deviceId, pinned)
            assertEquals(VERSION_LEGACY, versionOf(file))
            assertNull(store.resetReason)
            assertEquals(pinned, FilePeerTrustStore(file).fingerprintFor(deviceId))
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `a known device with a new certificate reports its device id and keeps the pin`() =
        runBlocking {
            withTimeout(30_000) {
                val clientIdentity = testIdentity("integrity-client")
                val originalServer = testIdentity("integrity-server")
                // Same DeviceId, new key pair: a reinstalled or impersonated device.
                val rotatedServer = InMemoryIdentityStore(originalServer.deviceId)
                    .loadOrCreate()
                    .getOrFail()
                val pinned = originalServer.fingerprint
                val clientTrust = InMemoryPeerTrustStore(mapOf(originalServer.deviceId to pinned))
                val wire = MemoryWire()
                var prompts = 0

                coroutineScope {
                    val serverSecurity = DefaultSessionSecurity(
                        rotatedServer,
                        InMemoryPeerTrustStore(
                            mapOf(clientIdentity.deviceId to clientIdentity.fingerprint),
                        ),
                        { _, _, _ -> prompts++; true },
                    )
                    val clientSecurity = DefaultSessionSecurity(
                        clientIdentity,
                        clientTrust,
                        { _, _, _ -> prompts++; true },
                    )
                    val serverDeferred = async { serverSecurity.acceptSecure(wire.server) }
                    val result = clientSecurity.secure(wire.client, rotatedServer.deviceId)
                    serverDeferred.await()

                    assertTrue(result is FluxShareResult.Failure, "Expected failure but was $result")
                    val error = result.error
                    assertTrue(
                        error is FluxShareError.PeerIdentityChanged,
                        "Expected PeerIdentityChanged but was $error",
                    )
                    assertEquals(originalServer.deviceId, error.deviceId)
                    assertEquals(0, prompts)
                    // The pin is never replaced by a presentation of a new key.
                    assertEquals(pinned, clientTrust.fingerprintFor(originalServer.deviceId))
                }
            }
        }

    /** Writes a tagged file, damages it with [damage], and checks the reset path. */
    private fun assertRejected(name: String, damage: (ByteArray) -> ByteArray) = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-integrity-$name")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val corrupt = corruptOf(file)
            val seeded = FilePeerTrustStore(file, protector())
            seeded.trust(DeviceId("damaged-peer"), fingerprint(6))
            writeRaw(file, damage(Files.readAllBytes(file)))

            val store = FilePeerTrustStore(file, protector())
            assertTrue(store.trustedPeers().isEmpty())
            assertEquals(FilePeerTrustStore.RESET_REASON_INTEGRITY, store.resetReason)
            assertTrue(Files.exists(corrupt), "The file must be moved to .corrupt")
            assertFalse(Files.exists(file), "A rejected file must not stay in place")

            // One shot: a second read does not repeat the message.
            assertEquals(FilePeerTrustStore.RESET_REASON_INTEGRITY, store.takeResetReason())
            assertNull(store.takeResetReason())

            // The store still works, and writes a fresh valid file.
            val deviceId = DeviceId("after-reset")
            val pinned = fingerprint(7)
            store.trust(deviceId, pinned)
            assertEquals(VERSION_PROTECTED, versionOf(file))
            assertEquals(pinned, FilePeerTrustStore(file, protector()).fingerprintFor(deviceId))
        } finally {
            deleteRecursively(directory)
        }
    }

    private fun versionOf(file: Path): Int =
        Files.readAllBytes(file)[FilePeerTrustStore.MAGIC.size].toInt() and 0xFF

    private fun corruptOf(file: Path): Path =
        file.resolveSibling(file.fileName.toString() + FilePeerTrustStore.CORRUPT_SUFFIX)

    private fun fingerprint(seed: Int): CertificateFingerprint =
        CertificateFingerprint.parse(
            (seed.toLong() + 1).toString(16).padStart(CertificateFingerprint.HEX_LENGTH, '0'),
        )

    /** A version 1 file, as the store wrote it before the tag existed. */
    private fun legacyBytes(entries: List<Pair<String, String>>): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.write(FilePeerTrustStore.MAGIC)
            out.writeByte(FilePeerTrustStore.VERSION_LEGACY)
            out.writeInt(entries.size)
            for ((deviceId, value) in entries) {
                out.writeUTF(deviceId)
                out.writeUTF(value)
            }
        }
        return bytes.toByteArray()
    }

    private fun writeRaw(file: Path, bytes: ByteArray) {
        Files.write(
            file,
            bytes,
            StandardOpenOption.CREATE,
            StandardOpenOption.TRUNCATE_EXISTING,
            StandardOpenOption.WRITE,
        )
    }

    private fun deleteRecursively(directory: Path) {
        if (!Files.exists(directory)) return
        Files.walk(directory).use { paths ->
            paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
        }
    }

    private companion object {
        const val VERSION_LEGACY = FilePeerTrustStore.VERSION_LEGACY
        const val VERSION_PROTECTED = FilePeerTrustStore.VERSION_PROTECTED
    }
}
