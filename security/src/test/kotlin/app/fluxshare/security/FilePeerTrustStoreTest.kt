package app.fluxshare.security

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.Comparator
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FilePeerTrustStoreTest {

    @Test
    fun `trusted devices round trip across store instances`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-trust-round-trip")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val first = DeviceId("peer-one")
            val second = DeviceId("peer-two")
            val firstFingerprint = fingerprint(1)
            val secondFingerprint = fingerprint(2)

            val store = FilePeerTrustStore(file)
            store.trust(first, firstFingerprint)
            store.trust(second, secondFingerprint)

            val reloaded = FilePeerTrustStore(file)
            assertEquals(firstFingerprint, reloaded.fingerprintFor(first))
            assertEquals(secondFingerprint, reloaded.fingerprintFor(second))
            assertEquals(
                mapOf(first to firstFingerprint, second to secondFingerprint),
                reloaded.trustedPeers(),
            )
            assertNull(reloaded.fingerprintFor(DeviceId("unknown-device")))
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `revoke persists across instances and revoking an unknown id returns false`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-trust-revoke")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val known = DeviceId("known-peer")
            val store = FilePeerTrustStore(file)
            store.trust(known, fingerprint(3))

            assertTrue(store.revoke(known))

            val reloaded = FilePeerTrustStore(file)
            assertNull(reloaded.fingerprintFor(known))
            assertTrue(reloaded.trustedPeers().isEmpty())
            assertFalse(reloaded.revoke(known))
            assertFalse(reloaded.revoke(DeviceId("never-trusted")))
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `arabic and 128 character device ids round trip`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-trust-long-ids")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val arabic = DeviceId("جهاز-المستخدم-٠١")
            val long = DeviceId("d".repeat(128))
            val arabicFingerprint = fingerprint(4)
            val longFingerprint = fingerprint(5)

            val store = FilePeerTrustStore(file)
            store.trust(arabic, arabicFingerprint)
            store.trust(long, longFingerprint)

            val reloaded = FilePeerTrustStore(file)
            assertEquals(arabicFingerprint, reloaded.fingerprintFor(arabic))
            assertEquals(longFingerprint, reloaded.fingerprintFor(long))
            assertEquals(setOf(arabic, long), reloaded.trustedPeers().keys)
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `random bytes are moved aside and the store starts empty`() = runBlocking {
        assertCorruptFileBehaviour("random-bytes") { file ->
            writeRaw(file, ByteArray(64) { index -> ((index * 37 + 11) % 251).toByte() })
        }
    }

    @Test
    fun `a truncated file is moved aside and the store starts empty`() = runBlocking {
        assertCorruptFileBehaviour("truncated") { file ->
            val complete = serializedBytes(
                listOf(
                    "peer-one" to fingerprint(1).hex,
                    "peer-two" to fingerprint(2).hex,
                ),
            )
            writeRaw(file, complete.copyOf(complete.size / 2))
        }
    }

    @Test
    fun `a file with the wrong magic is moved aside and the store starts empty`() = runBlocking {
        assertCorruptFileBehaviour("wrong-magic") { file ->
            writeRaw(
                file,
                serializedBytes(
                    listOf("peer-one" to fingerprint(1).hex),
                    magic = "NOPE".toByteArray(Charsets.US_ASCII),
                ),
            )
        }
    }

    @Test
    fun `a file with an unknown version is moved aside and the store starts empty`() = runBlocking {
        assertCorruptFileBehaviour("wrong-version") { file ->
            writeRaw(
                file,
                serializedBytes(
                    listOf("peer-one" to fingerprint(1).hex),
                    version = 2,
                ),
            )
        }
    }

    @Test
    fun `a file larger than four mebibytes is treated as corrupt`() = runBlocking {
        assertCorruptFileBehaviour("oversize") { file ->
            writeRaw(file, ByteArray(4 * 1024 * 1024 + 1) { 0x42 })
        }
    }

    @Test
    fun `more than ten thousand entries is treated as corrupt`() = runBlocking {
        assertCorruptFileBehaviour("entry-cap") { file ->
            val bytes = ByteArrayOutputStream()
            DataOutputStream(bytes).use { out ->
                out.write("FXTS".toByteArray(Charsets.US_ASCII))
                out.writeByte(1)
                out.writeInt(10_001)
            }
            writeRaw(file, bytes.toByteArray())
        }
    }

    @Test
    fun `a failed write leaves the previous file and memory unchanged`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-trust-failed-write")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val kept = DeviceId("kept-peer")
            val keptFingerprint = fingerprint(6)
            val store = FilePeerTrustStore(file)
            store.trust(kept, keptFingerprint)
            val savedBytes = Files.readAllBytes(file)

            val originalPermissions = try {
                Files.getPosixFilePermissions(directory)
            } catch (e: Exception) {
                assumeTrue(false, "POSIX file permissions are not supported here: $e")
                return@runBlocking
            }
            val readOnly = PosixFilePermissions.fromString("r-x------")
            try {
                Files.setPosixFilePermissions(directory, readOnly)
            } catch (e: Exception) {
                assumeTrue(false, "Cannot make the directory read-only here: $e")
                return@runBlocking
            }
            try {
                val probe = runCatching { Files.createTempFile(directory, "probe", ".tmp") }
                if (probe.isSuccess) {
                    Files.deleteIfExists(probe.getOrThrow())
                    assumeTrue(false, "The OS still writes to a read-only directory (running as root?)")
                }

                assertFailsWith<IOException> { store.trust(DeviceId("not-written"), fingerprint(7)) }

                assertNull(store.fingerprintFor(DeviceId("not-written")))
                assertEquals(keptFingerprint, store.fingerprintFor(kept))
                assertContentEquals(savedBytes, Files.readAllBytes(file))

                val reloaded = FilePeerTrustStore(file)
                assertEquals(mapOf(kept to keptFingerprint), reloaded.trustedPeers())
            } finally {
                Files.setPosixFilePermissions(directory, originalPermissions)
            }
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `fifty concurrent trust calls are all present after reload`() = runBlocking {
        val directory = Files.createTempDirectory("fluxshare-trust-concurrent")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val store = FilePeerTrustStore(file)
            val expected = (1..50).associate { index ->
                DeviceId("concurrent-$index") to fingerprint(index)
            }

            coroutineScope {
                expected.map { (deviceId, value) ->
                    async { store.trust(deviceId, value) }
                }.awaitAll()
            }

            val reloaded = FilePeerTrustStore(file)
            assertEquals(expected, reloaded.trustedPeers())
        } finally {
            deleteRecursively(directory)
        }
    }

    @Test
    fun `paired peers persist across security instances and a changed stored pin is detected`() = runBlocking {
        withTimeout(60_000) {
            val directory = Files.createTempDirectory("fluxshare-trust-end-to-end")
            try {
                val clientFile = directory.resolve("client-trusted-peers.bin")
                val serverFile = directory.resolve("server-trusted-peers.bin")
                val clientIdentity = testIdentity("persist-client")
                val serverIdentity = testIdentity("persist-server")

                var firstPrompts = 0
                val first = establish(
                    clientIdentity,
                    serverIdentity,
                    clientTrust = FilePeerTrustStore(clientFile),
                    serverTrust = FilePeerTrustStore(serverFile),
                    confirmClient = { _, _, _ -> firstPrompts++; true },
                    confirmServer = { _, _, _ -> firstPrompts++; true },
                )
                assertEquals(2, firstPrompts)
                first.client.close()
                first.server.close()

                var secondPrompts = 0
                val second = establish(
                    clientIdentity,
                    serverIdentity,
                    clientTrust = FilePeerTrustStore(clientFile),
                    serverTrust = FilePeerTrustStore(serverFile),
                    confirmClient = { _, _, _ -> secondPrompts++; true },
                    confirmServer = { _, _, _ -> secondPrompts++; true },
                )
                assertEquals(0, secondPrompts)
                assertTrue(second.client.isOpen)
                second.client.close()
                second.server.close()

                // Change the stored pin for the server in the client's file.
                val replacement = fingerprint(99)
                val original = serverIdentity.fingerprint.hex
                assertTrue(original != replacement.hex)
                val text = String(Files.readAllBytes(clientFile), Charsets.ISO_8859_1)
                assertEquals(1, Regex(Regex.escape(original)).findAll(text).count())
                val tampered = text.replace(original, replacement.hex)
                writeRaw(clientFile, tampered.toByteArray(Charsets.ISO_8859_1))
                assertEquals(
                    replacement,
                    FilePeerTrustStore(clientFile).fingerprintFor(serverIdentity.deviceId),
                )

                var thirdPrompts = 0
                val wire = MemoryWire()
                coroutineScope {
                    val serverSecurity = DefaultSessionSecurity(
                        serverIdentity,
                        FilePeerTrustStore(serverFile),
                        { _, _, _ -> thirdPrompts++; true },
                    )
                    val clientSecurity = DefaultSessionSecurity(
                        clientIdentity,
                        FilePeerTrustStore(clientFile),
                        { _, _, _ -> thirdPrompts++; true },
                    )
                    val serverDeferred = async { serverSecurity.acceptSecure(wire.server) }
                    val clientResult = clientSecurity.secure(wire.client, serverIdentity.deviceId)
                    serverDeferred.await()
                    assertTrue(clientResult is FluxShareResult.Failure, "Expected failure but was $clientResult")
                    val error = clientResult.error
                    assertTrue(
                        error is FluxShareError.PeerIdentityChanged,
                        "Expected PeerIdentityChanged but was $error",
                    )
                }
                assertEquals(0, thirdPrompts)
            } finally {
                deleteRecursively(directory)
            }
        }
    }

    private suspend fun assertCorruptFileBehaviour(name: String, writeCorrupt: (Path) -> Unit) {
        val directory = Files.createTempDirectory("fluxshare-trust-$name")
        try {
            val file = directory.resolve("trusted-peers.bin")
            val corrupt = directory.resolve("trusted-peers.bin.corrupt")
            writeCorrupt(file)

            val store = FilePeerTrustStore(file)
            assertTrue(store.trustedPeers().isEmpty())
            assertTrue(Files.exists(corrupt), "The corrupt file must be moved aside")
            assertFalse(Files.exists(file), "A corrupt file must not stay in place")

            val deviceId = DeviceId("after-corrupt")
            val value = fingerprint(8)
            store.trust(deviceId, value)
            assertTrue(Files.exists(file))
            val reloaded = FilePeerTrustStore(file)
            assertEquals(value, reloaded.fingerprintFor(deviceId))
        } finally {
            deleteRecursively(directory)
        }
    }

    private fun fingerprint(seed: Int): CertificateFingerprint =
        CertificateFingerprint.parse(
            (seed.toLong() + 1).toString(16).padStart(CertificateFingerprint.HEX_LENGTH, '0'),
        )

    private fun serializedBytes(
        entries: List<Pair<String, String>>,
        magic: ByteArray = "FXTS".toByteArray(Charsets.US_ASCII),
        version: Int = 1,
    ): ByteArray {
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).use { out ->
            out.write(magic)
            out.writeByte(version)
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
}
