package app.fluxshare.storage

import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class LocalDirectoryStorageProviderTest {

    @TempDir
    lateinit var root: Path

    private lateinit var provider: LocalDirectoryStorageProvider

    @BeforeEach
    fun setUp() {
        provider = LocalDirectoryStorageProvider(root)
    }

    private suspend fun newSink(name: String, size: Long = 0L): FileSink {
        val created = provider.createSink(TransferFile(name, name, size))
        assertTrue(created is FluxShareResult.Success, "createSink(\"$name\") failed: $created")
        return created.value
    }

    private suspend fun store(name: String, bytes: ByteArray): TransferFile {
        val sink = newSink(name, bytes.size.toLong())
        if (bytes.isNotEmpty()) sink.write(bytes)
        val committed = sink.commit()
        assertTrue(committed is FluxShareResult.Success, "commit(\"$name\") failed: $committed")
        return committed.value
    }

    private fun entries(): List<String> = Files.list(root).use { stream ->
        stream.map { it.fileName.toString() }.sorted().toList()
    }

    @Test
    fun `commit makes the final file with exact bytes and no part file`() = runBlocking {
        val bytes = patterned(4_321, seed = 2)
        val stored = store("report.bin", bytes)

        assertEquals("report.bin", stored.name)
        assertEquals(bytes.size.toLong(), stored.sizeBytes)
        assertContentEquals(bytes, Files.readAllBytes(root.resolve("report.bin")))
        assertEquals(listOf("report.bin"), entries())
    }

    @Test
    fun `a zero byte file is committed as an empty file`() = runBlocking {
        val stored = store("empty.txt", ByteArray(0))

        assertEquals("empty.txt", stored.name)
        assertEquals(0L, stored.sizeBytes)
        assertTrue(Files.exists(root.resolve("empty.txt")))
        assertEquals(0L, Files.size(root.resolve("empty.txt")))
        assertEquals(listOf("empty.txt"), entries())
    }

    @Test
    fun `abort removes the part file and leaves no final file`() = runBlocking {
        val sink = newSink("draft.bin", 128)
        sink.write(patterned(128))

        assertEquals(1, entries().size)
        assertTrue(entries().single().startsWith(".fluxshare-"), entries().single())
        assertTrue(entries().single().endsWith(".part"))
        sink.abort()

        assertTrue(entries().isEmpty(), "abort left ${entries()}")
        assertFalse(Files.exists(root.resolve("draft.bin")))
    }

    @Test
    fun `abort is idempotent and a no-op after commit`() = runBlocking {
        val bytes = patterned(64, seed = 5)
        val sink = newSink("kept.bin", bytes.size.toLong())
        sink.write(bytes)

        sink.abort()
        sink.abort()

        val committed = sink.commit()
        assertEquals(FluxShareError.StorageUnavailable, (committed as FluxShareResult.Failure).error)
        assertTrue(entries().isEmpty())

        val delivered = store("delivered.bin", bytes)
        sink.abort()
        assertEquals("delivered.bin", delivered.name)
        assertContentEquals(bytes, Files.readAllBytes(root.resolve("delivered.bin")))
        assertEquals(listOf("delivered.bin"), entries())
    }

    @Test
    fun `commit twice returns the same stored file`() = runBlocking {
        val sink = newSink("twice.bin", 8)
        sink.write(patterned(8, seed = 3))

        val first = sink.commit() as FluxShareResult.Success
        val second = sink.commit() as FluxShareResult.Success

        assertEquals(first.value, second.value)
        assertEquals(listOf("twice.bin"), entries())
    }

    @Test
    fun `a collision becomes name (1) and never overwrites`() = runBlocking {
        val original = "original content".toByteArray()
        Files.write(root.resolve("a.txt"), original)

        val stored = store("a.txt", patterned(256, seed = 7))

        assertEquals("a (1).txt", stored.name)
        assertContentEquals(original, Files.readAllBytes(root.resolve("a.txt")))
        assertEquals(listOf("a (1).txt", "a.txt"), entries())

        val third = store("a.txt", patterned(32, seed = 8))
        assertEquals("a (2).txt", third.name)
        assertContentEquals(original, Files.readAllBytes(root.resolve("a.txt")))
        assertEquals(listOf("a (1).txt", "a (2).txt", "a.txt"), entries())
    }

    @Test
    fun `name collisions without an extension stay readable`() = runBlocking {
        store("README", "one".toByteArray())
        val second = store("README", "two".toByteArray())

        assertEquals("README (1)", second.name)
        assertEquals(listOf("README", "README (1)"), entries())
    }

    @Test
    fun `path traversal in file name cannot escape the root`() = runBlocking {
        val escapes = listOf("../escape.txt", "..\\escape.txt", "/tmp/escape.txt", "a/../../escape.txt")
        for (name in escapes) {
            val stored = store(name, "payload".toByteArray())
            assertEquals(root, Path.of(stored.handle).parent, "stored outside the root for $name")
            assertTrue(Files.exists(Path.of(stored.handle)), "the file was not stored in the root")
        }
        assertFalse(Files.exists(root.parent.resolve("escape.txt")))
        assertTrue(entries().all { !it.endsWith(".part") })
    }

    @Test
    fun `two sinks with the same name at the same time do not clobber each other`() = runBlocking {
        val first = newSink("same.txt")
        val second = newSink("same.txt")

        first.write("first".toByteArray())
        second.write("second".toByteArray())

        val storedFirst = first.commit() as FluxShareResult.Success
        val storedSecond = second.commit() as FluxShareResult.Success

        assertEquals("same.txt", storedFirst.value.name)
        assertEquals("same (1).txt", storedSecond.value.name)
        assertEquals(
            listOf("first", "second"),
            listOf(
                Files.readString(root.resolve("same.txt")),
                Files.readString(root.resolve("same (1).txt")),
            ).sorted(),
        )
    }

    @Test
    fun `cancelling while writing then aborting leaves no part file`() = runBlocking {
        val sink = newSink("cancelled.bin")
        val chunk = patterned(1024, seed = 11)
        val writer = launch(Dispatchers.IO) {
            while (true) {
                sink.write(chunk)
                yield()
            }
        }
        yield()
        writer.cancelAndJoin()

        // As the receiver does: cleanup must run under NonCancellable.
        withContext(NonCancellable) { sink.abort() }

        assertTrue(entries().isEmpty(), "a cancelled write left ${entries()}")
    }

    @Test
    fun `A sink that was never committed leaves no visible file`() = runBlocking {
        val sink = newSink("forgotten.bin")
        sink.write(patterned(16))

        // Abandoning the sink is a leak, but the staged file is not the final file.
        assertFalse(Files.exists(root.resolve("forgotten.bin")))
        assertEquals(1, entries().size, "the sink must stage exactly one file")
        assertTrue(entries().single().endsWith(".part"))

        sink.abort()
        assertTrue(entries().isEmpty())
    }

    @Test
    fun `IO failures are mapped onto StorageUnavailable`() = runBlocking {
        assumeTrue(Files.isDirectory(root))
        Files.delete(root)

        val created = provider.createSink(TransferFile("gone.bin", "gone.bin", 16))
        assertEquals(FluxShareError.StorageUnavailable, (created as FluxShareResult.Failure).error)

        val source = provider.openSource(TransferFile("gone.bin", "gone.bin", 16))
        assertEquals(FluxShareError.StorageUnavailable, (source as FluxShareResult.Failure).error)
    }

    @Test
    fun `root bound sending opens relative and absolute paths inside the root`() = runBlocking {
        val bytes = patterned(2_000, seed = 13)
        Files.write(root.resolve("send.bin"), bytes)

        for (handle in listOf("send.bin", root.resolve("send.bin").toString())) {
            val opened = provider.openSource(TransferFile(handle, "send.bin", bytes.size.toLong()))
            assertTrue(opened is FluxShareResult.Success, "opening $handle failed: $opened")
            val source = opened.value
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(256)
            try {
                while (true) {
                    val read = source.read(buffer)
                    if (read < 0) break
                    out.write(buffer, 0, read)
                }
            } finally {
                source.close()
            }
            assertContentEquals(bytes, out.toByteArray())
        }
    }

    @Test
    fun `sending refuses paths outside the root and symbolic links`() = runBlocking {
        val outside = Files.createTempFile("fluxshare-outside", ".txt")
        try {
            Files.write(outside, "secret".toByteArray())
            val escape = provider.openSource(
                TransferFile(outside.toString(), outside.fileName.toString(), 6),
            )
            assertEquals(FluxShareError.StorageUnavailable, (escape as FluxShareResult.Failure).error)

            val relative = provider.openSource(TransferFile("../${outside.fileName}", "x", 6))
            assertEquals(
                FluxShareError.StorageUnavailable,
                (relative as FluxShareResult.Failure).error,
            )

            Files.write(root.resolve("real.bin"), "target".toByteArray())
            val link = root.resolve("link.bin")
            val linked = runCatching { Files.createSymbolicLink(link, root.resolve("real.bin")) }
            assumeTrue(linked.isSuccess, "symbolic links are not supported here")
            val viaLink = provider.openSource(TransferFile("link.bin", "link.bin", 6))
            assertEquals(
                FluxShareError.StorageUnavailable,
                (viaLink as FluxShareResult.Failure).error,
            )
        } finally {
            Files.deleteIfExists(outside)
        }
    }

    @Test
    fun `a move failure after reservation leaves no placeholder and no temp file`() = runBlocking {
        val broken = LocalDirectoryStorageProvider(root, Dispatchers.IO, 10) { _, _ ->
            throw IOException("simulated move failure")
        }
        val created = broken.createSink(TransferFile("kept.bin", "kept.bin", 5))
        val sink = (created as FluxShareResult.Success).value
        sink.write("hello".toByteArray())

        val committed = sink.commit()

        assertEquals(FluxShareError.StorageUnavailable, (committed as FluxShareResult.Failure).error)
        assertTrue(entries().isEmpty(), "a failed commit left ${entries()}")
    }

    @Test
    fun `255 and 251 byte names are received and collisions stay within the limit`() = runBlocking {
        val name255 = "a".repeat(251) + ".txt"
        val first = store(name255, "one".toByteArray())
        assertEquals(255, first.name.toByteArray(Charsets.UTF_8).size)
        assertEquals(name255, first.name)

        val collided = store(name255, "two".toByteArray())
        assertTrue(collided.name.endsWith(" (1).txt"), collided.name)
        assertTrue(collided.name.toByteArray(Charsets.UTF_8).size <= 255)
        assertEquals(255, collided.name.toByteArray(Charsets.UTF_8).size)
        assertTrue(collided.name != first.name)
        assertContentEquals("one".toByteArray(), Files.readAllBytes(root.resolve(first.name)))
        assertContentEquals("two".toByteArray(), Files.readAllBytes(root.resolve(collided.name)))

        val name251 = "b".repeat(247) + ".txt"
        val short = store(name251, "three".toByteArray())
        assertEquals(251, short.name.toByteArray(Charsets.UTF_8).size)
        val shortCollision = store(name251, "four".toByteArray())
        assertTrue(shortCollision.name.endsWith(" (1).txt"))
        assertTrue(shortCollision.name.toByteArray(Charsets.UTF_8).size <= 255)
        assertContentEquals("three".toByteArray(), Files.readAllBytes(root.resolve(short.name)))
        assertContentEquals(
            "four".toByteArray(),
            Files.readAllBytes(root.resolve(shortCollision.name)),
        )
    }

    @Test
    fun `concurrent commits of the same name never overwrite each other`() = runBlocking {
        val sinkCount = 8
        repeat(50) { round ->
            val barrier = CyclicBarrier(sinkCount)
            val payloads = (0 until sinkCount).map { id ->
                ByteArray(2_048) { index -> ((index * 31 + id * 7 + round) % 251).toByte() }
            }
            assertEquals(sinkCount, payloads.map { it.toList() }.toSet().size)

            // Every sink is filled before any of them commits, so the commits
            // really do race for the same name.
            val sinks = payloads.mapIndexed { id, bytes ->
                val sink = newSink("race.bin", bytes.size.toLong())
                sink.write(bytes)
                sink to id
            }
            val outcomes = sinks.map { (sink, _) ->
                async(Dispatchers.IO) {
                    barrier.await(30, TimeUnit.SECONDS)
                    sink.commit()
                }
            }.awaitAll()
            outcomes.forEach { outcome ->
                assertTrue(outcome is FluxShareResult.Success, "round $round: $outcome")
            }

            val files = entries()
            assertEquals(sinkCount, files.size, "round $round: $files")
            assertTrue(
                files.none { it.startsWith(".fluxshare-") || it.endsWith(".part") },
                "round $round left staging files: $files",
            )
            val stored = files.map { Files.readAllBytes(root.resolve(it)) }
            assertTrue(stored.all { it.size == 2_048 })
            for (payload in payloads) {
                assertEquals(
                    1,
                    stored.count { it.contentEquals(payload) },
                    "round $round lost or overwrote a sink's content",
                )
            }

            files.forEach { Files.delete(root.resolve(it)) }
        }
    }

    @Test
    fun `a missing source file is a storage failure`() = runBlocking {
        val opened = provider.openSource(TransferFile("missing.bin", "missing.bin", 10))
        assertEquals(FluxShareError.StorageUnavailable, (opened as FluxShareResult.Failure).error)
    }
}

private fun patterned(size: Int, seed: Int = 0): ByteArray =
    ByteArray(size) { index -> ((index * 31 + seed * 17) % 251).toByte() }

private fun assumeTrue(condition: Boolean, message: String = "assumption failed") {
    org.junit.jupiter.api.Assumptions.assumeTrue(condition, message)
}
