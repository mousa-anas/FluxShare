package app.fluxshare.protocol

import app.fluxshare.core.DeviceId
import app.fluxshare.core.DevicePlatform
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.PeerDevice
import app.fluxshare.transport.TransportEndpoint
import app.fluxshare.transport.TransportSession
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Tests for the low-allocation data path: [FluxFrameStream.writeData] and
 * [FluxFrameStream.readNext].
 *
 * The new path must be wire-identical to the old one and must reject the same
 * malformed input with the same error types.
 */
class FluxFrameStreamDataTest {

    private val hello = FluxFrame.Hello(
        PeerDevice(DeviceId("device-2"), "Laptop", DevicePlatform.WINDOWS),
    )

    // --- (a) the new write path is byte-identical to the old encoding --------

    @Test
    fun `writeData produces exactly the bytes of the old data frame encoding`() = runBlocking {
        for (size in listOf(1, 255, 65535, 262144)) {
            val content = randomBytes(size, seed = size)
            val session = CaptureSession()
            FluxFrameStream(session).writeData(
                fileIndex = 3,
                offset = 123_456_789L,
                buffer = content,
                bufferOffset = 0,
                length = size,
            )

            val expected = FluxFrameCodec.encode(FluxFrame.Data(3, 123_456_789L, content))
            assertContentEquals(expected, session.captured(), "size $size")
        }
    }

    @Test
    fun `writeData matches the old encoding for a chunk inside a larger buffer`() = runBlocking {
        val content = randomBytes(4096, seed = 7)
        val padded = ByteArray(4096 + 100) { 0x5A }
        content.copyInto(padded, destinationOffset = 50)

        val session = CaptureSession()
        FluxFrameStream(session).writeData(
            fileIndex = 0,
            offset = 0L,
            buffer = padded,
            bufferOffset = 50,
            length = content.size,
        )

        assertContentEquals(
            FluxFrameCodec.encode(FluxFrame.Data(0, 0L, content)),
            session.captured(),
        )
    }

    @Test
    fun `writeData reuses its buffer across many frames`() = runBlocking {
        val session = CaptureSession()
        val stream = FluxFrameStream(session)
        val expected = ByteArrayOutputStream()
        for (index in 0 until 8) {
            val content = randomBytes(1024 + index, seed = index)
            stream.writeData(index, index.toLong() * 1024, content, 0, content.size)
            expected.write(FluxFrameCodec.encode(FluxFrame.Data(index, index.toLong() * 1024, content)))
        }
        assertContentEquals(expected.toByteArray(), session.captured())
    }

    @Test
    fun `writeData rejects the same arguments as a data frame`() = runBlocking<Unit> {
        val session = CaptureSession()
        val stream = FluxFrameStream(session)
        val content = ByteArray(16)

        assertFailsWith<IllegalArgumentException> {
            stream.writeData(-1, 0L, content, 0, content.size)
        }
        assertFailsWith<IllegalArgumentException> {
            stream.writeData(0, -1L, content, 0, content.size)
        }
        assertFailsWith<IllegalArgumentException> {
            stream.writeData(0, 0L, content, 0, 0)
        }
        assertFailsWith<IllegalArgumentException> {
            stream.writeData(0, 0L, content, 8, 16)
        }
        // The old encoder refuses an empty chunk the same way.
        assertFailsWith<IllegalArgumentException> {
            FluxFrameCodec.encode(FluxFrame.Data(0, 0L, ByteArray(0)))
        }
        assertTrue(session.captured().isEmpty(), "a rejected write must not reach the session")
    }

    // --- (b) the new read path matches the old one --------------------------

    @Test
    fun `readNext returns the same chunk as the old read path`() = runBlocking {
        val content = randomBytes(1000, seed = 11)
        val wire = FluxFrameCodec.encode(FluxFrame.Data(2, 4096L, content))

        val chunk = FluxFrameStream(ReadOnlySession(wire)).readNext()
        assertTrue(chunk is FluxFrameStream.ReadResult.DataChunk, "expected a data chunk")
        assertEquals(2, chunk.fileIndex)
        assertEquals(4096L, chunk.offset)
        assertEquals(content.size, chunk.length)
        assertContentEquals(content, chunk.buffer.copyOf(chunk.length))

        val old = FluxFrameStream(ReadOnlySession(wire)).read()
        assertTrue(old is FluxFrame.Data, "the old path must still return a data frame")
        assertEquals(chunk.fileIndex, old.fileIndex)
        assertEquals(chunk.offset, old.offset)
        assertContentEquals(content, old.bytes)
    }

    @Test
    fun `readNext still decodes frames that are not data`() = runBlocking {
        val wire = FluxFrameCodec.encode(hello) + FluxFrameCodec.encode(FluxFrame.Data(0, 0L, ByteArray(4)))
        val stream = FluxFrameStream(ReadOnlySession(wire))

        val first = stream.readNext()
        assertTrue(first is FluxFrameStream.ReadResult.Frame, "expected a decoded frame")
        assertEquals("Laptop", (first.frame as FluxFrame.Hello).peer.displayName)

        assertTrue(stream.readNext() is FluxFrameStream.ReadResult.DataChunk)
        assertNull(stream.readNext())
    }

    @Test
    fun `readNext rejects a truncated frame like the old path`() = runBlocking<Unit> {
        val bytes = FluxFrameCodec.encode(FluxFrame.Data(0, 0L, ByteArray(64)))
        val truncated = bytes.copyOfRange(0, bytes.size - 1)

        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(truncated)).read()
        }
        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(truncated)).readNext()
        }
    }

    @Test
    fun `readNext rejects an oversized payload length like the old path`() = runBlocking<Unit> {
        val header = ByteBuffer.allocate(ProtocolLimits.FRAME_HEADER_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(FluxFrameCodec.MAGIC)
            .put(FluxFrameCodec.VERSION.toByte())
            .put(FrameType.DATA.id.toByte())
            .putShort(0)
            .putInt(ProtocolLimits.MAX_PAYLOAD_BYTES + 1)
            .array()

        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(header)).read()
        }
        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(header)).readNext()
        }
    }

    @Test
    fun `readNext rejects a bad magic like the old path`() = runBlocking<Unit> {
        val bytes = FluxFrameCodec.encode(FluxFrame.Data(0, 0L, ByteArray(8)))
        bytes[0] = 'Z'.code.toByte()

        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(bytes)).read()
        }
        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(bytes)).readNext()
        }
    }

    @Test
    fun `readNext rejects an empty data frame like the old path`() = runBlocking<Unit> {
        val payload = ByteBuffer.allocate(12)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(0)
            .putLong(0L)
            .array()
        val wire = rawFrame(FrameType.DATA.id, payload)

        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(wire)).read()
        }
        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(wire)).readNext()
        }
    }

    @Test
    fun `readNext rejects a negative offset like the old path`() = runBlocking<Unit> {
        val payload = ByteBuffer.allocate(16)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(0)
            .putLong(-5L)
            .putInt(0x01020304)
            .array()
        val wire = rawFrame(FrameType.DATA.id, payload)

        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(wire)).read()
        }
        assertFailsWith<FluxShareError.ProtocolViolation> {
            FluxFrameStream(ReadOnlySession(wire)).readNext()
        }
    }

    // --- (c) concurrent writers never corrupt the reusable buffer -----------

    @Test
    fun `concurrent data and control writes never interleave`() = runBlocking {
        val session = CaptureSession()
        val stream = FluxFrameStream(session)
        val payloads = (0 until 40).map { index -> randomBytes(1000 + index, seed = index) }
        val messages = (0 until 40).map { index -> "control $index" }

        coroutineScope {
            repeat(40) { index ->
                launch(Dispatchers.Default) {
                    stream.writeData(
                        fileIndex = index,
                        offset = index.toLong() * 1000,
                        buffer = payloads[index],
                        bufferOffset = 0,
                        length = payloads[index].size,
                    )
                }
                launch(Dispatchers.Default) {
                    stream.write(FluxFrame.Error(ProtocolErrorCode.INTERNAL_ERROR, messages[index]))
                }
            }
        }

        val reader = FluxFrameStream(ReadOnlySession(session.captured()))
        val data = mutableMapOf<Int, FluxFrame.Data>()
        val errors = mutableSetOf<String>()
        while (true) {
            val frame = reader.read() ?: break
            when (frame) {
                is FluxFrame.Data -> data[frame.fileIndex] = frame
                is FluxFrame.Error -> errors += requireNotNull(frame.message)
                else -> throw AssertionError("unexpected ${frame::class.simpleName} on the wire")
            }
        }

        assertEquals(40, data.size, "every data frame must survive intact")
        assertEquals(40, errors.size, "every control frame must survive intact")
        for (index in 0 until 40) {
            val frame = requireNotNull(data[index]) { "data frame $index is missing" }
            assertEquals(index.toLong() * 1000, frame.offset)
            assertContentEquals(payloads[index], frame.bytes, "data frame $index is corrupted")
            assertTrue(messages[index] in errors, "control frame $index is missing")
        }
    }

    // --- helpers -----------------------------------------------------------

    private fun randomBytes(size: Int, seed: Int = size): ByteArray {
        val random = Random(seed)
        return ByteArray(size) { random.nextInt(256).toByte() }
    }

    private fun rawFrame(typeId: Int, payload: ByteArray): ByteArray {
        val header = ByteBuffer.allocate(ProtocolLimits.FRAME_HEADER_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putInt(FluxFrameCodec.MAGIC)
            .put(FluxFrameCodec.VERSION.toByte())
            .put(typeId.toByte())
            .putShort(0)
            .putInt(payload.size)
            .array()
        return header + payload
    }

    /** Copies every write immediately, because [FluxFrameStream] reuses its buffer. */
    private class CaptureSession : TransportSession {
        private val output = ByteArrayOutputStream()

        override val endpoint: TransportEndpoint = TransportEndpoint("test.local", 4)
        override val isOpen: Boolean = true

        override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int = -1

        override suspend fun write(buffer: ByteArray, offset: Int, length: Int) {
            synchronized(output) { output.write(buffer, offset, length) }
        }

        override suspend fun close() = Unit

        fun captured(): ByteArray = synchronized(output) { output.toByteArray() }
    }

    private class ReadOnlySession(
        private val bytes: ByteArray,
        private val maxChunk: Int = Int.MAX_VALUE,
    ) : TransportSession {
        private var position = 0

        override val endpoint: TransportEndpoint = TransportEndpoint("test.local", 5)
        override val isOpen: Boolean = true

        override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (position >= bytes.size) return -1
            val count = minOf(length, maxChunk, bytes.size - position)
            bytes.copyInto(
                destination = buffer,
                destinationOffset = offset,
                startIndex = position,
                endIndex = position + count,
            )
            position += count
            return count
        }

        override suspend fun write(buffer: ByteArray, offset: Int, length: Int) {
            throw UnsupportedOperationException("read-only session")
        }

        override suspend fun close() = Unit
    }
}
