package app.fluxshare.protocol

import app.fluxshare.core.FluxShareError
import app.fluxshare.transport.TransportSession
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Reads and writes [FluxFrame]s over any [TransportSession].
 *
 * The stream keeps no buffered state between calls, so one reader coroutine and
 * one writer coroutine may share a session. Reading stops cleanly at end of
 * stream; a frame that is cut short is a protocol violation, never silently
 * ignored.
 *
 * **Allocation.** [writeData] and [readNext] reuse one buffer per direction, so
 * file content is never copied into a fresh array per chunk. A chunk returned by
 * [readNext] is only valid until the next read on the same stream; the receiver
 * must consume it before it reads again. [write] and [read] keep their original
 * behaviour and still allocate a frame-sized array.
 */
class FluxFrameStream(private val session: TransportSession) {

    /** Serialises writes so the reusable write buffer is never shared. */
    private val writeLock = Mutex()

    /** Reused by [writeData]; grown once to the largest frame written. */
    private var writeBuffer = ByteArray(0)

    /** Reused by [readNext] for every frame header. */
    private val headerBuffer = ByteArray(ProtocolLimits.FRAME_HEADER_BYTES)

    /** Reused by [readNext] for the file index and offset of a `DATA` frame. */
    private val dataPrefixBuffer = ByteArray(DATA_PREFIX_BYTES)

    /** Reused by [readNext] for `DATA` content; valid until the next read. */
    private var dataBuffer = ByteArray(0)

    /** Encodes and writes one frame, the whole frame in a single session write. */
    suspend fun write(frame: FluxFrame) {
        val encoded = FluxFrameCodec.encode(frame)
        writeLock.withLock { session.write(encoded) }
    }

    /**
     * Writes one `DATA` frame straight from [buffer], without copying the chunk.
     *
     * The header and the payload are built into one reusable buffer, so a
     * transfer of any length allocates at most one buffer of the largest frame
     * size. The bytes on the wire are identical to
     * `write(FluxFrame.Data(fileIndex, offset, buffer.copyOfRange(...)))`.
     *
     * @param bufferOffset first byte of the chunk inside [buffer].
     * @param length number of chunk bytes; must be positive.
     * @throws IllegalArgumentException for a negative index or offset, an empty
     * chunk or a range outside [buffer], as [FluxFrame.Data] does.
     * @throws FluxShareError.ProtocolViolation when the frame would exceed
     * [ProtocolLimits.MAX_PAYLOAD_BYTES].
     */
    suspend fun writeData(
        fileIndex: Int,
        offset: Long,
        buffer: ByteArray,
        bufferOffset: Int,
        length: Int,
    ) {
        require(fileIndex >= 0) { "fileIndex must not be negative" }
        require(offset >= 0L) { "offset must not be negative" }
        require(length > 0) { "data frame must carry at least one byte" }
        require(bufferOffset >= 0 && length <= buffer.size - bufferOffset) {
            "Range [$bufferOffset, ${bufferOffset + length}) is outside a ${buffer.size}-byte buffer"
        }

        val payloadLength = DATA_PREFIX_BYTES + length
        if (payloadLength > ProtocolLimits.MAX_PAYLOAD_BYTES) {
            throw FluxShareError.ProtocolViolation(
                "Frame payload is $payloadLength bytes, above the limit of " +
                    "${ProtocolLimits.MAX_PAYLOAD_BYTES}.",
            )
        }
        val total = ProtocolLimits.FRAME_HEADER_BYTES + payloadLength

        writeLock.withLock {
            // Grown once for a fixed chunk size, then reused for every frame.
            if (writeBuffer.size < total) writeBuffer = ByteArray(total)
            val target = writeBuffer
            putInt(target, 0, FluxFrameCodec.MAGIC)
            target[4] = FluxFrameCodec.VERSION.toByte()
            target[5] = FrameType.DATA.id.toByte()
            target[6] = 0
            target[7] = 0
            putInt(target, 8, payloadLength)
            putInt(target, ProtocolLimits.FRAME_HEADER_BYTES, fileIndex)
            putLong(target, ProtocolLimits.FRAME_HEADER_BYTES + 4, offset)
            buffer.copyInto(
                destination = target,
                destinationOffset = ProtocolLimits.FRAME_HEADER_BYTES + DATA_PREFIX_BYTES,
                startIndex = bufferOffset,
                endIndex = bufferOffset + length,
            )
            session.write(target, 0, total)
        }
    }

    /**
     * Reads the next frame.
     *
     * @return the frame, or `null` when the peer closed the channel between
     * frames.
     * @throws FluxShareError.ProtocolViolation when the peer sends malformed,
     * oversized or truncated data.
     * @throws FluxShareError.PeerUnavailable when the underlying channel fails.
     */
    suspend fun read(): FluxFrame? = when (val next = readNext()) {
        null -> null
        is ReadResult.Frame -> next.frame
        // The old path hands out an array the caller owns, so copy the view out.
        is ReadResult.DataChunk ->
            FluxFrame.Data(next.fileIndex, next.offset, next.buffer.copyOf(next.length))
    }

    /**
     * Reads the next frame, reusing this stream's buffers for `DATA` content.
     *
     * Every other frame type is decoded exactly as [read] decodes it.
     *
     * @return the frame or chunk, or `null` when the peer closed the channel
     * between frames.
     * @throws FluxShareError.ProtocolViolation for the same malformed input that
     * [read] rejects.
     */
    suspend fun readNext(): ReadResult? {
        val firstByte = session.read(headerBuffer, 0, 1)
        if (firstByte < 0) return null
        if (firstByte == 0) {
            throw FluxShareError.ProtocolViolation("Session returned no data for a frame header.")
        }
        readFully(headerBuffer, offset = 1, length = headerBuffer.size - 1)

        val parsed = FluxFrameCodec.decodeHeader(headerBuffer)
        if (parsed.type == FrameType.DATA) return readDataChunk(parsed.payloadLength)

        val payload = ByteArray(parsed.payloadLength)
        if (payload.isNotEmpty()) {
            readFully(payload, offset = 0, length = payload.size)
        }
        return ReadResult.Frame(FluxFrameCodec.decodePayload(parsed.type, payload))
    }

    /**
     * Reads a `DATA` payload into [dataBuffer].
     *
     * The whole payload is consumed before any field is validated, exactly as
     * the shared payload reader does, so a truncated frame fails the same way.
     */
    private suspend fun readDataChunk(payloadLength: Int): ReadResult.DataChunk {
        if (payloadLength < DATA_PREFIX_BYTES) {
            throw FluxShareError.ProtocolViolation("Payload is truncated while reading file index.")
        }
        readFully(dataPrefixBuffer, offset = 0, length = DATA_PREFIX_BYTES)
        val length = payloadLength - DATA_PREFIX_BYTES
        if (dataBuffer.size < length) dataBuffer = ByteArray(length)
        readFully(dataBuffer, offset = 0, length = length)

        val fileIndex = readInt(dataPrefixBuffer, 0)
        val offset = readLong(dataPrefixBuffer, 4)
        if (fileIndex < 0) {
            throw FluxShareError.ProtocolViolation("File index must not be negative.")
        }
        if (offset < 0L) {
            throw FluxShareError.ProtocolViolation("Offset must not be negative.")
        }
        if (length == 0) {
            throw FluxShareError.ProtocolViolation("Data frame carries no bytes.")
        }
        return ReadResult.DataChunk(
            fileIndex = fileIndex,
            offset = offset,
            buffer = dataBuffer,
            length = length,
        )
    }

    private suspend fun readFully(buffer: ByteArray, offset: Int, length: Int) {
        var read = 0
        var emptyReads = 0
        while (read < length) {
            val count = session.read(buffer, offset + read, length - read)
            when {
                count < 0 -> throw FluxShareError.ProtocolViolation("Frame was truncated by the peer.")
                count == 0 -> {
                    // A conforming byte channel only returns 0 for a zero-length
                    // request. Bound the retries so a broken session cannot spin here.
                    emptyReads++
                    if (emptyReads > MAX_EMPTY_READS) {
                        throw FluxShareError.ProtocolViolation(
                            "Session made no progress while reading a frame.",
                        )
                    }
                }

                else -> {
                    emptyReads = 0
                    read += count
                }
            }
        }
    }

    /** One read from [readNext]: a decoded frame, or a reusable data chunk. */
    sealed interface ReadResult {
        /** A frame that is not a `DATA` frame, decoded exactly as [read] decodes it. */
        data class Frame(val frame: FluxFrame) : ReadResult

        /**
         * A `DATA` frame read into the stream's reusable buffer.
         *
         * [buffer] holds [length] content bytes starting at index 0 and is only
         * valid until the next read on this stream.
         */
        class DataChunk(
            val fileIndex: Int,
            val offset: Long,
            val buffer: ByteArray,
            val length: Int,
        ) : ReadResult
    }

    private companion object {
        const val MAX_EMPTY_READS = 1_024

        /** Bytes a `DATA` payload spends on the file index and the offset. */
        const val DATA_PREFIX_BYTES = 4 + 8

        fun putInt(target: ByteArray, index: Int, value: Int) {
            target[index] = (value ushr 24).toByte()
            target[index + 1] = (value ushr 16).toByte()
            target[index + 2] = (value ushr 8).toByte()
            target[index + 3] = value.toByte()
        }

        fun putLong(target: ByteArray, index: Int, value: Long) {
            putInt(target, index, (value ushr 32).toInt())
            putInt(target, index + 4, value.toInt())
        }

        fun readInt(source: ByteArray, index: Int): Int =
            ((source[index].toInt() and 0xFF) shl 24) or
                ((source[index + 1].toInt() and 0xFF) shl 16) or
                ((source[index + 2].toInt() and 0xFF) shl 8) or
                (source[index + 3].toInt() and 0xFF)

        fun readLong(source: ByteArray, index: Int): Long =
            (readInt(source, index).toLong() shl 32) or
                (readInt(source, index + 4).toLong() and 0xFFFFFFFFL)
    }
}
