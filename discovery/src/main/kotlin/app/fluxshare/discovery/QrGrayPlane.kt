package app.fluxshare.discovery

import java.nio.Buffer
import java.nio.ByteBuffer

/**
 * Packs the Y plane of a camera YUV frame into a tightly packed greyscale frame
 * for QR decoding.
 *
 * Rows are [rowStride] bytes apart, which is often more than [width], and the
 * plane buffer can end right after the last row's pixels: padding after the last
 * row is not guaranteed. The last row therefore reads only [width] bytes.
 *
 * This is pure JVM code with no Android types, so the copy rules (including the
 * short last row) are covered by a JVM test.
 */
object QrGrayPlane {

    /**
     * Returns `width * height` packed pixels, or `null` when [plane] cannot hold
     * [height] rows of [width] pixels at [rowStride].
     *
     * The buffer's position is moved but its limit and content are unchanged.
     */
    fun copy(width: Int, height: Int, rowStride: Int, plane: ByteBuffer): ByteArray? {
        if (width <= 0 || height <= 0) return null
        if (rowStride < width) return null
        if (width.toLong() * height > Int.MAX_VALUE) return null
        // Row y starts at y * rowStride. Only the last row may stop at its width,
        // so every earlier row plus the last row's pixels must fit the limit.
        if ((height - 1).toLong() * rowStride + width > plane.limit()) return null

        val pixels = ByteArray(width * height)
        val row = ByteArray(rowStride)
        val position = plane as Buffer
        for (y in 0 until height) {
            position.position(y * rowStride)
            val length = if (y == height - 1) width else rowStride
            plane.get(row, 0, length)
            System.arraycopy(row, 0, pixels, y * width, width)
        }
        return pixels
    }
}
