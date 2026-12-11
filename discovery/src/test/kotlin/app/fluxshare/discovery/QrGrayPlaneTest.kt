package app.fluxshare.discovery

import java.nio.ByteBuffer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class QrGrayPlaneTest {

    @Test
    fun `copies every row and stops the last row at the width`() {
        val width = 4
        val height = 3
        val rowStride = 6
        val limit = (height - 1) * rowStride + width
        val plane = ByteBuffer.allocate(limit)
        for (y in 0 until height) {
            for (x in 0 until rowStride) {
                // The last row has no padding: the buffer ends after its pixels.
                if (y == height - 1 && x >= width) break
                plane.put(y * rowStride + x, (y * 10 + x).toByte())
            }
        }
        plane.limit(limit)

        val pixels = QrGrayPlane.copy(width, height, rowStride, plane)

        assertNotNull(pixels)
        assertEquals(
            listOf(0, 1, 2, 3, 10, 11, 12, 13, 20, 21, 22, 23).map { it.toByte() },
            pixels.toList(),
        )
        assertEquals(limit, plane.limit(), "the copy must not change the buffer limit")
    }

    @Test
    fun `rejects a buffer that is one byte short of the last row`() {
        val width = 4
        val height = 3
        val rowStride = 6
        val limit = (height - 1) * rowStride + width
        val plane = ByteBuffer.allocate(limit)
        plane.limit(limit - 1)

        assertNull(QrGrayPlane.copy(width, height, rowStride, plane))
    }

    @Test
    fun `rejects a row stride smaller than the width`() {
        val plane = ByteBuffer.allocate(16)

        assertNull(QrGrayPlane.copy(width = 4, height = 3, rowStride = 3, plane = plane))
    }

    @Test
    fun `rejects a frame without pixels`() {
        val plane = ByteBuffer.allocate(16)

        assertNull(QrGrayPlane.copy(width = 0, height = 3, rowStride = 4, plane = plane))
        assertNull(QrGrayPlane.copy(width = 4, height = 0, rowStride = 4, plane = plane))
    }
}
