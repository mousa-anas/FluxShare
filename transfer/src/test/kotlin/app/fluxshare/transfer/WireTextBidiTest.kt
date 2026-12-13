package app.fluxshare.transfer

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * [toWireText] cleans free-form text before it reaches a protocol field.
 *
 * The sender's display name travels through it, so a name with a bidirectional
 * override or isolate is stripped rather than shown as other text. Arabic and
 * Persian joiners and direction marks must survive.
 */
class WireTextBidiTest {

    @Test
    fun `a right to left override is removed from a display name`() {
        assertEquals("photognp.exe", "photo\u202Egnp.exe".toWireText())
    }

    @Test
    fun `embeddings and isolates are removed`() {
        assertEquals("hello world", "hello\u202B \u2067world\u2069".toWireText())
    }

    @Test
    fun `control characters are still removed`() {
        assertEquals("linebreak", "line\nbreak".toWireText())
    }

    @Test
    fun `Arabic joiners and direction marks are kept`() {
        val name = "صورة\u200Cالعائلة\u200D\u200F"
        assertEquals(name, name.toWireText())
    }

    @Test
    fun `a value of only bidi controls becomes null`() {
        assertNull("\u202E\u2066\u2069".toWireText())
    }
}
