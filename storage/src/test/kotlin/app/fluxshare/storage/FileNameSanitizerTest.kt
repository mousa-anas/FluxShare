package app.fluxshare.storage

import app.fluxshare.core.FluxShareResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Table tests for [FileNameSanitizer]'s replace-and-continue policy.
 *
 * The sanitizer must never return a name that can address another directory,
 * reproduce a Windows device name, or exceed the byte limit; everything else
 * is repaired rather than rejected.
 */
class FileNameSanitizerTest {

    private fun ok(name: String): String = when (val result = FileNameSanitizer.sanitize(name)) {
        is FluxShareResult.Success -> result.value
        is FluxShareResult.Failure -> throw AssertionError(
            "\"$name\" was rejected: ${result.error.message}",
        )
    }

    private fun rejects(name: String) {
        assertTrue(
            FileNameSanitizer.sanitize(name) is FluxShareResult.Failure,
            "\"$name\" must be rejected",
        )
    }

    @Test
    fun `normal names are unchanged`() {
        assertEquals("report.pdf", ok("report.pdf"))
        assertEquals("my holiday photo.jpg", ok("my holiday photo.jpg"))
        assertEquals("archive.tar.gz", ok("archive.tar.gz"))
        assertEquals("README", ok("README"))
        assertEquals("notes-2026_05.txt", ok("notes-2026_05.txt"))
    }

    @Test
    fun `path separators are replaced and traversal cannot survive`() {
        assertEquals("a_b", ok("a/b"))
        assertEquals("a_b", ok("a\\b"))
        assertEquals("_x", ok("../x"))
        assertEquals("_x", ok("..\\x"))
        assertEquals("a___b", ok("a/../b"))
        assertEquals("_etc_passwd", ok("/etc/passwd"))
        assertEquals("C__Windows", ok("C:\\Windows"))
    }

    @Test
    fun `dot only names are rejected`() {
        rejects("")
        rejects("   ")
        rejects(".")
        rejects("..")
        rejects("...")
        rejects(" . . ")
    }

    @Test
    fun `leading and trailing spaces and dots are trimmed`() {
        assertEquals("name", ok("name."))
        assertEquals("name", ok("name   "))
        assertEquals("name.txt", ok("  name.txt  "))
        assertEquals("hidden", ok(" . hidden"))
    }

    @Test
    fun `windows reserved device names are prefixed`() {
        assertEquals("_CON", ok("CON"))
        assertEquals("_con.txt", ok("con.txt"))
        assertEquals("_prn", ok("prn"))
        assertEquals("_AUX.tar.gz", ok("AUX.tar.gz"))
        assertEquals("_Nul", ok("Nul"))
        assertEquals("_COM1", ok("COM1"))
        assertEquals("_lpt9.txt", ok("lpt9.txt"))
        // Not a device name: only the exact device words are reserved.
        assertEquals("CONSOLE.txt", ok("CONSOLE.txt"))
        assertEquals("COM10.txt", ok("COM10.txt"))
    }

    @Test
    fun `windows illegal characters become underscores`() {
        assertEquals("a_b_c_d_e_f_g_.txt", ok("a<b>c:d\"e|f?g*.txt"))
    }

    @Test
    fun `NUL and control characters are replaced`() {
        assertEquals("bad_name", ok("bad\u0000name"))
        assertEquals("a_b", ok("a\tb"))
        assertEquals("a_b", ok("a\nb"))
        assertEquals("a_b", ok("a\u007Fb"))
    }

    @Test
    fun `long names are truncated but keep their extension`() {
        val long = "a".repeat(300) + ".txt"
        val sanitized = ok(long)
        assertEquals(255, sanitized.toByteArray(Charsets.UTF_8).size)
        assertTrue(sanitized.endsWith(".txt"))

        val noExtension = ok("b".repeat(300))
        assertEquals(255, noExtension.toByteArray(Charsets.UTF_8).size)
        assertEquals("b".repeat(255), noExtension)

        // Truncation counts bytes, not characters: a multi-byte stem must not
        // be cut in the middle of a code point.
        val unicode = "é".repeat(200) + ".txt"
        val cut = ok(unicode)
        assertTrue(cut.toByteArray(Charsets.UTF_8).size <= 255)
        assertTrue(cut.endsWith(".txt"))
        assertTrue(cut.toByteArray(Charsets.UTF_8).decodeToString().all { it == 'é' || it == '.' || it == 't' || it == 'x' })
    }

    @Test
    fun `unicode is normalized to NFC`() {
        val decomposed = "cafe\u0301.txt"
        val composed = "café.txt"
        assertEquals(composed, ok(decomposed))
        assertEquals(ok(composed), ok(decomposed))
    }
}
