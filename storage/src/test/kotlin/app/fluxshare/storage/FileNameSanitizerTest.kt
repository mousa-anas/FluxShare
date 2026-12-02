package app.fluxshare.storage

import app.fluxshare.core.FluxShareResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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
    fun `collision names append an index before the extension`() {
        assertEquals("report (1).pdf", FileNameSanitizer.withCollisionIndex("report.pdf", 1))
        assertEquals("report (12).pdf", FileNameSanitizer.withCollisionIndex("report.pdf", 12))
        assertEquals("archive.tar (1).gz", FileNameSanitizer.withCollisionIndex("archive.tar.gz", 1))
        assertEquals("report (2)", FileNameSanitizer.withCollisionIndex("report", 2))
        // A dotfile has no extension to keep after the suffix.
        assertEquals(".profile (1)", FileNameSanitizer.withCollisionIndex(".profile", 1))
        assertEquals("my holiday photo (1).jpg", FileNameSanitizer.withCollisionIndex("my holiday photo.jpg", 1))
    }

    @Test
    fun `collision names never exceed the byte limit`() {
        val longest = "a".repeat(251) + ".txt"
        assertEquals(255, longest.toByteArray(Charsets.UTF_8).size)
        val collided = FileNameSanitizer.withCollisionIndex(longest, 1)
        assertEquals(255, collided.toByteArray(Charsets.UTF_8).size)
        assertEquals("a".repeat(247) + " (1).txt", collided)

        val withoutExtension = "b".repeat(255)
        val collidedNoExtension = FileNameSanitizer.withCollisionIndex(withoutExtension, 1)
        assertEquals(255, collidedNoExtension.toByteArray(Charsets.UTF_8).size)
        assertTrue(collidedNoExtension.endsWith(" (1)"))

        // A multi-byte stem is cut on a code-point boundary, never mid-character.
        val unicode = "é".repeat(120) + ".txt"
        val collidedUnicode = FileNameSanitizer.withCollisionIndex(unicode, 3)
        assertTrue(collidedUnicode.toByteArray(Charsets.UTF_8).size <= 255)
        assertTrue(collidedUnicode.endsWith(" (3).txt"))
        assertTrue(collidedUnicode.dropLast(" (3).txt".length).all { it == 'é' })
    }

    @Test
    fun `collision index must be positive`() {
        assertFailsWith<IllegalArgumentException> { FileNameSanitizer.withCollisionIndex("a.txt", 0) }
    }

    @Test
    fun `unicode is normalized to NFC`() {
        val decomposed = "cafe\u0301.txt"
        val composed = "café.txt"
        assertEquals(composed, ok(decomposed))
        assertEquals(ok(composed), ok(decomposed))
    }
}
