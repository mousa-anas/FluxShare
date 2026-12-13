package app.fluxshare.protocol

import app.fluxshare.core.FluxShareError
import app.fluxshare.core.TransferId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Bidirectional control characters in file names.
 *
 * A name such as `photo\u202Egnp.exe` displays as `photoexe.png`, so a receiver
 * must reject embeddings, overrides and isolates. The joiners U+200C and U+200D
 * and the marks U+200E and U+200F must stay allowed: Arabic and Persian text
 * needs them, and they cannot reorder a whole name.
 */
class ManifestBidiTest {
    private val transferId = TransferId("bidi-transfer")

    private fun validate(name: String): FluxManifest =
        ManifestValidator.validate(transferId, listOf(ManifestEntry(name, 1L)))

    @Test
    fun `rejects a right to left override that hides the real extension`() {
        val violation = assertFailsWith<FluxShareError.ProtocolViolation> {
            validate("photo\u202Egnp.exe")
        }
        assertEquals(
            "files[0] name contains bidirectional control characters.",
            violation.detail,
        )
    }

    @Test
    fun `rejects every embedding override and isolate`() {
        val controls = listOf(
            '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
            '\u2066', '\u2067', '\u2068', '\u2069',
        )
        for (control in controls) {
            assertFailsWith<FluxShareError.ProtocolViolation>(
                "U+${control.code.toString(16).uppercase()} must be rejected",
            ) {
                validate("file${control}name.txt")
            }
        }
    }

    @Test
    fun `keeps Arabic names with joiners and direction marks`() {
        val names = listOf(
            "صورة\u200Cالعائلة.jpg",
            "مي\u200Dزان.pdf",
            "\u200Fتقرير نهائي.docx",
            "\u200Ereport.txt",
        )
        for (name in names) {
            val manifest = validate(name)
            assertEquals(name, manifest.files.single().name)
        }
    }
}
