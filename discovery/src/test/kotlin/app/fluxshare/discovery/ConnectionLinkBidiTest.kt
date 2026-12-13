package app.fluxshare.discovery

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * Bidirectional control characters in a scanned link's display name.
 *
 * A QR code comes from a stranger, so a name that could display as other text
 * is cleaned instead of trusted, and the link is still usable. Arabic and
 * Persian joiners and direction marks must survive.
 */
class ConnectionLinkBidiTest {

    private val link = ConnectionLink(
        deviceId = DeviceId("android-bidi"),
        displayName = "Pixel 8",
        port = 48484,
        hosts = listOf("192.168.1.24"),
    )

    private fun roundTrip(name: String): ConnectionLink {
        val encoded = link.copy(displayName = name).encode()
        val result = ConnectionLink.parse(encoded)
        assertIs<FluxShareResult.Success<ConnectionLink>>(result, "The link must parse")
        return result.value
    }

    @Test
    fun `a right to left override is removed from the display name`() {
        // The name would display as "photoexe.png"; only that character goes.
        assertEquals("photognp.exe", roundTrip("photo\u202Egnp.exe").displayName)
    }

    @Test
    fun `embeddings and isolates are removed but the rest of the name stays`() {
        assertEquals(
            "hello world.txt",
            roundTrip("hello\u202B \u2067world\u2069.txt").displayName,
        )
    }

    @Test
    fun `Arabic joiners and direction marks are kept`() {
        val name = "صورة\u200Cالعائلة\u200F"
        assertEquals(name, roundTrip(name).displayName)
        val another = "مي\u200Dزان"
        assertEquals(another, roundTrip(another).displayName)
    }
}
