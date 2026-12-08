package app.fluxshare.discovery

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * Table tests for [ConnectionLink], the text behind a connection QR code.
 *
 * A scanned link is untrusted input from a stranger's QR code, so the parser
 * must accept exactly the documented shape and nothing else: no host names, no
 * IPv6, no DNS, no duplicates, no oversize text, no version it does not
 * understand.
 */
class ConnectionLinkTest {

    private val sample = ConnectionLink(
        deviceId = DeviceId("android-0f8fad5b-d9cb-469f-a165-70867728950e"),
        displayName = "Pixel 8",
        port = 48484,
        hosts = listOf("192.168.1.24", "10.0.0.7"),
    )

    private fun ok(text: String): ConnectionLink = when (val result = ConnectionLink.parse(text)) {
        is FluxShareResult.Success -> result.value
        is FluxShareResult.Failure -> throw AssertionError(
            "\"${text.take(80)}\" was rejected: ${result.error.message}",
        )
    }

    private fun rejects(text: String) {
        assertIs<FluxShareResult.Failure>(
            ConnectionLink.parse(text),
            "\"${text.take(80)}\" must be rejected",
        )
    }

    /** Turns a valid link text into a broken variant. */
    private fun linkWith(
        version: String? = "1",
        id: String? = "android-abc",
        name: String? = "Pixel%208",
        port: String? = "48484",
        hosts: String? = "192.168.1.24",
        extra: String = "",
    ): String = buildString {
        append(ConnectionLink.SCHEME).append('?')
        val parameters = listOfNotNull(
            version?.let { "v=$it" },
            id?.let { "id=$it" },
            name?.let { "n=$it" },
            port?.let { "p=$it" },
            hosts?.let { "h=$it" },
        )
        append(parameters.joinToString("&"))
        append(extra)
    }

    @Test
    fun `round trip keeps every field`() {
        val parsed = ok(sample.encode())
        assertEquals(sample, parsed)
        assertEquals("Pixel 8", parsed.displayName)
        assertEquals(48484, parsed.port)
        assertEquals(listOf("192.168.1.24", "10.0.0.7"), parsed.hosts)
    }

    @Test
    fun `round trip keeps an Arabic name and reserved characters`() {
        val name = "هاتف أحمد & = % + / ?"
        val link = sample.copy(displayName = name)
        val text = link.encode()
        assertEquals(link, ok(text))
        // Nothing in the name leaks into the query structure unescaped.
        assertTrue(text.contains("%26"), "& must be percent-encoded: $text")
        assertTrue(text.contains("%3D"), "= must be percent-encoded: $text")
        assertTrue(text.contains("%25"), "% must be percent-encoded: $text")
        assertTrue(text.contains("%2B"), "+ must be percent-encoded: $text")
        assertTrue(text.contains("%20"), "space must be percent-encoded: $text")
        assertTrue(text.all { it.code < 128 }, "the link text must be ASCII: $text")
    }

    @Test
    fun `the device id survives reserved characters`() {
        val link = sample.copy(deviceId = DeviceId("android-ä&b=c"))
        assertEquals(link, ok(link.encode()))
    }

    @Test
    fun `the documented format is used`() {
        assertEquals(
            "fluxshare://connect?v=1&id=android-abc&n=Pixel%208&p=48484&h=192.168.1.24,10.0.0.7",
            sample.copy(deviceId = DeviceId("android-abc")).encode(),
        )
    }

    @Test
    fun `surrounding whitespace is ignored`() {
        assertEquals(sample, ok("\n  ${sample.encode()}  \t"))
    }

    @Test
    fun `unknown parameters are ignored`() {
        val plain = ok(linkWith())
        assertEquals(plain, ok(linkWith(extra = "&future=1&x=")))
        assertEquals(plain, ok("${linkWith()}&future=1"))
    }

    @Test
    fun `repeated known parameters are rejected`() {
        rejects(linkWith(extra = "&v=1"))
        rejects(linkWith(extra = "&id=android-other"))
        rejects(linkWith(extra = "&n=Other"))
        rejects(linkWith(extra = "&p=48485"))
        rejects(linkWith(extra = "&h=10.0.0.9"))
    }

    @Test
    fun `a parameter without a value is rejected`() {
        rejects(linkWith(extra = "&v"))
        rejects("${ConnectionLink.SCHEME}?v=1&id=android-abc&n=Pixel&p=48484&h=1.2.3.4&")
    }

    @Test
    fun `a different scheme or host is rejected`() {
        rejects(sample.encode().replace("fluxshare://connect", "http://connect"))
        rejects(sample.encode().replace("fluxshare://connect", "fluxshare://Connect"))
        rejects(sample.encode().replace("fluxshare://connect", "fluxshare://connect-ish"))
        rejects(sample.encode().replace("fluxshare://connect", "fluxshare://discover"))
        rejects(ConnectionLink.SCHEME)
        rejects("")
        rejects(" https://example.com/?v=1")
    }

    @Test
    fun `only version 1 is accepted`() {
        assertEquals(48484, ok(linkWith()).port)
        rejects(linkWith(version = "2"))
        rejects(linkWith(version = "01"))
        rejects(linkWith(version = null))
    }

    @Test
    fun `the device id must pass the DeviceId rules`() {
        rejects(linkWith(id = ""))
        rejects(linkWith(id = "%20%20"))
        rejects(linkWith(id = null))
        rejects(linkWith(id = "android%00abc"))
        rejects(linkWith(id = "x".repeat(129)))
        rejects(linkWith(id = "bad%2"))
        rejects(linkWith(id = "bad%ZZ"))
        rejects(linkWith(id = "bad%FF"))
    }

    @Test
    fun `the port must be a number in range`() {
        assertEquals(1, ok(linkWith(port = "1")).port)
        assertEquals(65535, ok(linkWith(port = "65535")).port)
        rejects(linkWith(port = "0"))
        rejects(linkWith(port = "65536"))
        rejects(linkWith(port = "-1"))
        rejects(linkWith(port = "+48484"))
        rejects(linkWith(port = " 48484"))
        rejects(linkWith(port = "48484 "))
        rejects(linkWith(port = "48a84"))
        rejects(linkWith(port = "999999"))
        rejects(linkWith(port = ""))
        rejects(linkWith(port = null))
    }

    @Test
    fun `one to eight IPv4 literals are required`() {
        assertEquals(
            listOf("1.2.3.4", "255.255.255.255"),
            ok(linkWith(hosts = "1.2.3.4,255.255.255.255")).hosts,
        )
        val eight = (1..8).joinToString(",") { "10.0.0.$it" }
        assertEquals(8, ok(linkWith(hosts = eight)).hosts.size)
        rejects(linkWith(hosts = (1..9).joinToString(",") { "10.0.0.$it" }))
        rejects(linkWith(hosts = null))
        rejects(linkWith(hosts = ""))
    }

    @Test
    fun `host names, IPv6 and malformed addresses are rejected`() {
        rejects(linkWith(hosts = "receiver.local"))
        rejects(linkWith(hosts = "192.168.1.24,receiver.local"))
        rejects(linkWith(hosts = "::1"))
        rejects(linkWith(hosts = "fe80::1"))
        rejects(linkWith(hosts = "192.168.1"))
        rejects(linkWith(hosts = "192.168.1.24.1"))
        rejects(linkWith(hosts = "192.168.1.256"))
        rejects(linkWith(hosts = "192.168.01.24"))
        rejects(linkWith(hosts = "192.168..24"))
        rejects(linkWith(hosts = "192.168.1.-1"))
        rejects(linkWith(hosts = "1.2.3.4 ,10.0.0.7"))
        rejects(linkWith(hosts = "1.2.3.4, 10.0.0.7"))
        rejects(linkWith(hosts = "0x7f.0.0.1"))
    }

    @Test
    fun `the display name is capped at 64 characters`() {
        val longest = "n".repeat(ConnectionLink.MAX_DISPLAY_NAME_LENGTH)
        assertEquals(longest, ok(linkWith(name = longest)).displayName)
        rejects(linkWith(name = "n".repeat(ConnectionLink.MAX_DISPLAY_NAME_LENGTH + 1)))
        rejects(linkWith(name = null))
    }

    @Test
    fun `control characters are stripped from the display name`() {
        assertEquals("Pixel 8", ok(linkWith(name = "Pix%00el%0A%20%098")).displayName)
        assertEquals("", ok(linkWith(name = "%01%02")).displayName)
    }

    @Test
    fun `a malformed percent escape is rejected`() {
        rejects(linkWith(name = "Pixel%2"))
        rejects(linkWith(name = "Pixel%G8"))
        rejects(linkWith(name = "Pixel%"))
        rejects(linkWith(name = "Pixel ä"))
    }

    @Test
    fun `oversize text is rejected`() {
        val padding = "&future=" + "x".repeat(ConnectionLink.MAX_LINK_LENGTH)
        rejects(sample.encode() + padding)
        assertTrue(
            (sample.encode() + padding).length > ConnectionLink.MAX_LINK_LENGTH,
            "the fixture must exceed the limit",
        )
    }

    @Test
    fun `a long display name is shortened instead of throwing`() {
        val link = sample.copy(displayName = "😀".repeat(40) + " phone")
        val text = link.encode()
        assertTrue(text.length <= ConnectionLink.MAX_LINK_LENGTH, "the link stayed too long")
        val parsed = ok(text)
        assertEquals(link.port, parsed.port)
        assertTrue(parsed.displayName.isNotEmpty())
        assertTrue(link.displayName.startsWith(parsed.displayName), "the name is shortened from the end")
        // Shortening never leaves half a surrogate pair behind, which would make
        // the name unprintable and unencodable.
        assertEquals(parsed.displayName, ok(parsed.encode()).displayName)
    }

    @Test
    fun `encode rejects values it cannot represent`() {
        assertEquals(
            "The port must be between 1 and 65535",
            kotlin.runCatching { sample.copy(port = 0).encode() }
                .exceptionOrNull()?.message,
        )
        assertIs<IllegalArgumentException>(
            kotlin.runCatching { sample.copy(hosts = emptyList()).encode() }.exceptionOrNull(),
        )
        assertIs<IllegalArgumentException>(
            kotlin.runCatching { sample.copy(hosts = listOf("receiver.local")).encode() }
                .exceptionOrNull(),
        )
        assertIs<IllegalArgumentException>(
            kotlin.runCatching {
                sample.copy(deviceId = DeviceId(" ")).encode()
            }.exceptionOrNull(),
        )
    }
}
