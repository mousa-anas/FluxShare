package app.fluxshare.discovery

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult

/**
 * The text behind a FluxShare connection QR code (Phase 6a).
 *
 * The link removes typing the receiver's address, port and Device ID by hand. It
 * carries no secret: the Device ID, the display name, the port and the phone's
 * local IPv4 addresses are all shown on the receiver's own screen already, so
 * the text may be logged and copied.
 *
 * Wire form:
 *
 * ```
 * fluxshare://connect?v=1&id=<DeviceId>&n=<name>&p=<port>&h=<ip1,ip2,...>
 * ```
 *
 * `id` and `n` are percent-encoded UTF-8 (every byte outside `A-Z a-z 0-9 - . _ ~`
 * becomes `%XX`), so a name with `&`, `=`, `%`, `+`, spaces or Arabic letters
 * survives the round trip. The port and the addresses are plain: they are
 * validated instead of escaped.
 *
 * Parsing is strict on purpose — a scanned link is untrusted input. It accepts
 * only `fluxshare://connect`, version 1, an id that passes [DeviceId]'s rules, a
 * port in 1..65535, one to eight dotted-quad IPv4 literals (no host names, no
 * IPv6, no DNS lookup: the addresses are parsed by hand), a display name of at
 * most [MAX_DISPLAY_NAME_LENGTH] characters with control characters removed, and
 * at most [MAX_LINK_LENGTH] characters in total. Unknown parameters are ignored;
 * a repeated known parameter is rejected.
 *
 * The link says where to connect, not that the peer is trustworthy: the TLS
 * session still verifies that the Device ID in the link matches the certificate
 * the receiver presents, and the pairing code comparison still happens.
 */
data class ConnectionLink(
    val deviceId: DeviceId,
    val displayName: String,
    val port: Int,
    val hosts: List<String>,
) {
    /**
     * Renders the link text, printable as a QR code or as copyable text.
     *
     * Throws [IllegalArgumentException] only for values this class cannot
     * represent (a port outside 1..65535, a host list outside 1..8 IPv4
     * literals, an empty id, or a link that stays too long after the display
     * name was shortened). A long display name is shortened instead of throwing,
     * because a phone's model name is not something the caller controls.
     */
    fun encode(): String {
        require(deviceId.value.isNotBlank()) { "DeviceId must not be blank" }
        require(port in 1..MAX_PORT) { "The port must be between 1 and $MAX_PORT" }
        require(hosts.size in 1..MAX_HOSTS) {
            "A connection link carries between 1 and $MAX_HOSTS addresses"
        }
        hosts.forEach { host ->
            require(isIpv4Literal(host)) { "\"$host\" is not an IPv4 address literal" }
        }

        var name = sanitizeDisplayName(displayName)
        while (true) {
            val text = buildText(deviceId.value, name, port, hosts)
            if (text.length <= MAX_LINK_LENGTH) return text
            if (name.isEmpty()) {
                throw IllegalArgumentException(
                    "The connection link is longer than $MAX_LINK_LENGTH characters",
                )
            }
            // Never split a surrogate pair when shortening.
            name = name.dropLast(if (name.last().isLowSurrogate()) 2 else 1)
        }
    }

    companion object {
        /** Scheme and host, exactly as they must appear at the start of the text. */
        const val SCHEME = "fluxshare://connect"

        /** The only link format version this build understands. */
        const val VERSION = "1"

        /** Longest accepted link text, in characters. */
        const val MAX_LINK_LENGTH = 512

        /** Longest display name kept from a link, in characters. */
        const val MAX_DISPLAY_NAME_LENGTH = 64

        /** Most addresses one link may list. */
        const val MAX_HOSTS = 8

        /** Highest TCP port a link may name. */
        const val MAX_PORT = 65535

        /** Longest Device ID kept from a link, in characters. */
        private const val MAX_DEVICE_ID_LENGTH = 128


        private const val PARAM_VERSION = "v"
        private const val PARAM_ID = "id"
        private const val PARAM_NAME = "n"
        private const val PARAM_PORT = "p"
        private const val PARAM_HOSTS = "h"

        private const val HEX_DIGITS = "0123456789ABCDEF"

        /** Bytes that survive percent-encoding unchanged (RFC 3986 unreserved). */
        private val UNRESERVED = BooleanArray(128).apply {
            for (c in 'A'..'Z') this[c.code] = true
            for (c in 'a'..'z') this[c.code] = true
            for (c in '0'..'9') this[c.code] = true
            for (c in "-._~") this[c.code] = true
        }

        /**
         * Reads link text produced by [encode] (or typed into the paste field).
         * Never throws: every problem comes back as a [FluxShareError.ProtocolViolation].
         */
        fun parse(text: String): FluxShareResult<ConnectionLink> {
            if (text.length > MAX_LINK_LENGTH) return invalid(
                "The connection text is longer than $MAX_LINK_LENGTH characters",
            )
            val trimmed = text.trim()
            if (!trimmed.startsWith("$SCHEME?")) return invalid(
                "The text does not start with $SCHEME",
            )
            val query = trimmed.substring(SCHEME.length + 1)

            var version: String? = null
            var id: String? = null
            var name: String? = null
            var port: String? = null
            var hosts: String? = null

            for (part in query.split('&')) {
                if (part.isEmpty()) return invalid("The link has an empty parameter")
                val separator = part.indexOf('=')
                if (separator < 0) return invalid("The parameter \"$part\" has no value")
                val key = part.substring(0, separator)
                val value = part.substring(separator + 1)
                when (key) {
                    PARAM_VERSION -> {
                        if (version != null) return invalid("The parameter \"$key\" is repeated")
                        version = value
                    }

                    PARAM_ID -> {
                        if (id != null) return invalid("The parameter \"$key\" is repeated")
                        id = value
                    }

                    PARAM_NAME -> {
                        if (name != null) return invalid("The parameter \"$key\" is repeated")
                        name = value
                    }

                    PARAM_PORT -> {
                        if (port != null) return invalid("The parameter \"$key\" is repeated")
                        port = value
                    }

                    PARAM_HOSTS -> {
                        if (hosts != null) return invalid("The parameter \"$key\" is repeated")
                        hosts = value
                    }

                    // Unknown parameters are ignored on purpose, so a newer
                    // sender can add fields without breaking this build.
                    else -> Unit
                }
            }

            if (version != VERSION) return invalid(
                "Unsupported link version \"${version ?: "none"}\" (expected $VERSION)",
            )

            val idText = id ?: return invalid("The link has no device id")
            val decodedId = percentDecode(idText)
                ?: return invalid("The device id is not valid percent-encoded UTF-8")
            if (decodedId.isBlank()) return invalid("The device id is blank")
            if (decodedId.length > MAX_DEVICE_ID_LENGTH) return invalid(
                "The device id is longer than $MAX_DEVICE_ID_LENGTH characters",
            )
            if (decodedId.any { it.isISOControl() }) return invalid(
                "The device id contains control characters",
            )
            val deviceId = try {
                DeviceId(decodedId)
            } catch (e: IllegalArgumentException) {
                return invalid("The device id is not valid: ${e.message}")
            }

            val nameText = name ?: return invalid("The link has no display name")
            val decodedName = percentDecode(nameText)
                ?: return invalid("The display name is not valid percent-encoded UTF-8")
            // Parsing strips control characters but does not truncate: an
            // oversize name is rejected, so a scan cannot silently rename the
            // peer the user is about to connect to.
            val displayName = stripControlCharacters(decodedName).trim()
            if (displayName.length > MAX_DISPLAY_NAME_LENGTH) return invalid(
                "The display name is longer than $MAX_DISPLAY_NAME_LENGTH characters",
            )

            val portText = port ?: return invalid("The link has no port")
            if (portText.isEmpty() || portText.length > 5) return invalid("The port is not a number")
            if (!portText.all { it in '0'..'9' }) return invalid("The port is not a number")
            val portNumber = portText.toIntOrNull() ?: return invalid("The port is not a number")
            if (portNumber !in 1..MAX_PORT) return invalid(
                "The port must be between 1 and $MAX_PORT",
            )

            val hostsText = hosts ?: return invalid("The link has no addresses")
            val hostList = hostsText.split(',')
            if (hostList.size !in 1..MAX_HOSTS) return invalid(
                "The link must list between 1 and $MAX_HOSTS addresses",
            )
            for (host in hostList) {
                if (!isIpv4Literal(host)) return invalid(
                    "\"$host\" is not an IPv4 address literal",
                )
            }

            return FluxShareResult.Success(
                ConnectionLink(
                    deviceId = deviceId,
                    displayName = displayName,
                    port = portNumber,
                    hosts = hostList,
                ),
            )
        }

        private fun buildText(
            deviceId: String,
            displayName: String,
            port: Int,
            hosts: List<String>,
        ): String = buildString {
            append(SCHEME)
            append('?').append(PARAM_VERSION).append('=').append(VERSION)
            append('&').append(PARAM_ID).append('=').append(percentEncode(deviceId))
            append('&').append(PARAM_NAME).append('=').append(percentEncode(displayName))
            append('&').append(PARAM_PORT).append('=').append(port)
            append('&').append(PARAM_HOSTS).append('=').append(hosts.joinToString(","))
        }

        /**
         * Drops ISO control characters and bidirectional control characters,
         * keeping code points whole.
         *
         * A name with U+202E can display as a different name, so it is removed
         * instead of rejecting the whole link. The joiners U+200C and U+200D
         * and the marks U+200E and U+200F stay: Arabic text needs them.
         */
        internal fun stripControlCharacters(raw: String): String {
            val cleaned = StringBuilder(raw.length)
            var index = 0
            while (index < raw.length) {
                val codePoint = raw.codePointAt(index)
                index += Character.charCount(codePoint)
                if (Character.isISOControl(codePoint)) continue
                if (codePoint in 0x202A..0x202E || codePoint in 0x2066..0x2069) continue
                cleaned.appendCodePoint(codePoint)
            }
            return cleaned.toString()
        }

        /**
         * Trims, drops control characters and caps the length, keeping code points
         * whole. Used when *writing* a link, where shortening beats failing.
         */
        internal fun sanitizeDisplayName(raw: String): String {
            val stripped = stripControlCharacters(raw)
            if (stripped.length <= MAX_DISPLAY_NAME_LENGTH) return stripped.trim()
            val capped = StringBuilder(MAX_DISPLAY_NAME_LENGTH)
            var index = 0
            while (index < stripped.length) {
                val codePoint = stripped.codePointAt(index)
                val size = Character.charCount(codePoint)
                if (capped.length + size > MAX_DISPLAY_NAME_LENGTH) break
                capped.appendCodePoint(codePoint)
                index += size
            }
            return capped.toString().trim()
        }

        /**
         * True for a strict dotted-quad IPv4 literal: four decimal parts of 1-3
         * digits, each 0..255, no leading zeros. Parsed by hand — no
         * `InetAddress.getByName`, so a host name can never turn into a DNS
         * lookup.
         */
        internal fun isIpv4Literal(host: String): Boolean {
            val parts = host.split('.')
            if (parts.size != 4) return false
            for (part in parts) {
                if (part.isEmpty() || part.length > 3) return false
                if (!part.all { it in '0'..'9' }) return false
                if (part.length > 1 && part[0] == '0') return false
                if (part.toInt() > 255) return false
            }
            return true
        }

        private fun percentEncode(value: String): String {
            val out = StringBuilder(value.length + 8)
            for (byte in value.toByteArray(Charsets.UTF_8)) {
                val unsigned = byte.toInt() and 0xFF
                if (unsigned < 128 && UNRESERVED[unsigned]) {
                    out.append(unsigned.toChar())
                } else {
                    out.append('%')
                    out.append(HEX_DIGITS[unsigned ushr 4])
                    out.append(HEX_DIGITS[unsigned and 0x0F])
                }
            }
            return out.toString()
        }

        /**
         * Strict percent-decoding: a stray `%`, a bad hex pair, a raw non-ASCII
         * character or malformed UTF-8 returns `null` instead of a guess.
         */
        private fun percentDecode(value: String): String? {
            val bytes = ByteArray(value.length)
            var length = 0
            var index = 0
            while (index < value.length) {
                val c = value[index]
                if (c == '%') {
                    if (index + 2 >= value.length) return null
                    val high = hexValue(value[index + 1])
                    val low = hexValue(value[index + 2])
                    if (high < 0 || low < 0) return null
                    bytes[length++] = ((high shl 4) or low).toByte()
                    index += 3
                } else {
                    if (c.code > 0x7F) return null
                    bytes[length++] = c.code.toByte()
                    index++
                }
            }
            val decoded = String(bytes, 0, length, Charsets.UTF_8)
            // String(bytes, UTF_8) replaces broken sequences; re-encoding is how
            // this rejects them instead of silently accepting U+FFFD.
            if (!decoded.toByteArray(Charsets.UTF_8).contentEquals(bytes.copyOf(length))) return null
            return decoded
        }

        private fun hexValue(c: Char): Int = when (c) {
            in '0'..'9' -> c - '0'
            in 'a'..'f' -> c - 'a' + 10
            in 'A'..'F' -> c - 'A' + 10
            else -> -1
        }

        private fun invalid(detail: String): FluxShareResult<ConnectionLink> =
            FluxShareResult.Failure(FluxShareError.ProtocolViolation(detail))
    }
}
