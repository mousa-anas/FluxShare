package app.fluxshare.storage

import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import java.text.Normalizer

/**
 * Turns a file name announced by a peer into one that is safe to create on any
 * supported platform.
 *
 * **Policy: replace, then continue.** Unsafe characters are replaced with `_`
 * instead of failing the transfer, because a name that is mostly usable should
 * still deliver its file. The only failure is a name with nothing usable left
 * (empty, blank, or made only of spaces and dots).
 *
 * Applied in this order:
 * 1. Unicode is normalized to NFC, so comparison and length are well defined.
 * 2. Leading and trailing spaces and dots are trimmed (Windows drops them and
 *    they enable `.`/`..` tricks).
 * 3. Path separators (`/`, `\`), NUL, control characters and the characters
 *    Windows forbids (`< > : " | ? *`) become `_`. No separator survives, so a
 *    name can never address another directory.
 * 4. Runs of two or more dots become `_`, so no `..` sequence survives.
 * 5. Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`,
 *    `LPT1`-`LPT9`, with or without an extension, case-insensitive) are kept
 *    usable by prefixing the stem with `_`.
 * 6. The result is limited to [MAX_NAME_BYTES] UTF-8 bytes, keeping the
 *    extension intact and cutting the stem on a code-point boundary.
 *
 * The sanitizer is pure Kotlin (and `java.text.Normalizer`): it never touches
 * the file system.
 */
object FileNameSanitizer {

    /** Longest UTF-8 byte length most file systems accept for one name. */
    const val MAX_NAME_BYTES: Int = 255

    private const val REPLACEMENT = '_'

    private val RESERVED_NAMES: Set<String> =
        setOf("CON", "PRN", "AUX", "NUL") + (1..9).flatMap { listOf("COM$it", "LPT$it") }

    private fun isIllegal(char: Char): Boolean =
        char == '/' || char == '\\' || char == '<' || char == '>' || char == ':' ||
            char == '"' || char == '|' || char == '?' || char == '*' ||
            char == '\u0000' || char.isISOControl() ||
            Character.getType(char) == Character.FORMAT.toInt()

    /**
     * Returns a safe file name for [name], or
     * [FluxShareError.StorageUnavailable] when nothing usable remains.
     */
    fun sanitize(name: String): FluxShareResult<String> {
        val normalized = Normalizer.normalize(name, Normalizer.Form.NFC)

        var cleaned = normalized.trim { it == ' ' || it == '.' }
        if (cleaned.isEmpty()) return failure("File name \"$name\" has no usable characters.")

        val replaced = StringBuilder(cleaned.length)
        for (char in cleaned) {
            replaced.append(if (isIllegal(char)) REPLACEMENT else char)
        }
        cleaned = replaced.toString()

        // No ".." may survive, even inside a single component.
        while (true) {
            val start = cleaned.indexOf("..")
            if (start < 0) break
            var end = start + 2
            while (end < cleaned.length && cleaned[end] == '.') end++
            cleaned = cleaned.substring(0, start) + REPLACEMENT + cleaned.substring(end)
        }

        cleaned = cleaned.trim { it == ' ' || it == '.' }
        if (cleaned.isEmpty()) return failure("File name \"$name\" has no usable characters.")

        val dot = cleaned.indexOf('.')
        val stem = if (dot < 0) cleaned else cleaned.substring(0, dot)
        if (stem.uppercase() in RESERVED_NAMES) {
            cleaned = "_$cleaned"
        }

        val shortened = truncate(cleaned)
        if (shortened.isEmpty()) return failure("File name \"$name\" has no usable characters.")
        return FluxShareResult.Success(shortened)
    }

    /**
     * Returns the [index]-th collision alternative for an already sanitized
     * [name]: `report.pdf`, `report (1).pdf`, `report (2).pdf`, ...
     *
     * The stem is shortened as needed so the result still fits
     * [MAX_NAME_BYTES] UTF-8 bytes while the ` (n)` suffix and the extension
     * are preserved. A name without an extension (including a dotfile such as
     * `.profile`) gets the suffix appended at the end.
     *
     * @param index a positive alternative number, where 1 is the first
     *   alternative. Providers pass 0 separately when they mean [name] itself.
     */
    fun withCollisionIndex(name: String, index: Int): String {
        require(index > 0) { "index must be positive, was $index" }

        val suffix = " ($index)"
        val suffixBytes = suffix.toByteArray(Charsets.UTF_8).size
        val dot = name.lastIndexOf('.')
        val hasExtension = dot > 0
        val stem = if (hasExtension) name.substring(0, dot) else name
        val extension = if (hasExtension) name.substring(dot) else ""
        val extensionBytes = extension.toByteArray(Charsets.UTF_8).size

        val budget = MAX_NAME_BYTES - suffixBytes - extensionBytes
        if (budget <= 0) {
            // A pathological extension: keep the suffix and drop the extension.
            return prefixByBytes(name, MAX_NAME_BYTES - suffixBytes) + suffix
        }
        return prefixByBytes(stem, budget) + suffix + extension
    }

    private fun failure(name: String): FluxShareResult<String> {
        // The detail is fixed: nothing about the peer's name is echoed to a UI.
        return FluxShareResult.Failure(
            FluxShareError.Unexpected("The file name $name is not usable."),
        )
    }

    /** Cuts [name] to [MAX_NAME_BYTES] UTF-8 bytes while keeping its extension. */
    private fun truncate(name: String, maxBytes: Int = MAX_NAME_BYTES): String {
        if (name.toByteArray(Charsets.UTF_8).size <= maxBytes) return name

        val dot = name.lastIndexOf('.')
        val hasExtension = dot > 0 && dot < name.length - 1
        if (!hasExtension) return prefixByBytes(name, maxBytes)

        val extension = name.substring(dot)
        val extensionBytes = extension.toByteArray(Charsets.UTF_8).size
        if (extensionBytes >= maxBytes) return prefixByBytes(name, maxBytes)

        val stem = prefixByBytes(name.substring(0, dot), maxBytes - extensionBytes)
        return if (stem.isEmpty()) prefixByBytes(name, maxBytes) else stem + extension
    }

    /** The longest prefix of [value] that fits in [maxBytes] UTF-8 bytes. */
    internal fun prefixByBytes(value: String, maxBytes: Int): String {
        var bytes = 0
        var index = 0
        val builder = StringBuilder()
        while (index < value.length) {
            val codePoint = value.codePointAt(index)
            val piece = String(Character.toChars(codePoint))
            val size = piece.toByteArray(Charsets.UTF_8).size
            if (bytes + size > maxBytes) break
            builder.append(piece)
            bytes += size
            index += Character.charCount(codePoint)
        }
        return builder.toString().trimEnd { it == ' ' || it == '.' }
    }
}
