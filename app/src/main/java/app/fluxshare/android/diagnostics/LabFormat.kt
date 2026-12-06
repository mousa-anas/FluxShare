package app.fluxshare.android.diagnostics

import java.util.Locale

/**
 * Formatting shared by the Transfer Lab's diagnostic screens and its log files.
 *
 * Sizes use binary units (MiB), speeds decimal MB/s - the same convention the
 * transfer stats block already uses, so the numbers can be compared directly.
 */

/** `1.2 MiB`, `340 B`, `1.02 GiB`. */
internal fun labBytes(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KiB", bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L ->
        String.format(Locale.US, "%.1f MiB", bytes / (1024.0 * 1024.0))

    else -> String.format(Locale.US, "%.2f GiB", bytes / (1024.0 * 1024.0 * 1024.0))
}

/** [bytes] as MiB, for per-second samples. */
internal fun labMiB(bytes: Long): Double = bytes / (1024.0 * 1024.0)

/** `4.2 MB/s` from a byte-per-second figure. */
internal fun labSpeed(bytesPerSecond: Double): String =
    String.format(Locale.US, "%.1f MB/s", bytesPerSecond / 1_000_000.0)

/** `12.3 s`. */
internal fun labSeconds(millis: Long): String =
    String.format(Locale.US, "%.1f s", millis / 1000.0)

/**
 * `[00:12.345]` - time since the start of the run, the prefix of every log file
 * line. Hours are only added once a run passes one hour.
 */
internal fun labStamp(elapsedMillis: Long): String {
    val total = if (elapsedMillis < 0L) 0L else elapsedMillis
    val hours = total / 3_600_000L
    val minutes = (total / 60_000L) % 60L
    val seconds = (total / 1_000L) % 60L
    val millis = total % 1_000L
    return if (hours > 0L) {
        String.format(Locale.US, "[%d:%02d:%02d.%03d]", hours, minutes, seconds, millis)
    } else {
        String.format(Locale.US, "[%02d:%02d.%03d]", minutes, seconds, millis)
    }
}
