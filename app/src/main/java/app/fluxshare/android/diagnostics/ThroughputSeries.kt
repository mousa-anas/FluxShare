package app.fluxshare.android.diagnostics

import android.os.SystemClock
import kotlinx.coroutines.delay
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong

/**
 * Per-second throughput sampling and the end-of-run summary.
 *
 * A single number "it was slow" cannot separate a link that dies from a device
 * that chokes, so every run records one sample per second of MiB moved in that
 * second. The samples go into the log (a collapse at ~100 MB shows up as a time
 * series) and are folded into min/max/low-second counts for the summary block.
 *
 * [set] is called from the transfer or test coroutine and [tick] from a separate
 * one-second coroutine, so the counter is an [AtomicLong] and the sample state is
 * guarded by the instance monitor.
 */
internal class ThroughputSeries(
    private val tag: String,
    private val append: (String) -> Unit,
    private val startedAtMillis: Long,
) {
    private val totalBytes = AtomicLong(0L)
    private val lock = Any()

    private var active = false
    private var lastTickAtMillis = 0L
    private var lastTickBytes = 0L
    private var tickCount = 0
    private var minMiBPerSecond = Double.MAX_VALUE
    private var maxMiBPerSecond = 0.0
    private var lowSecondCount = 0
    private var firstLowSecondElapsedMillis = -1L

    /** Records the cumulative byte count of the run. */
    fun set(bytes: Long) {
        totalBytes.set(bytes)
    }

    /** The byte count last recorded. */
    fun current(): Long = totalBytes.get()

    /**
     * Starts sampling from the current byte count.
     *
     * Called when the interesting phase begins (the first byte of a transfer,
     * the first chunk of a test) so pairing and approval idling are not counted
     * as a stall.
     */
    fun begin() {
        synchronized(lock) {
            active = true
            lastTickAtMillis = SystemClock.elapsedRealtime()
            lastTickBytes = totalBytes.get()
            tickCount = 0
            minMiBPerSecond = Double.MAX_VALUE
            maxMiBPerSecond = 0.0
            lowSecondCount = 0
            firstLowSecondElapsedMillis = -1L
        }
    }

    /** Ends sampling; later ticks are ignored. */
    fun stop() {
        synchronized(lock) { active = false }
    }

    /** Records one sample over the time since the previous tick and logs it. */
    fun tick() {
        val sample = synchronized(lock) { computeLocked() } ?: return
        append(
            String.format(
                Locale.US,
                "[%s sample] %.2f MiB/s in the last %.1f s (%s moved, %s total)",
                tag,
                sample.mibPerSecond,
                sample.elapsedMillis / 1000.0,
                labBytes(sample.movedBytes),
                labBytes(sample.totalBytes),
            ),
        )
    }

    /** Samples once a second until cancelled. */
    suspend fun pump() {
        while (true) {
            delay(SAMPLE_INTERVAL_MILLIS)
            tick()
        }
    }

    /**
     * The final summary block: result, bytes, elapsed, average, the per-second
     * range and how often the run fell below [LOW_MIB_PER_SECOND] - the figure
     * that makes a "collapses to 0.0 MB/s" report measurable.
     */
    fun summaryLines(result: String, elapsedMillis: Long, bytes: Long): List<String> {
        val stats = synchronized(lock) {
            Summary(
                ticks = tickCount,
                min = minMiBPerSecond,
                max = maxMiBPerSecond,
                lowSeconds = lowSecondCount,
                firstLow = firstLowSecondElapsedMillis,
            )
        }
        val averageBytesPerSecond =
            if (elapsedMillis >= MIN_AVERAGE_MILLIS && bytes > 0L) {
                bytes * 1000.0 / elapsedMillis
            } else {
                0.0
            }
        val lines = mutableListOf<String>()
        lines += "=== Summary ==="
        lines += "Result: $result"
        lines += "Total: ${labBytes(bytes)} in ${labSeconds(elapsedMillis)} " +
            "(average ${labSpeed(averageBytesPerSecond)})"
        lines += if (stats.ticks == 0) {
            "Per-second MiB/s: no samples"
        } else {
            String.format(
                Locale.US,
                "Per-second MiB/s: min %.2f, max %.2f over %d s",
                stats.min,
                stats.max,
                stats.ticks,
            )
        }
        lines += if (stats.firstLow >= 0L) {
            "Seconds below ${LOW_MIB_PER_SECOND} MiB/s: ${stats.lowSeconds} " +
                "(first at ${labStamp(stats.firstLow)})"
        } else {
            "Seconds below ${LOW_MIB_PER_SECOND} MiB/s: 0"
        }
        return lines
    }

    /** Returns `null` when no sample is due (inactive or no time passed). */
    private fun computeLocked(): Sample? {
        if (!active) return null
        val now = SystemClock.elapsedRealtime()
        val elapsed = now - lastTickAtMillis
        if (elapsed <= 0L) return null
        val total = totalBytes.get()
        val moved = if (total >= lastTickBytes) total - lastTickBytes else 0L
        lastTickAtMillis = now
        lastTickBytes = total
        val mibPerSecond = labMiB(moved) * 1000.0 / elapsed
        tickCount++
        if (mibPerSecond < minMiBPerSecond) minMiBPerSecond = mibPerSecond
        if (mibPerSecond > maxMiBPerSecond) maxMiBPerSecond = mibPerSecond
        if (mibPerSecond < LOW_MIB_PER_SECOND) {
            lowSecondCount++
            if (firstLowSecondElapsedMillis < 0L) {
                firstLowSecondElapsedMillis = now - startedAtMillis
            }
        }
        return Sample(mibPerSecond, moved, total, elapsed)
    }

    private class Sample(
        val mibPerSecond: Double,
        val movedBytes: Long,
        val totalBytes: Long,
        val elapsedMillis: Long,
    )

    private class Summary(
        val ticks: Int,
        val min: Double,
        val max: Double,
        val lowSeconds: Int,
        val firstLow: Long,
    )

    private companion object {
        const val SAMPLE_INTERVAL_MILLIS = 1_000L
        const val MIN_AVERAGE_MILLIS = 500L

        /** One sample per second is below this, the run is effectively stalled. */
        const val LOW_MIB_PER_SECOND = 0.2
    }
}
