package app.fluxshare.android.diagnostics

import android.os.Handler
import android.os.Looper
import android.view.Choreographer
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Counts UI frames and their lateness while a transfer or a diagnostic test runs.
 *
 * `main thread late` in the `[diag]` line measures one hand-off per tick; it
 * cannot see a run of slow frames between two ticks. This meter registers a
 * [Choreographer.FrameCallback], which the main thread runs once per display
 * frame, and keeps the difference between two frame times:
 *
 * - **frames**: how many frame intervals the run saw. A 60 Hz screen gives about
 *   60 per second while the UI is drawing.
 * - **>32ms n**: intervals longer than 32 ms, i.e. worse than two frames at
 *   60 Hz. A frame budget was missed.
 * - **>100ms n**: intervals longer than 100 ms, i.e. a visible stutter.
 * - **worst X ms**: the longest interval of the run.
 *
 * Few frames and a small worst time mean the screen was idle, not smooth, so
 * read the counts against `frames`: 900 frames with 3 over 32 ms is healthy,
 * 300 frames with 40 over 32 ms is not.
 *
 * [start] and [stop] may be called from any thread; everything that touches the
 * Choreographer runs on the main thread through [mainHandler]. The stop flag is
 * checked inside the callback, so a callback that is already queued does nothing
 * and does not schedule another one.
 */
internal class FrameJankMeter {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val active = AtomicBoolean(false)
    private val frames = AtomicLong(0L)
    private val over32Milliseconds = AtomicLong(0L)
    private val over100Milliseconds = AtomicLong(0L)
    private val worstNanos = AtomicLong(0L)

    /** Only touched on the main thread, inside [callback]. */
    private var lastFrameNanos = 0L

    private val callback = object : Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            if (!active.get()) return
            val previous = lastFrameNanos
            lastFrameNanos = frameTimeNanos
            if (previous != 0L) {
                val delta = frameTimeNanos - previous
                if (delta > 0L) {
                    frames.incrementAndGet()
                    if (delta > SLOW_FRAME_NANOS) over32Milliseconds.incrementAndGet()
                    if (delta > VERY_SLOW_FRAME_NANOS) over100Milliseconds.incrementAndGet()
                    // The only writer is the main thread, so a plain compare is
                    // enough; the getter below may read it from a worker.
                    if (delta > worstNanos.get()) worstNanos.set(delta)
                }
            }
            Choreographer.getInstance().postFrameCallback(this)
        }
    }

    /** Zeros the counters and starts counting on the next display frame. */
    fun start() {
        frames.set(0L)
        over32Milliseconds.set(0L)
        over100Milliseconds.set(0L)
        worstNanos.set(0L)
        if (!active.compareAndSet(false, true)) return
        mainHandler.post {
            if (active.get()) {
                lastFrameNanos = 0L
                Choreographer.getInstance().postFrameCallback(callback)
            }
        }
    }

    /** Stops counting; safe to call more than once and from any thread. */
    fun stop() {
        if (!active.getAndSet(false)) return
        mainHandler.post {
            // Choreographer is thread-confined to the thread it was made on, so
            // the removal goes through the main handler too.
            runCatching { Choreographer.getInstance().removeFrameCallback(callback) }
        }
    }

    /**
     * The counters as one line: `frames N, >32ms n, >100ms n, worst X ms`.
     * Safe to call from any thread, including while the meter runs.
     */
    fun summary(): String = String.format(
        Locale.US,
        "frames %d, >32ms %d, >100ms %d, worst %.1f ms",
        frames.get(),
        over32Milliseconds.get(),
        over100Milliseconds.get(),
        worstNanos.get() / 1_000_000.0,
    )

    private companion object {
        /** Two frames at 60 Hz: a missed frame budget. */
        const val SLOW_FRAME_NANOS = 32_000_000L

        /** One tenth of a second: a visible stutter. */
        const val VERY_SLOW_FRAME_NANOS = 100_000_000L
    }
}
