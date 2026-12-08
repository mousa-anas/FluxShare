package app.fluxshare.android.ui

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Handler
import android.os.Looper
import android.util.Size
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.LifecycleOwner
import app.fluxshare.core.FluxShareResult
import app.fluxshare.discovery.ConnectionLink
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import kotlin.coroutines.resume

/** How long an invalid code may keep replacing the hint line. */
private const val INVALID_HINT_INTERVAL_MILLIS = 2_000L

/** Frame size asked of ImageAnalysis: enough for a QR code, cheap to decode. */
private val ANALYSIS_SIZE = Size(640, 480)

/**
 * Full-screen QR scanner for the sending phone (Phase 6a).
 *
 * CameraX's [Preview] fills the screen and [ImageAnalysis] delivers YUV frames to
 * [QrAnalyzer]; ZXing decodes them. Only a text that [ConnectionLink.parse]
 * accepts closes the scanner, so a stray code on a poster cannot stop the scan.
 * The camera is unbound when the dialog leaves composition, on **Close** and when
 * the user cancels, and nothing keeps scanning after the first valid link.
 *
 * Camera permission is requested here, once. A denied permission leaves the paste
 * field on the sending screen as the way forward, with a sentence saying so.
 */
@Composable
internal fun QrScannerDialog(
    lifecycleOwner: LifecycleOwner?,
    onDismiss: () -> Unit,
    onLink: (ConnectionLink) -> Unit,
    onInvalid: (String) -> Unit,
) {
    val context = LocalContext.current
    var granted by remember { mutableStateOf(hasCameraPermission(context)) }
    var hint by remember { mutableStateOf("") }
    val lastInvalidAt = remember { longArrayOf(0L) }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { allowed ->
        granted = allowed
        hint = if (allowed) {
            ""
        } else {
            "Camera permission denied. Use \"Paste connection text\" on the sending screen instead."
        }
    }

    LaunchedEffect(Unit) {
        if (!granted) permissionLauncher.launch(Manifest.permission.CAMERA)
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(modifier = Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier.fillMaxSize().padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Scan the receiver's QR code",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    TextButton(onClick = onDismiss) { Text("Close") }
                }

                if (granted && lifecycleOwner != null) {
                    Text(
                        text = "Point the camera at the QR code shown on the other phone.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    CameraScanner(
                        lifecycleOwner = lifecycleOwner,
                        onDecoded = { text ->
                            when (val parsed = ConnectionLink.parse(text)) {
                                is FluxShareResult.Success -> {
                                    onLink(parsed.value)
                                    true
                                }

                                is FluxShareResult.Failure -> {
                                    hint = "That is not a FluxShare connection link: " +
                                        "${parsed.error.message}."
                                    val now = android.os.SystemClock.elapsedRealtime()
                                    if (now - lastInvalidAt[0] >= INVALID_HINT_INTERVAL_MILLIS) {
                                        lastInvalidAt[0] = now
                                        onInvalid(text)
                                    }
                                    false
                                }
                            }
                        },
                        onProblem = { problem -> hint = problem },
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                    )
                } else if (!granted) {
                    Text(
                        text = hint.ifEmpty {
                            "The camera needs permission before it can scan a QR code."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Button(onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) }) {
                        Text("Allow camera")
                    }
                } else {
                    Text(
                        text = "The camera needs an Activity to bind to.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }

                if (granted && hint.isNotEmpty() && lifecycleOwner != null) {
                    Text(text = hint, style = MaterialTheme.typography.bodySmall)
                }
                OutlinedButton(onClick = onDismiss) { Text("Enter the text instead") }
            }
        }
    }
}

/**
 * The CameraX preview and the frame analyzer, bound for as long as this composable
 * is in composition. Leaving composition (Close, cancel, rotation, app pause)
 * runs the `finally` block that unbinds every use case, so the camera stops.
 */
@Composable
private fun CameraScanner(
    lifecycleOwner: LifecycleOwner,
    onDecoded: (String) -> Boolean,
    onProblem: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val previewView = remember(context) {
        PreviewView(context).apply {
            // COMPATIBLE uses a TextureView: it renders inside Compose on every
            // device, while PERFORMANCE (SurfaceView) can punch through the
            // dialog's window on some OEM builds.
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
    }
    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }

    DisposableEffect(analysisExecutor) {
        onDispose { analysisExecutor.shutdown() }
    }

    LaunchedEffect(lifecycleOwner) {
        val provider = awaitCameraProvider(context)
        if (provider == null) {
            onProblem("The camera is not available on this device.")
            return@LaunchedEffect
        }
        val preview = Preview.Builder().build().also { useCase ->
            useCase.setSurfaceProvider(previewView.surfaceProvider)
        }
        val analysis = ImageAnalysis.Builder()
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .setResolutionSelector(
                ResolutionSelector.Builder()
                    .setResolutionStrategy(
                        ResolutionStrategy(
                            ANALYSIS_SIZE,
                            ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                        ),
                    )
                    .build(),
            )
            .build()
        analysis.setAnalyzer(analysisExecutor, QrAnalyzer(onDecoded))
        try {
            provider.bindToLifecycle(
                lifecycleOwner,
                CameraSelector.DEFAULT_BACK_CAMERA,
                preview,
                analysis,
            )
        } catch (e: Exception) {
            onProblem("Could not start the camera: ${e.javaClass.simpleName}.")
            analysis.clearAnalyzer()
            return@LaunchedEffect
        }
        try {
            // Suspends until this effect leaves composition; the finally block is
            // the single place that stops the camera.
            awaitCancellation()
        } finally {
            runCatching { provider.unbindAll() }
            analysis.clearAnalyzer()
        }
    }

    AndroidView(factory = { previewView }, modifier = modifier.fillMaxSize())
}

/**
 * Decodes QR codes out of CameraX frames.
 *
 * The Y plane of a YUV_420_888 frame is already the 8-bit greyscale image ZXing
 * wants; rows are copied out with the frame's own `rowStride`, which is usually
 * larger than the width. The frame is turned upright with `rotationDegrees`
 * before decoding, and the unturned frame is tried too, so a device that reports
 * the wrong rotation still scans.
 *
 * Runs on one background thread (`ImageAnalysis` calls it serially), so the
 * single [MultiFormatReader] and its state are safe. Results are posted to the
 * main thread, where Compose state may be written.
 */
private class QrAnalyzer(private val onDecoded: (String) -> Boolean) : ImageAnalysis.Analyzer {
    private val reader = MultiFormatReader().apply {
        setHints(
            mapOf(
                // Only QR codes: a barcode on a parcel must not decode as a link.
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
            ),
        )
    }
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var stopped = false

    override fun analyze(image: ImageProxy) {
        try {
            if (stopped) return
            val rotation = image.imageInfo.rotationDegrees
            val frame = grayFrame(image) ?: return
            val upright = rotate(frame, rotation)
            val text = decodeGray(upright) ?: if (rotation != 0) decodeGray(frame) else null
            if (text == null) return
            mainHandler.post {
                if (!stopped && onDecoded(text)) stopped = true
            }
        } finally {
            image.close()
        }
    }

    /** Copies the Y plane into a tightly packed greyscale buffer. */
    private fun grayFrame(image: ImageProxy): GrayFrame? {
        val plane = image.planes.firstOrNull() ?: return null
        val width = image.width
        val height = image.height
        if (width <= 0 || height <= 0) return null
        val buffer = plane.buffer
        val rowStride = plane.rowStride
        if (rowStride < width) return null
        // Every row plus the width of the last one must be inside the buffer.
        if ((height - 1) * rowStride + width > buffer.limit()) return null
        val pixels = ByteArray(width * height)
        val row = ByteArray(rowStride)
        for (y in 0 until height) {
            buffer.position(y * rowStride)
            buffer.get(row, 0, rowStride)
            System.arraycopy(row, 0, pixels, y * width, width)
        }
        return GrayFrame(pixels, width, height)
    }

    private fun decodeGray(frame: GrayFrame): String? = try {
        val source = PlanarYUVLuminanceSource(
            frame.data,
            frame.width,
            frame.height,
            0,
            0,
            frame.width,
            frame.height,
            false,
        )
        reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
    } catch (e: ReaderException) {
        null
    } finally {
        reader.reset()
    }

    private companion object {
        /** Turns the frame clockwise by [degrees] (0, 90, 180 or 270). */
        fun rotate(frame: GrayFrame, degrees: Int): GrayFrame {
            val width = frame.width
            val height = frame.height
            val source = frame.data
            return when (((degrees % 360) + 360) % 360) {
                90 -> {
                    val out = ByteArray(source.size)
                    for (y in 0 until height) {
                        for (x in 0 until width) {
                            out[x * height + (height - 1 - y)] = source[y * width + x]
                        }
                    }
                    GrayFrame(out, height, width)
                }

                180 -> {
                    val out = ByteArray(source.size)
                    for (y in 0 until height) {
                        for (x in 0 until width) {
                            out[(height - 1 - y) * width + (width - 1 - x)] = source[y * width + x]
                        }
                    }
                    GrayFrame(out, width, height)
                }

                270 -> {
                    val out = ByteArray(source.size)
                    for (y in 0 until height) {
                        for (x in 0 until width) {
                            out[(width - 1 - x) * height + y] = source[y * width + x]
                        }
                    }
                    GrayFrame(out, height, width)
                }

                else -> frame
            }
        }
    }
}

/** One greyscale frame: [width] x [height] bytes, one per pixel. */
private class GrayFrame(val data: ByteArray, val width: Int, val height: Int)

/** `ProcessCameraProvider.getInstance` as a suspend call, on the main thread. */
private suspend fun awaitCameraProvider(context: Context): ProcessCameraProvider? {
    val future = ProcessCameraProvider.getInstance(context)
    return suspendCancellableCoroutine { continuation ->
        future.addListener(
            {
                val provider = runCatching { future.get() }.getOrNull()
                if (continuation.isActive) continuation.resume(provider)
            },
            mainExecutor(),
        )
    }
}

private fun mainExecutor(): Executor {
    val handler = Handler(Looper.getMainLooper())
    return Executor { command -> handler.post(command) }
}

private fun hasCameraPermission(context: Context): Boolean = try {
    context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
} catch (e: Exception) {
    false
}
