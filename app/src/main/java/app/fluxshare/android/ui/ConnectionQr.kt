package app.fluxshare.android.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import kotlin.math.floor

/** Side of the drawn QR code; large enough to scan across a table. */
private val QR_SIDE = 260.dp

/**
 * Quiet zone around the code, in modules. Four is what the QR specification
 * asks for and what ZXing renders by default; it is passed explicitly so a
 * future ZXing default cannot shrink it.
 */
private const val QR_QUIET_ZONE_MODULES = 4

/**
 * The receiver's QR code (Phase 6a) and the button that copies the same text for
 * phones without a camera.
 *
 * The code is drawn black on white whatever the theme is: a dark-mode QR code
 * would still scan on a good phone, but not on a cheap camera with a short
 * exposure, and the plate behind it is white either way.
 */
@Composable
internal fun QrConnectCard(
    linkText: String,
    onCopy: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = "Scan this on the sending phone:",
            style = MaterialTheme.typography.bodyMedium,
        )
        QrCodeCanvas(linkText)
        OutlinedButton(onClick = onCopy) {
            Text("Copy connection text")
        }
    }
}

/**
 * Draws [linkText] as a QR code with ZXing's [QRCodeWriter].
 *
 * The writer is asked for a zero-pixel target, which makes it return one square
 * per module (symbol plus the quiet zone) instead of resampling; the canvas then
 * draws each module as a whole number of device pixels, so every module edge
 * stays sharp. No `Bitmap` is allocated: the `BitMatrix` is drawn straight onto
 * the Compose canvas.
 */
@Composable
private fun QrCodeCanvas(linkText: String) {
    val matrix: BitMatrix? = remember(linkText) {
        runCatching {
            QRCodeWriter().encode(
                linkText,
                BarcodeFormat.QR_CODE,
                0,
                0,
                mapOf<EncodeHintType, Any>(EncodeHintType.MARGIN to QR_QUIET_ZONE_MODULES),
            )
        }.getOrNull()
    }

    Canvas(modifier = Modifier.size(QR_SIDE).background(Color.White)) {
        // Explicit white plate: canvas content is drawn in its own layer, so the
        // theme's surface colour must not show through the modules' gaps.
        drawRect(color = Color.White, size = size)
        if (matrix == null) return@Canvas
        val modules = matrix.width
        if (modules <= 0) return@Canvas
        val modulePixels = floor(size.minDimension / modules)
        if (modulePixels < 1f) return@Canvas
        val drawn = modules * modulePixels
        val left = (size.width - drawn) / 2f
        val top = (size.height - drawn) / 2f
        for (y in 0 until modules) {
            for (x in 0 until modules) {
                if (!matrix.get(x, y)) continue
                drawRect(
                    color = Color.Black,
                    topLeft = Offset(left + x * modulePixels, top + y * modulePixels),
                    size = Size(modulePixels, modulePixels),
                )
            }
        }
    }
}
