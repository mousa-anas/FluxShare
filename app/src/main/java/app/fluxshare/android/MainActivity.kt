package app.fluxshare.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import app.fluxshare.android.ui.FluxShareScreen
import app.fluxshare.android.ui.StorageLabScreen
import app.fluxshare.android.ui.TransferLabScreen
import app.fluxshare.android.ui.theme.FluxShareTheme

/** Which dev tool, if any, replaces the home screen. */
private enum class Lab { NONE, STORAGE, TRANSFER }

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            FluxShareTheme {
                var lab by remember { mutableStateOf(Lab.NONE) }
                when (lab) {
                    Lab.STORAGE -> StorageLabScreen(onClose = { lab = Lab.NONE })
                    Lab.TRANSFER -> TransferLabScreen(onClose = { lab = Lab.NONE })
                    Lab.NONE -> FluxShareScreen(
                        onOpenStorageLab = { lab = Lab.STORAGE },
                        onOpenTransferLab = { lab = Lab.TRANSFER },
                    )
                }
            }
        }
    }
}
