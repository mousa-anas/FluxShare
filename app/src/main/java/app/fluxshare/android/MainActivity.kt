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
import app.fluxshare.android.ui.theme.FluxShareTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            FluxShareTheme {
                var showStorageLab by remember { mutableStateOf(false) }
                if (showStorageLab) {
                    StorageLabScreen(onClose = { showStorageLab = false })
                } else {
                    FluxShareScreen(onOpenStorageLab = { showStorageLab = true })
                }
            }
        }
    }
}
