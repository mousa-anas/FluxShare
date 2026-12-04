package app.fluxshare.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import app.fluxshare.android.R

@Composable
fun FluxShareScreen(
    onOpenStorageLab: () -> Unit,
    onOpenTransferLab: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = stringResource(R.string.app_name),
            style = MaterialTheme.typography.headlineMedium,
        )
        Spacer(Modifier.height(24.dp))
        // DEV TOOL entry points. Remove with the lab screens in M7.
        OutlinedButton(onClick = onOpenStorageLab) {
            Text("Open Storage Lab (dev tool)")
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = "DEV TOOL",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.error,
        )
        OutlinedButton(onClick = onOpenTransferLab) {
            Text("Open Transfer Lab (dev tool)")
        }
        Text(
            text = "Send a real file to a second phone over the local network.",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}
