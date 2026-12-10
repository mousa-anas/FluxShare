package app.fluxshare.android.ui

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.SystemClock
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import app.fluxshare.android.diagnostics.DiagnosticTests
import app.fluxshare.android.diagnostics.DeviceFacts
import app.fluxshare.android.diagnostics.FrameJankMeter
import app.fluxshare.android.diagnostics.RunLog
import app.fluxshare.android.diagnostics.TestIo
import app.fluxshare.android.diagnostics.ThroughputSeries
import app.fluxshare.android.diagnostics.labBytes
import app.fluxshare.android.diagnostics.labSeconds
import app.fluxshare.android.diagnostics.labSpeed
import app.fluxshare.android.transfer.localIpv4Addresses
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** How often the test stats block may be refreshed; the same limit as a transfer. */
private const val TEST_UI_INTERVAL_MILLIS = 500L

/** Rolling window for the "current" test speed. */
private const val TEST_SPEED_WINDOW_MILLIS = 3_000L

/** How often a running test logs the device health line. */
private const val TEST_DIAGNOSTICS_INTERVAL_MILLIS = 2_000L

/** Suffix of the log file of each test, appended to the fixed base name. */
private const val NETWORK_RECEIVER_LOG_SUFFIX = ".recv.log.txt"
private const val NETWORK_SENDER_LOG_SUFFIX = ".send.log.txt"
private const val TEST_LOG_SUFFIX = ".log.txt"

/**
 * DEV TOOL. The three isolation tests of the Transfer Lab.
 *
 * They answer one question the transfer stats cannot: when a 361 MB transfer
 * stalls at ~100 MB, is it the Wi-Fi link, this phone's CPU/crypto, or the SAF
 * write path? Each test is a separate plain-English measurement with the same
 * stats block as a transfer, its own log file, cancellable work and the same
 * keep-screen-on treatment.
 *
 * Nothing here touches the production transfer stack: the network test speaks
 * plain TCP without TLS, framing or files, the CPU test only hashes and encrypts
 * a reused buffer, and the disk test writes through the receiver's own SAF sink
 * and aborts it.
 */
@Composable
internal fun DiagnosticTestsSection(
    context: Context,
    resolver: ContentResolver,
    destination: Uri?,
    destinationLabel: String?,
    environmentLines: List<String>,
    labLog: LabLog,
    transferRunning: Boolean,
    ensurePermission: (String) -> Boolean,
    onRunningChanged: (Boolean) -> Unit,
) {
    val scope = rememberCoroutineScope()

    val receiverPanel = remember { TestPanel() }
    var receiverRunning by remember { mutableStateOf(false) }
    var receiverJob by remember { mutableStateOf<Job?>(null) }
    val receiverIo = remember { TestIo() }

    val senderPanel = remember { TestPanel() }
    var senderRunning by remember { mutableStateOf(false) }
    var senderJob by remember { mutableStateOf<Job?>(null) }
    val senderIo = remember { TestIo() }
    var testHost by remember { mutableStateOf("") }
    var testPort by remember {
        mutableStateOf(DiagnosticTests.NETWORK_TEST_PORT.toString())
    }
    var networkSizeMiB by remember { mutableStateOf(100L) }

    val cpuPanel = remember { TestPanel() }
    var cpuRunning by remember { mutableStateOf(false) }
    var cpuJob by remember { mutableStateOf<Job?>(null) }

    val diskPanel = remember { TestPanel() }
    var diskRunning by remember { mutableStateOf(false) }
    var diskJob by remember { mutableStateOf<Job?>(null) }
    var diskSizeMiB by remember { mutableStateOf(100L) }

    // One run at a time: its log file, throughput samples and screen lines would
    // otherwise interleave with a transfer's.
    val canStart = !transferRunning

    val anyRunning = receiverRunning || senderRunning || cpuRunning || diskRunning
    LaunchedEffect(anyRunning) { onRunningChanged(anyRunning) }
    DisposableEffect(Unit) {
        onDispose { onRunningChanged(false) }
    }

    // ------------------------------------------------------------ A1 receiver

    fun startNetworkServer() {
        if (receiverRunning) return
        if (!canStart) {
            labLog.append("A transfer is running: finish it before starting a test.")
            return
        }
        if (!ensurePermission("start the network test server")) return
        val startedAt = SystemClock.elapsedRealtime()
        val runLog = newRunLog(
            context = context,
            resolver = resolver,
            destination = destination,
            destinationLabel = destinationLabel,
            environmentLines = environmentLines,
            startedAtMillis = startedAt,
            labLog = labLog,
        )
        labLog.runLog = runLog
        labLog.append(
            "Network test server: plain TCP on port ${DiagnosticTests.NETWORK_TEST_PORT}, " +
                "no TLS, no FluxShare protocol, no files.",
        )
        localIpv4Addresses().forEach { address ->
            labLog.append(
                "  ${address.interfaceName}: ${address.address}:" +
                    DiagnosticTests.NETWORK_TEST_PORT,
            )
        }
        receiverPanel.reset(totalBytes = 0L, state = "Starting")
        receiverRunning = true
        receiverJob = scope.launch(Dispatchers.IO) {
            try {
                runLog.open("network-test", 1, NETWORK_RECEIVER_LOG_SUFFIX)
                runOneTest(
                    labLog = labLog,
                    runLog = runLog,
                    suffix = NETWORK_RECEIVER_LOG_SUFFIX,
                    startedAtMillis = startedAt,
                    throughput = ThroughputSeries(
                        "network-test.recv",
                        labLog::appendVerbose,
                        startedAt,
                    ),
                    panel = receiverPanel,
                    deviceSummary = { networkDeviceSummary(context) },
                ) { reportState, reportProgress, throughput ->
                    val received = DiagnosticTests.runNetworkServer(
                        port = DiagnosticTests.NETWORK_TEST_PORT,
                        io = receiverIo,
                        log = labLog::append,
                        throughput = throughput,
                        onState = reportState,
                        onProgress = reportProgress,
                    )
                    if (received >= 0L) {
                        "server stopped after ${labBytes(received)}"
                    } else {
                        "server failed"
                    }
                }
            } finally {
                receiverRunning = false
            }
        }
    }

    fun stopNetworkServer() {
        if (!receiverRunning) return
        labLog.append("Stop requested for the network test server.")
        // Cancelling alone does not unblock a thread parked in read(): close it.
        receiverIo.close()
        receiverJob?.cancel()
    }

    // -------------------------------------------------------------- A1 sender

    fun startNetworkClient() {
        if (senderRunning) return
        if (!canStart) {
            labLog.append("A transfer is running: finish it before starting a test.")
            return
        }
        if (!ensurePermission("run the network test")) return
        val host = testHost.trim()
        if (host.isEmpty()) {
            labLog.append("Type the other phone's IP address for the network test.")
            return
        }
        val port = testPort.trim().toIntOrNull()
        if (port == null || port !in 1..65535) {
            labLog.append("The network test port must be a number between 1 and 65535.")
            return
        }
        val totalBytes = DiagnosticTests.mebibytes(networkSizeMiB)
        val startedAt = SystemClock.elapsedRealtime()
        val runLog = newRunLog(
            context = context,
            resolver = resolver,
            destination = destination,
            destinationLabel = destinationLabel,
            environmentLines = environmentLines,
            startedAtMillis = startedAt,
            labLog = labLog,
        )
        labLog.runLog = runLog
        labLog.append(
            "Network test: sending ${labBytes(totalBytes)} to $host:$port in 256 KiB writes " +
                "from one reusable buffer.",
        )
        senderPanel.reset(totalBytes = totalBytes, state = "Starting")
        senderRunning = true
        senderJob = scope.launch(Dispatchers.IO) {
            try {
                runLog.open("network-test", 1, NETWORK_SENDER_LOG_SUFFIX)
                runOneTest(
                    labLog = labLog,
                    runLog = runLog,
                    suffix = NETWORK_SENDER_LOG_SUFFIX,
                    startedAtMillis = startedAt,
                    throughput = ThroughputSeries(
                        "network-test.send",
                        labLog::appendVerbose,
                        startedAt,
                    ),
                    panel = senderPanel,
                    deviceSummary = { networkDeviceSummary(context) },
                ) { reportState, reportProgress, throughput ->
                    val matched = DiagnosticTests.runNetworkClient(
                        host = host,
                        port = port,
                        totalBytes = totalBytes,
                        io = senderIo,
                        log = labLog::append,
                        throughput = throughput,
                        onState = reportState,
                        onProgress = reportProgress,
                    )
                    if (matched) {
                        "sent ${labBytes(totalBytes)}, the receiver agreed"
                    } else {
                        "sent ${labBytes(totalBytes)}, the two counts DIFFER"
                    }
                }
            } finally {
                senderRunning = false
            }
        }
    }

    fun cancelNetworkClient() {
        if (!senderRunning) return
        labLog.append("Network test cancel requested.")
        senderIo.close()
        senderJob?.cancel()
    }

    // ------------------------------------------------------------------- A2

    fun startCpuTest() {
        if (cpuRunning) return
        if (!canStart) {
            labLog.append("A transfer is running: finish it before starting a test.")
            return
        }
        val startedAt = SystemClock.elapsedRealtime()
        val runLog = newRunLog(
            context = context,
            resolver = resolver,
            destination = destination,
            destinationLabel = destinationLabel,
            environmentLines = environmentLines,
            startedAtMillis = startedAt,
            labLog = labLog,
        )
        labLog.runLog = runLog
        labLog.append("CPU test: SHA-256 and AES-128-GCM over ${DiagnosticTests.CPU_PHASE_MIB} MiB each, no network.")
        cpuPanel.reset(
            totalBytes = DiagnosticTests.mebibytes(DiagnosticTests.CPU_PHASE_MIB) * 2L,
            state = "Starting",
        )
        cpuRunning = true
        cpuJob = scope.launch(Dispatchers.IO) {
            try {
                runLog.open("cpu-test", 1, TEST_LOG_SUFFIX)
                runOneTest(
                    labLog = labLog,
                    runLog = runLog,
                    suffix = TEST_LOG_SUFFIX,
                    startedAtMillis = startedAt,
                    throughput = ThroughputSeries("cpu-test", labLog::appendVerbose, startedAt),
                    panel = cpuPanel,
                    deviceSummary = { localDeviceSummary(context) },
                ) { reportState, reportProgress, throughput ->
                    DiagnosticTests.runCpuCryptoTest(
                        log = labLog::append,
                        throughput = throughput,
                        onState = reportState,
                        onProgress = reportProgress,
                    )
                    "SHA-256 and AES-128-GCM measured"
                }
            } finally {
                cpuRunning = false
            }
        }
    }

    fun cancelCpuTest() {
        if (!cpuRunning) return
        labLog.append("CPU test cancel requested.")
        cpuJob?.cancel()
    }

    // ------------------------------------------------------------------- A3

    fun startDiskTest() {
        if (diskRunning) return
        if (!canStart) {
            labLog.append("A transfer is running: finish it before starting a test.")
            return
        }
        val folder = destination
        if (folder == null) {
            labLog.append("Choose a destination folder first: the disk test writes into it.")
            return
        }
        val totalBytes = DiagnosticTests.mebibytes(diskSizeMiB)
        val startedAt = SystemClock.elapsedRealtime()
        val runLog = newRunLog(
            context = context,
            resolver = resolver,
            destination = folder,
            destinationLabel = destinationLabel,
            environmentLines = environmentLines,
            startedAtMillis = startedAt,
            labLog = labLog,
        )
        labLog.runLog = runLog
        labLog.append("Disk test: ${labBytes(totalBytes)} of random data, aborted at the end.")
        diskPanel.reset(totalBytes = totalBytes, state = "Starting")
        diskRunning = true
        diskJob = scope.launch(Dispatchers.IO) {
            try {
                runLog.open("disk-test", 1, TEST_LOG_SUFFIX)
                runOneTest(
                    labLog = labLog,
                    runLog = runLog,
                    suffix = TEST_LOG_SUFFIX,
                    startedAtMillis = startedAt,
                    throughput = ThroughputSeries("disk-test", labLog::appendVerbose, startedAt),
                    panel = diskPanel,
                    deviceSummary = { localDeviceSummary(context) },
                ) { reportState, reportProgress, throughput ->
                    val clean = DiagnosticTests.runDiskWriteTest(
                        resolver = resolver,
                        treeUri = folder,
                        totalBytes = totalBytes,
                        log = labLog::append,
                        throughput = throughput,
                        onState = reportState,
                        onProgress = reportProgress,
                    )
                    if (clean) {
                        "wrote ${labBytes(totalBytes)}, the abort left nothing behind"
                    } else {
                        "wrote ${labBytes(totalBytes)}, CHECK FOR LEFTOVERS"
                    }
                }
            } finally {
                diskRunning = false
            }
        }
    }

    fun cancelDiskTest() {
        if (!diskRunning) return
        labLog.append("Disk test cancel requested.")
        diskJob?.cancel()
    }

    // ------------------------------------------------------------------- UI

    // Collapsed by default (Phase 7b): the four test blocks are the tallest part
    // of the screen, and each one re-laid out its text on every state change.
    // The flag is remembered for this session; it is not saved to preferences.
    var expanded by rememberSaveable { mutableStateOf(false) }

    TextButton(onClick = { expanded = !expanded }) {
        Text(
            text = if (expanded) {
                "Diagnostic tests (DEV TOOL) [hide]"
            } else {
                "Diagnostic tests (DEV TOOL) [show]"
            },
            style = MaterialTheme.typography.titleSmall,
        )
    }
    if (!expanded) {
        // Returning before the test blocks keeps their state out of the
        // composition: a running test still reports through its panel, but
        // nothing re-lays out this section while it is closed.
        Text(
            text = "Collapsed: press the header to open the network, CPU and disk " +
                "tests." +
                if (anyRunning) " A test is running; open the header to see its stats." else "",
            style = MaterialTheme.typography.bodySmall,
        )
        return
    }

    Text(
        text = "Plain English: when a transfer crawls, these tests show which part is slow - " +
            "the Wi-Fi link, this phone's CPU, or writing into the folder. Run them on both " +
            "phones; each test writes its own log file.",
        style = MaterialTheme.typography.bodySmall,
    )

    Text(text = "A1. Network test - receiver", style = MaterialTheme.typography.bodyMedium)
    TestStatsBlock(panel = receiverPanel, label = "Network test server")
    Text(
        text = "Accepts one plain TCP connection on port ${DiagnosticTests.NETWORK_TEST_PORT} " +
            "(no encryption, no protocol, nothing written to disk), discards the bytes and " +
            "replies with how many it got. Idle timeout 30 s.",
        style = MaterialTheme.typography.bodySmall,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = { startNetworkServer() }, enabled = canStart && !receiverRunning) {
            Text("Start network test server")
        }
        OutlinedButton(onClick = { stopNetworkServer() }, enabled = receiverRunning) {
            Text("Stop")
        }
    }
    if (receiverRunning) {
        val addresses = remember(receiverRunning) { localIpv4Addresses() }
        if (addresses.isEmpty()) {
            Text("No non-loopback IPv4 address: connect this phone to Wi-Fi.", style = MaterialTheme.typography.bodySmall)
        }
        addresses.forEach { address ->
            LtrText(
                text = "  ${address.interfaceName}: ${address.address}:" +
                    DiagnosticTests.NETWORK_TEST_PORT,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }

    Text(text = "A1. Network test - sender", style = MaterialTheme.typography.bodyMedium)
    TestStatsBlock(panel = senderPanel, label = "Network test")
    OutlinedTextField(
        value = testHost,
        onValueChange = { testHost = it },
        label = { Text("Other phone's IP address") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
        enabled = canStart && !senderRunning,
    )
    OutlinedTextField(
        value = testPort,
        onValueChange = { testPort = it },
        label = { Text("Network test port") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
        enabled = canStart && !senderRunning,
    )
    SizeChoice(
        selectedMiB = networkSizeMiB,
        enabled = canStart && !senderRunning,
        onSelect = { networkSizeMiB = it },
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = { startNetworkClient() }, enabled = canStart && !senderRunning) {
            Text("Run network test")
        }
        OutlinedButton(onClick = { cancelNetworkClient() }, enabled = senderRunning) {
            Text("Cancel")
        }
    }

    Text(text = "A2. CPU and crypto test", style = MaterialTheme.typography.bodyMedium)
    TestStatsBlock(panel = cpuPanel, label = "CPU test")
    Text(
        text = "No network: hashes ${DiagnosticTests.CPU_PHASE_MIB} MiB with SHA-256, then " +
            "encrypts ${DiagnosticTests.CPU_PHASE_MIB} MiB with AES-128-GCM (fresh 12-byte IV " +
            "per 256 KiB chunk). Compare its MB/s with the transfer's.",
        style = MaterialTheme.typography.bodySmall,
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = { startCpuTest() }, enabled = canStart && !cpuRunning) {
            Text("Run CPU test")
        }
        OutlinedButton(onClick = { cancelCpuTest() }, enabled = cpuRunning) {
            Text("Cancel")
        }
    }

    Text(text = "A3. Disk write test", style = MaterialTheme.typography.bodyMedium)
    TestStatsBlock(panel = diskPanel, label = "Disk test")
    Text(
        text = "Writes random data through the same storage API the receiver uses, in 256 KiB " +
            "chunks, then aborts and checks that nothing was left in the folder.",
        style = MaterialTheme.typography.bodySmall,
    )
    SizeChoice(
        selectedMiB = diskSizeMiB,
        enabled = canStart && !diskRunning,
        onSelect = { diskSizeMiB = it },
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(
            onClick = { startDiskTest() },
            enabled = canStart && !diskRunning && destination != null,
        ) {
            Text("Run disk write test")
        }
        OutlinedButton(onClick = { cancelDiskTest() }, enabled = diskRunning) {
            Text("Cancel")
        }
    }
    if (destination == null) {
        Text(
            text = "Needs a destination folder: choose one in the Receive section above.",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

/**
 * Runs one test with its log file, its one-second throughput sampling and its
 * periodic device line, then writes the summary and closes the log even when the
 * user cancelled.
 *
 * [block] reports state and progress and returns a one-line outcome.
 */
private suspend fun runOneTest(
    labLog: LabLog,
    runLog: RunLog,
    suffix: String,
    startedAtMillis: Long,
    throughput: ThroughputSeries,
    panel: TestPanel,
    deviceSummary: () -> String,
    block: suspend (
        reportState: (String) -> Unit,
        reportProgress: (Long) -> Unit,
        throughput: ThroughputSeries,
    ) -> String,
) {
    // Counts UI frames for the whole test, from the first chunk to the summary.
    val jank = FrameJankMeter()
    jank.start()
    var outcome = "did not start"
    try {
        coroutineScope {
            val sampleJob = launch { throughput.pump() }
            val flushJob = launch { runLog.pump() }
            val diagnosticsJob = launch {
                while (true) {
                    delay(TEST_DIAGNOSTICS_INTERVAL_MILLIS)
                    // File only unless the verbose checkbox is on.
                    labLog.appendVerbose("[test diag] ${deviceSummary()}")
                }
            }
            try {
                outcome = block(
                    { state -> panel.changeState(state) },
                    { done ->
                        throughput.set(done)
                        panel.update(done)
                    },
                    throughput,
                )
            } finally {
                sampleJob.cancel()
                flushJob.cancel()
                diagnosticsJob.cancel()
            }
        }
    } catch (e: CancellationException) {
        outcome = "stopped by the user"
        labLog.append("Test stopped by the user.")
        throw e
    } catch (e: Exception) {
        outcome = "FAILED: ${e.javaClass.simpleName}: ${e.message}"
        labLog.append("Test failed: ${e.javaClass.simpleName}: ${e.message}")
    } finally {
        withContext(NonCancellable) {
            throughput.stop()
            throughput.summaryLines(
                result = outcome,
                elapsedMillis = SystemClock.elapsedRealtime() - startedAtMillis,
                bytes = throughput.current(),
            ).forEach { line -> labLog.append(line) }
            labLog.append("UI frames: ${jank.summary()}")
            jank.stop()
            labLog.append("Test ended: $outcome")
            panel.finish(outcome, throughput.current())
            runLog.close(suffix)
            labLog.runLog = null
        }
    }
}

private fun newRunLog(
    context: Context,
    resolver: ContentResolver,
    destination: Uri?,
    destinationLabel: String?,
    environmentLines: List<String>,
    startedAtMillis: Long,
    labLog: LabLog,
): RunLog = RunLog(
    context = context,
    resolver = resolver,
    treeUri = destination,
    folderLabel = destinationLabel,
    environmentLines = environmentLines,
    startedAtMillis = startedAtMillis,
    screenAppend = { line -> labLog.appendScreen(line) },
)

/** Device fields that matter for a socket test, plus the Wi-Fi link. */
private fun networkDeviceSummary(context: Context): String = listOf(
    DeviceFacts.memory(context),
    DeviceFacts.gc(),
    DeviceFacts.power(context),
    DeviceFacts.wifi(context),
).joinToString(", ")

/** Device fields that matter for a CPU or disk test; the link is not involved. */
private fun localDeviceSummary(context: Context): String = listOf(
    DeviceFacts.memory(context),
    DeviceFacts.gc(),
    DeviceFacts.power(context),
).joinToString(", ")

@Composable
private fun SizeChoice(selectedMiB: Long, enabled: Boolean, onSelect: (Long) -> Unit) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        DiagnosticTests.SIZE_OPTIONS_MIB.forEach { option ->
            if (option == selectedMiB) {
                Button(onClick = { onSelect(option) }, enabled = enabled) {
                    Text("$option MiB")
                }
            } else {
                OutlinedButton(onClick = { onSelect(option) }, enabled = enabled) {
                    Text("$option MiB")
                }
            }
        }
    }
}

/**
 * The stats block of one test: the same figures as a transfer's block, read from
 * the panel here so a 500 ms update recomposes these lines only.
 */
@Composable
private fun TestStatsBlock(panel: TestPanel, label: String) {
    val state = panel.state
    val done = panel.done
    val total = panel.total
    val current = panel.currentBps
    val average = panel.averageBps
    val elapsed = panel.elapsedMillis
    val result = panel.result
    if (state.isEmpty() && done == 0L && result.isEmpty()) return
    LtrText(text = "State: $state", style = MaterialTheme.typography.bodyMedium)
    LtrText(
        text = if (total > 0L) {
            "${labBytes(done)} / ${labBytes(total)} (${(done * 100 / total).toInt()} %)"
        } else {
            labBytes(done)
        },
        style = MaterialTheme.typography.bodyMedium,
    )
    LtrText(
        text = "Current: ${labSpeed(current)}   Average: ${labSpeed(average)}",
        style = MaterialTheme.typography.bodyMedium,
    )
    LtrText(text = "Elapsed: ${labSeconds(elapsed)}", style = MaterialTheme.typography.bodyMedium)
    if (result.isNotEmpty()) {
        LtrText(text = "$label: $result", style = MaterialTheme.typography.bodyMedium)
    }
}

/**
 * Display state for one test.
 *
 * Progress callbacks arrive several times per second and come from a worker
 * thread; snapshot state is only written every [TEST_UI_INTERVAL_MILLIS] (and on
 * a state change), the same rule the transfer stats follow.
 */
private class TestPanel {
    var state: String by mutableStateOf("idle")
    var done: Long by mutableStateOf(0L)
    var total: Long by mutableStateOf(0L)
    var currentBps: Double by mutableStateOf(0.0)
    var averageBps: Double by mutableStateOf(0.0)
    var elapsedMillis: Long by mutableStateOf(0L)
    var result: String by mutableStateOf("")

    private val sampleTimes = ArrayList<Long>()
    private val sampleBytes = ArrayList<Long>()
    private var startedAtMillis = 0L
    private var lastPublishedAtMillis = 0L

    fun reset(totalBytes: Long, state: String) {
        total = totalBytes
        done = 0L
        currentBps = 0.0
        averageBps = 0.0
        elapsedMillis = 0L
        result = ""
        this.state = state
        startedAtMillis = SystemClock.elapsedRealtime()
        lastPublishedAtMillis = 0L
        sampleTimes.clear()
        sampleBytes.clear()
        sampleTimes.add(startedAtMillis)
        sampleBytes.add(0L)
    }

    fun changeState(state: String) {
        this.state = state
        lastPublishedAtMillis = 0L
    }

    fun update(bytes: Long) {
        val now = SystemClock.elapsedRealtime()
        sampleTimes.add(now)
        sampleBytes.add(bytes)
        while (sampleTimes.size > 2 && now - sampleTimes[1] >= TEST_SPEED_WINDOW_MILLIS) {
            sampleTimes.removeAt(0)
            sampleBytes.removeAt(0)
        }
        if (now - lastPublishedAtMillis < TEST_UI_INTERVAL_MILLIS) return
        lastPublishedAtMillis = now
        done = bytes
        elapsedMillis = now - startedAtMillis
        val windowMillis = now - sampleTimes[0]
        currentBps = if (sampleTimes.size >= 2 && windowMillis >= 200L) {
            (bytes - sampleBytes[0]) * 1000.0 / windowMillis
        } else {
            0.0
        }
        averageBps = if (elapsedMillis >= 500L && elapsedMillis > 0L) {
            bytes * 1000.0 / elapsedMillis
        } else {
            0.0
        }
    }

    fun finish(result: String, bytes: Long) {
        val now = SystemClock.elapsedRealtime()
        done = bytes
        elapsedMillis = if (startedAtMillis > 0L) now - startedAtMillis else 0L
        averageBps = if (elapsedMillis >= 500L) bytes * 1000.0 / elapsedMillis else 0.0
        currentBps = 0.0
        this.result = result
        state = "done"
    }
}
