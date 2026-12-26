package app.fluxshare.android.ui

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.OpenableColumns
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.LifecycleOwner
import app.fluxshare.android.diagnostics.DeviceFacts
import app.fluxshare.android.diagnostics.FrameJankMeter
import app.fluxshare.android.diagnostics.RunLog
import app.fluxshare.android.diagnostics.ThroughputSeries
import app.fluxshare.android.diagnostics.labBytes
import app.fluxshare.android.diagnostics.labSpeed
import app.fluxshare.android.storage.DestinationPreferences
import app.fluxshare.android.transfer.LocalAddress
import app.fluxshare.android.transfer.PairingPrompt
import app.fluxshare.android.transfer.TransferLabServices
import app.fluxshare.android.transfer.localIpv4Addresses
import app.fluxshare.android.transfer.probeHosts
import app.fluxshare.android.transfer.shortFingerprint
import app.fluxshare.core.DeviceId
import app.fluxshare.core.DevicePlatform
import app.fluxshare.core.FluxShareError
import app.fluxshare.core.FluxShareResult
import app.fluxshare.core.PeerDevice
import app.fluxshare.core.TransferId
import app.fluxshare.discovery.ConnectionLink
import app.fluxshare.security.CertificateFingerprint
import app.fluxshare.security.android.AndroidKeystoreIdentityStore
import app.fluxshare.storage.TransferFile
import app.fluxshare.storage.android.SafSourceProvider
import app.fluxshare.storage.android.SafStorageProvider
import app.fluxshare.transfer.DefaultTransferEngine
import app.fluxshare.transfer.IncomingTransfer
import app.fluxshare.transfer.PeerEndpointResolver
import app.fluxshare.transfer.TransferDecision
import app.fluxshare.transfer.TransferDirection
import app.fluxshare.transfer.TransferEngine
import app.fluxshare.transfer.TransferProgress
import app.fluxshare.transfer.TransferReceiver
import app.fluxshare.transfer.TransferRequest
import app.fluxshare.transfer.TransferState
import app.fluxshare.transport.tcp.TcpTransport
import app.fluxshare.transport.TransportEndpoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLContext

/** Fixed receiving port, so the sender can type it without discovery. */
private const val RECEIVE_PORT = 48484

/** Suffix of the run log file on each side of a transfer. */
private const val RECEIVER_LOG_SUFFIX = ".recv.log.txt"
private const val SENDER_LOG_SUFFIX = ".send.log.txt"

/** Log lines kept in memory, for the file and for verbose mode. */
private const val MAX_LOG_LINES = 300

/** Log lines rendered on screen; the rest stay in the file only. */
private const val MAX_LOG_RENDERED_LINES = 40

/**
 * Fixed height of the on-screen log. A lazy list needs a bounded height here:
 * the screen itself scrolls, so an unbounded child cannot be measured.
 */
private val LOG_PANEL_HEIGHT = 220.dp

/** How often the stats block may be refreshed while a transfer runs. */
private const val PROGRESS_UI_INTERVAL_MILLIS = 500L

/** Rolling window for the "current speed" figure. */
private const val SPEED_WINDOW_MILLIS = 3_000L

/** How often a running transfer appends a diagnostics line. */
private const val DIAGNOSTICS_INTERVAL_MILLIS = 2_000L

/** How long the diagnostics wait for the main thread to answer a probe. */
private const val MAIN_PROBE_TIMEOUT_MILLIS = 10_000L

private const val MEBIBYTE = 1024L * 1024L

/** Android 17 gates local-network TCP on this runtime permission. */
private const val LOCAL_NETWORK_PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK"

/** First Android release that requires [LOCAL_NETWORK_PERMISSION]. */
private const val LOCAL_NETWORK_PERMISSION_SDK = 37

/**
 * DEV TOOL. Sends a real file between two phones with the production transfer
 * stack: TLS with pinned identities, the pairing code, the frame protocol, the
 * transfer engine and SAF document-provider storage. The identity is an EC
 * P-256 key in the Android Keystore. No discovery and no foreground service yet.
 *
 * Long work runs in this screen's coroutine scope on a worker dispatcher, so
 * frame parsing, hashing and progress handling never block the UI thread. The
 * screen still does not survive rotation: rotating the phone cancels the
 * transfer (the receiver still aborts its sink, so no staging document is left
 * behind).
 */
@Composable
fun TransferLabScreen(onClose: () -> Unit) {
    val context = LocalContext.current
    val activity = context as? Activity
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    val preferences = remember { DestinationPreferences(context) }
    val approval = remember { ApprovalGate() }
    val log = remember { LabLog() }
    // The environment block is the first thing in every run's log file, so it is
    // read once and reused for each run instead of only at screen start.
    val environment = remember { environmentLines() }

    var services by remember { mutableStateOf<TransferLabServices?>(null) }
    var treeUri by remember { mutableStateOf(preferences.loadValidated()) }
    var folderLabel by remember {
        mutableStateOf(treeUri?.let { preferences.describe(it) } ?: "none")
    }

    var permissionState by remember { mutableStateOf(localNetworkPermissionText(context)) }

    var receiving by remember { mutableStateOf(false) }
    var receiveJob by remember { mutableStateOf<Job?>(null) }
    val receiveState = remember { TransferPanelState() }

    var peerIp by remember { mutableStateOf("") }
    var peerPort by remember { mutableStateOf(RECEIVE_PORT.toString()) }
    var peerDeviceId by remember { mutableStateOf("") }
    // Phase 6a: the QR scanner dialog, the scanned display name, the paste field
    // and the one visible line about the last scan.
    var scannerOpen by remember { mutableStateOf(false) }
    var scannedName by remember { mutableStateOf("") }
    var pastedLink by remember { mutableStateOf("") }
    var connectionMessage by remember { mutableStateOf("") }
    var picked by remember { mutableStateOf<List<PickedFile>>(emptyList()) }
    var sending by remember { mutableStateOf(false) }
    var sendJob by remember { mutableStateOf<Job?>(null) }
    var sendEngine by remember { mutableStateOf<TransferEngine?>(null) }
    var sendTransferId by remember { mutableStateOf<TransferId?>(null) }
    val sendState = remember { TransferPanelState() }

    var testsRunning by remember { mutableStateOf(false) }

    fun append(line: String) {
        log.append(line)
    }

    /** File only, unless the verbose checkbox is on: samples, diags, environment. */
    fun appendVerbose(line: String) {
        log.appendVerbose(line)
    }

    val transferActive = receiving || sending

    // A transfer or a diagnostic test that is running must not be interrupted by
    // the screen turning off.
    DisposableEffect(activity, transferActive || testsRunning) {
        if (transferActive || testsRunning) {
            activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
        onDispose {
            activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    LaunchedEffect(Unit) {
        // Phase 7b: the environment block (cipher suites and protocols) is long
        // and never changes; it belongs in the log file, not the screen.
        environment.forEach { line -> appendVerbose(line) }
        append(
            "Transfer Lab (dev tool). Leaving this app can kill the transfer: " +
                "there is no foreground service yet.",
        )
        when (val loaded = TransferLabServices.get(context)) {
            is FluxShareResult.Success -> {
                services = loaded.value
                append("This phone: ${loaded.value.localDevice.displayName}")
                append(
                    "Identity: Android Keystore (${AndroidKeystoreIdentityStore.DEFAULT_ALIAS}), " +
                        if (loaded.value.identityCreated) {
                            "newly created. Pairing starts from scratch."
                        } else {
                            "reused from the Keystore."
                        },
                )
                if (loaded.value.identityMigrated) {
                    append(
                        "First Keystore run: removed the old PKCS#12 identity, its password " +
                            "and trusted-peers.bin; peers must pair again once.",
                    )
                }
                append("Device ID: ${loaded.value.identity.deviceId.value}")
                append(
                    "Certificate fingerprint: " +
                        shortFingerprint(loaded.value.identity.fingerprint.hex),
                )
                append(
                    "This Device ID and fingerprint change only on reinstall or clear data.",
                )
                append(
                    "Trust store: trusted-peers.bin in app-private storage, " +
                        "tagged with an HMAC key from the Android Keystore; " +
                        "pairing survives an app restart.",
                )
                loaded.value.startupTimings.forEach { line -> append(line) }
                loaded.value.trustResetReason?.let { reason -> append(reason) }
            }

            is FluxShareResult.Failure -> append(
                "Could not load the lab identity: " +
                    (TransferLabServices.lastLoadError ?: tDescribe(loaded.error)),
            )
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        permissionState = localNetworkPermissionText(context)
        append(
            "Local network permission ${if (granted) "granted" else "denied"} " +
                "($permissionState).",
        )
    }

    fun ensureLocalNetworkPermission(action: String): Boolean {
        if (Build.VERSION.SDK_INT < LOCAL_NETWORK_PERMISSION_SDK) {
            permissionState = localNetworkPermissionText(context)
            return true
        }
        permissionState = localNetworkPermissionText(context)
        if (hasLocalNetworkPermission(context)) return true
        append(
            "Local network permission is required before $action. Requesting it now: " +
                "answer the system prompt, then press the button again.",
        )
        permissionLauncher.launch(LOCAL_NETWORK_PERMISSION)
        return false
    }

    /**
     * Applies a link (scanned or pasted): fills the three manual fields, then
     * probes the listed addresses in order and keeps the first that answers.
     *
     * The link itself is logged: it holds the Device ID, the display name, the
     * port and the receiver's local addresses, all of which the receiver prints
     * on its own screen, so there is no secret in it. Pairing still compares the
     * ten-digit code, and the TLS handshake still rejects a certificate whose
     * Device ID differs from the one in the link.
     */
    fun useLink(link: ConnectionLink, source: String) {
        peerDeviceId = link.deviceId.value
        peerPort = link.port.toString()
        peerIp = link.hosts.first()
        scannedName = link.displayName
        connectionMessage = ""
        append(
            "$source: ${link.hosts.joinToString(", ")} port ${link.port}, " +
                "device ${link.deviceId.value}.",
        )
        runCatching { link.encode() }.getOrNull()?.let { text ->
            append("Link text (no secrets in it): $text")
        }
        if (!ensureLocalNetworkPermission("probe the scanned address")) {
            append(
                "Not probing: the local network permission is missing. " +
                    "Using ${link.hosts.first()} anyway.",
            )
            return
        }
        scope.launch {
            val report = probeHosts(link.hosts, link.port)
            report.attempts.forEach { attempt ->
                append("Probe ${attempt.host}:${link.port} - ${attempt.outcome}")
            }
            val reachable = report.reachableHost
            if (reachable == null) {
                append(
                    "No listed address answered (${link.hosts.joinToString(", ")}). " +
                        "Using ${link.hosts.first()}.",
                )
            } else {
                peerIp = reachable
                append("Using $reachable:${link.port}.")
            }
        }
    }

    fun applyConnectionText(text: String, source: String) {
        when (val parsed = ConnectionLink.parse(text)) {
            is FluxShareResult.Failure -> {
                val detail = parsed.error.message ?: "not a FluxShare connection link"
                connectionMessage = detail
                append("$source is not a FluxShare link: $detail [${tOneLine(text, 80)}]")
            }

            is FluxShareResult.Success -> useLink(parsed.value, source)
        }
    }

    val chooseFolder = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocumentTree(),
    ) { pickedFolder ->
        if (pickedFolder == null) {
            append("Folder choice cancelled.")
        } else {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            try {
                resolver.takePersistableUriPermission(pickedFolder, flags)
                preferences.save(pickedFolder)
                treeUri = pickedFolder
                folderLabel = preferences.describe(pickedFolder) ?: pickedFolder.toString()
                append("Destination folder: $folderLabel")
            } catch (e: Exception) {
                append("Could not keep access to the folder: ${tDescribe(e)}")
            }
        }
    }

    val chooseFiles = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris ->
        if (uris.isEmpty()) {
            append("File choice cancelled.")
            return@rememberLauncherForActivityResult
        }
        val accepted = mutableListOf<PickedFile>()
        for (uri in uris) {
            val info = readPickedFile(resolver, uri)
            if (info == null) {
                append("Refused $uri: the system does not report a name and a size.")
                continue
            }
            accepted += info
            append("Picked \"${info.name}\" (${tFormatBytes(info.size)}).")
        }
        picked = accepted
    }

    fun startReceiving() {
        if (receiving) return
        val loaded = services
        if (loaded == null) {
            append("The lab identity is still loading.")
            return
        }
        if (!ensureLocalNetworkPermission("start receiving")) return
        val folder = treeUri
        if (folder == null || !preferences.hasPersistedAccess(folder)) {
            append(
                "Choose a destination folder first: receiving needs the persisted " +
                    "read and write grant.",
            )
            treeUri = preferences.loadValidated()
            return
        }

        receiving = true
        receiveState.reset(status = "Listening")
        append("Starting the receiver in \"$folderLabel\".")
        // The log file of this run: named once the sender offers a file, buffered
        // in memory until then.
        val startedAt = SystemClock.elapsedRealtime()
        val receiveRunLog = RunLog(
            context = context,
            resolver = resolver,
            treeUri = folder,
            folderLabel = folderLabel,
            environmentLines = environment,
            startedAtMillis = startedAt,
            screenAppend = { line -> log.appendScreen(line) },
        )
        log.runLog = receiveRunLog
        // Counts UI frames from the first moment of the run on the main thread.
        val jank = FrameJankMeter()
        jank.start()
        // Everything below runs on a worker dispatcher: receiving parses frames,
        // verifies SHA-256 and reports progress per chunk, which must never
        // happen on the main thread.
        receiveJob = scope.launch(Dispatchers.IO) {
            val transport = TcpTransport()
            val listener = when (val bound = transport.listen(RECEIVE_PORT)) {
                is FluxShareResult.Success -> bound.value
                is FluxShareResult.Failure -> {
                    append("Could not listen on port $RECEIVE_PORT: ${tDescribe(bound.error)}")
                    receiving = false
                    receiveState.reset(status = "")
                    receiveRunLog.close(RECEIVER_LOG_SUFFIX)
                    log.runLog = null
                    return@launch
                }
            }
            val tracker = TransferStatsTracker()
            val throttle = TransferThrottle()
            val diagnostics = TransferDiagnostics(
                tag = "receive",
                context = context,
                jankSummary = jank::summary,
            ) { line -> appendVerbose(line) }
            val diagnosticsJob = launch { diagnostics.tickLoop() }
            val throughput = ThroughputSeries("receive", { line -> appendVerbose(line) }, startedAt)
            val flushJob = launch { receiveRunLog.pump() }
            val sampleJob = launch { throughput.pump() }
            var lastElapsedMillis = 0L
            var lastBytes = 0L
            try {
                append("Listening on TCP port $RECEIVE_PORT.")
                val addresses = localIpv4Addresses()
                if (addresses.isEmpty()) {
                    append("No non-loopback IPv4 address: connect this phone to Wi-Fi.")
                }
                addresses.forEach { address ->
                    append("  ${address.interfaceName}: ${address.endpoint}")
                }
                val receiver = TransferReceiver(
                    storage = SafStorageProvider(resolver, folder),
                    security = loaded.security,
                    onConnectionDropped = { error ->
                        append("Dropped a connection: ${tDescribe(error)}")
                    },
                )
                var lastState: TransferState? = null
                receiver.receive(listener) { offer ->
                    // The offered names and sizes let the stats block name the
                    // file being written, and give this run's log file its name.
                    tracker.files = offer.files.map { file -> file.name to file.sizeBytes }
                    receiveRunLog.open(
                        baseName = offer.files.firstOrNull()?.name,
                        fileCount = offer.files.size,
                        suffix = RECEIVER_LOG_SUFFIX,
                    )
                    approval.ask(offer)
                }.collect { progress ->
                    diagnostics.recordProgress(progress.bytesTransferred)
                    throughput.set(progress.bytesTransferred)
                    val now = System.currentTimeMillis()
                    if (progress.state != lastState) {
                        append("Receive state: ${progress.state}")
                        lastState = progress.state
                        if (progress.state == TransferState.TRANSFERRING) throughput.begin()
                        // Durable at every state change, not only every 2 s.
                        receiveRunLog.flush()
                    }
                    val stats = tracker.update(progress, now)
                    if (throttle.shouldPublish(progress, now)) receiveState.publish(stats)
                    if (progress.state.isFinal()) {
                        // The final sample is published regardless of the
                        // throttle, so the numbers left on screen are exact.
                        receiveState.publish(stats)
                        val result = tResult(
                            progress.state,
                            progress.bytesTransferred,
                            stats.elapsedMillis,
                        )
                        receiveState.result = result
                        lastElapsedMillis = stats.elapsedMillis
                        lastBytes = progress.bytesTransferred
                        append(result)
                    }
                }
            } catch (e: CancellationException) {
                append("Receiving stopped by the user.")
                receiveState.result = "Stopped"
                throw e
            } catch (e: Exception) {
                                        append("Receive failed: ${tDescribe(e)}")
                        if (e is FluxShareError.PeerIdentityChanged) append(tIdentityChangedLine(e))
                        if (receiveState.result.isEmpty()) {
                    receiveState.result = "FAILED: ${tErrorText(e)}"
                }
            } finally {
                diagnosticsJob.cancel()
                flushJob.cancel()
                sampleJob.cancel()
                withContext(NonCancellable) {
                    throughput.stop()
                    throughput.summaryLines(
                        result = receiveState.result.ifEmpty { "no result" },
                        elapsedMillis = lastElapsedMillis,
                        bytes = lastBytes,
                    ).forEach { line -> append(line) }
                    append("UI frames: ${jank.summary()}")
                    jank.stop()
                    receiveRunLog.close(RECEIVER_LOG_SUFFIX)
                    log.runLog = null
                }
                runCatching { listener.close() }
                receiving = false
            }
        }
    }

    fun stopReceiving() {
        if (!receiving) return
        append("Stop requested.")
        receiveJob?.cancel()
    }

    fun startSending() {
        if (sending) return
        val loaded = services
        if (loaded == null) {
            append("The lab identity is still loading.")
            return
        }
        if (!ensureLocalNetworkPermission("send")) return
        val host = peerIp.trim()
        if (host.isEmpty()) {
            append("Type the other phone's IP address first.")
            return
        }
        val port = peerPort.trim().toIntOrNull()
        if (port == null || port !in 1..65535) {
            append("The port must be a number between 1 and 65535.")
            return
        }
        val idText = peerDeviceId.trim()
        if (idText.isEmpty()) {
            append("Type the receiver's Device ID, shown on its Transfer Lab screen.")
            return
        }
        val files = picked
        if (files.isEmpty()) {
            append("Choose at least one file to send.")
            return
        }

        val transferFiles = files.map { file ->
            TransferFile(
                handle = file.uri.toString(),
                name = file.name,
                sizeBytes = file.size,
            )
        }
        // The engine expects the peer's certificate DeviceId, so it can reject a
        // device that answers on that address with a different identity.
        val peer = PeerDevice(
            id = DeviceId(idText),
            displayName = "Receiver",
            platform = DevicePlatform.UNKNOWN,
        )
        val engine = DefaultTransferEngine(
            transport = TcpTransport(),
            storage = SafSourceProvider(resolver),
            localDevice = loaded.localDevice,
            localIdentity = loaded.identity,
            security = loaded.security,
            endpoints = PeerEndpointResolver {
                FluxShareResult.Success(TransportEndpoint(host, port))
            },
        )

        sending = true
        sendState.reset(status = "Connecting")
        sendEngine = engine
        sendTransferId = null
        append("Sending ${files.size} file(s) to $host:$port as device $idText.")
        // The sender already knows the shared file's name, so its log file exists
        // from the first line of the run.
        val startedAt = SystemClock.elapsedRealtime()
        val sendRunLog = RunLog(
            context = context,
            resolver = resolver,
            treeUri = treeUri,
            folderLabel = folderLabel,
            environmentLines = environment,
            startedAtMillis = startedAt,
            screenAppend = { line -> log.appendScreen(line) },
        )
        log.runLog = sendRunLog
        // Counts UI frames from the first moment of the run on the main thread.
        val jank = FrameJankMeter()
        jank.start()
        // Sending writes frames, hashes and reports progress per chunk; on the
        // main thread that is what made the faster phone lag too.
        sendJob = scope.launch(Dispatchers.IO) {
            val tracker = TransferStatsTracker()
            tracker.files = transferFiles.map { file -> file.name to file.sizeBytes }
            val throttle = TransferThrottle()
            val diagnostics = TransferDiagnostics(
                tag = "send",
                context = context,
                jankSummary = jank::summary,
            ) { line -> appendVerbose(line) }
            val diagnosticsJob = launch { diagnostics.tickLoop() }
            val throughput = ThroughputSeries("send", { line -> appendVerbose(line) }, startedAt)
            val flushJob = launch { sendRunLog.pump() }
            val sampleJob = launch { throughput.pump() }
            var lastState: TransferState? = null
            var lastElapsedMillis = 0L
            var lastBytes = 0L
            try {
                sendRunLog.open(
                    baseName = files.first().name,
                    fileCount = files.size,
                    suffix = SENDER_LOG_SUFFIX,
                )
                val request = TransferRequest(
                    peer = peer,
                    direction = TransferDirection.SEND,
                    files = transferFiles,
                )
                engine.execute(request).collect { progress ->
                    diagnostics.recordProgress(progress.bytesTransferred)
                    throughput.set(progress.bytesTransferred)
                    sendTransferId = progress.transferId
                    val now = System.currentTimeMillis()
                    if (progress.state != lastState) {
                        append("Send state: ${progress.state}")
                        lastState = progress.state
                        if (progress.state == TransferState.TRANSFERRING) throughput.begin()
                        // Durable at every state change, not only every 2 s.
                        sendRunLog.flush()
                    }
                    val stats = tracker.update(progress, now)
                    if (throttle.shouldPublish(progress, now)) sendState.publish(stats)
                    if (progress.state.isFinal()) {
                        sendState.publish(stats)
                        val result = tResult(
                            progress.state,
                            progress.bytesTransferred,
                            stats.elapsedMillis,
                        )
                        sendState.result = result
                        lastElapsedMillis = stats.elapsedMillis
                        lastBytes = progress.bytesTransferred
                        append(result)
                    }
                }
            } catch (e: CancellationException) {
                if (sendState.result.isEmpty()) {
                    append("Sending cancelled by the user.")
                    sendState.result = "Cancelled"
                }
                throw e
            } catch (e: Exception) {
                                    append("Send failed: ${tDescribe(e)}")
                    if (e is FluxShareError.PeerIdentityChanged) append(tIdentityChangedLine(e))
                    if (sendState.result.isEmpty()) {
                    sendState.result = "FAILED: ${tErrorText(e)}"
                }
            } finally {
                diagnosticsJob.cancel()
                flushJob.cancel()
                sampleJob.cancel()
                withContext(NonCancellable) {
                    throughput.stop()
                    throughput.summaryLines(
                        result = sendState.result.ifEmpty { "no result" },
                        elapsedMillis = lastElapsedMillis,
                        bytes = lastBytes,
                    ).forEach { line -> append(line) }
                    append("UI frames: ${jank.summary()}")
                    jank.stop()
                    sendRunLog.close(SENDER_LOG_SUFFIX)
                    log.runLog = null
                }
                sending = false
                sendEngine = null
                sendTransferId = null
            }
        }
    }

    fun cancelSending() {
        val transferId = sendTransferId
        val engine = sendEngine
        if (transferId != null && engine != null) {
            append("Cancel requested.")
            // Closing the session blocks on socket I/O, so it stays off Main.
            scope.launch(Dispatchers.IO) { engine.cancel(transferId) }
        } else {
            append("Cancelling before the transfer started.")
            sendJob?.cancel()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(text = "Transfer Lab", style = MaterialTheme.typography.titleLarge)
            TextButton(onClick = onClose) { Text("Close") }
        }
        Text(
            text = "DEV TOOL - device-to-device transfer test screen. Temporary; " +
                "removed or hidden with the other labs in M7.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
        )
        Text(
            text = "Rotating the phone or leaving this screen cancels the transfer: " +
                "the work runs in this screen's coroutine scope, and there is no " +
                "foreground service yet.",
            style = MaterialTheme.typography.bodySmall,
        )

        // ------------------------------------------------------------- device
        Text(text = "This phone", style = MaterialTheme.typography.titleSmall)
        val ready = services
        // While this screen is open its log, and the run's log file, receive the
        // TLS handshake lines: protocol version and cipher suite.
        DisposableEffect(ready) {
            ready?.setLogSink { line -> append(line) }
            onDispose { ready?.setLogSink(null) }
        }
        if (ready == null) {
            val identityError = TransferLabServices.lastLoadError
            if (identityError == null) {
                Text("Loading the dev identity...")
            } else {
                Text(
                    text = "Android Keystore identity failed: $identityError",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        } else {
            Text("Name: ${ready.localDevice.displayName}")
            LtrText("Device ID: ${ready.identity.deviceId.value}")
            LtrText(
                "Certificate fingerprint: " +
                    shortFingerprint(ready.identity.fingerprint.hex),
            )
            Text(
                text = "Identity: EC P-256 key in the Android Keystore. These values " +
                    "change only on reinstall or clear data.",
                style = MaterialTheme.typography.bodySmall,
            )
        }

        // ------------------------------------------------------ trusted devices
        Text(text = "Trusted devices", style = MaterialTheme.typography.titleSmall)
        if (ready != null && ready.trustResetReason != null) {
            Text(
                text = ready.trustResetReason,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        if (ready == null) {
            Text("Loading...", style = MaterialTheme.typography.bodySmall)
        } else {
            var trustedPeers by remember {
                mutableStateOf<Map<DeviceId, CertificateFingerprint>?>(null)
            }
            var trustedRefresh by remember { mutableStateOf(0) }
            val promptId = ready.pairing.prompt?.requestId
            LaunchedEffect(ready, promptId, trustedRefresh) {
                // A new pin is stored just after the pairing prompt closes, so
                // give that exchange a moment before reading the file again.
                if (promptId == null) delay(200)
                trustedPeers = runCatching { ready.trustStore.trustedPeers() }.getOrNull()
            }
            val peers = trustedPeers
            if (peers == null) {
                Text(
                    text = "Loading trusted devices...",
                    style = MaterialTheme.typography.bodySmall,
                )
            } else if (peers.isEmpty()) {
                Text(
                    text = "No trusted devices yet.",
                    style = MaterialTheme.typography.bodySmall,
                )
            } else {
                peers.forEach { (deviceId, fingerprint) ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            LtrText(
                                text = deviceId.value,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            LtrText(
                                text = fingerprint.hex.take(8),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        TextButton(
                            onClick = {
                                scope.launch {
                                    val forgotten = runCatching {
                                        ready.trustStore.revoke(deviceId)
                                    }.getOrDefault(false)
                                    append(
                                        if (forgotten) {
                                            "Forgot a trusted device."
                                        } else {
                                            "Could not forget the trusted device."
                                        },
                                    )
                                    trustedRefresh++
                                }
                            },
                        ) {
                            Text("Forget")
                        }
                    }
                }
            }
        }

        // --------------------------------------------------------- permission
        LtrText(
            text = "Local network permission: $permissionState",
            style = MaterialTheme.typography.bodyMedium,
        )
        if (Build.VERSION.SDK_INT >= LOCAL_NETWORK_PERMISSION_SDK) {
            OutlinedButton(
                onClick = {
                    permissionLauncher.launch(LOCAL_NETWORK_PERMISSION)
                },
            ) {
                Text("Request local network permission")
            }
        } else {
            Text(
                text = "Android before 17 allows local network TCP without a " +
                    "runtime permission.",
                style = MaterialTheme.typography.bodySmall,
            )
        }

        // ------------------------------------------------------------ receive
        Text(text = "Receive", style = MaterialTheme.typography.titleSmall)
        TransferStatsBlock(panel = receiveState, label = "Receive")
        Text("Destination: $folderLabel")
        Button(
            onClick = { chooseFolder.launch(null) },
            enabled = !receiving && !testsRunning,
        ) {
            Text("Choose destination folder")
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { startReceiving() }, enabled = !receiving && !testsRunning) {
                Text("Start receiving")
            }
            OutlinedButton(onClick = { stopReceiving() }, enabled = receiving) {
                Text("Stop")
            }
        }
        if (receiving && ready != null) {
            val addresses = remember(receiving) { localIpv4Addresses() }
            Text(text = "Peers connect to:", style = MaterialTheme.typography.bodySmall)
            addresses.forEach { address ->
                LtrText(
                    text = "  ${address.interfaceName}: ${address.endpoint}",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            LtrText(
                text = "Receiver Device ID: ${ready.identity.deviceId.value}",
                style = MaterialTheme.typography.bodySmall,
            )
            // Phase 6a: the same addresses, the port and this device's identity as
            // a QR code, so the sender does not type any of it.
            val linkHosts = remember(addresses) {
                addresses.map { address -> address.address }
                    .distinct()
                    .take(ConnectionLink.MAX_HOSTS)
            }
            val linkText = remember(linkHosts, ready) {
                if (linkHosts.isEmpty()) {
                    null
                } else {
                    runCatching {
                        ConnectionLink(
                            deviceId = ready.identity.deviceId,
                            displayName = ready.localDevice.displayName,
                            port = RECEIVE_PORT,
                            hosts = linkHosts,
                        ).encode()
                    }.getOrNull()
                }
            }
            LaunchedEffect(linkText) {
                if (linkText != null) {
                    append(
                        "QR link created for ${linkHosts.joinToString(", ")} " +
                            "port $RECEIVE_PORT (it holds no secrets).",
                    )
                }
            }
            if (linkText == null) {
                Text(
                    text = "No QR code: this phone has no non-loopback IPv4 address.",
                    style = MaterialTheme.typography.bodySmall,
                )
            } else {
                QrConnectCard(
                    linkText = linkText,
                    onCopy = {
                        val clipboard = context.getSystemService(ClipboardManager::class.java)
                        if (clipboard == null) {
                            append("This phone has no clipboard service.")
                        } else {
                            clipboard.setPrimaryClip(
                                ClipData.newPlainText("FluxShare connection", linkText),
                            )
                            append(
                                "Connection text copied to the clipboard " +
                                    "(it holds no secrets).",
                            )
                        }
                    },
                )
            }
        }

        // --------------------------------------------------------------- send
        Text(text = "Send", style = MaterialTheme.typography.titleSmall)
        TransferStatsBlock(panel = sendState, label = "Send")
        // Phase 6a: fill the three fields below from the receiver's QR code, or
        // from the same text pasted in on a phone without a usable camera.
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { scannerOpen = true },
                enabled = !sending && !testsRunning,
            ) {
                Text("Scan QR")
            }
            OutlinedButton(
                onClick = { applyConnectionText(pastedLink, "Pasted text") },
                enabled = !sending && pastedLink.isNotBlank(),
            ) {
                Text("Use pasted link")
            }
        }
        OutlinedTextField(
            value = pastedLink,
            onValueChange = { pastedLink = it },
            label = { Text("Paste connection text") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            enabled = !sending,
        )
        if (scannedName.isNotEmpty()) {
            // The name is the other phone's own claim, not a verified identity;
            // the Device ID is what the TLS handshake checks. Plain Text, not
            // LtrText: the name may be right-to-left and must keep its direction.
            Text(
                text = "Scanned: $scannedName (self-asserted name)",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        if (connectionMessage.isNotEmpty()) {
            Text(
                text = connectionMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
        OutlinedTextField(
            value = peerIp,
            onValueChange = { peerIp = it },
            label = { Text("Receiver IP address") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            enabled = !sending,
        )
        OutlinedTextField(
            value = peerPort,
            onValueChange = { peerPort = it },
            label = { Text("Port") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            enabled = !sending,
        )
        OutlinedTextField(
            value = peerDeviceId,
            onValueChange = { peerDeviceId = it },
            label = { Text("Receiver Device ID (shown on its screen)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            enabled = !sending,
        )
        Button(
            onClick = { chooseFiles.launch(arrayOf("*/*")) },
            enabled = !sending && !testsRunning,
        ) {
            Text("Choose files")
        }
        if (picked.isEmpty()) {
            Text("No files chosen.", style = MaterialTheme.typography.bodySmall)
        }
        picked.forEach { file ->
            Text(
                text = "${file.name} - ${tFormatBytes(file.size)}",
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { startSending() }, enabled = !sending && !testsRunning) {
                Text("Send")
            }
            OutlinedButton(onClick = { cancelSending() }, enabled = sending) {
                Text("Cancel")
            }
        }

        // -------------------------------------------------- diagnostic tests
        DiagnosticTestsSection(
            context = context,
            resolver = resolver,
            destination = treeUri,
            destinationLabel = folderLabel,
            environmentLines = environment,
            labLog = log,
            transferRunning = transferActive,
            ensurePermission = { action -> ensureLocalNetworkPermission(action) },
            onRunningChanged = { running -> testsRunning = running },
        )

        // -------------------------------------------------------------- log
        LogPanel(log = log)
    }

    // ---------------------------------------------------------------- dialogs

    approval.offer?.let { offer ->
        ApprovalDialog(
            offer = offer,
            onDecision = { decision -> approval.decide(decision) },
        )
    }

    if (scannerOpen) {
        QrScannerDialog(
            lifecycleOwner = activity as? LifecycleOwner,
            onDismiss = { scannerOpen = false },
            onLink = { link ->
                scannerOpen = false
                useLink(link, "Scanned QR code")
            },
            onInvalid = { text ->
                append(
                    "Ignored a QR code that is not a FluxShare link " +
                        "[${tOneLine(text, 80)}]",
                )
            },
        )
    }

    services?.pairing?.prompt?.let { prompt ->
        // Keyed by request id, so a new prompt gets a fresh dialog and no state
        // from the prompt it replaced.
        key(prompt.requestId) {
            PairingDialog(
                prompt = prompt,
                onAnswer = { matches ->
                    services?.pairing?.answer(prompt.requestId, matches)
                },
            )
        }
    }
}

/** One picked document, resolved from `OpenableColumns` before sending. */
private class PickedFile(val uri: Uri, val name: String, val size: Long)

/** One log line and its sequence number, which is its key in the lazy list. */
internal class LogLine(val seq: Long, val text: String)

/**
 * The screen's log: bounded, thread-safe and rendered only when it changed.
 *
 * Entries are appended from transfer coroutines on worker threads, so the
 * buffer is synchronized. [lines] is snapshot state: it may be written from any
 * thread and is read only by [LogPanel], which keeps progress ticks from
 * recomposing the rest of the screen.
 *
 * **Two kinds of line.** [append] is for what the tester must see: state
 * changes, errors, results, warnings and the `Log file:` line. [appendVerbose]
 * is for the periodic noise - the throughput samples, the 2 s `[diag]` lines and
 * the environment block - which goes to the file only unless [verbose] is on.
 *
 * Every line also goes to the run's [RunLog] file when one is attached, so the
 * tester can read the log after the app was killed or while the screen is
 * unreadable. [appendScreen] is the file's own way back to the screen (for "log
 * file write failed" style lines) and must not forward to the file again.
 */
internal class LabLog {
    private val lock = Any()
    private val buffer = ArrayList<LogLine>(MAX_LOG_LINES)
    private var nextSeq = 0L

    /** The log file of the run in progress, if any. */
    @Volatile
    var runLog: RunLog? = null

    /**
     * Shows the periodic lines on screen too, the way the lab worked before
     * Phase 7b. Off at every screen start and not saved anywhere, so it applies
     * to the current run only and never changes what the next run prints.
     */
    var verbose: Boolean by mutableStateOf(false)

    var lines: List<LogLine> by mutableStateOf(emptyList())
        private set

    /** A line the tester must see: screen and file. */
    fun append(line: String) {
        appendScreen(line)
        runLog?.append(line)
    }

    /**
     * A periodic line: always in the file, on screen only in verbose mode.
     *
     * Called from worker threads; reading plain snapshot state there is allowed
     * and the write below goes through the same lock as [append].
     */
    fun appendVerbose(line: String) {
        if (verbose) appendScreen(line)
        runLog?.append(line)
    }

    /** Screen only; used by the log file itself to report its own failures. */
    fun appendScreen(line: String) {
        synchronized(lock) {
            buffer.add(LogLine(nextSeq++, line))
            while (buffer.size > MAX_LOG_LINES) buffer.removeAt(0)
            lines = ArrayList(buffer)
        }
    }
}

/** One `(time, bytes)` sample for the rolling speed window. */
private class SpeedSample(val timestampMillis: Long, val bytesTransferred: Long)

/** The numbers shown for one side of the lab, already formatted for display. */
private data class TransferStats(
    val state: TransferState,
    val bytesTransferred: Long,
    val totalBytes: Long,
    val currentBytesPerSecond: Double,
    val averageBytesPerSecond: Double,
    val elapsedMillis: Long,
    val fileName: String?,
) {
    val percent: Int
        get() = if (totalBytes <= 0L) 0 else ((bytesTransferred * 100) / totalBytes).toInt()
}

/**
 * Progress state for one side of the lab.
 *
 * The screen hands this object to [TransferStatsBlock], which reads the
 * properties itself; the root composable never reads them, so a progress update
 * recomposes the stats block and nothing else.
 */
private class TransferPanelState {
    var stats: TransferStats? by mutableStateOf(null)
    var status: String by mutableStateOf("")
    var result: String by mutableStateOf("")

    fun reset(status: String) {
        stats = null
        this.status = status
        result = ""
    }

    fun publish(stats: TransferStats) {
        this.stats = stats
        status = ""
    }
}

/**
 * Turns the per-chunk [TransferProgress] stream into the numbers the stats
 * block shows. Runs on the transfer coroutine, never on the main thread.
 */
private class TransferStatsTracker {
    /** Offered files in transfer order; empty until the manifest is known. */
    var files: List<Pair<String, Long>> = emptyList()

    private val samples = ArrayList<SpeedSample>()
    private var transferringStartedAtMillis = 0L
    private var bytesAtTransferStart = 0L

    fun update(progress: TransferProgress, nowMillis: Long): TransferStats {
        // The average starts at the first TRANSFERRING sample, so the pairing
        // and approval wait never flatters the speed.
        if (progress.state == TransferState.TRANSFERRING && transferringStartedAtMillis == 0L) {
            transferringStartedAtMillis = nowMillis
            bytesAtTransferStart = progress.bytesTransferred
        }
        // Samples are decimated to a few per second: one per 256 KiB chunk would
        // allocate thousands of samples per second for no extra precision.
        if (samples.isEmpty() ||
            nowMillis - samples[samples.size - 1].timestampMillis >= SPEED_SAMPLE_INTERVAL_MILLIS
        ) {
            samples.add(SpeedSample(nowMillis, progress.bytesTransferred))
            // Keep the newest sample still inside the window plus the one before
            // it, which anchors the rate.
            while (samples.size > 2 &&
                nowMillis - samples[1].timestampMillis >= SPEED_WINDOW_MILLIS
            ) {
                samples.removeAt(0)
            }
        }
        val windowMillis = if (samples.isEmpty()) 0L else nowMillis - samples[0].timestampMillis
        val currentBytesPerSecond =
            if (samples.size >= 2 && windowMillis >= MIN_SPEED_WINDOW_MILLIS) {
                (progress.bytesTransferred - samples[0].bytesTransferred) / (windowMillis / 1000.0)
            } else {
                0.0
            }
        val elapsedMillis = if (transferringStartedAtMillis == 0L) {
            0L
        } else {
            nowMillis - transferringStartedAtMillis
        }
        val averageBytesPerSecond = if (elapsedMillis >= MIN_SPEED_WINDOW_MILLIS) {
            (progress.bytesTransferred - bytesAtTransferStart) / (elapsedMillis / 1000.0)
        } else {
            0.0
        }
        return TransferStats(
            state = progress.state,
            bytesTransferred = progress.bytesTransferred,
            totalBytes = progress.totalBytes,
            currentBytesPerSecond = currentBytesPerSecond,
            averageBytesPerSecond = averageBytesPerSecond,
            elapsedMillis = elapsedMillis,
            fileName = currentFileName(files, progress.bytesTransferred),
        )
    }

    /** The file the given cumulative byte count falls into, when it is known. */
    private fun currentFileName(files: List<Pair<String, Long>>, bytes: Long): String? {
        if (files.isEmpty()) return null
        var consumed = 0L
        for ((name, size) in files) {
            if (bytes < consumed + size) return name
            consumed += size
        }
        return files.last().first
    }

    private companion object {
        /** Shortest span that still gives a stable rate. */
        const val MIN_SPEED_WINDOW_MILLIS = 200L

        /** One speed sample per this interval is enough for a 3 second window. */
        const val SPEED_SAMPLE_INTERVAL_MILLIS = 100L
    }
}

/**
 * Decides which progress samples become UI state.
 *
 * A 300 MB file produces a sample every 256 KiB, roughly a thousand per second
 * on a fast link; publishing each one rebuilt a string and recomposed the
 * screen, which is what made it lag more and more. Only a state change, the end
 * of the transfer or a sample at least [intervalMillis] (500 ms, Phase 7b)
 * after the last published one updates the UI.
 */
private class TransferThrottle(
    private val intervalMillis: Long = PROGRESS_UI_INTERVAL_MILLIS,
) {
    private var lastPublishedAtMillis = 0L
    private var lastState: TransferState? = null

    fun shouldPublish(progress: TransferProgress, nowMillis: Long): Boolean {
        val stateChanged = progress.state != lastState
        if (!stateChanged && !progress.state.isFinal() &&
            nowMillis - lastPublishedAtMillis < intervalMillis
        ) {
            return false
        }
        lastPublishedAtMillis = nowMillis
        lastState = progress.state
        return true
    }
}

/**
 * Appends one diagnostics line every [DIAGNOSTICS_INTERVAL_MILLIS] while a
 * transfer runs, then stops.
 *
 * Used heap against the heap limit shows memory growth, the progress counter
 * shows how many samples the transfer produced, and the main-thread probe shows
 * how long the UI thread took to run work posted to it. The tick's own byte count
 * and rate separate "the UI is fine, the transfer stalled" from "everything is
 * slow", and the memory, GC, power and Wi-Fi figures cover the remaining suspects
 * for a stall: memory pressure, a GC storm, battery saver and a weak radio.
 *
 * Every added figure is read through [fact], so an unavailable or restricted API
 * prints `n/a` and can never break the transfer.
 */
private class TransferDiagnostics(
    private val tag: String,
    private val context: Context,
    /** `frames N, >32ms n, >100ms n, worst X ms`; safe to read from a worker. */
    private val jankSummary: () -> String,
    private val append: (String) -> Unit,
) {
    private val itemsSinceTick = AtomicLong(0L)
    private val bytesSoFar = AtomicLong(0L)
    private val mainHandler = Handler(Looper.getMainLooper())

    private var bytesAtLastTick = 0L
    private var lastTickAtMillis = 0L

    /** Counts one received progress sample and keeps the cumulative byte count. */
    fun recordProgress(bytesTransferred: Long) {
        itemsSinceTick.incrementAndGet()
        bytesSoFar.set(bytesTransferred)
    }

    suspend fun tickLoop() {
        lastTickAtMillis = SystemClock.elapsedRealtime()
        try {
            while (true) {
                delay(DIAGNOSTICS_INTERVAL_MILLIS)
                report()
            }
        } finally {
            mainHandler.removeCallbacksAndMessages(null)
        }
    }

    private suspend fun report() {
        val lateMillis = mainThreadDelayMillis()
        val runtime = Runtime.getRuntime()
        val usedMiB = (runtime.totalMemory() - runtime.freeMemory()) / MEBIBYTE
        val maxMiB = runtime.maxMemory() / MEBIBYTE
        val items = itemsSinceTick.getAndSet(0L)

        val now = SystemClock.elapsedRealtime()
        val bytes = bytesSoFar.get()
        val elapsed = if (lastTickAtMillis == 0L) 0L else now - lastTickAtMillis
        val tickBytes = if (bytes >= bytesAtLastTick) bytes - bytesAtLastTick else 0L
        val tickRate = if (elapsed > 0L) tickBytes * 1000.0 / elapsed else 0.0
        bytesAtLastTick = bytes
        lastTickAtMillis = now

        val devices = listOf(
            fact { DeviceFacts.memory(context) },
            fact { DeviceFacts.gc() },
            fact { DeviceFacts.power(context) },
            fact { DeviceFacts.wifi(context) },
        ).joinToString(", ")

        append(
            "[$tag diag] heap $usedMiB/$maxMiB MiB, progress items $items, " +
                "main thread late $lateMillis ms, ${jankSummary()}, " +
                "tick ${labBytes(tickBytes)} (${labSpeed(tickRate)}), $devices",
        )
    }

    /** How long the main thread took to run a probe posted now; -1 when it never ran. */
    private suspend fun mainThreadDelayMillis(): Long {
        val answer = CompletableDeferred<Long>()
        val postedAt = SystemClock.uptimeMillis()
        val posted = mainHandler.post {
            answer.complete(SystemClock.uptimeMillis() - postedAt)
        }
        if (!posted) return -1L
        return withTimeoutOrNull(MAIN_PROBE_TIMEOUT_MILLIS) { answer.await() } ?: -1L
    }
}

/** Reads one diagnostic figure; a failure becomes `n/a` instead of an exception. */
private inline fun fact(block: () -> String): String = try {
    block()
} catch (e: Exception) {
    "n/a"
}

/**
 * Bridges [TransferReceiver]'s suspend approval callback to a dialog. One offer
 * at a time; a second one is rejected instead of queueing.
 */
private class ApprovalGate {
    var offer: IncomingTransfer? by mutableStateOf(null)
        private set

    private val lock = Any()
    private var pending: CompletableDeferred<TransferDecision>? = null

    suspend fun ask(incoming: IncomingTransfer): TransferDecision {
        val answer = CompletableDeferred<TransferDecision>()
        synchronized(lock) {
            if (pending != null) {
                return TransferDecision.Reject("Another offer is already being reviewed.")
            }
            pending = answer
            offer = incoming
        }
        return try {
            answer.await()
        } finally {
            synchronized(lock) {
                pending = null
                offer = null
            }
        }
    }

    fun decide(decision: TransferDecision) {
        val answer = synchronized(lock) { pending } ?: return
        answer.complete(decision)
    }
}

@Composable
private fun ApprovalDialog(offer: IncomingTransfer, onDecision: (TransferDecision) -> Unit) {
    AlertDialog(
        onDismissRequest = { onDecision(TransferDecision.Reject("Dismissed on the receiver.")) },
        title = { Text("Incoming files") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("From: ${offer.peer.displayName} (a name the sender declares itself)")
                LtrText("Device ID: ${offer.peer.id.value}")
                LtrText("Files: ${offer.files.size}, ${tFormatBytes(offer.totalBytes)} in total")
                offer.files.forEach { file ->
                    Text(
                        text = "${file.name} - ${tFormatBytes(file.sizeBytes)}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onDecision(TransferDecision.Accept) }) { Text("Accept") }
        },
        dismissButton = {
            TextButton(
                onClick = { onDecision(TransferDecision.Reject("Declined on the receiver.")) },
            ) {
                Text("Reject")
            }
        },
    )
}

@Composable
private fun PairingDialog(prompt: PairingPrompt, onAnswer: (Boolean) -> Unit) {
    val reason = when (prompt.reason) {
        app.fluxshare.security.PairingReason.NEW_DEVICE ->
            "This phone has not paired with that device before."

        app.fluxshare.security.PairingReason.KNOWN_DEVICE_REPAIR ->
            "This phone knows that device, but it does not know this phone yet."
    }
    AlertDialog(
        onDismissRequest = { onAnswer(false) },
        title = { Text("Compare this code with the other phone") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                // The code is ASCII digits, so it is bidi-neutral: an Arabic (RTL)
                // UI language would otherwise swap the two groups. Force LTR.
                LtrText(
                    text = tGroupedCode(prompt.code.display),
                    style = MaterialTheme.typography.headlineMedium,
                    fontFamily = FontFamily.Monospace,
                )
                LtrText("Device ID: ${prompt.deviceId.value}")
                Text(reason)
                Text("The code must be identical on both phones before you continue.")
            }
        },
        confirmButton = {
            TextButton(onClick = { onAnswer(true) }) { Text("Codes match") }
        },
        dismissButton = {
            TextButton(onClick = { onAnswer(false) }) { Text("Codes do NOT match") }
        },
    )
}

/**
 * Prints codes, ids, addresses and sizes in a forced left-to-right context.
 *
 * Digits, spaces, ':' and '/' are bidi-neutral, so on a phone whose UI language
 * is RTL (Arabic) they inherit the layout direction and come out reordered:
 * "12345 67890" renders as "67890 12345" and the slash in "1.0 MiB / 2.0 MiB"
 * moves. Wrapping the text and pinning `textDirection` keeps the same order on
 * both phones. The string itself is not changed.
 */
@Composable
internal fun LtrText(
    text: String,
    style: TextStyle = MaterialTheme.typography.bodyMedium,
    color: Color = Color.Unspecified,
    fontFamily: FontFamily? = null,
) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Text(
            text = text,
            style = style.copy(textDirection = TextDirection.Ltr),
            color = color,
            fontFamily = fontFamily,
        )
    }
}

/**
 * The stats block for one side of the lab, shown right under its section title.
 *
 * The panel is a parameter and its snapshot state is read here, inside this
 * composable, so a 500 ms progress update recomposes these few lines instead of
 * the whole screen and its log.
 */
@Composable
private fun TransferStatsBlock(panel: TransferPanelState, label: String) {
    val stats = panel.stats
    val status = panel.status
    val result = panel.result
    if (stats == null && status.isEmpty() && result.isEmpty()) return
    Text(text = "$label progress", style = MaterialTheme.typography.titleSmall)
    if (stats == null) {
        if (status.isNotEmpty()) {
            LtrText(text = status, style = MaterialTheme.typography.bodyMedium)
        }
    } else {
        LtrText(text = "State: ${stats.state}", style = MaterialTheme.typography.bodyMedium)
        LtrText(
            text = "${tFormatBytes(stats.bytesTransferred)} / " +
                "${tFormatBytes(stats.totalBytes)} (${stats.percent} %)",
            style = MaterialTheme.typography.bodyMedium,
        )
        LtrText(
            text = "Current: ${tSpeed(stats.currentBytesPerSecond)}   " +
                "Average: ${tSpeed(stats.averageBytesPerSecond)}",
            style = MaterialTheme.typography.bodyMedium,
        )
        LtrText(
            text = "Elapsed: " + String.format(Locale.US, "%.1f s", stats.elapsedMillis / 1000.0),
            style = MaterialTheme.typography.bodyMedium,
        )
        stats.fileName?.let { name ->
            // The name is the peer's text and may be right-to-left.
            Text(text = "File: $name", style = MaterialTheme.typography.bodySmall)
        }
    }
    if (result.isNotEmpty()) {
        LtrText(text = "$label: $result", style = MaterialTheme.typography.bodyMedium)
    }
}

/**
 * The log: the last [MAX_LOG_RENDERED_LINES] lines, one row each, in a lazy list
 * of fixed height.
 *
 * Before Phase 7b the tail was joined into one string and laid out as one wide
 * monospace block on every append, so each new line re-measured up to 200 lines
 * of text on the main thread while a transfer was already loading the UI thread.
 * A [LazyColumn] only lays out the visible rows, and a new line adds one row
 * instead of a whole parallax of text.
 *
 * [LabLog.verbose] is read here, not in the screen root, so the checkbox only
 * recomposes this panel. Lines are monospace and left-to-right (digits, sizes
 * and addresses would otherwise reorder on an RTL phone).
 */
@Composable
private fun LogPanel(log: LabLog) {
    Text(text = "Log", style = MaterialTheme.typography.titleSmall)
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Checkbox(
            checked = log.verbose,
            onCheckedChange = { checked -> log.verbose = checked },
        )
        Text(
            text = "Show verbose log on screen (samples, diags, environment; " +
                "this run only)",
            style = MaterialTheme.typography.bodySmall,
        )
    }
    val lines = log.lines
    if (lines.isEmpty()) {
        Text("(empty)", style = MaterialTheme.typography.bodySmall)
        return
    }
    val shown = remember(lines) {
        if (lines.size <= MAX_LOG_RENDERED_LINES) {
            lines
        } else {
            lines.subList(lines.size - MAX_LOG_RENDERED_LINES, lines.size)
        }
    }
    val listState = rememberLazyListState()
    LaunchedEffect(shown.lastOrNull()?.seq) {
        if (shown.isNotEmpty()) listState.scrollToItem(shown.lastIndex)
    }
    LazyColumn(
        modifier = Modifier
            .fillMaxWidth()
            .height(LOG_PANEL_HEIGHT),
        state = listState,
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        itemsIndexed(shown, key = { _, line -> line.seq }) { _, line ->
            LtrText(
                text = line.text,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
        }
    }
}

// ------------------------------------------------------------------- helpers

private val LocalAddress.endpoint: String get() = "$address:$RECEIVE_PORT"

private fun TransferState.isFinal(): Boolean =
    this == TransferState.COMPLETED ||
        this == TransferState.FAILED ||
        this == TransferState.CANCELLED

private fun hasLocalNetworkPermission(context: Context): Boolean = try {
    context.checkSelfPermission(LOCAL_NETWORK_PERMISSION) == PackageManager.PERMISSION_GRANTED
} catch (e: Exception) {
    false
}

private fun localNetworkPermissionText(context: Context): String = when {
    Build.VERSION.SDK_INT < LOCAL_NETWORK_PERMISSION_SDK -> "not required (SDK < 37)"
    hasLocalNetworkPermission(context) -> "granted"
    else -> "denied"
}

/** Prints the environment once, at the top of the log. */
private fun environmentLines(): List<String> {
    val lines = mutableListOf<String>()
    lines += "=== Environment ==="
    lines += "Build.MODEL: ${Build.MODEL}"
    lines += "Android SDK: ${Build.VERSION.SDK_INT} (${Build.VERSION.RELEASE})"
    try {
        val context = SSLContext.getInstance("TLS")
        context.init(null, null, null)
        val engine = context.createSSLEngine()
        lines += "SSLContext \"TLS\" supported protocols: " +
            engine.supportedProtocols.joinToString(", ")
        lines += "SSLContext \"TLS\" enabled cipher suites: " +
            engine.enabledCipherSuites.joinToString(", ")
    } catch (e: Exception) {
        lines += "Could not read the TLS defaults: ${tDescribe(e)}"
    }
    return lines
}

/** `123 456 7890` → `12345 67890`, as the checklist describes it. */
private fun tGroupedCode(display: String): String {
    val digits = display.replace(" ", "")
    if (digits.length != 10) return display
    return digits.substring(0, 5) + " " + digits.substring(5)
}

private fun tSpeed(bytesPerSecond: Double): String =
    String.format(Locale.US, "%.1f MB/s", bytesPerSecond / 1_000_000.0)

private fun tResult(state: TransferState, bytes: Long, elapsedMillis: Long): String {
    val outcome = when (state) {
        TransferState.COMPLETED -> "COMPLETED"
        TransferState.FAILED -> "FAILED"
        TransferState.CANCELLED -> "CANCELLED"
        else -> state.name
    }
    return "$outcome - ${tFormatBytes(bytes)} in " +
        String.format(Locale.US, "%.1f s", elapsedMillis / 1000.0) +
        tRate(bytes, elapsedMillis)
}

private fun tRate(bytes: Long, elapsedMillis: Long): String {
    if (elapsedMillis < 500L || bytes <= 0L) return ""
    val megabytesPerSecond = bytes / 1_000_000.0 / (elapsedMillis / 1000.0)
    return String.format(Locale.US, " (%.1f MB/s)", megabytesPerSecond)
}

/** Maps a failure onto a sentence a tester can act on. */
private fun tErrorText(error: Throwable): String = when (error) {
    is FluxShareError.NetworkUnavailable -> "No usable network."
    is FluxShareError.PeerUnavailable ->
        "The other phone is not reachable: check Wi-Fi, the IP address and the port."

    is FluxShareError.TransferRejected -> "The other phone rejected the transfer."
    is FluxShareError.SecurityFailure ->
        "The secure channel failed: pairing was declined, the codes did not match " +
            "or the exchange timed out."

    is FluxShareError.PeerIdentityChanged ->
        "This device's identity changed (reinstalled, or possibly someone else). " +
            "To continue, forget the device in \"Trusted devices\" and pair again."
    is FluxShareError.StorageUnavailable ->
        "Storage failed: check the destination folder and its permission."
    is FluxShareError.ProtocolViolation -> error.message ?: "Protocol violation."
    is FluxShareError.Unexpected -> error.message ?: "Unexpected failure."
    else -> "${error.javaClass.simpleName}: ${error.message}"
}

private fun tDescribe(error: Throwable): String =
    "${error.javaClass.simpleName}: ${error.message}"

/**
 * A separate log line for a changed peer identity.
 *
 * The pin was compared before any pairing message was sent, so the session was
 * refused and the old pin is still in place; the line names the device so the
 * tester knows which entry to forget.
 */
private fun tIdentityChangedLine(error: FluxShareError.PeerIdentityChanged): String =
    "Peer identity changed for ${error.deviceId.value}: the connection was refused " +
        "and the pinned fingerprint was kept. Forget that device in \"Trusted devices\" " +
        "and pair again."

/** Keeps scanned text on one short log line: no huge blobs, no line breaks. */
private fun tOneLine(text: String, limit: Int): String =
    text.replace(WHITESPACE, " ").trim().take(limit)

private val WHITESPACE = Regex("\\s+")

/** Reads display name and size of a picked document; `null` when incomplete. */
private fun readPickedFile(resolver: ContentResolver, uri: Uri): PickedFile? {
    val projection = arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
    return try {
        resolver.query(uri, projection, null, null, null)?.use { cursor ->
            if (!cursor.moveToFirst()) return null
            val name = cursor.getString(0) ?: return null
            if (cursor.isNull(1)) return null
            val size = cursor.getLong(1)
            if (size < 0L) return null
            PickedFile(uri, name, size)
        }
    } catch (e: Exception) {
        null
    }
}

private fun tFormatBytes(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KiB", bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L ->
        String.format(Locale.US, "%.1f MiB", bytes / (1024.0 * 1024.0))

    else -> String.format(Locale.US, "%.2f GiB", bytes / (1024.0 * 1024.0 * 1024.0))
}
