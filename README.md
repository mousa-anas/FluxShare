# FluxShare

A fast, free and open-source file sharing app for Android.

## Features

- Adaptive file transfer
- Automatic connection discovery
- Fast local network transfers
- Secure file sharing
- Lightweight native Android application

## Technology

- Kotlin
- Jetpack Compose
- Android SDK

## Phase 1: transport and protocol

Phase 1 adds a transport-independent protocol layer and a working TCP transport. Android UI, discovery, pairing, encryption and the foreground service are intentionally **not** part of this phase.

### Modules

- `:protocol` - FluxShare framing and codec, manifest encoding and validation, incremental SHA-256.
- `:transport` - `TcpTransport`, `TcpTransportListener` and `TcpTransportSession`, tuned for bulk transfer (Nagle disabled, larger socket buffers).

`TcpTransportSession.close()` is an emergency close: it closes the socket and does not flush. Every successful `write` flushes its bytes before it returns, so a close never waits behind a blocked write. A write that waits on a peer which stopped reading ends with `PeerUnavailable` once the session is closed.

### Wire format (protocol version 1)

Every frame is a 12-byte header followed by a payload:

```
magic "FLXS" | version (u8) | type (u8) | flags (u16) | payload length (u32) | payload
```

Payloads are capped at 8 MiB. Frame types: `HELLO`, `MANIFEST`, `MANIFEST_RESPONSE`, `DATA`, `FILE_DIGEST`, `ERROR`, `TRANSFER_COMPLETE`. Every field is length-prefixed and bounds-checked; invalid UTF-8, unknown types, unknown flags and truncated or oversized frames are rejected as `FluxShareError.ProtocolViolation`.

`TRANSFER_COMPLETE` carries the transfer identifier and confirms that the receiver verified every file. The sender reports success only after it arrives; a session that closes after the last `FILE_DIGEST` without it counts as a failure.

Manifests describe flat file names only. Absolute paths, path separators, `.`/`..`, control characters, non-portable Windows characters, Windows reserved device names, duplicates (case-insensitive and Unicode-normalized) and size overflow are rejected so a receiver can never be tricked into writing outside its destination directory.

### Limitations

- Phase 1 shipped TCP sessions without encryption or authentication. That was a Phase 1 scope limit only: as of Phase 3 every transfer runs over an authenticated, encrypted TLS session (see below), and the transfer engines have no plaintext path.
- `HELLO` identities are self-asserted; there is no pairing or device verification yet.
- No compression, resumption, keepalive, or application-level flow control beyond TCP.
- Directories and nested paths are not supported in manifests.
- Only the JVM-side TCP transport exists; Android integration (foreground service, discovery) comes later.
- The `:transfer` module implements the sender and receiver engines, but the app UI does not drive them yet; they are currently exercised by JVM tests.

## Phase 3: authenticated and encrypted sessions

The `:security` module wraps a raw `TransportSession` in JDK TLS (`SSLEngine`) with mutual authentication based on self-signed X.509 identities. It implements no cryptography of its own; Bouncy Castle is used only to encode identity certificates.

- Each device has an ECDSA P-256 self-signed certificate that carries its `DeviceId` in a `fluxshare:device:<id>` SAN and is identified by the SHA-256 fingerprint of its DER encoding.
- Peers are pinned by fingerprint. A known device presenting a different certificate fails hard (`PeerIdentityChanged`). An unknown device is paired with a commit-reveal short authentication string (SAS): each side contributes a fresh 32-byte nonce (the connecting side commits to its nonce before seeing the peer's), and the ten-digit code binds both fingerprints and both nonces. Both devices must confirm the same code, including one that already trusts the peer (`PairingReason.KNOWN_DEVICE_REPAIR`), so one-way trust cannot be exploited from the trusting side; a decline on either side fails both with `SecurityFailure`. Scanning a `fluxshare://pair?id=<deviceId>&fp=<hex>` link remains the stronger path because it pins the fingerprint out of band.
- Mutual TLS: the server requires a client certificate. Only TLS 1.3 and TLS 1.2 with AEAD suites are enabled. Trust is decided after the handshake and before any application data is exchanged.
- The transfer engines are wired to `:security` and secure by default. `DefaultTransferEngine` and `TransferReceiver` require a `SessionSecurity`; there is no constructor, flag or fallback that sends file content in the clear. A sender authenticates the expected peer before writing `HELLO`; the receiver authenticates the accepted session before reading a single frame.
- The protocol `HELLO` identity is bound to the certificate: the sender always announces the certificate's `DeviceId`, and the receiver fails with `PROTOCOL_VIOLATION` when `HELLO` names a different device than TLS proved. The device display name in `HELLO` is self-asserted, untrusted text; it is control-character stripped and length-limited before it reaches the approval UI.
- Security failures (`SecurityFailure`, `PeerIdentityChanged`, `PeerUnavailable`) end the transfer as `FAILED` with the original error and close the session; nothing falls back to an insecure transport.
- The receiver keeps listening. A connection that fails before a valid, authenticated `HELLO` (security failure, TLS handshake or handshake-read timeout, malformed pre-`HELLO` frame, disconnect, or a `HELLO` naming a device other than the certificate's) is dropped and closed, and the next connection is accepted: one broken device can no longer end a receiving session. `maxDroppedConnections` (default 20) tunes that budget; past it the receiver still keeps listening and pauses 250 ms before accepting the next connection, so a flood of bad connections costs time but never ends a receiving session. `onConnectionDropped` is called for each. Connections are handled one at a time, so a slow unauthenticated peer can hold the receiver for up to the handshake timeout (a slowloris) — shorten that timeout or keep the port on a trusted network.
- Every frame write is bounded by `dataIdleTimeoutMillis`: the sender's `HELLO`, `MANIFEST`, `DATA` and `FILE_DIGEST`, and the receiver's `MANIFEST_RESPONSE`, `TRANSFER_COMPLETE` and `ERROR`. A peer that stops reading therefore closes the session and fails with `PeerUnavailable` instead of stalling the transfer. Error frames are only ever sent through an authenticated `SecureSession`, never through the raw pre-authentication session.

- The app sets `android:allowBackup="false"`, so the device identity and its certificate are never copied into a cloud or transfer backup. Keystore work (M5) replaces this policy with a key that cannot be exported at all.
- Pins persist: `FilePeerTrustStore` keeps trusted devices in a binary file, `trusted-peers.bin` in the app-private `context.filesDir` on Android (a `java.nio.file.Path` chosen by the caller on the JVM). Every trust or revoke rewrites the whole file atomically, and a failed write leaves the old file and the in-memory state unchanged. A corrupt, truncated or unknown-version file (or one over 4 MiB or 10,000 entries) is moved to `<name>.corrupt` and the store starts empty, so the peer simply pairs again. The file never goes to shared storage or logs. Format version 2 adds an HMAC-SHA256 tag from a key the Android Keystore holds (`AndroidKeystoreIntegrityProtector`); a tagged file that does not verify is also moved aside, so an edited pin cannot be trusted. Version 1 files are read once and rewritten as version 2.

The pairing code cannot be precomputed from the public fingerprints: an attacker would have to fix a nonce before seeing the victim's, and the peer's fresh nonce is what the code depends on. It still relies on the user comparing ten digits, so a pairing link (QR) scanned from the other device is the stronger path. Pairing prompts for a new device are rate limited and only one may be pending at a time.

See [`security/README.md`](security/README.md) for the threat model and design.

### Tests

Focused JVM tests live in `protocol/src/test`, `transport/src/test`, `security/src/test` and `transfer/src/test` and run with `./gradlew :protocol:test :transport:test :security:test :transfer:test`.

## Phase 4a: storage semantics (JVM)

The `:storage` module now has a two-phase sink, a name sanitizer and a `java.nio` directory provider. Android SAF is Phase 4b below; this phase is JVM only.

- **A sink is not a file.** `FileSink` no longer has `close()`. Content is staged and only becomes visible when `commit()` succeeds; `abort()` throws the staged content away. A sink that was neither committed nor aborted must never leave a visible final file. Both calls are idempotent, release their resources, and `abort()` after `commit()` is a no-op. `commit()` returns the `TransferFile` as finally stored, because the name can change.
- **Per-file commit.** `TransferReceiver` commits each file after its size and SHA-256 (and the manifest digest) are verified, before it sends `TRANSFER_COMPLETE`. Files committed earlier in a transfer stay when a later file fails; only the in-progress file is aborted, on every failure, timeout, disconnect, end of stream, cancellation and protocol violation. The abort runs under `NonCancellable` so cleanup still happens in an already cancelled coroutine, and an abort error never masks the original failure. A zero-byte file is committed as an empty file.
- **`LocalDirectoryStorageProvider`.** Files are staged in a short random `.fluxshare-<16 hex>.part` file in the destination directory (`CREATE_NEW`, and independent of the final name, so a 255-byte name cannot overflow the temporary one), then forced to disk with `FileChannel.force(true)`. On commit the final name is first reserved atomically with `CREATE_NEW`: an occupied name (a file, a directory or a symlink) fails the reservation and the next candidate is tried, so two concurrent commits can never hold the same name. The `.part` file is then moved over that empty reservation with `REPLACE_EXISTING` (`ATOMIC_MOVE` where supported) — replacing only ever hits this commit's own placeholder. A crash between reservation and move can leave an empty placeholder, and a later commit then chooses `name (n).ext` rather than overwriting it. A taken name becomes `name (1).ext`, `name (2).ext`, ... up to a bound, with the base shortened so the result still fits 255 UTF-8 bytes; after the bound the commit fails with `StorageUnavailable`, and a failed move deletes both the placeholder and the staged file. Resolved paths must stay directly in the root, and a symlink at the target is never followed. The provider is root-bound for sending too: a handle outside the root, or a symlink, is refused. Blocking I/O runs on an injectable `Dispatchers.IO`, and `IOException`s are mapped to `StorageUnavailable`.
- **File names.** `FileNameSanitizer` uses a replace-and-continue policy: NFC normalization, trim leading/trailing spaces and dots, replace path separators, NUL, control characters and `< > : " | ? *` with `_`, collapse `..`, prefix Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`) with `_`, and cut to 255 UTF-8 bytes while keeping the extension. Only a name with nothing usable left is rejected.
- **Not covered:** Android SAF/content URIs (Phase 4b below), resume, and deleting an abandoned `.part` file without calling `abort()`.

## Phase 4b: Android storage (SAF)

The `:storage-android` module adds `SafStorageProvider`, a `StorageProvider` bound to one Storage Access Framework tree, plus a dev-only **Storage Lab** screen in `:app` for testing it on a phone. It uses `ContentResolver`/`DocumentsContract` directly (no third-party document library) and needs no manifest permission: access comes from the tree grant the user picks, which `:app` persists with `takePersistableUriPermission` and re-validates on startup.

**Strategies.** `createSink` sanitizes the name with the same `FileNameSanitizer` policy as the JVM provider and creates a staging document named `.fluxshare-<16 hex>.part`, falling back to `fluxshare-<16 hex>.part` when a provider rejects a hidden name.

- `RENAME_ON_COMMIT` (preferred, used when the provider reports `FLAG_SUPPORTS_RENAME`): the content is written to the staging document and only renamed to the final `name (n).ext` at commit. The final name therefore only ever appears complete, a cancel deletes the staging document instead of leaving junk, and the name the provider actually stored is read back afterwards, because providers may adjust it.
- `DIRECT_WRITE` (fallback for providers that cannot rename, e.g. some cloud and USB providers): the document is created at its final name and written in place, so **a partial file is visible** in the folder until commit finishes or abort deletes it. A crash or process death in this mode leaves a truncated file behind.

`renameDocument` reports `null` for any failure, not only for a name collision, so a failed rename is retried with the next `name (n).ext` candidate only when that name now exists in the folder (a collision created after the sink listed it); any other failure fails the commit immediately instead of burning through the candidate bound. The Uri the document was renamed to is remembered, so if reading the renamed document back fails, cleanup deletes the renamed (complete) document rather than the stale staging Uri.

Both modes run every binder call on an injectable `Dispatchers.IO`. A failed commit deletes the document and returns `StorageUnavailable`; `abort()` is idempotent, safe after commit, and runs under `NonCancellable`. All platform exceptions are mapped to `StorageUnavailable`, and a missing persisted read+write grant fails every operation.

**Not covered (M4b):** the provider is UNVERIFIED on a real device (no emulator or Robolectric in CI; the JVM cannot run SAF), unknown-size sources are rejected rather than guessed, folder transfer is still not supported, and Android 8.0-9.0 (API 26-28) provider behaviour has not been tested. The Storage Lab does not survive rotation: rotating cancels the copy and aborts the sink.

### Manual test checklist (Storage Lab)

Open the app, tap **Open Storage Lab (dev tool)**, pick a destination folder, then a file.

1. **Small file** - Copy a small text file: `MATCH` appears and the folder holds exactly one file with the expected name.
2. **Large file (> 1 GB)** - Copy a video: progress advances, the app stays responsive, and the reported MB/s is plausible; the digest comparison must still match.
3. **Same name twice** - Copy the same file twice: the second copy is stored as `name (1).ext`, and both files exist with the right content.
4. **Cancel mid-copy** - Cancel a large copy, then tap **List folder**: no `.part` or `fluxshare-*.part` document and no partial file is left.
5. **Arabic characters and spaces** - Copy a file named with Arabic letters and spaces: the stored name keeps them and the copy matches.
6. **Internal storage vs SD card/USB** - Repeat 1 and 4 for each volume: internal storage, SD card and USB OTG if available (external providers may take the `DIRECT_WRITE` path).
7. **Cloud folder** - Repeat 1 in a Google Drive or other cloud folder if available: expect a slower copy, and note whether it used `RENAME_ON_COMMIT` or `DIRECT_WRITE`.
8. **Revoked permission or deleted folder** - Revoke the grant (or delete the folder) in system settings, then Copy: a clean `StorageUnavailable` error in the log, no crash.
9. **Rotate during a copy** - Rotate the phone mid-copy: the copy is cancelled, the sink is aborted, and no staging document remains.
10. **Kill the app mid-copy** - Force-stop the app during a large copy, then inspect the folder on a PC or with a file manager: record what is left (a `.part` document in `RENAME_ON_COMMIT`, a truncated final file in `DIRECT_WRITE`).

## Phase 5a: Transfer Lab (two phones)

A dev-only screen in `:app` that sends a real file from one phone to another over the local network, using the production stack: the `TcpTransport` listener, `DefaultSessionSecurity` (TLS 1.3/1.2 with pinned self-signed identities and the commit-reveal pairing code), `TransferReceiver`/`DefaultTransferEngine` and SAF storage. Open it from **Open Transfer Lab (dev tool)** on the home screen.

**What it proves:** two independently installed APKs, each with its own identity, can pair by comparing a ten-digit code, exchange a file over TLS, verify its SHA-256 and land it in the receiver's chosen folder, with throughput shown on both screens and no leftover staging document when the transfer is cancelled.

**What it does not prove:**

- No discovery: the sender types the IP address, the port and the receiver's Device ID by hand.
- No Android Keystore identity. The lab identity is a PKCS#12 file in `context.filesDir` whose random password sits in `SharedPreferences` — **DEV ONLY**; the real Keystore-backed identity is milestone M5.
- Trusted peers persist in `trusted-peers.bin` in the app's private `context.filesDir` (`FilePeerTrustStore`), so pairing survives an app restart. The Transfer Lab shows a **Trusted devices** list with a **Forget** button. The file carries an HMAC-SHA256 tag from an Android Keystore key, so a local edit is detected and the list is reset with a "pair again" message.
- Foreground only: there is no foreground service in this phase, so leaving the app can kill the transfer.
- Nothing here is verified on Android below API 26-28 or above the phones actually used below. The Android side of this phase is UNVERIFIED until CI builds it and it runs on two phones.
- The screen does not survive rotation: rotating cancels the transfer (the receiver still aborts its sink).
- The negotiated TLS protocol/cipher is not printed: reading it needs a `:security` change, which this phase does not make. The log prints the `SSLContext` supported protocols and enabled cipher suites instead.

### Local network permission (Android 17 / targetSdk 37)

The manifest declares `INTERNET` and `ACCESS_LOCAL_NETWORK`. Android 17 blocks local-network TCP, inbound and outbound, for apps targeting SDK 37 until `ACCESS_LOCAL_NETWORK` is granted, so the screen shows `Local network permission: granted / denied / not required (SDK < 37)` and asks for it before **Start receiving** or **Send**. On SDK < 37 it requests nothing. A denied permission means the transfer does not start and the log says why.

### Manual checklist (Transfer Lab, two phones)

1. Put both phones on the same Wi-Fi and install the same APK on both.
2. Phone B: **Open Transfer Lab (dev tool)**, choose a destination folder, press **Start receiving**, and note the `IP:48484` line and the receiver Device ID.
3. Phone A: type that IP and port (48484 by default) and the receiver Device ID, choose a small file, press **Send**.
4. Both phones show a code: compare them, press **Codes match** on both, then **Accept** on the receiver.
5. The transfer completes, the file appears in B's folder, and both screens report MB/s.
6. Send again: expect **no** pairing prompt (the trust store still holds the pin).
7. Send a large file (> 1 GB) and note the MB/s on both phones.
8. Cancel from the sender mid-transfer: the receiver fails cleanly and no staging document is left.
9. Cancel from the receiver mid-transfer: the sender fails cleanly and no staging document is left.
10. Press **Codes do NOT match** on one side: both sides must fail cleanly (`SecurityFailure` in both logs).
11. Switch Wi-Fi off on one phone mid-transfer: clean error, and no leftover staging document in B's folder.
12. On an Android 17 phone: deny the local-network permission once and confirm a clear message; grant it and continue.

## Diagnostic tests and log files (Phase 5d)

A real 361 MB transfer between an older phone (receiver, 4 GB RAM) and a newer one started normally, then collapsed to 0.1 and 0.0 MB/s after about 100 MB and never finished. The sender's own numbers said the UI was fine (`progress items 0`, main thread late 0-1 ms, heap ~200/384 MiB): the transfer itself had stalled. The suspect list was the Wi-Fi link, TLS/SHA-256 CPU cost on the old phone, the SAF write path, memory/GC pressure and power management. This phase adds the tools that separate them.

### The three tests

Open **Open Transfer Lab (dev tool)** and scroll to **Diagnostic tests (DEV TOOL)**. Each test shows the same stats block as a transfer (state, MiB done/total, current MB/s, average MB/s, elapsed) and writes its own log file. Each can be cancelled, keeps the screen on while it runs, and logs errors with the exception class and message.

**A1. Network test - raw TCP, no TLS, no protocol, no files.** Plain English: does the radio itself slow down?

- On one phone press **Start network test server**: it listens on TCP port 48485 (the lab's transfer port is 48484, so the two never collide), accepts one connection, discards the bytes and replies with an 8-byte big-endian count of what it received. Idle read timeout 30 s, at most 4 GiB counted.
- On the other phone type the server's IP address and port 48485, choose 100 MiB, 512 MiB or 1 GiB and press **Run network test**. It sends that many bytes from one reusable 256 KiB buffer filled once with random bytes, closes its output side, reads the 8-byte reply and compares the two counts.
- If this test also collapses at ~100 MB, the link or the phone's TCP stack is the cause; the app's TLS, framing, hashing and storage are not involved.

**A2. CPU and crypto test - no network.** Plain English: can this phone's CPU keep up with the link?

It measures SHA-256 (the integrity check every transfer performs) and AES-128-GCM encryption with a fresh 12-byte IV per 256 KiB chunk (the shape of every TLS record), each over 256 MiB, on a reused buffer. Compare its MB/s with the transfer's: if the link test reaches 15 MB/s but this reaches 4 MB/s, the old phone's CPU is the bottleneck.

**A3. Disk write test - no network.** Plain English: is writing into the destination folder slow?

It needs the persisted destination folder. It writes random data through the same `SafStorageProvider` sink the receiver uses, in 256 KiB chunks, then calls `abort()` and lists the folder again to prove that nothing was left behind (the result is in the log). If the network test is fast and this is slow, the document provider or the storage path is the cause.

### Reading the throughput samples

Every test and every transfer records a throughput sample once a second:

```
[00:41.002] [network-test.send sample] 9.84 MiB/s in the last 1.0 s (9.8 MiB moved, 402.1 MiB total)
```

These samples go to the log file only (Phase 7b), so the screen stays light; tick **Show verbose log on screen** to see them live. Read them as a time series: a healthy link gives a flat band of samples. A collapse looks like a run of samples at 0.1 then 0.0 MiB/s, and the first such line's `[mm:ss.mmm]` stamp is the moment the problem starts. The environment block at the top of each log and the 2-second `[diag]` lines (heap, progress items, main-thread lateness, bytes moved in the tick, available memory, GC count and time, battery saver, thermal status, Wi-Fi RSSI/link speed/frequency) show what the phone was doing at that moment.

At the end of every run the log gets a summary block: result, total bytes, elapsed time, average MB/s, the minimum and maximum per-second rate, how many seconds were below 0.2 MiB/s and when the first one was.

### Where log files are written

Every line is kept in memory and written to a file, so a log survives the app being killed by an ANR. The screen shows the last 40 lines, and only the lines a tester must see (state changes, errors, results, warnings and `Log file:`) unless verbose mode is on - see the next section.

| Run | File name |
| --- | --- |
| Sending a transfer | `<first file name>.send.log.txt` |
| Receiving a transfer | `<first file name>.recv.log.txt` |
| Network test | `network-test.send.log.txt` / `network-test.recv.log.txt` |
| CPU test | `cpu-test.log.txt` |
| Disk test | `disk-test.log.txt` |

- With several files in one transfer the base name gets `+N`, e.g. `holiday.mp4+2.send.log.txt` for three files.
- The base name is sanitized with `FileNameSanitizer` and the whole name is capped at 100 UTF-8 bytes, keeping `.log.txt` at the end.
- A run that ends before any offer arrives is named `receiver-session.recv.log.txt`.
- The file goes into the persisted destination folder when the lab has one (the same SAF tree as received files), otherwise into the app's own folder, and the screen prints `Log file: <name> (saved in <folder>)`.
- An existing name gets a counter before the suffix (`report.pdf (1).recv.log.txt`); an older log is never overwritten.
- The file is rewritten in full (`wt`) at most every 2 s and at every state change, so the copy on disk is always complete. It is capped at 2 MiB: the first 200 lines are always kept, the oldest lines after them are dropped, and a single `[log truncated: N lines dropped]` line records how many went.
- All file work happens on a background dispatcher inside `try`/`catch`; a failure prints `log file write failed: ...` once on screen and never slows or fails a transfer.
- No pairing code, key material, password, certificate or Wi-Fi SSID/BSSID is ever written. No log leaves the phone automatically.

## QR connection (Phase 6a)

Typing the receiver's address, port and Device ID by hand is gone. Once **Start receiving** is pressed, the receiver shows a QR code under the address lines, plus a **Copy connection text** button. On the sending phone, **Scan QR** opens the camera and fills **Receiver IP address**, **Port** and **Receiver Device ID** from it; **Paste connection text** does the same on a phone without a usable camera. The manual fields still work exactly as before.

### Link format

```
fluxshare://connect?v=1&id=<DeviceId>&n=<display name>&p=<port>&h=<ip1,ip2,...>
```

- `id` and `n` are percent-encoded UTF-8, so an Arabic model name or a character like `&`, `=`, `%` or `+` survives the round trip.
- `p` is the listening port (48484); `h` is one to eight dotted-quad IPv4 literals: every non-loopback IPv4 address the receiver already showed, in order.
- Parsing is strict: exactly `fluxshare://connect`, `v=1`, a non-blank Device ID, a port in 1..65535, one to eight IPv4 literals (**no host names, no IPv6, no DNS lookup** - the addresses are parsed by hand), a display name of at most 64 characters with control characters removed, and at most 512 characters of link text. Unknown parameters are ignored; a repeated known parameter is rejected.
- The codec is pure JVM code in `:discovery` (`ConnectionLink`), with its own JVM tests. Nothing in `:security`, `:transfer`, `:transport` or `:protocol` changed, and the wire protocol and pairing algorithm are untouched.

### What it proves, and what it does not

It proves that scanning removes the typing: the three fields come from the receiver's own screen, and the sender dials the listed addresses in order (plain TCP connect, 2 s timeout each, no data sent) and keeps the first that answers.

It carries **no secret**: the Device ID, the display name, the port and the local addresses are printed on the receiver's screen already, so logging and copying the link is safe. It does not authenticate anybody: the Device ID in the link is only a hint, and the existing TLS/identity check still rejects a peer whose certificate carries a different Device ID. The ten-digit pairing code is still compared by both people, so **the QR code does not replace that comparison yet** - a future security review may allow a scannable code to stand in for it, but this phase does not. It adds no discovery either: the address comes from the QR code, not from the network.

Scanner details: CameraX `Preview` plus `ImageAnalysis` (`STRATEGY_KEEP_ONLY_LATEST`, 640x480) feed ZXing's `MultiFormatReader` restricted to `QR_CODE`. The frame's Y plane is copied with its real `rowStride`; only `width` bytes are taken from the last row, because the plane buffer can end there. The frame is turned upright with `rotationDegrees` (the unturned frame is tried too, in case the device reports the wrong rotation). Only text this build's codec accepts closes the scanner; any other code is ignored with one log line (first 80 characters) and a sentence on screen. The camera is unbound when the scanner closes, and nothing keeps scanning after the first valid link. `CAMERA` is requested at scan time; denying it leaves the paste field as the way forward, and a phone without a camera still installs the app (`android.hardware.camera` is `required="false"`).

### Manual checklist (QR connection)

1. Phone B: **Start receiving**. A QR code appears under the address lines and the log says `QR link created for ... port 48484 (it holds no secrets)`.
2. Phone A: **Scan QR**, allow the camera, point it at B's screen. B's name, port and Device ID appear, plus `Scanned: <name> (self-asserted name)`.
3. The log shows `Probe <address>:48484 - connected` for the address that answered, then `Using <address>:48484`.
4. **Send**: the transfer and the pairing behave exactly as they do without the QR code.
5. Scan a QR code that is not a FluxShare link: the scanner stays open, the screen says why, the log gets one line of at most 80 characters.
6. Press **Copy connection text** on B, paste it into A's **Paste connection text**, press **Use pasted link**: the same three fields are filled.
7. Turn B's Wi-Fi off: the log says `No listed address answered (...)`, the first address stays in the field, and **Send** fails with the usual clean error.
8. Deny the camera permission once: a clear message, no crash, the paste field still works.
9. Press **Stop** while the QR code is shown: the code disappears with the rest of the address block.

## Light Transfer Lab while a transfer runs (Phase 7b)

The transfer no longer allocates per chunk (Phase 7a), but the screen still stuttered while a 909 MiB transfer ran: the main thread was late by up to ~150 ms. The cause was in `:app` only; the transfer path, the wire format and the security code are unchanged.

### On screen versus file only

| Line | Screen | Log file |
| --- | --- | --- |
| State changes (`Receive state: TRANSFERRING`), errors, results, warnings, `Log file:` | yes | yes |
| `[... sample]` throughput samples (one per second) | no | yes |
| `[send diag]` / `[receive diag]` / `[test diag]` (one per 2 s) | no | yes |
| The environment block at the start (model, SDK, TLS protocols, cipher suites) | no | yes |

**Show verbose log on screen** puts the file-only lines on screen too, the way the lab worked before. It starts OFF at every screen start and is not saved, so it applies to the current run only and never changes what the next run prints.

### The log panel

The on-screen log is a `LazyColumn` with a fixed height of 220 dp and one row per line, up to the last 40 lines, with the line's own sequence number as its key. Before, the whole tail was joined into one string and laid out as one wide monospace block on every append, so one new line re-measured up to 200 lines of text on the main thread. Now a new line adds one row. Lines stay monospace and are forced left-to-right, so sizes, addresses and IDs do not reorder on an Arabic (RTL) phone.

### The rest of the screen

- **Diagnostic tests (DEV TOOL)** is collapsed by default. Press the header to open the network, CPU and disk tests; the choice is remembered for the session. A running test keeps running while the section is closed and still reports `[test diag]` lines to the file.
- The transfer and test stats blocks are separate composables that read their own state, so a progress update recomposes those few lines only, not the screen. The panel is refreshed at most every **500 ms** now (was 250 ms).
- The screen root reads no state that changes during a transfer, so a progress tick cannot recompose the sections above or below the stats.

### UI frame counters (the jank meter)

While a transfer or test runs, a `Choreographer.FrameCallback` on the main thread measures the time between two frames. Its counters appear in each `[diag]` line (file only) and in the end-of-run summary block as:

```
UI frames: frames 1834, >32ms 12, >100ms 1, worst 118.4 ms
```

- **frames**: frame intervals seen during the run. A 60 Hz screen gives about 60 per second.
- **>32ms**: intervals longer than 32 ms - more than two frames at 60 Hz, so a frame budget was missed.
- **>100ms**: intervals longer than 100 ms - a visible stutter.
- **worst**: the longest interval of the run, in milliseconds.

Read the counts against `frames`: `frames 900, >32ms 3, worst 41 ms` is healthy; `frames 300, >32ms 40, worst 150 ms` is the stutter a tester feels. Fewer frames only mean the screen was not drawing. The meter is unregistered when the run ends, is cancelled or fails. The older `main thread late N ms` figure in the same line stays: it measures how long the main thread took to run one posted probe, which is the same signal from a single hand-off.

## Data path allocation (Phase 7a)

File content is streamed through buffers that are allocated once per session, not once per chunk:

- **Sender.** `FluxFrameStream.writeData(fileIndex, offset, buffer, bufferOffset, length)` builds the 12-byte frame header and the `DATA` payload straight into one reusable write buffer and sends it with a single session write. The bytes on the wire are identical to `FluxFrameCodec.encode(FluxFrame.Data(...))`.
- **Receiver.** `FluxFrameStream.readNext()` reads a `DATA` payload into one reusable buffer and returns `(fileIndex, offset, buffer, length)`. Other frame types still go through the normal decode path.
- **Rule.** A chunk returned by `readNext()` is only valid until the next read on the same stream. The receiver writes it to the sink and updates the digest before it reads again; nothing may keep the array.
- **Writers.** Both `write` and `writeData` take one mutex, so a control frame written while data is flowing cannot corrupt the shared buffer.

`DataPathAllocationTest` sends 64 MiB over the real TLS loopback pair and checks the bytes allocated per 256 KiB chunk on each side. It skips itself when the JVM cannot report per-thread allocation.

## Third-party licenses

Bundled in the debug APK:

| Library | Used for | License |
| --- | --- | --- |
| BouncyCastle (`bcpkix`, `bcprov`, `bcutil`) | X.509 identity certificates | Bouncy Castle Licence (MIT-style) |
| ZXing core 3.5.3 | QR code encoding and decoding | Apache-2.0 |
| CameraX 1.7.0 (`camera-core`, `camera-camera2`, `camera-lifecycle`, `camera-view`) | Camera preview and frame analysis | Apache-2.0 |

TODO(M10): ship these notices with the app (an in-app licenses screen) instead of only in this file; the APK currently strips the duplicated `META-INF` license files.

## Getting a test APK from CI

1. Open the **Actions** tab, then the latest **Android debug build** run.
2. Under **Artifacts**, download `fluxshare-debug-apk`.
3. Unzip it to get `app-debug.apk`.
4. Install it on the phone (tap the file, or `adb install -r app-debug.apk`).
5. Every CI build is signed with the same key, so a new APK installs over the old one.

Two caveats: the first build after this change uses a new key, so uninstall the previously installed app once (otherwise Android refuses the install with a signature mismatch), and if the CI cache expires (after about 7 days unused) the next run creates a new key and you uninstall once more. The keystore and its password are never in the repository.

## License

MIT License
