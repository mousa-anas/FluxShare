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
- The receiver keeps listening. A connection that fails before a valid, authenticated `HELLO` (security failure, TLS handshake or handshake-read timeout, malformed pre-`HELLO` frame, disconnect, or a `HELLO` naming a device other than the certificate's) is dropped and closed, and the next connection is accepted: one broken device can no longer end a receiving session. Up to `maxDroppedConnections` (default 20) such connections are tolerated, after which the flow ends with the last failure; `onConnectionDropped` is called for each. Connections are handled one at a time, so a slow unauthenticated peer can hold the receiver for up to the handshake timeout (a slowloris) — shorten that timeout or keep the port on a trusted network.
- Every frame write is bounded by `dataIdleTimeoutMillis`: the sender's `HELLO`, `MANIFEST`, `DATA` and `FILE_DIGEST`, and the receiver's `MANIFEST_RESPONSE`, `TRANSFER_COMPLETE` and `ERROR`. A peer that stops reading therefore closes the session and fails with `PeerUnavailable` instead of stalling the transfer. Error frames are only ever sent through an authenticated `SecureSession`, never through the raw pre-authentication session.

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
- Trust is in memory (`InMemoryPeerTrustStore`): pairing is forgotten when the app process dies and must be repeated after a restart.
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

## Getting a test APK from CI

1. Open the **Actions** tab, then the latest **Android debug build** run.
2. Under **Artifacts**, download `fluxshare-debug-apk`.
3. Unzip it to get `app-debug.apk`.
4. Install it on the phone (tap the file, or `adb install -r app-debug.apk`).
5. Every CI build is signed with the same key, so a new APK installs over the old one.

Two caveats: the first build after this change uses a new key, so uninstall the previously installed app once (otherwise Android refuses the install with a signature mismatch), and if the CI cache expires (after about 7 days unused) the next run creates a new key and you uninstall once more. The keystore and its password are never in the repository.

## License

MIT License
