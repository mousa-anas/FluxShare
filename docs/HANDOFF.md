# FluxShare — Project Handoff

Written 2026-11-30 against `main` at `36a9f68` ("Phase 3.2: harden cancellation, receiver accepts and frame writes"). Facts were checked against the source tree, build files, READMEs, git history, and the JUnit XML in `security/build` and `transfer/build`. Anything not checkable here is marked **UNVERIFIED**. Repo: <https://github.com/mousa-anas/FluxShare> (visibility not checked — **UNVERIFIED**).

## 1. Project

FluxShare is a free, open-source Android file-sharing app for fast local-network transfers. The repo currently holds a Kotlin/Compose Android shell plus platform-independent JVM modules that already implement framing, TCP transport, TLS security, pairing, and complete sender/receiver transfer engines. Goals (from `README.md` and module READMEs): fast LAN bulk transfer, automatic discovery, encrypted mutually authenticated sessions with pinned identities, and contracts kept free of Android types so other platforms (Windows) can be added.

Platforms: `:app` is Android (`minSdk 26`, `targetSdk 37`, `compileSdk 37`); every other module is a plain JVM 17 library. Nothing targets Windows/iOS yet beyond interfaces.

Stack (verified in `gradle/libs.versions.toml`, `build.gradle.kts`, wrapper properties): Gradle 9.6.0; AGP 9.5.2; Kotlin 2.4.21 (also pinned as a buildscript classpath because AGP 9 ships an older KGP); Compose BOM 2026.09.00; kotlinx-coroutines 1.11.0; Bouncy Castle 1.87 (`bcpkix-jdk18on`, `bcprov-jdk18on`); JUnit Jupiter 5.11.4 / Platform 1.11.4; Java 17 source/target everywhere.

`main` history (`git log --oneline`):

```
36a9f68 Phase 3.2: harden cancellation, receiver accepts and frame writes
69d715b Phase 3 part 2b: commit-reveal pairing SAS with symmetric confirmation
284dfd9 Phase 3 part 2a: run every transfer over authenticated, encrypted sessions
93a130a Phase 3.1: fix TLS 1.2 cipher names, cancellation, pairing limits, truncation detection
81a530f Phase 3 part 1: finalize test timeouts and limits
45bb0af WIP Phase 3 part 1: device identity, trust store, pairing and TLS secure sessions (tests being finalized)
12a4423 Harden transfers with a final acknowledgement, timeouts and storage error mapping
9458de5 Phase 2: transfer engine sender/receiver with JVM tests
3287c06 Add Phase 1 TCP transport and versioned protocol framing
23549c8 Add modular FluxShare Android foundation with verified debug build
2b9405f Initial project setup
```

The history is linear because each phase branch was fast-forwarded into `main`:

- `foundation/android-initial-build` — `23549c8`: Gradle setup, version catalog, Compose shell, empty contracts. Its message reports a debug APK was built and inspected (package `app.fluxshare.android`, arm64-v8a/armeabi-v7a/x86/x86_64); not re-verified here — **UNVERIFIED**.
- `feature/phase1-tcp-protocol` — `3287c06`: `:protocol` framing/codec/manifest/SHA-256 and the `:transport` TCP implementation.
- `feature/phase2-transfer-engine` — `9458de5` (engines + tests), `12a4423` (`TRANSFER_COMPLETE`, timeouts, storage error mapping).
- `feature/phase3-security` — `45bb0af` (identity/trust/pairing/TLS), `81a530f` (test limits), `93a130a` (defect fixes).
- `feature/phase3-secure-transfer` — `284dfd9`: engines require `SessionSecurity`; no plaintext path.
- `feature/phase3-pairing-protocol` — `69d715b`: commit-reveal SAS replaces the static-fingerprint code.
- `feature/phase3-hardening` — `36a9f68`: cancellation leaks, receiver accept loop/drop budget, per-frame write timeouts, secure-only error replies.

Tag: a local `security-core-v0.1` points at `36a9f68` in one workspace, but `git ls-remote --tags origin` returned no tag refs, so it is **not on the remote** as far as this workspace can tell.

What already works (JVM, loopback only): framing and validation of hostile input; TCP connect/listen with bulk-transfer tuning; mutual TLS with a self-signed identity and fingerprint pins; the commit-reveal pairing exchange with a pairing link; a sender that streams files, hashes them, waits for approval and requires a final acknowledgement; a receiver that authenticates, validates, approves, writes to a `FileSink`, verifies digests and answers `TRANSFER_COMPLETE`.

What does not exist yet: any Android-side use of all that (the app shows one label), discovery, a persistent trust store, an Android Keystore identity, a foreground service, and any UI for pairing or progress.

## 2. Module map

`settings.gradle.kts` includes `:app`, `:core`, `:protocol`, `:transport`, `:discovery`, `:security`, `:storage`, `:transfer`. All JVM modules use `java-library` + Kotlin JVM, target Java 17, and never import Android types. Counts are current file line counts.

**`:core`** (~92 lines, no dependencies) — shared error/result types. `FluxShareError.kt` (33): sealed exception with `NetworkUnavailable`, `PeerUnavailable`, `TransferRejected`, `SecurityFailure`, `PeerIdentityChanged(detail)`, `StorageUnavailable`, `ProtocolViolation(detail)`, `Unexpected(detail)`. `FluxShareResult.kt` (8): `Success<T>` / `Failure(error)`; exceptions do not cross module boundaries. `DeviceId.kt` (14), `PeerDevice.kt` (15, plus `DevicePlatform` ANDROID/WINDOWS/UNKNOWN), `TransferId.kt` (16, non-blank, ≤128 chars, `new()` = UUID).

**`:protocol`** (~1000 lines; `api` on `:core` and `:transport`) — framing, codecs, validation, hashing. `FrameCodec.kt` (277): `FluxFrameCodec`, `FrameType`, `FrameHeader`, `FrameFlags`. `FluxFrame.kt` (104): sealed `FluxFrame` (`Hello`, `Manifest`, `ManifestResponse`, `Data`, `FileDigest`, `TransferComplete`, `Error`) and `ProtocolErrorCode`. `ProtocolLimits.kt` (39): every bound. `FluxFrameStream.kt` (77): `write(frame)` / `read(): FluxFrame?` over any `TransportSession`, no buffered state. `FluxManifest.kt` (26), `ManifestCodec.kt` (69), `ManifestValidator.kt` (140) — manifest model, wire codec, hostile-input validation. `PayloadIO.kt` (187): internal `PayloadWriter`/`PayloadReader`, strict UTF-8, control-character rejection, bounds checks, trailing-byte rejection. `IncrementalSha256.kt` (64): streaming digest plus `toHex()`/`sha256Hex()`.

**`:transport`** (~365 lines; `api` on `:core`) — byte channel and TCP. `Transport.kt` (20): `connect(endpoint)`, `listen(port = 0)`. `TransportListener.kt` (14), `TransportSession.kt` (29): `read` returns `-1` at EOF, `write` writes exactly `length` bytes, `close()`. `TransportEndpoint.kt` (18). `tcp/TcpTransport.kt` (133): `tcpNoDelay = true`, 256 KiB requested buffers, 5 s connect timeout, backlog 8, binds `0.0.0.0`. `tcp/TcpTransportListener.kt` (77), `tcp/TcpTransportSession.kt` (97): 64 KiB buffered output, one reader + one writer, blocking-I/O notes.

**`:security`** (~1900 lines; `api` on `:core`/`:transport`; Bouncy Castle `implementation`, encoding only) — `DefaultSessionSecurity.kt` (541) handshake + pairing; `TlsChannel.kt` (469) `SSLEngine` record layer; `TlsSecureSession.kt` (37); `TlsPolicy.kt` (32); `SessionSecurity.kt` (31); `SecureSession.kt` (15); identities `DeviceIdentity.kt` (37), `Identities.kt` (127), `KeyStoreDeviceIdentity.kt` (94), `IdentityStore.kt` (21), `InMemoryIdentityStore.kt` (39), `Pkcs12IdentityStore.kt` (116), `DeviceIdCertificate.kt` (39); trust `CertificateFingerprint.kt` (61), `PeerTrustStore.kt` (49); pairing `PairingCode.kt` (81), `PairingLink.kt` (94), `PairingReason.kt` (16), `PairingPromptLimiter.kt` (41).

**`:storage`** (~52 lines; `api` on `:core`) — `StorageProvider.kt` (15): `openSource(file)` / `createSink(file)` returning `FluxShareResult`, and **no delete operation**; `TransferFile.kt` (14), `FileSource.kt` (15), `FileSink.kt` (11).

**`:discovery`** (~42 lines; contracts only, no implementation) — `DeviceDiscovery.kt` (19): `isSupported`, `discover(): Flow<DiscoveryEvent>`, `stop()`; `DiscoveredDevice.kt` (10); `DiscoveryEvent.kt` (13).

**`:transfer`** (~1140 lines; `api` on core/transport/security/storage/protocol + coroutines) — `DefaultTransferEngine.kt` (340) sender; `TransferReceiver.kt` (463) accept loop + receive; `TransferSupport.kt` (264) progress, timeouts, error mapping, storage wrappers; `TransferEngine.kt` (23), `TransferRequest.kt` (11), `TransferProgress.kt` (19), `TransferState.kt` (14), `TransferDirection.kt` (7), `IncomingTransfer.kt` (29, also `TransferDecision`), `TransferChunking.kt` (31), `PeerEndpointResolver.kt` (17).

**`:app`** (3 Kotlin files + resources) — Compose shell only. `MainActivity.kt` (18) sets `FluxShareTheme { FluxShareScreen() }`, `FluxShareScreen.kt` (24) shows the centered app name, `Theme.kt` (22). Depends on `:core`, `:discovery`, `:transfer`, Compose. The UI does not drive transfers, discovery or pairing yet.

Dependency graph: `:app -> :core, :discovery, :transfer`; `:transfer -> :core, :transport, :security, :storage, :protocol, coroutines`; `:security -> :core, :transport, coroutines, bouncycastle`; `:protocol -> :core, :transport`; `:discovery -> :core, :transport, coroutines`; `:storage -> :core`; `:transport -> :core, coroutines`; `:core ->` nothing.

## 3. Wire protocol (version 1)

Every frame is a 12-byte big-endian header plus payload: magic `u32 0x464C5853` ("FLXS"), version `u8 0x01` (the only accepted value), type `u8`, flags `u16 0x0000` (anything else is a violation), payload length `u32`, then the payload. `FrameCodec.kt` enforces the exact declared length and `requireExhausted()` on inner fields, so trailing bytes are rejected.

| Type | Code | Payload |
| --- | --- | --- |
| `HELLO` | 0x01 | device id (u16-length UTF-8 ≤128 B), display name (u16 UTF-8 1..128 B, non-blank), platform u8 (0 UNKNOWN, 1 ANDROID, 2 WINDOWS) |
| `MANIFEST` | 0x02 | transfer id (u16 UTF-8 ≤128 B), file count u16 (1..4096), then per file: name (u16 UTF-8 ≤1024 B), size i64 ≥0, optional MIME (presence u8 + u16 UTF-8 ≤255 B), optional SHA-256 (presence u8 + 32 B) |
| `MANIFEST_RESPONSE` | 0x03 | transfer id (u16 UTF-8), accepted flag u8 0/1, optional reason (presence u8 + u16 UTF-8 ≤512 B) |
| `DATA` | 0x04 | file index i32 ≥0, offset i64 ≥0, then all remaining payload bytes as the chunk (must be non-empty) |
| `FILE_DIGEST` | 0x05 | file index i32 ≥0, optional digest (presence u8 + 32 B; decode requires present) |
| `ERROR` | 0x06 | code u8, optional message (presence u8 + u16 UTF-8 ≤512 B) |
| `TRANSFER_COMPLETE` | 0x07 | transfer id (u16 UTF-8) |

`ProtocolErrorCode`: `PROTOCOL_VIOLATION 0x01`, `UNSUPPORTED_FRAME 0x02`, `MANIFEST_REJECTED 0x03`, `TRANSFER_FAILED 0x04`, `CHECKSUM_MISMATCH 0x05`, `INTERNAL_ERROR 0x7F`, `UNKNOWN 0xFF` (any unknown byte decodes to `UNKNOWN`).

Limits (`ProtocolLimits.kt`): `MAX_PAYLOAD_BYTES` = 8 MiB (8 388 608); `FRAME_HEADER_BYTES` = 12; `MAX_MANIFEST_FILES` = 4096; `MAX_FILE_NAME_BYTES` = 1024; `MAX_MIME_TYPE_BYTES` = 255; `MAX_DISPLAY_NAME_BYTES` = 128; `MAX_DEVICE_ID_BYTES` = 128; `MAX_TRANSFER_ID_BYTES` = 128; `MAX_TEXT_BYTES` = 512; `SHA256_BYTES` = 32.

`FluxFrameStream.read()` reads one byte first and returns `null` only when the peer closed between frames; a header cut short is a `ProtocolViolation`, as is a frame whose payload is truncated, a session that makes no progress across 1024 empty reads, an unknown type, an unknown flag, a bad magic, a version other than 1, an oversized payload, invalid UTF-8, a control character in protocol text, a boolean that is not 0/1, a negative index/offset/size, and any trailing bytes inside a payload.

Chunking (`TransferChunking.kt`): the **current default chunk size is 256 KiB** (`DEFAULT_CHUNK_SIZE_BYTES = 256 * 1024`). A `DATA` frame spends 4 + 8 = 12 payload bytes on fields, so `MAX_CHUNK_SIZE_BYTES = MAX_PAYLOAD_BYTES - 12 = 8 388 596`; the constructor accepts `1..MAX_CHUNK_SIZE_BYTES`.

Manifest rules (`ManifestValidator.kt`), all violations `ProtocolViolation`: 1..4096 files; names non-blank, no ISO control characters, no `/` or `\`, not `.`/`..`, no Windows-forbidden `< > : " | ? *`, must not end with `.` or space, ≤1024 UTF-8 bytes, not a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`); duplicates detected after NFC normalization plus `Locale.ROOT` lowercase; sizes non-negative and the total must not overflow `Long` (`Math.addExact`); MIME 1..255 bytes, no control characters; digest exactly 32 bytes.

Worked example — a `HELLO` from device `dev-1`, display name `Pixel`, platform ANDROID (1). Payload = `00 05` `64 65 76 2d 31` `00 05` `50 69 78 65 6c` `01` (15 bytes), so the whole 27-byte frame is:

```
46 4c 58 53   magic "FLXS"
01            version 1
01            type HELLO
00 00         flags
00 00 00 0f   payload length 15
00 05 64 65 76 2d 31          device id  "dev-1"
00 05 50 69 78 65 6c          display    "Pixel"
01                            platform   ANDROID
```

Happy-path message sequence, all inside one authenticated session:

```
TCP connect
TLS handshake (mutual) + certificate/pin check + pairing M1-M4
sender -> HELLO
sender -> MANIFEST
receiver -> MANIFEST_RESPONSE(accepted = true)
sender -> DATA(file 0, offset 0..n) ... FILE_DIGEST(file 0)   # one digest per file, in order
sender -> DATA(file 1, ...) ... FILE_DIGEST(file 1) ...
receiver -> TRANSFER_COMPLETE(transferId)
close
```

`TRANSFER_COMPLETE` is the only proof of success; the sender reports `COMPLETED` only when it arrives with a matching id. Reject path: `MANIFEST_RESPONSE(accepted = false, reason)`, receiver fails with `TransferRejected`. Error path: `ERROR(code, message)` where possible, then close.

## 4. Transfer engine and receiver

**Sender** — `DefaultTransferEngine(transport, storage, localDevice, localIdentity, security, endpoints, chunkSizeBytes = 256 KiB, approvalTimeoutMillis = 5 min, dataIdleTimeoutMillis = 30 s)`. Constructor invariants: `localDevice.id == localIdentity.deviceId` (a `HELLO` may not assert an identity other than the certificate's), both timeouts > 0, chunk size validated. Only `TransferDirection.SEND` is accepted; `execute` is a `channelFlow`.

`TransferState` has `QUEUED` (used by the enum, not emitted by these engines), `CONNECTING`, `AWAITING_APPROVAL`, `TRANSFERRING`, `COMPLETED`, `FAILED`, `CANCELLED`; `TransferSupport.isTerminal` covers the last three.

States: `CONNECTING` → `AWAITING_APPROVAL` → `TRANSFERRING` (one sample per chunk) → `COMPLETED`, `FAILED` or `CANCELLED`. A failure emits `FAILED` and then throws the `FluxShareError`; cancellation emits only `CANCELLED`. `TransferProgress` carries `transferId`, `state`, `bytesTransferred`, `totalBytes`, and a clamped `fraction`.

Cancellation: `cancel(id)` sets a flag, closes the session under `NonCancellable`, then cancels the job; a close racing the final read is reported as `CANCELLED`, not success. The flow's `finally` closes the session and `cancelAndJoin`s the worker.

Timeouts: `approvalTimeoutMillis` (5 min) covers `MANIFEST_RESPONSE`; `dataIdleTimeoutMillis` (30 s) covers every frame write (`HELLO`, `MANIFEST`, each `DATA`, each `FILE_DIGEST`) and the final acknowledgement read. Expiry closes the session and fails with `PeerUnavailable`. Success means `TransferComplete` with a matching id; `Error`, another frame or EOF fails.

**Receiver** — `TransferReceiver(storage, security, handshakeTimeoutMillis = 15 s, dataIdleTimeoutMillis = 30 s, maxDroppedConnections = 20, onConnectionDropped = {})`. `receive(listener, onApproval)` loops on `listener.accept()` and handles connections **one at a time**: accept the raw session, `security.acceptSecure(raw)`, read `HELLO` and `MANIFEST` under `handshakeTimeoutMillis`, require `hello.peer.id == session.remoteDeviceId`.

Drop rule (as coded): failures **before** a valid authenticated `HELLO` — security failure (declined pairing, rotated certificate), TLS handshake or handshake-read timeout, malformed pre-`HELLO` frame, disconnect, `HELLO`/certificate id mismatch — close the session and continue. The counter increments per drop and the loop ends when `dropped > maxDroppedConnections`, so 20 drops are tolerated by default and the 21st ends the flow with that last error. `onConnectionDropped(error)` fires per drop (errors only, no secrets). Failures **after** a valid `HELLO` end the transfer with `FAILED` and throw.

`onApproval(IncomingTransfer)` runs outside every timeout (a human decides). The peer's id comes from the authenticated session; the display name comes from `HELLO`, is stripped of control characters, capped at 128 bytes, and defaults to `"Unknown device"`. Decision is `Accept` or `Reject(reason)`.

Receiving: `DATA` must match the expected file index, exact offset and declared size; bytes stream into a `FileSink` while SHA-256 is computed. `FILE_DIGEST` must match the computed digest (and the manifest digest when present) or the receiver sends `ERROR(CHECKSUM_MISMATCH)`. A zero-byte file has no `DATA` frame but still creates a sink. After all files verify, the receiver writes `TRANSFER_COMPLETE` and completes.

Cancellation closes any open session and sink under `NonCancellable` and also closes the listener (documented ownership change) so a pending accept returns. Partial files are never deleted.

Error mapping (`TransferSupport.kt`): storage exceptions → `StorageUnavailable` (never leaked); `TransferTimeoutException` → `PeerUnavailable`; security errors pass through unchanged; peer `ERROR` frames map to `TransferRejected`, `ProtocolViolation`, or `Unexpected` with sanitized text.

Known limitations here: sequential accept with no per-IP limit (a quiet peer can hold the receiver up to 15 s — bounded slowloris); partial files remain after failure; no resumption, compression or app-level flow control; a blocked native write is bounded only by the watchdog; there is no whole-transfer deadline, only per-wait timeouts.

## 5. Security

Threat model (`security/README.md`): an adversary on the same LAN who can read, modify, replay, drop and reorder traffic and can run a rogue FluxShare device. In scope: confidentiality, integrity, mutual peer authentication, impersonation of a paired peer (pinned fingerprint → hard `PeerIdentityChanged`), MITM during first pairing. Out of scope: compromised/rooted devices, a user who accepts an attacker's code, traffic analysis and side channels, anonymity, LAN DoS.

**TLS policy** (`TlsPolicy.kt`, exact values). Protocols in order: `TLSv1.3`, `TLSv1.2`. Cipher suites in order: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256`. `MINIMUM_PROTOCOL = "TLSv1.2"`. Configuration intersects that with engine support and fails closed (`SecurityFailure`) if either list is empty, never falling back to JDK defaults. Server sets `needClientAuth = true`, `useCipherSuitesOrder = true`, `endpointIdentificationAlgorithm = null` (no hostname, no PKI). Resumption is disabled by setting `sessionCacheSize = 0` on both the client and server session contexts, so every session does a full handshake and a fresh trust decision.

**Identity**: per installation an ECDSA P-256 (`secp256r1`) key and self-signed X.509 valid 10 years (`Identities.DEFAULT_VALIDITY = 3650 days`), `basicConstraints=false`, `keyUsage=digitalSignature`, EKU serverAuth+clientAuth, SAN URI `fluxshare:device:<deviceId>`, signature `SHA256withECDSA`, `notBefore` backdated 60 s. `CertificateFingerprint` is the lowercase SHA-256 hex (64 chars) of the DER encoding. `DeviceIdentity` exposes `deviceId`, `certificate`, `fingerprint`, `keyManager()` and deliberately no private-key accessor. `KeyStoreDeviceIdentity` wraps a `KeyStore` and uses `SingleAliasKeyManager`, which always returns the `fluxshare-identity` alias because `KeyManagerFactory` would otherwise choose from the peer's CA list, which is meaningless for self-signed certificates.

Identity stores (`IdentityStore.loadOrCreate()`): `InMemoryIdentityStore` (process lifetime, new identity per process, for tests) and `Pkcs12IdentityStore(file, password, deviceId, validity, clock, ioDispatcher)` — JVM implementation writing a temp file, atomic `move` with REPLACE_EXISTING, `rw-------` POSIX permissions where supported, caching the loaded identity and mapping errors to `StorageUnavailable`. An Android Keystore implementation does **not** exist.

**Trust store**: `PeerTrustStore` = `fingerprintFor`, `trust`, `revoke`, `trustedPeers`; only implementation is `InMemoryPeerTrustStore` (process-local, so a restart forgets paired peers). Decision after the handshake and before any app byte: matching pin → accepted without a prompt; known `DeviceId` with a different fingerprint → `PeerIdentityChanged`, close, no prompt and no pairing message; unknown → SAS prompt, accept pins, decline/timeout → `SecurityFailure`.

**Pairing exchange** (inside `establish`, over TLS, before a `SecureSession` is returned):

```
M1  client -> server  "FXP1"(4) | state(1) | SHA-256(clientNonce)(32)   37 bytes
M2  server -> client  "FXP1"(4) | state(1) | serverNonce(32)            37 bytes
M3  client -> server  clientNonce(32)
M4  both directions   decision(1)   0x01 accept, 0x00 decline
```

`state` is `0x00` UNKNOWN (no pin) or `0x01` KNOWN (pin matches); any other magic or state is `SecurityFailure`. The server verifies `MessageDigest.isEqual(sha256(reveal), commitment)` before any prompt. M1–M3 always run; M4 only when at least one side is UNKNOWN. Nonces are 32 bytes from `SecureRandom` (`nonceSource` is injectable for deterministic tests).

SAS (`PairingCode.derive`): `digest = SHA-256("FluxShare-SAS-v2" || sorted(fingerprintA, fingerprintB) by hex || clientNonce || serverNonce)`; code = first 8 bytes as an unsigned integer `mod 10^10`, displayed `"### ### ####"` (10 digits ≈ 33 bits). Both sides pass the same arguments regardless of role, so both screens show the same code. `PairingReason` is `NEW_DEVICE` (this device does not know the peer) or `KNOWN_DEVICE_REPAIR` (this device trusts the peer, the peer does not trust it). Confirmation is symmetric: **both** decisions must be accept before the unknown side pins; a decline stores nothing on either side and fails both with `SecurityFailure`.

Limits: `handshakeTimeoutMillis = 15_000` covers the TLS handshake and M1–M3; `pairingTimeoutMillis = 120_000` covers the local prompt and waiting for M4. `PairingPromptLimiter(maxPromptsPerMinute = 3, 60 s window)` applies to `NEW_DEVICE` prompts only, and only one unknown-peer prompt may be pending; a second concurrent unknown peer is refused without consuming a token. A rate-limited or refused prompt is a `SecurityFailure`, never a queued prompt.

Pairing link (`PairingLink.kt`): `fluxshare://pair?id=<deviceId>&fp=<sha256 hex>`, parsed strictly (scheme, host, no path/fragment/userinfo, no duplicate parameters); `trust(store)` pins directly and skips the code comparison; `parseOrNull` exists.

**API**:

```kotlin
val security = DefaultSessionSecurity(identity, trustStore) { deviceId, code, reason ->
    askTheUserToCompare(deviceId, code, reason) // true when the codes match
}
val client: SecureSession = security.secure(raw, expectedDeviceId).getOrThrow()
val server: SecureSession = security.acceptSecure(raw).getOrThrow()
```

`secure` fails with `SecurityFailure` when the authenticated identity is not `remoteDeviceId`; `acceptSecure` returns whichever `DeviceId` the peer proved. `SecureSession : TransportSession` adds `remoteDeviceId`, so framing and transfer code use it unchanged.

`HELLO`-to-certificate binding: the sender builds `HELLO` from `localIdentity`/`localDevice` (constructor requires equality); the receiver compares `hello.peer.id` with `session.remoteDeviceId` and, on mismatch, sends `PROTOCOL_VIOLATION` only over the authenticated `SecureSession`, then drops the connection without reaching approval or storage.

Trust decision summary (`DefaultSessionSecurity.authenticate`): a pinned fingerprint for the proved `DeviceId` is accepted with no prompt (the peer may still prompt); a known `DeviceId` with a different fingerprint fails with `PeerIdentityChanged` and the session closes before any pairing byte is sent; an unknown `DeviceId` goes through the SAS prompt, where accept pins the certificate and decline or timeout fails with `SecurityFailure`.

What the security tests cover (`security/README.md` and the test sources): mutual handshake and negotiation, both-unknown and asymmetric-trust pairing, both-known reuse, a mismatched commitment reveal, a relay attacker holding two certificates, wire cuts in M2 and M4, a peer silent after the handshake, a peer that never sends its decision, prompt timeout, prompt flooding, pairing links, byte-stream confidentiality and integrity (recorded wire bytes and one flipped ciphertext byte), multi-MiB and mixed-size transfers, concurrent read/write, close-unblocks-read, a real `FluxFrameStream` round trip, and a loopback `TcpTransport` pairing session.

**EOF and close rules**: a transport EOF without `close_notify` is `PeerUnavailable` (a truncated stream is never a clean end); only a local close makes `read` return `-1`. `close()` sends `close_notify` best-effort when the writer is idle, bounded by a 250 ms watchdog, then closes the underlying session unconditionally so a blocked read returns. Closing during cancellation runs under `NonCancellable` in `establish`, `TlsChannel.close`, `TransferEngine.cancel` and the receiver cleanup. Engine locks are never held across a blocking transport read/write, so one coroutine may read while another writes. Bouncy Castle 1.87 is used only to build and encode the self-signed certificate; TLS is JDK `SSLEngine`.

## 6. Build and test

Requirements: JDK 17 on `JAVA_HOME`; Android SDK with platform 37 for `:app` builds (**UNVERIFIED** here — the Android SDK was not exercised in this workspace). Commands:

```bash
./gradlew :protocol:test
./gradlew :transport:test
./gradlew :security:test
./gradlew :transfer:test
./gradlew :protocol:test :transport:test :security:test :transfer:test
./gradlew :app:assembleDebug      # needs the Android SDK
```

Each JVM module's `test` task is configured identically: `useJUnitPlatform()`, `maxHeapSize = "512m"`, `maxParallelForks = 1`, `timeout = 5 minutes`. Every test module also has `junit-platform.properties` with `junit.jupiter.execution.timeout.default = 60 s`, so a deadlocked TLS test fails instead of hanging. Gradle settings: wrapper 9.6.0; `gradle.properties` has `org.gradle.jvmargs=-Xmx2048m`, `org.gradle.parallel=true`, `org.gradle.caching=true`; `settings.gradle.kts` uses `RepositoriesMode.FAIL_ON_PROJECT_REPOS`.

Test counts — 51 and 42 read from JUnit XML in `security/build/test-results/test` and `transfer/build/test-results/test` (timestamps 2026-11-30); protocol and transport are **reported, not re-run** (no XML here, but their `@Test` annotations also total 47 and 5):

| Module | Tests | Source |
| --- | --- | --- |
| `:protocol` | 47 | reported, not re-run (FluxFrameStreamTest 6, FluxProtocolTcpIntegrationTest 1, FrameCodecTest 16, IncrementalSha256Test 6, ManifestValidationTest 18) |
| `:transport` | 5 | reported, not re-run (TcpTransportTest 5) |
| `:security` | 51 | XML, 0 failures |
| `:transfer` | 42 | XML, 0 failures |

Per-class from XML (tests / time): `security.CancellationTest` 2 / 1.865 s; `security.PairingProtocolTest` 11 / 1.293 s; `security.PairingTest` 9 / 0.022 s; `security.TlsSessionTest` 17 / 2.329 s; `security.TrustDecisionTest` 6 / 0.430 s; `security.IdentityStoreTest` 6 / 0.205 s; `transfer.TransferReceiverTest` 18 / 2.246 s; `transfer.TransferEngineTest` 12 / 0.593 s; `transfer.SecureTransferTest` 10 / 0.952 s; `transfer.TransferWriteTimeoutTest` 2 / 1.721 s. Module totals in that run: `:security` 6.14 s, `:transfer` 5.51 s.

Commands and what they cost when green (from the last measured run; module totals are wall-clock for the whole `test` task): `:security:test` ≈ 6.1 s of test time, `:transfer:test` ≈ 5.5 s, plus JVM start, compilation and Gradle overhead (tens of seconds each on a cold workspace). `:protocol:test` and `:transport:test` are lighter still. Even so, the four-module command can approach the cloud shell's 5-minute ceiling on a cold build, which is why it is detached.

What each test module covers: `:protocol` — codec round trips, every rejection path, manifest validation, incremental hashing, and one real TCP integration; `:transport` — connect/accept, buffer options, close semantics, and error mapping; `:security` — the list in §5 plus `IdentityStore` persistence and cancellation leaks; `:transfer` — sender and receiver state machines, approval/rejection, digests, timeouts, backpressure, drops, cancellation, and the secure-transfer path over real TLS.

Resource limits that shaped the workflow: agent shell calls in this cloud workspace return after at most 5 minutes, so a multi-module Gradle run is detached into a log and polled, e.g. `(nohup timeout 300 ./gradlew :security:test --no-daemon --max-workers=2 --console=plain > /tmp/sec.log 2>&1 &)` then poll `grep -qE "BUILD (SUCCESSFUL|FAILED)" /tmp/sec.log`. Gradle runs one at a time: `timeout 300 ./gradlew :<module>:test --no-daemon --max-workers=2 --console=plain` — concurrent invocations fight over the project lock, and a daemon warmed in one call can die with its shell. Tips learned: a `--tests` run rewrites that module's `build/test-results/test` with only that class, so re-run the full module suite before quoting counts; a blocked native socket read ignores coroutine cancellation, so tests must close the socket or receive EOF (the cancellation test trickles 1 byte per 50 ms so a blocking read can observe cancellation); each module's `build.gradle.kts` needs `import java.time.Duration` where it sets `timeout.set(Duration.ofMinutes(5))`; `TransferFile` lives in `app.fluxshare.storage`, not `:transfer`; delete temporary test or benchmark files before the final full run and commit.

## 7. Working agreements

- The other assistant writes prompts and reviews the pushed branch; this assistant implements, runs tests, and pushes.
- Work on a feature branch and push only that branch; never force-push; never touch `main` unless explicitly asked.
- One commit per task, with a message that explains *why* the change was needed.
- Small steps: one phase or defect group per branch, then tests, then commit.
- Reports quote real test output (command, per-class counts and times from the XML), never memory.
- Report deviations and unverified items honestly; never claim a check ran when it did not.
- Do not change the transfer wire format or `:protocol` unless the task says so.
- No secrets, tokens or key material in the repo, logs or replies.

## 8. Review history

Defects found and fixed (from commit messages and code comments):

- `3287c06` Phase 1 hardening: malformed/oversized/truncated frames rejected, control characters rejected on both encode and decode, path traversal and non-portable names rejected, NFC+lowercase duplicate detection, `Long` overflow rejection, Nagle off, sockets always released on close and on setup failure.
- `12a4423` Phase 2: a clean close did not prove the receiver verified anything, so `TRANSFER_COMPLETE` became the only success signal; storage exceptions escaped worker coroutines and now map to `FluxShareError`; unbounded waits could hang on a silent peer; an unreachable port-based receiver entry point was removed.
- `93a130a` Phase 3.1: TLS 1.2 suites were configured with OpenSSL names (`ECDHE-ECDSA-AES128-GCM-SHA256`) the JDK rejects — replaced with IANA names; configuration now fails closed when no protocol or suite survives; cancellation was swallowed in handshake/pairing paths (now rethrown); pairing prompts had no timeout and could queue (timeout + single pending prompt + 3/min limiter); a transport EOF without `close_notify` was reported as a clean end (now `PeerUnavailable`, while local close still sends `close_notify`).
- `69d715b` Phase 3.2b: the SAS hashed only the static fingerprints, so an attacker knowing them could precompute a matching pair (birthday attack); one-way trust prompted only the non-trusting side. Fixed with fresh nonces (commit-reveal) and symmetric confirmation (`KNOWN_DEVICE_REPAIR`).
- `36a9f68` Phase 3.2: closing a session in a cancelled coroutine leaked the socket because `close()` suspends on I/O (fixed with `NonCancellable` in `establish`, `TlsChannel.close`, `TransferEngine.cancel`, receiver cleanup); one failed handshake could end the receiver (accept loop + drop budget); a peer that stopped reading stalled a frame write forever (per-frame `dataIdleTimeoutMillis` watchdog); error replies could be written to a raw pre-authentication session (now `SecureSession` only).
- `284dfd9` Phase 3.2a: engines previously had a plaintext path; both now require `SessionSecurity`, `HELLO` must match the certificate, and security errors surface unchanged.

Decisions and reasons: TCP because it is universal, ordered/reliable and predictable on a LAN; own framing instead of a serialization library for explicit bounds and cheap validation of hostile input; self-signed certificates plus fingerprint pins because no CA exists on a LAN; trust decided after the handshake but before any app byte because PKIX is impossible for self-signed certificates; commit-reveal SAS instead of a static code because fresh nonces defeat precomputation and relays; symmetric confirmation because one-way trust is exploitable from the trusting side; pin only on mutual accept and never auto-upgrade a pin because a rotated certificate is an error needing out-of-band re-pairing; resumption disabled because a resumed session would skip the fresh trust decision; per-frame write timeouts rather than a whole-transfer deadline so a stalled peer fails while a slow-but-progressing transfer succeeds; sequential accept with a drop budget to keep one broken device from ending the session without an unbounded accept loop; one reusable chunk buffer and streaming digests so files are never held in memory.

## 9. Known limitations and open items (priority order)

1. **No real-device or Android verification.** All tests are JVM loopback; TLS, sockets and storage have never run on a phone, and `:app` only renders a title.
2. **No Android identity or persistent trust.** No Android Keystore identity store, and pins live in `InMemoryPeerTrustStore` and are forgotten on restart, so every process start re-prompts pairing.
3. **No discovery and no UI.** `:discovery` is contracts only: no advertisement, device list, approval dialog, progress UI or foreground service.
4. **TLS on Android 8–9 (API 26–28) unverified** — the policy needs TLS 1.3 or 1.2 with ECDHE-ECDSA AEAD suites, and older Android TLS stacks are untested (**UNVERIFIED**).
5. **Partial files are not deleted** after a failed or cancelled receive, because `StorageProvider` has no delete operation.
6. **Sequential accept / bounded slowloris.** An unauthenticated peer can hold the receiver for up to `handshakeTimeoutMillis`; there is no per-IP limit, concurrent accept loop, or rate limiting below the pairing prompt.
7. **No independent security review.** The design is documented and tested against specific attacks, but nobody outside the project has audited it.
8. No resumption, compression, keepalive or app-level flow control beyond TCP; no whole-transfer deadline.
9. Manifests are flat files only: no directories, nested paths or symlinks.
10. `HELLO` display names remain self-asserted, untrusted text (sanitized and length-limited, not verified).
11. The pairing code depends on a human comparing ten digits; the pairing link (QR) is stronger but has no UI yet.
12. TLS 1.2 exposes certificates and `DeviceId` to a passive attacker (they are public anyway); TLS 1.3 is preferred when both peers support it.
13. A blocked transport write cannot be cancelled directly; only watchdogs bound it.
14. The tag `security-core-v0.1` is not on the remote (see §1).

## 10. Quick start for a new chat

Read these ten files first:

1. `README.md` — scope, phase history, current security behaviour.
2. `security/README.md` — threat model, TLS/pairing design, limits.
3. `protocol/.../FrameCodec.kt` — header and every payload layout.
4. `protocol/.../ProtocolLimits.kt` — every bound.
5. `protocol/.../FluxFrame.kt` — frame types and error codes.
6. `transfer/.../DefaultTransferEngine.kt` — sender lifecycle, timeouts, cancellation.
7. `transfer/.../TransferReceiver.kt` — accept loop, drop budget, receive state machine.
8. `transfer/.../TransferSupport.kt` — watchdog helpers and error mapping.
9. `security/.../DefaultSessionSecurity.kt` — handshake, trust decision, M1–M4.
10. `security/.../TlsChannel.kt` — record layer, EOF/`close_notify` behaviour.

Then `settings.gradle.kts`, `gradle/libs.versions.toml` and each module's `build.gradle.kts` for toolchain, dependencies and test limits.

Useful orientation commands:

```bash
git ls-files                                  # full tree
git log --oneline --stat -1 36a9f68           # what the last phase touched
wc -l $(git ls-files '*/src/main/kotlin/*.kt')  # current module sizes
```

```bash
git fetch origin
git log --oneline -10 origin/main
git switch -c feature/<task> origin/main

./gradlew :protocol:test --no-daemon --max-workers=2 --console=plain
./gradlew :security:test --no-daemon --max-workers=2 --console=plain
```

Read results from `<module>/build/test-results/test/TEST-*.xml` (`tests`, `failures`, `errors`, `time`). Keep one commit per task, push only the feature branch, and never touch `main` without an explicit request.