# :security — authenticated, encrypted sessions

` :security` turns a raw `TransportSession` into a `SecureSession` using nothing
but JDK TLS (`SSLEngine`) and standard X.509. It implements no cipher, key
exchange, MAC or handshake of its own. The only third-party dependency is
Bouncy Castle, and only to *encode* the self-signed identity certificate.

## Threat model

The adversary is on the same local network and can read, modify, replay, drop
and reorder traffic, and can run a rogue FluxShare device that speaks the
protocol correctly.

### In scope

- **Confidentiality** — traffic is TLS; file contents, manifests and identifiers
  are never sent in the clear.
- **Integrity** — AEAD only; a modified record fails to decrypt and the session
  fails instead of delivering altered bytes.
- **Peer authentication** — mutual TLS: both sides present an ECDSA P-256
  certificate and prove possession of its key.
- **Impersonation after pairing** — a paired peer is pinned by the SHA-256
  fingerprint of its certificate. A different certificate for the same
  `DeviceId` is a hard failure (`FluxShareError.PeerIdentityChanged`), never a
  prompt and never an automatic re-trust.
- **Man in the middle during pairing** — the first session is authenticated by a
  ten-digit commit-reveal code bound to both certificates *and* both fresh
  session nonces (see below), compared out of band, or by scanning a
  `fluxshare://pair` link that carries the peer fingerprint. A relay or a
  substituted certificate produces different codes on the two screens, and the
  code cannot be precomputed from public fingerprints.

### Out of scope

- Compromised devices: malware, a rooted phone, a stolen unlocked device, or a
  user who taps "accept" for an attacker's code. The out-of-band comparison is
  the only defence there, and it depends on the user.
- Traffic analysis, timing and other side channels, and anonymity.
- Denial of service: an attacker on the LAN can always flood or jam.

## Design

### Identity

Each installation has one long-lived identity:

- a self-signed X.509 certificate, ECDSA P-256 (`secp256r1`), valid for ten
  years, with `digitalSignature` key usage and server/client auth extended key
  usage;
- the `DeviceId` in a subject alternative name URI `fluxshare:device:<id>`, which
  the peer reads and verifies;
- `CertificateFingerprint` = SHA-256 of the certificate DER, which is the only
  thing peers pin.

`IdentityStore.loadOrCreate()` hides persistence. `InMemoryIdentityStore` is for
tests, `Pkcs12IdentityStore` is the JVM implementation (atomic write, owner-only
permissions). The private key lives in a `KeyStore` and is only exposed through
a `KeyManager`; `DeviceIdentity` has no accessor for key material. The Android
Keystore implementation will implement the same interface.

### TLS policy

- Protocols: TLS 1.3 and TLS 1.2 only.
- Suites: AES-GCM and ChaCha20-Poly1305 only, with ECDHE-ECDSA suites as the
  TLS 1.2 fallback. CBC, RSA key exchange, static DH and 3DES stay disabled.
- Server side requires a client certificate (`needClientAuth`).
- No hostname or CA validation: there is no PKI. The trust manager accepts any
  certificate *during* the handshake so it can complete, and the real decision
  is made afterwards, before any application byte is read or written.
- Session resumption is **not** guaranteed disabled. `sessionCacheSize = 0`
  means an *unlimited* session cache in JSSE, not an empty one, so a TLS 1.2
  session can be resumed. This is safe because identity authentication runs
  after every handshake: the peer certificate is compared with the pin on every
  connection, resumed or not, and the pairing exchange still runs.

### Trust decision (after handshake, before data)

| Peer state | Result |
| --- | --- |
| Fingerprint pinned for that `DeviceId` | accepted, no prompt (the peer may still prompt for this device) |
| `DeviceId` known, different fingerprint | `PeerIdentityChanged`, connection closed, no prompt, no pairing message sent |
| Unknown `DeviceId` | `confirmPairing(deviceId, code, NEW_DEVICE)`; accept pins the certificate, decline or timeout fails with `SecurityFailure` |

Prompts for a new device are rate limited (`PairingPromptLimiter`, default three
per minute, configurable) and only one may be pending at a time, so a rogue
device cannot flood or queue dialogs. See the pairing exchange below.

### Trust store persistence

`InMemoryPeerTrustStore` is for tests. `FilePeerTrustStore(path)` keeps pins in
one binary file:

```
magic "FXTS" | version (1 byte, 1) | entry count (u32) |
per entry: device id (`writeUTF`) | fingerprint hex (`writeUTF`)
```

- The file is loaded lazily on first use and guarded by a `Mutex`. Reads check
the magic, version, entry count and trailing bytes, and parse each fingerprint
with `CertificateFingerprint.parse`, so an invalid entry is treated as corrupt.
- Every `trust()` / `revoke()` rewrites the whole file atomically: a temporary
file in the same directory, `flush` and `fsync`, then
`Files.move(ATOMIC_MOVE, REPLACE_EXISTING)` with a non-atomic fallback. A failed
write leaves the previous file intact, rolls the in-memory map back and rethrows.
- Caps: at most 10,000 entries and 4 MiB. A file that is larger, truncated, has a
wrong magic or version, or holds an invalid entry is treated as corrupt: it is
moved to `<name>.corrupt` (replacing an older one), the store starts empty and
no exception is thrown. The next connection simply crosses a pairing prompt,
which is safe.
- On Android the file is `trusted-peers.bin` in the app-private `context.filesDir`
(`TransferLabServices`). It is never written to shared storage, and fingerprints
or device ids are never logged.
- Format version 2 appends a 32-byte HMAC-SHA256 tag over every earlier byte,
from an `IntegrityProtector`; the tag is compared with `MessageDigest.isEqual`.
A version 2 file whose tag is missing or wrong, a truncated file, and an
oversized file all take the corrupt path above and set `resetReason`, so the UI
can say the list failed verification and was reset. A version 1 file loads once,
then is rewritten as version 2. Without a protector the format stays version 1.
- On Android the key lives in the Android Keystore
(`AndroidKeystoreIntegrityProtector`, `KEY_ALGORITHM_HMAC_SHA256`, not
exportable, no StrongBox), so the tag cannot be forged from a file copy alone.
App-private storage and owner-only (`rw-------`) permissions still apply.

### Pairing exchange (commit-reveal SAS)

Every session runs this fixed-size exchange inside `establish`, over the TLS
channel, after the handshake and the certificate checks and before any
`SecureSession` is returned — so application data is impossible earlier:

```
M1  client -> server  "FXP1" | state(1) | SHA-256(clientNonce)   37 bytes
M2  server -> client  "FXP1" | state(1) | serverNonce            37 bytes
M3  client -> server  clientNonce                               32 bytes
M4  both directions   decision(1)   0x01 accept, 0x00 decline
```

`state` is `0x00` UNKNOWN (no pin) or `0x01` KNOWN (fingerprint pinned and
equal); any other magic or state value is a `SecurityFailure`. The server checks
`SHA-256(clientNonce)` from M3 against the M1 commitment before it shows a code,
so the connecting side must choose its nonce before it learns the server's.
M1–M3 always run; if both sides are KNOWN no prompt and no M4 are needed.

When either side is UNKNOWN, both compute

```
SAS = first 8 bytes of SHA-256("FluxShare-SAS-v2" || sorted(fingerprints)
                               || clientNonce || serverNonce) mod 10^10
```

and both call `confirmPairing(deviceId, code, reason)`. Ten decimal digits are
about 33 bits. Because both nonces are fresh and the connecting side is bound by
its commitment, an attacker who knows both public fingerprints cannot precompute
certificates or codes that two victims would agree on: a relay terminates two
different TLS sessions, so each victim's code includes a different certificate
fingerprint.

```kotlin
enum class PairingReason {
    NEW_DEVICE,          // this device does not know the peer yet
    KNOWN_DEVICE_REPAIR  // this device trusts the peer, but the peer does not trust it
}
```

The confirmation is symmetric on purpose. A device that already trusts the peer
still asks the user (`KNOWN_DEVICE_REPAIR`), so a one-way trust relationship
cannot be exploited from the trusting side. Only when **both** decisions are
accept is trust stored: the UNKNOWN side pins the certificate, the KNOWN side
keeps its existing pin. A decline on either side stores nothing on either side
and returns `FluxShareError.SecurityFailure` to both peers — the peer sees the
explicit decline byte, not a bare `PeerUnavailable`. A raw EOF or cut wire
anywhere in the exchange is `PeerUnavailable`, and nothing is stored.

Timeouts: M1–M3 are bounded by `handshakeTimeoutMillis` (default 15 s) and the
local prompt plus waiting for the peer's M4 by `pairingTimeoutMillis` (default
120 s). A timeout cancels the prompt, closes the underlying session and fails
with `SecurityFailure`. Nonces, keys and plaintext are never logged.

### Session

`TlsSecureSession` drives `SSLEngine` wrap/unwrap loops, including delegated
tasks, buffer growth, TLS 1.3 post-handshake messages and `KeyUpdate` during
reads. The engine lock is never held across a blocking read or write, so one
coroutine may read while another writes. `close()` closes the underlying session
so a blocked read returns promptly, and sends `close_notify` best-effort, bounded
by a watchdog so shutdown can never hang.

Application data that arrives with the last handshake flight is buffered inside
the channel and only handed out by `read()`, which the caller only reaches after
`DefaultSessionSecurity` accepted the peer.

### Use by the transfer engines

The transfer engines require a `SessionSecurity`; there is no plaintext path in
main sources. A sender calls `secure()` before writing any protocol frame and
surfaces security errors unchanged, and a receiver calls `acceptSecure()` before
reading a frame. `HELLO`'s device id must equal the certificate `DeviceId`;
otherwise the receiver answers `PROTOCOL_VIOLATION` over the authenticated
session, drops that connection and never reaches approval or touches storage.
Display names remain self-asserted, untrusted text.

The receiver keeps listening. Connections that fail before a valid,
authenticated `HELLO` — a security failure (including a declined pairing or a
rotated certificate), a TLS handshake or handshake-read timeout, a malformed
frame before `HELLO`, a disconnect or a mismatched `HELLO` id — are closed and
dropped, and the next connection is accepted. `maxDroppedConnections` (default
20) bounds the budget for rate limiting only; above it the receiver keeps
listening after a 250 ms back-off, and `onConnectionDropped` observes each
dropped connection's error (never secrets).
Connections are handled sequentially, so a slow unauthenticated peer can occupy
the receiver for up to the handshake timeout: a slowloris that the transport
cannot prevent, only bound. Failures after a valid authenticated `HELLO` end the
transfer exactly as before.

Every frame write — `HELLO`, `MANIFEST`, `DATA` and `FILE_DIGEST` on the sending
side, `MANIFEST_RESPONSE`, `TRANSFER_COMPLETE` and `ERROR` on the receiving side
— is bounded by `dataIdleTimeoutMillis`. A peer that stops reading closes the
session and the transfer fails with `PeerUnavailable`; the timeout costs one
watchdog coroutine and timer per frame.

Closing a session while handling cancellation (a cancelled handshake or pairing
prompt, a cancelled transfer) happens under `NonCancellable`. A plain close
suspends in `withContext(ioDispatcher)`, which an already cancelled coroutine
aborts immediately, leaking the socket — so `establish`, `TlsChannel.close`,
`TransferEngine.cancel` and the receiver's cleanup all close under
`NonCancellable`.

### Known limitations

- A transport EOF without a `close_notify` is reported as
  `FluxShareError.PeerUnavailable`, so a truncated stream is never mistaken for
  a clean end. Truncation is also caught at the protocol layer (frame lengths,
  per-file digests and `TRANSFER_COMPLETE`).
- The pairing code depends on the user comparing ten digits on two screens. A
  pairing link (QR code) scanned from the other device remains the stronger path
  because it pins the fingerprint out of band without a comparison.
- TLS 1.2 has no encrypted handshake; certificates and `DeviceId` are visible to
  a passive attacker (the fingerprints are public anyway). TLS 1.3 is preferred
  whenever both peers support it.
- Pins are persisted by `FilePeerTrustStore` in app-private storage with an
  HMAC-SHA256 tag from an Android Keystore key. That catches an edited file; it
  does not stop malware that can ask the Keystore itself to sign.
- The JVM identity file is protected by a password the caller supplies and by
  file permissions, not by hardware.
- A blocked transport *write* cannot be cancelled by coroutine cancellation; the
  close path handles it with a watchdog and the transfer layer bounds every
  frame write by `dataIdleTimeoutMillis`, so a stuck write fails with
  `PeerUnavailable` instead of hanging.
- A receiver accepts one connection at a time, so an unauthenticated peer that
  connects and stays quiet can delay the next transfer by up to the handshake
  timeout (a bounded slowloris); there is no per-IP limit or concurrent accept
  loop yet.

## API

```kotlin
val security = DefaultSessionSecurity(identity, trustStore) { deviceId, code, reason ->
    // reason is NEW_DEVICE or KNOWN_DEVICE_REPAIR; true when the codes match
    askTheUserToCompare(deviceId, code, reason)
}

// connecting side: fails unless the peer proves exactly this DeviceId
val client: SecureSession = security.secure(rawSession, expectedDeviceId).getOrThrow()

// accepting side: returns whichever DeviceId the peer proved
val server: SecureSession = security.acceptSecure(rawSession).getOrThrow()
```

Both return a `SecureSession`, which is a `TransportSession`, so `FluxFrameStream`
and the transfer engines use it exactly like a raw session.

## Tests

`./gradlew :security:test` covers mutual handshake and negotiation, the
commit-reveal pairing exchange (both unknown, asymmetric trust, both known, a
mismatched commitment reveal, a relay attacker with two certificates, wire cuts
in M2 and M4, a peer silent after the handshake and one that never sends its
decision, the prompt timeout and cancellation, prompt flooding), pairing links,
confidentiality and integrity of the byte stream (recorded wire bytes, one
flipped ciphertext byte), multi-MiB and mixed-size transfers, concurrent
read/write, close-unblocks-read, a real `FluxFrameStream` round trip and a
loopback `TcpTransport` pairing session. `FilePeerTrustStoreTest` covers the
persistent store: round trip across instances, revoke, Arabic and
128-character ids, corrupt/truncated/unknown-version files, the size and entry
caps, failed writes, 50 concurrent trusts, and pairing that persists across
`DefaultSessionSecurity` instances including `PeerIdentityChanged` after a
stored fingerprint changes on disk.
