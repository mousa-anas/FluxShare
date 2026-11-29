package app.fluxshare.transfer

import app.fluxshare.core.DeviceId
import app.fluxshare.core.FluxShareResult
import app.fluxshare.security.DeviceIdentity
import app.fluxshare.security.InMemoryIdentityStore
import app.fluxshare.security.SecureSession
import app.fluxshare.security.SessionSecurity
import app.fluxshare.transport.TransportSession

/** Creates a fresh self-signed identity for [id] for the lifetime of one test. */
internal suspend fun testIdentity(id: String): DeviceIdentity =
    when (val result = InMemoryIdentityStore(DeviceId(id)).loadOrCreate()) {
        is FluxShareResult.Success -> result.value
        is FluxShareResult.Failure -> throw AssertionError("Could not create identity: ${result.error}")
    }

/**
 * Test-only pass-through [SessionSecurity].
 *
 * The Phase 2 scripted peers speak the frame protocol in plaintext, so the
 * existing transfer tests run the engines' security hand-off without TLS while
 * keeping their original meaning. Main sources have no such path.
 */
internal class PassThroughSessionSecurity(
    private val localDeviceId: DeviceId = DeviceId("local-device"),
    private val remoteDeviceId: DeviceId = DeviceId("peer-device"),
) : SessionSecurity {

    override suspend fun secure(
        session: TransportSession,
        remoteDeviceId: DeviceId,
    ): FluxShareResult<SecureSession> =
        FluxShareResult.Success(PassThroughSecureSession(session, remoteDeviceId))

    override suspend fun acceptSecure(session: TransportSession): FluxShareResult<SecureSession> =
        FluxShareResult.Success(PassThroughSecureSession(session, remoteDeviceId))
}

/** Wraps a raw session and simply claims an already-known identity. */
internal class PassThroughSecureSession(
    private val delegate: TransportSession,
    override val remoteDeviceId: DeviceId,
) : SecureSession {
    override val endpoint get() = delegate.endpoint

    override val isOpen get() = delegate.isOpen

    override suspend fun read(buffer: ByteArray, offset: Int, length: Int): Int =
        delegate.read(buffer, offset, length)

    override suspend fun write(buffer: ByteArray, offset: Int, length: Int) =
        delegate.write(buffer, offset, length)

    override suspend fun close() = delegate.close()
}

/** The pass-through used by the engines' Phase 2 test wiring. */
internal fun passThroughSecurity() = PassThroughSessionSecurity()
