package app.fluxshare.security

import app.fluxshare.core.FluxShareResult

/**
 * Loads this device's long-lived identity, creating it on first use.
 *
 * Implementations persist the private key; the JVM one uses a PKCS#12 file, a
 * future Android one wraps the key in the Android Keystore. Callers never see
 * key material, only a [DeviceIdentity] backed by a key manager.
 */
interface IdentityStore {
    /**
     * Returns the stored identity, generating and persisting one when the store
     * is still empty.
     *
     * @return [FluxShareResult.Failure] with [app.fluxshare.core.FluxShareError.StorageUnavailable]
     * when the identity cannot be read or written.
     * @throws RuntimeException a platform store may instead throw its own
     * exception, with a short message, when it must not hide the failure behind
     * a generic result (the Android Keystore store does).
     */
    suspend fun loadOrCreate(): FluxShareResult<DeviceIdentity>
}
