package app.fluxshare.security

/**
 * Why a pairing prompt is being shown.
 *
 * Both devices confirm every pairing, including one that already trusts the
 * peer, so a device the user has never confirmed cannot ride on an existing
 * one-way trust decision made on the other device.
 */
enum class PairingReason {
    /** This device does not know the peer yet. */
    NEW_DEVICE,

    /** This device already trusts the peer, but the peer does not trust it. */
    KNOWN_DEVICE_REPAIR,
}
