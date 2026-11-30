package app.fluxshare.security

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Short authentication string shown on both devices during pairing.
 *
 * The code binds the two certificate fingerprints **and** the fresh nonces of
 * the current exchange, so it cannot be precomputed from public fingerprints
 * alone: an attacker who wants two devices to show the same code has to commit
 * to a nonce before seeing the peer's, and the peer's nonce is what the victim's
 * code depends on. The user compares the codes out of band; a match
 * authenticates both certificates and the exchange that produced them.
 *
 * Ten decimal digits give about 33 bits, which is the usual size for a
 * human-compared SAS.
 */
@JvmInline
value class PairingCode private constructor(val display: String) {

    init {
        require(DISPLAY_FORMAT.matches(display)) {
            "A pairing code looks like '123 456 7890'."
        }
    }

    override fun toString(): String = display

    companion object {
        /** Domain separator so the same inputs cannot be reused elsewhere. */
        const val SAS_LABEL: String = "FluxShare-SAS-v2"

        const val DIGITS: Int = 10

        /** Size of each pairing nonce, in bytes. */
        const val NONCE_BYTES: Int = 32

        private val DISPLAY_FORMAT = Regex("[0-9]{3} [0-9]{3} [0-9]{4}")
        private val TEN_POW_DIGITS = BigInteger.TEN.pow(DIGITS)

        /**
         * Derives the code for one pairing exchange.
         *
         * Both devices pass the same arguments — the connecting side's
         * fingerprint and nonce first, the accepting side's second — so the
         * result is identical on both screens regardless of role. The
         * fingerprints are sorted, so a relayed exchange cannot make the two
         * victims agree by swapping roles.
         *
         * @param clientFingerprint certificate fingerprint of the connecting side.
         * @param serverFingerprint certificate fingerprint of the accepting side.
         * @param clientNonce the connecting side's 32-byte nonce, revealed in M3.
         * @param serverNonce the accepting side's 32-byte nonce, sent in M2.
         */
        fun derive(
            clientFingerprint: CertificateFingerprint,
            serverFingerprint: CertificateFingerprint,
            clientNonce: ByteArray,
            serverNonce: ByteArray,
        ): PairingCode {
            require(clientNonce.size == NONCE_BYTES && serverNonce.size == NONCE_BYTES) {
                "Pairing nonces must be $NONCE_BYTES bytes."
            }
            val ordered = listOf(clientFingerprint, serverFingerprint).sortedBy { it.hex }
            val digest = MessageDigest.getInstance("SHA-256").run {
                update(SAS_LABEL.toByteArray(StandardCharsets.UTF_8))
                ordered.forEach { update(it.bytes()) }
                update(clientNonce)
                update(serverNonce)
                digest()
            }
            val number = BigInteger(1, digest.copyOfRange(0, 8)).mod(TEN_POW_DIGITS)
            val digits = number.toString().padStart(DIGITS, '0')
            return PairingCode(
                "${digits.substring(0, 3)} ${digits.substring(3, 6)} ${digits.substring(6)}",
            )
        }
    }
}
