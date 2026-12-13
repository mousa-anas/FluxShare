package app.fluxshare.security

import app.fluxshare.core.DeviceId
import kotlinx.coroutines.runBlocking
import java.math.BigInteger
import java.security.Principal
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * The device identifier read out of a peer certificate is untrusted input.
 *
 * It reaches logs, file paths and dialog text, so a certificate that carries a
 * newline, a bidirectional override or an absurdly long identifier is refused
 * outright: the whole certificate is rejected (the function returns `null`).
 *
 * The real certificate builder cannot hold these values — its subject name is
 * length limited and its SAN is ASCII — so the hostile cases use a stub
 * certificate that returns the subject alternative names directly. One real
 * certificate proves the normal path.
 */
class DeviceIdCertificateTest {

    /** An [X509Certificate] that only answers [getSubjectAlternativeNames]. */
    private class StubCertificate(
        private val alternativeNames: Collection<List<*>>?,
    ) : X509Certificate() {

        override fun getSubjectAlternativeNames(): Collection<List<*>>? = alternativeNames

        override fun checkValidity() = error("not used")

        override fun checkValidity(date: Date?) = error("not used")

        override fun getVersion(): Int = error("not used")

        override fun getSerialNumber(): BigInteger = error("not used")

        override fun getIssuerDN(): Principal = error("not used")

        override fun getSubjectDN(): Principal = error("not used")

        override fun getNotBefore(): Date = error("not used")

        override fun getNotAfter(): Date = error("not used")

        override fun getTBSCertificate(): ByteArray = error("not used")

        override fun getSignature(): ByteArray = error("not used")

        override fun getSigAlgName(): String = error("not used")

        override fun getSigAlgOID(): String = error("not used")

        override fun getSigAlgParams(): ByteArray = error("not used")

        override fun getIssuerUniqueID(): BooleanArray = error("not used")

        override fun getSubjectUniqueID(): BooleanArray = error("not used")

        override fun getKeyUsage(): BooleanArray = error("not used")

        override fun getBasicConstraints(): Int = error("not used")

        override fun getEncoded(): ByteArray = error("not used")

        override fun verify(key: PublicKey?) = error("not used")

        override fun verify(key: PublicKey?, sigProvider: String?) = error("not used")

        override fun getPublicKey(): PublicKey = error("not used")

        override fun hasUnsupportedCriticalExtension(): Boolean = error("not used")

        override fun getCriticalExtensionOIDs(): MutableSet<String>? = error("not used")

        override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = error("not used")

        override fun getExtensionValue(oid: String?): ByteArray = error("not used")

        override fun toString(): String = "StubCertificate"
    }

    /** A certificate whose only SAN is the FluxShare device URI for [id]. */
    private fun certificateWith(id: String) = StubCertificate(
        listOf(listOf(6, DEVICE_ID_URI_PREFIX + id)),
    )

    @Test
    fun `a normal identifier is still read`() = runBlocking {
        val id = "android-0f8fad5b-d9cb-469f-a165-70867728950e"
        val real = testIdentity(id).certificate
        assertEquals(DeviceId(id), deviceIdFromCertificate(real))
    }

    @Test
    fun `an identifier with a newline is refused`() {
        assertNull(deviceIdFromCertificate(certificateWith("android-line\nbreak")))
    }

    @Test
    fun `an identifier with a bidi override or isolate is refused`() {
        assertNull(deviceIdFromCertificate(certificateWith("android-\u202Eevil")))
        assertNull(deviceIdFromCertificate(certificateWith("android-\u2066isolate\u2069")))
    }

    @Test
    fun `an identifier of ten thousand characters is refused`() {
        assertNull(deviceIdFromCertificate(certificateWith("a".repeat(10_000))))
    }

    @Test
    fun `128 characters are accepted and 129 are refused`() {
        val longest = "b".repeat(128)
        assertEquals(DeviceId(longest), deviceIdFromCertificate(certificateWith(longest)))
        assertNull(deviceIdFromCertificate(certificateWith("c".repeat(129))))
    }
}
