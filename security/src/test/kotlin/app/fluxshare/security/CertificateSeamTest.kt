package app.fluxshare.security

import app.fluxshare.core.DeviceId
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SignatureException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The certificate seam that the Android Keystore identity uses.
 *
 * Bouncy Castle is only an encoder here: these tests sign through the same
 * [Identities.createCertificate] the Android module calls, with a software key
 * standing in for the non-exportable Keystore key.
 */
class CertificateSeamTest {

    private fun keyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }

    @Test
    fun `seam certificate verifies and carries the device id and ten year validity`() {
        val keys = keyPair()
        val deviceId = DeviceId("seam-device-1")
        val now = System.currentTimeMillis()

        val certificate = Identities.createCertificate(
            deviceId = deviceId,
            publicKey = keys.public,
            signer = Identities.softwareSigner(keys.private),
            nowMillis = now,
        )

        assertEquals(deviceId, Identities.deviceIdOf(certificate))
        // Providers spell the name differently (BC: SHA256withECDSA, SunEC on
        // JDK 21: SHA256WITHECDSA); the algorithm is the same one.
        assertTrue(certificate.sigAlgName.equals("SHA256withECDSA", ignoreCase = true))
        assertTrue(certificate.notAfter.time - certificate.notBefore.time >= Duration.ofDays(3650).toMillis())
        certificate.checkValidity(java.util.Date(now))
        certificate.verify(keys.public)
        assertContentEquals(keys.public.encoded, certificate.publicKey.encoded)
    }

    @Test
    fun `the signer is the signer - a certificate built with the wrong key does not verify`() {
        val signerKeys = keyPair()
        val subjectKeys = keyPair()

        assertFailsWith<SignatureException> {
            Identities.createCertificate(
                deviceId = DeviceId("wrong-signer"),
                publicKey = subjectKeys.public,
                // Signs with a key that does not belong to the subject key.
                signer = Identities.softwareSigner(signerKeys.private),
                nowMillis = System.currentTimeMillis(),
            )
        }
    }

    @Test
    fun `the seam receives the der encoded tbs and its signature is used verbatim`() {
        val keys = keyPair()
        val signed = ArrayList<ByteArray>()

        val counting = object : CertificateSigner by Identities.softwareSigner(keys.private) {
            override fun sign(tbs: ByteArray): ByteArray {
                signed += tbs
                return Identities.softwareSigner(keys.private).sign(tbs)
            }
        }

        val certificate = Identities.createCertificate(
            deviceId = DeviceId("counted"),
            publicKey = keys.public,
            signer = counting,
            nowMillis = System.currentTimeMillis(),
        )

        assertEquals(1, signed.size, "The certifier must sign exactly once through the seam.")
        assertTrue(signed.single().isNotEmpty(), "The tbs handed to the signer must not be empty.")
        certificate.verify(keys.public)
    }

    @Test
    fun `the seam keeps the device id limits`() {
        val keys = keyPair()
        val accepted = DeviceId("android-8b-ok")

        fun certify(deviceId: DeviceId): X509Certificate = Identities.createCertificate(
            deviceId = deviceId,
            publicKey = keys.public,
            signer = Identities.softwareSigner(keys.private),
            nowMillis = System.currentTimeMillis(),
        )

        assertEquals(accepted, Identities.deviceIdOf(certify(accepted)))

        // An identifier that does not fit the subject common name cannot become
        // a certificate at all; the reader's own limits (length, control and
        // bidi characters) are covered in DeviceIdCertificateTest.
        assertFailsWith<IllegalArgumentException> {
            certify(DeviceId("x".repeat(129)))
        }
    }

    @Test
    fun `a software key store stands in for the android keystore`() {
        val keys = keyPair()
        val alias = "android-keystore-stand-in"
        val password = Identities.randomPassword()
        val deviceId = DeviceId("android-stand-in")

        val certificate: X509Certificate = Identities.createCertificate(
            deviceId = deviceId,
            publicKey = keys.public,
            signer = Identities.softwareSigner(keys.private),
            nowMillis = System.currentTimeMillis(),
        )
        val store = KeyStore.getInstance(Identities.PKCS12)
        store.load(null, password)
        // The Android store passes a null password; a PKCS#12 store cannot, so
        // the stand-in keeps the real one and the alias path is what is checked.
        store.setKeyEntry(alias, keys.private, password, arrayOf(certificate))

        val identity = KeyStoreDeviceIdentity(deviceId, store, password, alias)

        assertEquals(deviceId, identity.deviceId)
        assertContentEquals(certificate.encoded, identity.certificate.encoded)
        assertEquals(CertificateFingerprint.of(certificate), identity.fingerprint)

        val keyManager = identity.keyManager()
        val chain = keyManager.getCertificateChain(alias)
        assertNotNull(chain)
        assertContentEquals(certificate.encoded, chain.first().encoded)
        assertEquals(alias, keyManager.chooseEngineClientAlias(arrayOf("EC"), emptyArray(), null))
        assertEquals(alias, keyManager.chooseEngineServerAlias("EC", emptyArray(), null))
        assertNotNull(keyManager.getPrivateKey(alias), "The identity must keep its key in the store.")
    }
}
