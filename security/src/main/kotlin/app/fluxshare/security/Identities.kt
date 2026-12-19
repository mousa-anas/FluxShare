package app.fluxshare.security

import app.fluxshare.core.DeviceId
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.util.Date

/**
 * The one signature step of certificate creation, behind an interface.
 *
 * The JVM build signs with a software private key; the Android build signs with
 * a private key that never leaves the Android Keystore. Both paths otherwise use
 * exactly the same certificate code in [Identities], so the SAN, the validity
 * and the signature algorithm cannot drift apart.
 *
 * The bytes passed to [sign] are the DER-encoded `TBSCertificate`. The returned
 * bytes are the raw signature value, as produced by a [Signature] with
 * [algorithm].
 */
interface CertificateSigner {
    /** JCA signature algorithm name, for example `SHA256withECDSA`. */
    val algorithm: String

    /** Signs one DER-encoded `TBSCertificate`. */
    fun sign(tbs: ByteArray): ByteArray
}

/**
 * Self-signed identity certificates and the key store that holds the key.
 *
 * Only certificate *encoding* uses Bouncy Castle; the signature algorithm is
 * `SHA256withECDSA` and TLS does all key exchange, MAC and encryption. A
 * `BouncyCastleProvider()` instance is passed to each builder explicitly; the
 * global provider list is never modified, because the Android build must keep
 * the platform provider for its Keystore-backed key.
 */
object Identities {
    /** Alias of the single private key entry every identity store holds. */
    const val KEY_ALIAS: String = "fluxshare-identity"

    /** Ten years: the certificate is a long-lived identity, not a short-lived credential. */
    val DEFAULT_VALIDITY: Duration = Duration.ofDays(3650)

    /** Signature algorithm of every FluxShare identity certificate. */
    const val SIGNATURE_ALGORITHM: String = "SHA256withECDSA"

    private const val KEY_ALGORITHM = "EC"
    private const val CURVE = "secp256r1"

    /** Tolerated clock skew when backdating `notBefore`. */
    private const val CLOCK_SKEW_MILLIS = 60_000L

    private val provider: Provider by lazy { BouncyCastleProvider() }
    private val random = SecureRandom()

    /**
     * Builds a self-signed X.509 certificate for [publicKey], signed by [signer].
     *
     * The certificate is identical on every platform: EC P-256 subject key,
     * `SHA256withECDSA`, digital signature key usage, server and client
     * authentication extended key usage, a non-CA basic constraint and the SAN
     * URI `fluxshare:device:<deviceId>`.
     *
     * @throws java.security.SignatureException when [signer] does not sign for
     * [publicKey].
     */
    fun createCertificate(
        deviceId: DeviceId,
        publicKey: PublicKey,
        signer: CertificateSigner,
        nowMillis: Long,
        validity: Duration = DEFAULT_VALIDITY,
    ): X509Certificate {
        val subject = X500Name("CN=FluxShare ${deviceId.value}")
        val notBefore = Date(nowMillis - CLOCK_SKEW_MILLIS)
        val notAfter = Date(nowMillis - CLOCK_SKEW_MILLIS + validity.toMillis())
        val serial = BigInteger(64, random).abs().add(BigInteger.ONE)

        val builder = JcaX509v3CertificateBuilder(
            subject,
            serial,
            notBefore,
            notAfter,
            subject,
            publicKey,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(
            Extension.keyUsage,
            true,
            KeyUsage(KeyUsage.digitalSignature),
        )
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(arrayOf(KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth)),
        )
        builder.addExtension(
            Extension.subjectAlternativeName,
            false,
            GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, deviceIdUri(deviceId))),
        )

        val certificate: X509Certificate = JcaX509CertificateConverter()
            .setProvider(provider)
            .getCertificate(builder.build(SignerAdapter(signer)))

        // Fail loudly at creation time rather than at the first handshake.
        certificate.checkValidity(Date(nowMillis))
        certificate.verify(publicKey)
        return certificate
    }

    /**
     * Creates a key store holding a fresh ECDSA P-256 key and a self-signed
     * certificate whose SAN URI names [deviceId].
     */
    fun createKeyStore(
        deviceId: DeviceId,
        nowMillis: Long,
        validity: Duration = DEFAULT_VALIDITY,
        keyPassword: CharArray = randomPassword(),
    ): KeyStore {
        val keyPair = KeyPairGenerator.getInstance(KEY_ALGORITHM).run {
            initialize(ECGenParameterSpec(CURVE), random)
            generateKeyPair()
        }
        val certificate = createCertificate(
            deviceId = deviceId,
            publicKey = keyPair.public,
            signer = softwareSigner(keyPair.private),
            nowMillis = nowMillis,
            validity = validity,
        )

        val store = KeyStore.getInstance(PKCS12)
        store.load(null, keyPassword)
        store.setKeyEntry(KEY_ALIAS, keyPair.private, keyPassword, arrayOf(certificate))
        return store
    }

    /**
     * Signer over an in-memory [privateKey], for the JVM identity and for tests.
     *
     * Uses the platform `Signature` with [algorithm]; the certificate is the same
     * one [createCertificate] builds for any other signer.
     */
    fun softwareSigner(
        privateKey: PrivateKey,
        algorithm: String = SIGNATURE_ALGORITHM,
    ): CertificateSigner = object : CertificateSigner {
        override val algorithm: String = algorithm

        override fun sign(tbs: ByteArray): ByteArray {
            val signature = Signature.getInstance(algorithm)
            signature.initSign(privateKey)
            signature.update(tbs)
            return signature.sign()
        }
    }

    /** Random PKCS#12 password; the file is protected by file permissions as well. */
    fun randomPassword(): CharArray {
        val bytes = ByteArray(24).also(random::nextBytes)
        return bytes.joinToString("") { "%02x".format(it) }.toCharArray()
    }

    const val PKCS12: String = "PKCS12"

    /**
     * Reads the identity certificate out of [store].
     *
     * @param keyPassword `null` for a store whose entries need no password, such
     * as the Android Keystore.
     */
    fun certificateOf(
        store: KeyStore,
        keyPassword: CharArray?,
        alias: String = KEY_ALIAS,
    ): X509Certificate {
        val protection = keyPassword?.let { KeyStore.PasswordProtection(it) }
        val entry = store.getEntry(alias, protection) as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("The identity key store has no private key entry.")
        return entry.certificate as X509Certificate
    }

    /**
     * Reads the device identifier out of a certificate that this device owns or
     * a peer presented, with the same limits a peer certificate gets.
     */
    fun deviceIdOf(certificate: X509Certificate): DeviceId? = deviceIdFromCertificate(certificate)

    /** Bouncy Castle `ContentSigner` over the [CertificateSigner] seam. */
    private class SignerAdapter(private val signer: CertificateSigner) : ContentSigner {
        private val output = ByteArrayOutputStream()

        override fun getAlgorithmIdentifier(): AlgorithmIdentifier =
            ALGORITHM_IDENTIFIERS.find(signer.algorithm)

        override fun getOutputStream(): OutputStream = output

        override fun getSignature(): ByteArray = signer.sign(output.toByteArray())
    }

    private val ALGORITHM_IDENTIFIERS = DefaultSignatureAlgorithmIdentifierFinder()
}
