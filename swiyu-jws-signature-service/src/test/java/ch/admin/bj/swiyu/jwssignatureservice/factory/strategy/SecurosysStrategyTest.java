package ch.admin.bj.swiyu.jwssignatureservice.factory.strategy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;

class SecurosysStrategyTest {

    private final SecurosysStrategy strategy = new SecurosysStrategy();
    private final Provider provider = Security.getProvider("SunEC");

    @Test
    void createSigner_providerSpecificEd25519Key_returnsEd25519Signer() throws Exception {
        // Simulates Primus' EdPrivateKeyObject, which does not implement EdECPrivateKey
        PrivateKey hsmKey = mock(PrivateKey.class);
        X509Certificate cert = selfSignedCertificate(KeyPairGenerator.getInstance("Ed25519").generateKeyPair(), "Ed25519");

        JWSSigner signer = strategy.createSigner(hsmKey, cert, provider);

        assertThat(signer.supportedJWSAlgorithms()).containsExactly(JWSAlgorithm.Ed25519);
    }

    @Test
    void createSigner_ed25519KeyWithCertificate_producesVerifiableSignature() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] input = "header.payload".getBytes(StandardCharsets.US_ASCII);

        JWSSigner signer = strategy.createSigner(keyPair.getPrivate(), selfSignedCertificate(keyPair, "Ed25519"), provider);
        byte[] signature = signer.sign(new JWSHeader(JWSAlgorithm.Ed25519), input).decode();

        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(keyPair.getPublic());
        verifier.update(input);
        assertThat(verifier.verify(signature)).isTrue();
    }

    @Test
    void createSigner_p256KeyWithCertificate_returnsEcSigner() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");

        JWSSigner signer = strategy.createSigner(keyPair.getPrivate(), selfSignedCertificate(keyPair, "SHA256withECDSA"), provider);

        assertThat(signer.supportedJWSAlgorithms()).contains(JWSAlgorithm.ES256);
    }

    @Test
    void createSigner_providerSpecificKeyWithEd448Certificate_throws() throws Exception {
        PrivateKey hsmKey = mock(PrivateKey.class);
        X509Certificate cert = selfSignedCertificate(KeyPairGenerator.getInstance("Ed448").generateKeyPair(), "Ed448");

        assertThatThrownBy(() -> strategy.createSigner(hsmKey, cert, provider))
                .isInstanceOf(KeyStrategyException.class)
                .hasMessageContaining("Unsupported key type");
    }

    @Test
    void createSigner_providerSpecificKeyWithEcCertificate_throws() throws Exception {
        PrivateKey hsmKey = mock(PrivateKey.class);
        X509Certificate cert = selfSignedCertificate(ecKeyPair("secp256r1"), "SHA256withECDSA");

        assertThatThrownBy(() -> strategy.createSigner(hsmKey, cert, provider))
                .isInstanceOf(KeyStrategyException.class)
                .hasMessageContaining("Unsupported key type");
    }

    @Test
    void createSigner_withoutCertificate_fallsBackToKeyType() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();

        JWSSigner signer = strategy.createSigner(keyPair.getPrivate(), null, provider);

        assertThat(signer.supportedJWSAlgorithms()).containsExactly(JWSAlgorithm.Ed25519);
        assertThatThrownBy(() -> strategy.createSigner(mock(PrivateKey.class), null, provider))
                .isInstanceOf(KeyStrategyException.class)
                .hasMessageContaining("Unsupported key type");
    }

    private static KeyPair ecKeyPair(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static X509Certificate selfSignedCertificate(KeyPair keyPair, String signatureAlgorithm) throws Exception {
        X500Name name = new X500Name("CN=test");
        Date now = new Date();
        var holder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, now, new Date(now.getTime() + 60_000), name, keyPair.getPublic())
                .build(new JcaContentSignerBuilder(signatureAlgorithm).build(keyPair.getPrivate()));
        return new JcaX509CertificateConverter().getCertificate(holder);
    }
}
