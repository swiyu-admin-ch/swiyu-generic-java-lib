package ch.admin.bj.swiyu.jwssignatureservice.factory.strategy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.util.Base64URL;

class IKeyManagementStrategyTest {

    private final IKeyManagementStrategy strategy = dto -> null;
    private final Provider provider = Security.getProvider("SunEC");

    @ParameterizedTest
    @ValueSource(strings = {"Ed25519", "EdDSA", "Ed"})
    void fromKeyReference_providerSpecificEdKey_returnsEd25519Signer(String algorithm) throws Exception {
        // Not an EdECPrivateKey, like Securosys Primus' EdPrivateKeyObject (algorithm "Ed")
        PrivateKey key = mock(PrivateKey.class);
        when(key.getAlgorithm()).thenReturn(algorithm);

        JWSSigner signer = strategy.fromKeyReference(key, provider);

        assertThat(signer.supportedJWSAlgorithms()).containsExactly(JWSAlgorithm.Ed25519);
    }

    @Test
    void fromKeyReference_realEdECKey_producesVerifiableSignature() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] input = "header.payload".getBytes(StandardCharsets.US_ASCII);

        JWSSigner signer = strategy.fromKeyReference(keyPair.getPrivate(), provider);
        Base64URL signature = signer.sign(new JWSHeader(JWSAlgorithm.Ed25519), input);

        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(keyPair.getPublic());
        verifier.update(input);
        assertThat(verifier.verify(signature.decode())).isTrue();
    }

    @Test
    void fromKeyReference_unsupportedEdCurve_failsOnSign() throws Exception {
        Key key = KeyPairGenerator.getInstance("Ed448").generateKeyPair().getPrivate();

        JWSSigner signer = strategy.fromKeyReference(key, provider);

        assertThatThrownBy(() -> signer.sign(new JWSHeader(JWSAlgorithm.Ed25519), new byte[]{1}))
                .isInstanceOf(JOSEException.class);
    }

    @Test
    void fromKeyReference_unknownAlgorithm_throws() {
        PrivateKey key = mock(PrivateKey.class);
        when(key.getAlgorithm()).thenReturn("RSA");

        assertThatThrownBy(() -> strategy.fromKeyReference(key, provider))
                .isInstanceOf(KeyStrategyException.class)
                .hasMessageContaining("Unsupported key type");
    }
}
