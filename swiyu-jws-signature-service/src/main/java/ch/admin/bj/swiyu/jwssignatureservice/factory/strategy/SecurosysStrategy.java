package ch.admin.bj.swiyu.jwssignatureservice.factory.strategy;

import ch.admin.bj.swiyu.jwssignatureservice.dto.SignatureConfigurationDto;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSSigner;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.spec.NamedParameterSpec;

/**
 * This strategy is used for the Securosys HSM. It requires the key to be created together with a self-signed certificate.
 * The connection to the HSM is made through Primus JCA/JCE.
 * The key must be created in or imported into the HSM using the Primus tools.
 * <p>
 * See <a href="https://docs.securosys.com/primus-tools/Use-Cases/certificate-sign-request">Securosys Certificate Sign Request Documentation</a>
 */
@Component("securosys")
public class SecurosysStrategy implements IKeyManagementStrategy {
    /**
     * Default constructor for SecurosysStrategy.
     * Required for frameworks and serialization.
     */
    public SecurosysStrategy() {
    }

    /**
     * Creates a signer using a Securosys Primus HSM provider and keystore.
     *
     * @param signatureConfigurationDto the signature configuration
     * @return a JWSSigner instance
     * @throws KeyStrategyException if key loading or signer creation fails
     */
    @Override
    public JWSSigner createSigner(SignatureConfigurationDto signatureConfigurationDto) throws KeyStrategyException {
        try {
            // Inspired by https://docs.securosys.com/assets/files/ProxyConfigSample-1a86820104d8ada67f90d5218f2db5f8.java
            // Requires the key to be created together with a self-signed certificate as described in https://docs.securosys.com/primus-tools/Use-Cases/certificate-sign-request
            // Dynamic Imported Primus
            final var baos = new ByteArrayOutputStream();
            // Create ad-hoc configuration
            (new PrintStream(baos)).println(
                    signatureConfigurationDto.getHsm().getSecurosysStringConfig()
            );
            final var bais = new ByteArrayInputStream(baos.toByteArray());
            final var provider = (Provider) Class.forName("com.securosys.primus.jce.PrimusProvider").getDeclaredConstructor().newInstance();

            Security.addProvider(provider);
            var hsmKeyStore = KeyStore.getInstance("Primus");
            hsmKeyStore.load(bais, null);

            // Loading the ECKey does not work for securosys provider, it does things different than expected by nimbus
            var keyId = signatureConfigurationDto.getHsm().getKeyId();
            Key privateKey = hsmKeyStore.getKey(keyId, signatureConfigurationDto.getHsm().getUserPin().toCharArray());
            return createSigner(privateKey, hsmKeyStore.getCertificate(keyId), provider);
        } catch (InstantiationException | ClassNotFoundException | KeyStoreException | IOException |
                 NoSuchAlgorithmException | CertificateException | UnrecoverableKeyException | JOSEException |
                 NoSuchMethodException | IllegalAccessException | InvocationTargetException e) {
            throw new KeyStrategyException("Failed to load EC Key from securosys primus JCE.", e);
        }
    }

    /**
     * Primus returns Ed25519 keys as provider specific objects which do not implement {@link EdECPrivateKey}.
     * For such keys, the key type is derived from the certificate stored together with the key.
     */
    JWSSigner createSigner(Key privateKey, Certificate certificate, Provider provider) throws KeyStrategyException, JOSEException, CertificateException {
        if (!(privateKey instanceof ECPrivateKey || privateKey instanceof EdECPrivateKey)
                && privateKey instanceof PrivateKey pk && isEd25519(certificate)) {
            return fromEd(pk, provider);
        }
        return fromKeyReference(privateKey, provider);
    }

    private static boolean isEd25519(Certificate certificate) throws CertificateException {
        if (certificate == null) {
            return false;
        }
        // Re-parse with the default X.509 provider to get JDK public key types instead of provider specific objects
        var publicKey = CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certificate.getEncoded()))
                .getPublicKey();
        return publicKey instanceof EdECPublicKey edKey
                && NamedParameterSpec.ED25519.getName().equals(edKey.getParams().getName());
    }
}
