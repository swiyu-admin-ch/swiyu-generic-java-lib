package ch.admin.bj.swiyu.jwssignatureservice.factory.strategy;

import ch.admin.bj.swiyu.jwssignatureservice.dto.SignatureConfigurationDto;
import ch.admin.bj.swiyu.jwssignatureservice.signer.HSMEd25519Signer;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.OctetKeyPair;

import java.security.Key;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.EdECPrivateKey;

/**
 * Interface for key management strategies used to create JWS signers.
 * Provides default methods for EC key-based signing with various providers.
 */
@FunctionalInterface
public interface IKeyManagementStrategy {
    /**
     * Creates a JWS signer based on the provided signature configuration.
     *
     * @param signatureConfigurationDto the signature configuration
     * @return a JWSSigner instance
     * @throws KeyStrategyException if signer creation fails
     */
    JWSSigner createSigner(SignatureConfigurationDto signatureConfigurationDto) throws KeyStrategyException;


    /**
     * Creates a signer from an ECKey and a security provider.
     *
     * @param privateKey The private key loaded with ECKey.load from the keystore
     * @param provider   Provider like Sun PKCS11 Provider, already used to initialize the keystore
     * @return a newly created Signing Support
     * @throws JOSEException if the Signer could not be created with the provided key &amp; provider
     */
    default JWSSigner fromEC(ECKey privateKey, Provider provider) throws JOSEException {
        if (!Curve.P_256.equals(privateKey.getCurve())) {
            throw new IllegalArgumentException("Expected an EC P256 key");
        }
        var signer = new ECDSASigner(privateKey);
        signer.getJCAContext().setProvider(provider);
        return signer;
    }

    /**
     * Creates a signer from an ECPrivateKey and a security provider (for HSM use).
     *
     * @param privateKey The private key loaded from the keystore. The keystore must have a certificate for it to work properly.
     * @param provider   Provider like Securosys Primus Provider, already used to initialize the keystore
     * @return a newly created Signing Support
     * @throws JOSEException if the Signer could not be created with the provided key &amp; provider
     */
    default JWSSigner fromEC(ECPrivateKey privateKey, Provider provider) throws JOSEException {
        var signer = new ECDSASigner(privateKey);
        signer.getJCAContext().setProvider(provider);
        return signer;
    }

    /**
     * Creates a signer from an ECKey using the BouncyCastle provider.
     *
     * @param privateKey The private key loaded with ECKey.load from a string using bouncycastle
     * @return a newly created Signing Support
     * @throws JOSEException if the Signer could not be created with the provided key &amp; provider
     */
    default JWSSigner fromEC(ECKey privateKey) throws JOSEException {
        return fromEC(privateKey, BouncyCastleProviderSingleton.getInstance());
    }

    default JWSSigner fromEd(OctetKeyPair privateKey) throws JOSEException {
        return fromEd(privateKey, BouncyCastleProviderSingleton.getInstance());
    }

    default JWSSigner fromEd(OctetKeyPair privateKey, Provider provider) throws JOSEException {
        if (!Curve.Ed25519.equals(privateKey.getCurve())) {
            throw new IllegalArgumentException("Expected an Ed25519 key");
        }
     
        var signer = new Ed25519Signer(privateKey);
        signer.getJCAContext().setProvider(provider);
        return signer;
    }

    default JWSSigner fromEd(EdECPrivateKey privateKey, Provider provider) {
        return fromEd((PrivateKey) privateKey, provider);
    }

    /**
     * Creates a signer for an Ed25519 key that does not implement {@link EdECPrivateKey}
     * (e.g. provider specific HSM key objects). Callers must ensure the key is an Ed25519 key.
     */
    default JWSSigner fromEd(PrivateKey privateKey, Provider provider) {
        var signer = new HSMEd25519Signer(privateKey, provider);
        signer.getJCAContext().setProvider(provider);
        return signer;
    }

    /**
     * Creates a signer from a key loaded from an HSM keystore, depending on the type of the key:
     * <ul>
     *     <li>{@link ECPrivateKey}: EC signer</li>
     *     <li>{@link EdECPrivateKey}: Ed25519 signer</li>
     *     <li>any other {@link PrivateKey} with algorithm "Ed": Ed25519 signer. This is how the Securosys Primus
     *     provider reports its {@code EdPrivateKeyObject}, which does not implement {@link EdECPrivateKey}.</li>
     * </ul>
     *
     * @param privateKey the key loaded from the keystore
     * @param provider   the provider used to load the keystore, also used for signing
     * @return a newly created Signing Support
     * @throws KeyStrategyException if the key is missing or of an unsupported type
     * @throws JOSEException        if the Signer could not be created with the provided key &amp; provider
     */
    default JWSSigner fromKeyReference(Key privateKey, Provider provider) throws KeyStrategyException, JOSEException {
        return switch (privateKey) {
                case null -> throw new KeyStrategyException("No key could be loaded from Securosys HSM.");
                case ECPrivateKey ecKey -> fromEC(ecKey, provider);
                case EdECPrivateKey edKey -> fromEd(edKey, provider);
                case PrivateKey pk when isEd25519Algorithm(pk.getAlgorithm()) -> fromEd(pk, provider);
                default -> throw new KeyStrategyException("Unsupported key type - not supporting type " + privateKey.getClass().getName() + " (algorithm: " + privateKey.getAlgorithm() + ")");
            };
    }

    /**
     * Securosys Primus reports Ed25519 keys with the algorithm "Ed" (see {@code EdKeyObject.ALGORITHM} in the
     * Primus JCE), and not with "Ed25519" or "EdDSA" like JDK keys do.
     */
    private static boolean isEd25519Algorithm(String algorithm) {
        return "Ed".equals(algorithm);
    }
}
