package ch.admin.bj.swiyu.sdjwtverifier;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.util.Base64;
import java.util.Optional;

import com.nimbusds.jwt.SignedJWT;

import ch.admin.bj.swiyu.sdjwtutil.SdJwtConstants;
import ch.admin.bj.swiyu.sdjwtverifier.exception.SdJwtParseException;
import ch.admin.bj.swiyu.sdjwtverifier.exception.SdJwtVerificationException;
import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import lombok.extern.slf4j.Slf4j;
/**
 * Parses the compact serialization format of an SD-JWT.
 *
 * <p>An SD-JWT has the following structure (RFC 9901 §4):
 * <pre>
 *   &lt;Issuer-signed JWT&gt;~&lt;Disclosure 1&gt;~...~&lt;Disclosure N&gt;~
 * </pre>
 * The trailing {@code ~} after the last Disclosure is mandatory.
 */
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class SdJwtParser {

    private static final String SD_JWT_PART_DELINEATION_CHARACTER = SdJwtConstants.SD_JWT_PART_DELINEATION_CHARACTER;


    /**
     * Parses a compact serialized SD-JWT using the default {@link SdJwtDisclosureLimits}.
     *
     * @param serializedSdJwt the compact serialized SD-JWT
     * @return the parsed SD-JWT
     * @throws SdJwtParseException if the input is not a well-formed SD-JWT or violates the default
     *                             disclosure limits (nesting depth / disclosure count)
     */
    public static SdJwt parseSdJwt(String serializedSdJwt) throws SdJwtParseException {
        SdJwtDisclosureLimits sdJwtDisclosureLimits = new SdJwtDisclosureLimits();
        return parseSdJwt(serializedSdJwt, sdJwtDisclosureLimits);
    }

    /**
     * Parses a compact serialized SD-JWT, enforcing the given disclosure safety limits. The limits
     * are applied to the raw, still-encoded disclosures and to the JWT claims payload
     * <em>before</em> they are parsed or converted into a JSON tree (see {@link SdJwtDisclosureLimits}).
     *
     * @param serializedSdJwt      the compact serialized SD-JWT
     * @param sdJwtDisclosureLimits the disclosure safety limits to apply; must not be {@code null}
     * @return the parsed SD-JWT
     * @throws SdJwtParseException if the input is not a well-formed SD-JWT or violates the given limits
     * @throws IllegalArgumentException if {@code sdJwtDisclosureLimits} is {@code null}
     */
    public static SdJwt parseSdJwt(String serializedSdJwt, SdJwtDisclosureLimits sdJwtDisclosureLimits) throws SdJwtParseException {
        if (sdJwtDisclosureLimits == null) {
            throw new IllegalArgumentException("sdJwtDisclosureLimits must not be null");
        }
        // Check if there are SD-JWT Delineation. If not, it cannot be an SD-JWT
        // Even when no Disclosures and no Key Binding is present it should end with a delineation character
        if (!serializedSdJwt.contains(SD_JWT_PART_DELINEATION_CHARACTER)
                || serializedSdJwt.contains(SD_JWT_PART_DELINEATION_CHARACTER + SD_JWT_PART_DELINEATION_CHARACTER) // denotes multiple tilde ('~') characters
        ) {
            throw new SdJwtParseException("SD-JWT is malformed: expected at least one non-empty part delineated by '~'");
        }
        // According to https://www.rfc-editor.org/rfc/rfc9901.html#section-4:
        // "The compact serialized format for the SD-JWT is the concatenation of each part delineated with a single tilde ('~') character"

        // Use limit -1 to preserve trailing empty string (required by RFC 9901: "the last separating tilde character MUST NOT be omitted")
        String[] parts = serializedSdJwt.split(SD_JWT_PART_DELINEATION_CHARACTER, -1);
        if (parts.length == 0 || parts[0].isEmpty()) {
            // e.g. input consisting only of "~" splits into an empty array
            throw new SdJwtParseException("SD-JWT is malformed: missing Issuer-signed JWT part");
        }
        Optional<String> holderBindingProof = extractHolderBindingProof(serializedSdJwt, parts);
        String presentationHash = computeKeyBindingSdHash(serializedSdJwt);
        try {
            // Reject deep-nested or oversized disclosures before any parsing/tree conversion of the disclosure payloads happens
            new SdJwtDisclosureValidator(sdJwtDisclosureLimits).validateRawDisclosures(parts);
        } catch (SdJwtVerificationException e) {
            throw new SdJwtParseException(e.getMessage(), e);
        }
        try {
            SdJwt sdJwt = new SdJwt(SignedJWT.parse(parts[0]), parts, holderBindingProof, presentationHash);
            validateNoProtectedClaimsInDisclosures(sdJwt);
            return sdJwt;

        } catch (ParseException e) {
            throw new SdJwtParseException("Failed to parse JWT part of SD-JWT", e);
        }
    }


    /**
     * According to https://www.rfc-editor.org/rfc/rfc9901.html#section-4:
     * "In the case that there is no Key Binding JWT, the last element MUST be an
     * empty string and the last separating tilde character MUST NOT be omitted."
     * 
     * @param serializedSdJwt the full serialized sd jwt including all provided disclosure and optional holder binding
     * @param parts the already split parts of the sd jwt
     * @return Optional containing the serialized holder binding proof, if available. Empty if not present
     */
    private static Optional<String> extractHolderBindingProof(String serializedSdJwt, String[] parts) {
        if (!serializedSdJwt.endsWith(SD_JWT_PART_DELINEATION_CHARACTER)) {
            return Optional.of(parts[parts.length - 1]);
        } else {
            return Optional.empty();
        }
    }

    /**
     * Compute the sd_hash of the base64url-encoded hash value over the Issuer-signed JWT and the selected Disclosures. 
     * This hash is contained in the key binding jwt.
     * @param rawSdJwt the full serialized sd-jwt
     * @return the base64url encoded hash without padding
     */
    private static String computeKeyBindingSdHash(String rawSdJwt) {
        // The jwt and disclosures without the key binding jwt
        var presentation = rawSdJwt.substring(0, rawSdJwt.lastIndexOf(SD_JWT_PART_DELINEATION_CHARACTER) + 1);
        try {
            byte[] hashDigest = MessageDigest.getInstance("sha-256") // getInstance may throw NoSuchAlgorithmException
                            .digest(presentation.getBytes(StandardCharsets.UTF_8));
            var presentationHash = new String(Base64.getUrlEncoder().withoutPadding().encode(hashDigest), StandardCharsets.UTF_8);
            return presentationHash;
        } catch (NoSuchAlgorithmException exc) {
            // CAUTION No VerificationException.credentialError(VerificationErrorResponseCode.MALFORMED_CREDENTIAL, ...)
            //         should be called here, as there must be a provider supporting a MessageDigestSpi implementation
            //         for the (standard) "sha-256" algorithm
            throw new IllegalStateException("Loading hash algorithm failed. Please check the configuration", exc);
        }
    }


    /**
     * Validates that none of the {@link SdJwtConstants#PROTECTED_CLAIMS} appear as the claim name
     * (index 1) in any Disclosure array {@code [salt, claim_name, claim_value]}.
     *
     * @param sdJwt the full SD-JWT string including all Disclosures
     * @throws SdJwtParseException if any Disclosure contains a protected claim name
     */
    private static void validateNoProtectedClaimsInDisclosures(SdJwt sdJwt) throws SdJwtParseException {
        if (sdJwt.getDisclosures().stream().filter(d -> d.getClaimName() != null).anyMatch(d -> SdJwtConstants.PROTECTED_CLAIMS.contains(d.getClaimName()))) {
            throw new SdJwtParseException("Presented SD-JWT contains a protected claim. This can indicate a malicious issuer.");
        }
    }
}
