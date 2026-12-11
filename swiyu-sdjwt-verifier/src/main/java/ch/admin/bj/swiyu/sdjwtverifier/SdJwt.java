package ch.admin.bj.swiyu.sdjwtverifier;

import com.authlete.sd.Disclosure;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;

import java.util.*;

/**
 * The class models a selective disclosure JSON Web Token (SD-JWT) w.r.t.
 * <a href="https://www.rfc-editor.org/rfc/rfc9901.html#section-4">RFC 9901 ("Selective Disclosure for JSON Web Tokens")</a>
 */
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
@Getter
public class SdJwt {
    private final SignedJWT jwt;
    private final String[] parts;
    @Setter(value = AccessLevel.PACKAGE)
    private JWSHeader header;
    @Setter(value = AccessLevel.PACKAGE)
    private JWTClaimsSet claims;
    @Setter(value = AccessLevel.PACKAGE)
    private Map<String, Object> resolvedClaims;

    @Setter(value = AccessLevel.PACKAGE)
    private Set<String> digests;

    /**
     * <a href="https://www.rfc-editor.org/rfc/rfc9901.html#section-4.3">Key Binding JWT</a>
     */
    private final Optional<String> keyBinding;

    private final String presentationHash;

    public boolean hasKeyBinding() {
        return keyBinding.isPresent();
    }

    public List<Disclosure> getDisclosures() {
        String[] parts = getParts();
        if (parts.length == 0) {
            return List.of();
        }
        int disclosureLength = parts.length;
        if (hasKeyBinding()) {
            // Last entry in parts is key binding JWT
            disclosureLength -= 1;
        } else if (parts[disclosureLength - 1].isEmpty()) {
            // Remove the trailing empty entry representing the mandatory
            // final separator (~) in an SD-JWT without a Key Binding JWT.
            // (RFC 9901: "the last separating tilde character MUST NOT be omitted")
            disclosureLength -= 1;
        }
        // disclosureLength is at least 1 (the JWT part), so copyOfRange(1, disclosureLength) is valid
        return Arrays.stream(Arrays.copyOfRange(parts, 1, disclosureLength))
                .map(Disclosure::parse).toList();
    }

    /**
     * only available after being set during validation
     * @return the header of the jwt part of the sd-jwt
     */
    public JWSHeader getHeader() {
        if (header == null) {
            throw new IllegalStateException("header has not yet been verified");
        }
        return header;
    }

    /**
     * Only available after being set during validation
     * @return the claim set of the jwt part of the sd-jwt
     */
    public JWTClaimsSet getClaims() {
        if (claims == null) {
            throw new IllegalStateException("claims has not yet been verified");
        }
        return claims;
    }

    /**
     * The first Part of the SD-JWT is the JWT part a SD-JWT 
     * @return The JWT in the compact serialized format
     * @throws IllegalStateException if the SD-JWT has no parts (invalid state)
     */
    public String getSerializedJWT() {
        if (parts.length == 0) {
            throw new IllegalStateException("SD-JWT has no parts");
        }
        return parts[0];
    }

}
