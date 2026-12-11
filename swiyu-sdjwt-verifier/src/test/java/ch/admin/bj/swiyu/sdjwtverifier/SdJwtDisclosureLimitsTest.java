package ch.admin.bj.swiyu.sdjwtverifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.authlete.sd.Disclosure;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import ch.admin.bj.swiyu.sdjwtverifier.exception.SdJwtParseException;
import ch.admin.bj.swiyu.sdjwtverifier.exception.SdJwtVerificationException;

/**
 * Regression tests for resource-exhaustion attacks via deeply nested, oversized or excessive disclosures.
 *
 * <p>Verifies that malicious presentations are rejected with a controlled exception
 * ({@link SdJwtVerificationException} / {@link SdJwtParseException}) instead of a
 * {@link StackOverflowError} or other uncontrolled error.</p>
 */
class SdJwtDisclosureLimitsTest {

    private static final Base64.Encoder B64U = Base64.getUrlEncoder().withoutPadding();

    private String b64u(byte[] bytes) {
        return B64U.encodeToString(bytes);
    }

    private String jwtWithPayload(String payloadJson) {
        return b64u("{\"alg\":\"ES256\",\"typ\":\"dc+sd-jwt\"}".getBytes(StandardCharsets.UTF_8))
                + "." + b64u(payloadJson.getBytes(StandardCharsets.UTF_8))
                + "." + b64u("dummy-signature".getBytes(StandardCharsets.UTF_8));
    }

    private SdJwt sdJwtOf(String[] parts) throws Exception {
        // parts must match SdJwtParser.split(..., -1) format:
        // no key binding: [jwt, disc1, disc2, ""] (trailing empty string)
        // with key binding: [jwt, disc1, disc2, kbJwt]
        boolean hasKeyBinding = parts.length > 0 && !parts[parts.length - 1].isEmpty();
        return new SdJwt(SignedJWT.parse(parts[0]), parts, hasKeyBinding ? Optional.of(parts[parts.length - 1]) : Optional.empty(), "test-presentation-hash");
    }

    private SdJwt sdJwtOfNoKeyBinding(String jwt, String... disclosures) throws Exception {
        // Build parts array with trailing empty string: [jwt, disc1, disc2, ""]
        String[] parts = new String[disclosures.length + 2];
        parts[0] = jwt;
        System.arraycopy(disclosures, 0, parts, 1, disclosures.length);
        parts[parts.length - 1] = "";
        return sdJwtOf(parts);
    }

    private SdJwt sdJwtOfWithKeyBinding(String jwt, String keyBinding, String... disclosures) throws Exception {
        // Build parts array: [jwt, disc1, disc2, kbJwt]
        String[] parts = new String[disclosures.length + 2];
        parts[0] = jwt;
        System.arraycopy(disclosures, 0, parts, 1, disclosures.length);
        parts[parts.length - 1] = keyBinding;
        return sdJwtOf(parts);
    }

    private String deepJson(int depth) {
        return "[".repeat(depth) + "]".repeat(depth);
    }

    // ---------- nesting depth ----------

    @Test
    void validate_whenDisclosureNestingWithinLimit_thenPasses() throws Exception {
        // Test uses raw nested array as disclosure (not proper disclosure format),
        // so depth equals the deepJson parameter
        String limitsJson = deepJson(SdJwtDisclosureLimits.DEFAULT_MAX_NESTING_DEPTH);
        SdJwt sdJwt = sdJwtOfNoKeyBinding(jwtWithPayload("{}"), b64u(limitsJson.getBytes(StandardCharsets.UTF_8)));
        new SdJwtDisclosureValidator(new SdJwtDisclosureLimits()).validate(sdJwt);
    }

    @Test
    void validate_whenDisclosureNestingExceedsDefaultLimit_thenThrows() throws Exception {
        String tooDeep = deepJson(SdJwtDisclosureLimits.DEFAULT_MAX_NESTING_DEPTH + 1);
        SdJwt sdJwt = sdJwtOfNoKeyBinding(jwtWithPayload("{}"), b64u(tooDeep.getBytes(StandardCharsets.UTF_8)));
        assertThatThrownBy(() -> new SdJwtDisclosureValidator(new SdJwtDisclosureLimits()).validate(sdJwt))
                .isInstanceOf(SdJwtVerificationException.class)
                .hasMessageContaining("nesting depth");
    }

    @Test
    void validate_whenCustomNestingLimitExceeded_thenThrows() throws Exception {
        SdJwtDisclosureLimits limits = new SdJwtDisclosureLimits(10, 100);
        SdJwt sdJwt = sdJwtOfNoKeyBinding(jwtWithPayload("{}"), b64u(deepJson(11).getBytes(StandardCharsets.UTF_8)));
        assertThatThrownBy(() -> new SdJwtDisclosureValidator(limits).validate(sdJwt))
                .isInstanceOf(SdJwtVerificationException.class)
                .hasMessageContaining("nesting depth");
    }

    @Test
    void parseSdJwt_whenDisclosureValueIsDeeplyNested_thenRejectsWithControlledException() throws Exception {
        // Simulates a ~5000-levels-deep value inside a disclosure, issued by an accepted issuer
        String deepValue = "[".repeat(5000) + "true" + "]".repeat(5000);
        String disclosureJson = "[\"c2FsdHNhbHRzYWx0\",\"name\"," + deepValue + "]";
        String rawDisclosure = b64u(disclosureJson.getBytes(StandardCharsets.UTF_8));
        String serialized = jwtWithPayload("{\"_sd\":[\"x\"],\"_sd_alg\":\"sha-256\"}") + "~" + rawDisclosure + "~";

        assertThatThrownBy(() -> SdJwtParser.parseSdJwt(serialized))
                .isInstanceOf(SdJwtParseException.class)
                .hasMessageContaining("nesting depth");
    }

    @Test
    void process_whenDisclosureValueIsDeeplyNested_thenThrowsVerificationExceptionNotStackOverflow() throws Exception {
        // Same attack, bypassing the parser layer to exercise the verification-time defense in depth
        String deepValue = "[".repeat(5000) + "true" + "]".repeat(5000);
        String disclosureJson = "[\"c2FsdHNhbHRzYWx0\",\"name\"," + deepValue + "]";
        String rawDisclosure = b64u(disclosureJson.getBytes(StandardCharsets.UTF_8));
        String digest = b64u(MessageDigest.getInstance("sha-256").digest(rawDisclosure.getBytes(StandardCharsets.UTF_8)));

        String jwt = jwtWithPayload("{\"_sd\":[\"" + digest + "\"],\"_sd_alg\":\"sha-256\"}");
        // Use split with limit -1 to match parser behavior
        String[] parts = (jwt + "~" + rawDisclosure + "~").split("~", -1);
        SdJwt sdJwt = sdJwtOf(parts);
        sdJwt.setClaims(new JWTClaimsSet.Builder()
                .claim("_sd", List.of(digest))
                .claim("_sd_alg", "sha-256")
                .build());

        assertThatThrownBy(() -> new SdJwtDisclosureProcessor().process(sdJwt))
                .isInstanceOf(SdJwtVerificationException.class)
                .hasMessageContaining("nesting depth");
    }

    @Test
    void parseSdJwt_whenClaimsPayloadIsDeeplyNested_thenRejectsWithControlledException() {
        String deepPayload = "{\"level\":" + "[".repeat(5000) + "]".repeat(5000) + "}";
        String serialized = jwtWithPayload(deepPayload) + "~";

        assertThatThrownBy(() -> SdJwtParser.parseSdJwt(serialized))
                .isInstanceOf(SdJwtParseException.class)
                .hasMessageContaining("nesting depth");
    }

    @Test
    void process_whenClaimsPayloadIsDeeplyNested_thenThrowsVerificationExceptionNotStackOverflow() throws Exception {
        String deepPayload = "{\"level\":" + "[".repeat(5000) + "]".repeat(5000) + "}";
        String jwt = jwtWithPayload(deepPayload);
        // No disclosures, no key binding: parts = [jwt, ""]
        String[] parts = {jwt, ""};
        SdJwt sdJwt = sdJwtOf(parts);
        sdJwt.setClaims(new JWTClaimsSet.Builder().build());

        assertThatThrownBy(() -> new SdJwtDisclosureProcessor().process(sdJwt))
                .isInstanceOf(SdJwtVerificationException.class)
                .hasMessageContaining("nesting depth");
    }

    // ---------- disclosure count ----------

    @Test
    void validate_whenDisclosureCountExceedsLimit_thenThrows() throws Exception {
        SdJwtDisclosureLimits limits = new SdJwtDisclosureLimits(500, 2);
        String jwt = jwtWithPayload("{}");
        String disc = b64u("[\"salt123\",\"n\",1]".getBytes(StandardCharsets.UTF_8));
        SdJwt sdJwt = sdJwtOfNoKeyBinding(jwt, disc, disc, disc);

        assertThatThrownBy(() -> new SdJwtDisclosureValidator(limits).validate(sdJwt))
                .isInstanceOf(SdJwtVerificationException.class)
                .hasMessageContaining("disclosures");
    }

    // ---------- valid credentials still verify ----------

    @Test
    void process_whenCredentialHasNormalNestedDisclosures_thenResolvesSuccessfully() throws Exception {
        // 10 levels of nesting is well within the default limit of 32
        Object value = "leaf";
        for (int i = 0; i < 10; i++) {
            value = List.of(value);
        }
        Disclosure disclosure = new Disclosure("nested", value);
        String jwt = jwtWithPayload("{\"_sd\":[\"" + disclosure.digest() + "\"],\"_sd_alg\":\"sha-256\"}");
        // Use split with limit -1 to match parser behavior
        String[] parts = (jwt + "~" + disclosure.getDisclosure() + "~").split("~", -1);

        SdJwt sdJwt = sdJwtOf(parts);
        sdJwt.setClaims(new JWTClaimsSet.Builder()
                .claim("_sd", List.of(disclosure.digest()))
                .claim("_sd_alg", "sha-256")
                .build());

        Map<String, Object> claims = new SdJwtDisclosureProcessor().process(sdJwt);
        assertThat(claims).containsKey("nested");
    }
}
