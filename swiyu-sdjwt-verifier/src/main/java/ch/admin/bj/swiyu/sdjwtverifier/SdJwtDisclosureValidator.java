
package ch.admin.bj.swiyu.sdjwtverifier;

import ch.admin.bj.swiyu.sdjwtverifier.exception.SdJwtVerificationException;
import com.authlete.sd.Disclosure;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

/**
 * Validates the raw, still-encoded disclosure payloads of an SD-JWT against configurable
 * safety limits (see {@link SdJwtDisclosureLimits}) <strong>before</strong> any JSON parsing,
 * digest computation or tree conversion takes place.
 *
 * <p>The nesting-depth check uses Jackson's streaming parser to accurately measure JSON
 * nesting depth, correctly handling Unicode escapes and all JSON edge cases.</p>
 *
 * <p>This class is framework-agnostic and has no Spring dependencies.</p>
 */
class SdJwtDisclosureValidator {

    private static final int JWT_PAYLOAD_INDEX = 1;
    private static final int SD_JWT_PAYLOAD_INDEX = 0;
    private final SdJwtDisclosureLimits limits;
    private static final JsonFactory JSON_FACTORY = JsonFactory.builder().build();

    SdJwtDisclosureValidator(SdJwtDisclosureLimits limits) {
        this.limits = limits;
    }

    /**
     * Validates the disclosures of the given SD-JWT against the configured limits.
     *
     * @param sdJwt the SD-JWT to validate
     * @throws SdJwtVerificationException if a limit is exceeded or a disclosure is not valid base64url/JSON
     */
    void validate(SdJwt sdJwt) throws SdJwtVerificationException {
        List<String> rawDisclosures = rawDisclosures(sdJwt);

        if (rawDisclosures.size() > limits.maxDisclosureCount()) {
            throw new SdJwtVerificationException(
                    "Presentation contains %d disclosures, exceeding the maximum of %d".formatted(rawDisclosures.size(), limits.maxDisclosureCount()));
        }

        for (String raw : rawDisclosures) {
            byte[] decoded = base64UrlDecode(raw);
            assertMaxJsonDepth(new String(decoded, StandardCharsets.UTF_8), "Disclosure", limits.maxNestingDepth());
        }

        // Bound the claims payload as well: it is converted into a JsonNode tree later,
        // which is recursive, and the presentation is issued by (possibly compromised) issuers.
        // This is defense-in-depth: malformed JWTs will be rejected by signature validation later.
        String[] parts = sdJwt.getParts();
        if (parts != null && parts.length > 0) {
            String claimsJson = decodeJwtPayload(parts[SD_JWT_PAYLOAD_INDEX]);
            if (claimsJson != null) {
                assertMaxJsonDepth(claimsJson, "JWT claims payload", limits.maxNestingDepth());
            }
        }
    }

    /**
     * Validates the raw disclosures contained in a serialized SD-JWT (as split into its
     * {@code ~}-separated parts with limit -1). Used at parse time, before the disclosures are parsed at all.
     *
     * @param parts the {@code ~}-separated parts of the SD-JWT (part 0 is the issuer-signed JWT);
     *              must be the result of {@code split("~", -1)} to preserve trailing empty string
     * @throws SdJwtVerificationException if a limit is exceeded or a disclosure is not valid base64url/JSON
     */
    void validateRawDisclosures(String[] parts) throws SdJwtVerificationException {
        // With split(..., -1): no key binding -> parts ends with ""; key binding -> parts ends with kbJwt
        // Disclosures are always at indices 1 .. parts.length - 2 (inclusive)
        int disclosureCount = Math.max(0, parts.length - 2);

        if (disclosureCount > limits.maxDisclosureCount()) {
            throw new SdJwtVerificationException(
                    "Presentation contains %d disclosures, exceeding the maximum of %d".formatted(disclosureCount, limits.maxDisclosureCount()));
        }

        for (int i = 1; i < parts.length - 1; i++) {
            byte[] decoded = base64UrlDecode(parts[i]);
            assertMaxJsonDepth(new String(decoded, StandardCharsets.UTF_8), "Disclosure", limits.maxNestingDepth());
        }

        // Bound the claims payload as well: it is parsed by the signature validators and converted into a
        // recursive JsonNode tree later; a malicious or compromised issuer could otherwise crash the verifier.
        // This is defense-in-depth: malformed JWTs will be rejected by signature validation later.
        if (parts.length > 0) {
            String claimsJson = decodeJwtPayload(parts[SD_JWT_PAYLOAD_INDEX]);
            if (claimsJson != null) {
                assertMaxJsonDepth(claimsJson, "JWT claims payload", limits.maxNestingDepth());
            }
        }
    }

    private List<String> rawDisclosures(SdJwt sdJwt) {
        String[] parts = sdJwt.getParts();
        if (parts != null && parts.length >= 2) {
            // parts comes from SdJwtParser.split(..., -1): disclosures are at indices 1 .. parts.length - 2,
            // the last part is either the empty string or the Key Binding JWT
            return new ArrayList<>(Arrays.asList(parts).subList(1, parts.length - 1));
        }
        // Fallback for SD-JWTs constructed without raw parts (e.g. in unit tests): use the parsed disclosures
        return sdJwt.getDisclosures().stream().map(Disclosure::getDisclosure).toList();
    }

    private byte[] base64UrlDecode(String raw) throws SdJwtVerificationException {
        try {
            return Base64.getUrlDecoder().decode(raw);
        } catch (IllegalArgumentException e) {
            throw new SdJwtVerificationException("Disclosure is not valid base64url", e);
        }
    }

    private String decodeJwtPayload(String serializedJwt) throws SdJwtVerificationException {
        String[] segments = serializedJwt.split("\\.", -1);
        if (segments.length != 3) {
            // Not a compact JWS; signature validation must reject it later.
            // This is defense-in-depth: we only check depth for valid JWTs
            return null;
        }

        try {
            return new String(Base64.getUrlDecoder().decode(segments[JWT_PAYLOAD_INDEX]), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new SdJwtVerificationException("JWT claims payload is not valid base64url", e);
        }
    }

    /**
     * Uses Jackson's streaming parser to measure the maximum nesting depth of a JSON document.
     * Rejects if depth exceeds {@code maxDepth}.
     *
     * @param json the JSON string to check
     * @param what description of the JSON (for error messages)
     * @param maxDepth maximum allowed nesting depth
     * @throws SdJwtVerificationException if depth exceeds limit or JSON is malformed
     */
    private void assertMaxJsonDepth(String json, String what, int maxDepth) throws SdJwtVerificationException {
        try (JsonParser parser = JSON_FACTORY.createParser(ObjectReadContext.empty(), json)) {
            int depth = 0;
            JsonToken token;
            while ((token = parser.nextToken()) != null) {
                if (token == JsonToken.START_OBJECT || token == JsonToken.START_ARRAY) {
                    depth++;
                    if (depth > maxDepth) {
                        throw new SdJwtVerificationException("%s exceeds the max nesting depth of %d".formatted(what, maxDepth));
                    }
                } else if (token == JsonToken.END_OBJECT || token == JsonToken.END_ARRAY) {
                    depth--;
                }
            }
        } catch (SdJwtVerificationException e) {
            throw e;
        } catch (Exception e) {
            throw new SdJwtVerificationException("%s is not valid JSON".formatted(what), e);
        }
    }
}
