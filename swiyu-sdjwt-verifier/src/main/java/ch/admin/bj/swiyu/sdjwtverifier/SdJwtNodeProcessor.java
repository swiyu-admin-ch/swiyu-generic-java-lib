package ch.admin.bj.swiyu.sdjwtverifier;

import ch.admin.bj.swiyu.sdjwtutil.SdJwtConstants;
import ch.admin.bj.swiyu.sdjwtverifier.exception.SdJwtVerificationException;
import com.authlete.sd.Disclosure;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.util.*;

/**
 * Recursively resolves selectively disclosed claims within a JSON claim tree according to
 * RFC 9901 §7.1 (object {@code _sd} arrays and array {@code ...} elements).
 *
 * <p><strong>Deliberate deviation:</strong> array elements without a matching Disclosure are
 * kept as digest placeholders instead of being removed as required by RFC 9901 §7.1 step 3.d.
 * Removing them would shift the positions and disable the array index addressation of OID4VP DCQL
 * claims path pointers (see {@code processArrayNode}).</p>
 *
 * <p>This class is framework-agnostic and has no Spring dependencies.</p>
 */
class SdJwtNodeProcessor {

    /**
     * Additional headroom applied on top of the configured max nesting depth for the node tree
     * walk. The walk measures a different quantity than the pre-validation:
     * {@link SdJwtDisclosureValidator} checks every JSON document on its own and counts the
     * Disclosure array itself, whereas the walk counts the fully resolved claim tree, i.e. it also
     * includes the position of the disclosed claim in the claims tree. Both are individually
     * bounded by {@link SdJwtDisclosureLimits#maxNestingDepth()}, so adding this margin prevents a
     * presentation that passes the per-document pre-validation from being rejected by the tree cap
     * just because its disclosure sits deep in the claims tree.
     */
    private static final int TREE_DEPTH_MARGIN = SdJwtDisclosureLimits.DEFAULT_MAX_NESTING_DEPTH;

    /**
     * Hard cap on the depth of the node tree walk. This is a defensive backstop against a
     * {@link StackOverflowError} in case the pre-validation ({@link SdJwtDisclosureValidator})
     * is bypassed or has a bug. It is set to the configured max nesting depth
     * ({@link SdJwtDisclosureLimits#maxNestingDepth()}) plus {@link #TREE_DEPTH_MARGIN} to account
     * for the claim-tree position of disclosed claims (see {@link #TREE_DEPTH_MARGIN}).
     */
    private final int maxTreeDepth;

    SdJwtNodeProcessor() {
        this(SdJwtDisclosureLimits.DEFAULT_MAX_NESTING_DEPTH);
    }

    /**
     * @param maxNestingDepth the configured {@link SdJwtDisclosureLimits#maxNestingDepth()}, used
     *                        plus {@link #TREE_DEPTH_MARGIN} as the cap for the tree walk
     *                        (see {@link #maxTreeDepth})
     */
    SdJwtNodeProcessor(int maxNestingDepth) {
        var nestingDepth = maxNestingDepth + TREE_DEPTH_MARGIN;
        if (nestingDepth < 0) {
            throw new IllegalArgumentException("Maximum tree depth must not be negative");
        }
        this.maxTreeDepth = nestingDepth;
    }

    /**
     * Processes a JSON node recursively, handling both object and array nodes according to RFC 9901 SD-JWT specifications.
     *
     * @param node The JSON node to process.
     * @param digestMap A map of digests to their corresponding disclosures.
     * @param usedDigests A list to track digests that have already been processed and do have a disclosure. Used if every disclosure was referenced by a digest
     * @param foundDigests A set to track digests that have already been processed. Used to check if digests are reused.
     * @return The processed JSON node.
     * @throws SdJwtVerificationException If an error occurs during processing.
     */
    JsonNode processNode(JsonNode node,
                          Map<String, Disclosure> digestMap,
                          List<String> usedDigests,
                         Set<String> foundDigests) throws SdJwtVerificationException {
        return processNode(node, digestMap, usedDigests, foundDigests, 0);
    }

    private JsonNode processNode(JsonNode node,
                                 Map<String, Disclosure> digestMap,
                                 List<String> usedDigests,
                                 Set<String> foundDigests,
                                 int depth) throws SdJwtVerificationException {
        if (depth > maxTreeDepth) {
            throw new SdJwtVerificationException("JSON tree exceeds the maximum processing depth of %d".formatted(maxTreeDepth));
        }

        if (node.isObject()) {
            return processObjectNode((ObjectNode) node, digestMap, usedDigests, foundDigests, depth);
        }

        if (node.isArray()) {
            return processArrayNode((ArrayNode) node, digestMap, usedDigests, foundDigests, depth);
        }

        return node;
    }

    /**
     * Recursively removes all SdJwtConstants.SD_CLAIM keys from the JSON node.
     *
     * @param node The JSON node to process.
     */
    void removeSdKeys(JsonNode node) throws SdJwtVerificationException {
        removeSdKeys(node, 0);
    }

    private void removeSdKeys(JsonNode node, int depth) throws SdJwtVerificationException {
        if (depth > maxTreeDepth) {
            throw new SdJwtVerificationException("JSON tree exceeds the maximum processing depth of %d".formatted(maxTreeDepth));
        }
        if (node.isObject()) {
            ObjectNode obj = (ObjectNode) node;
            obj.remove(SdJwtConstants.SD_CLAIM);

            for (String string : obj.propertyNames()) {
                removeSdKeys(obj.get(string), depth + 1);
            }
        } else if (node.isArray()) {
            for (JsonNode n : node) {
                removeSdKeys(n, depth + 1);
            }
        }
    }

    /**
     * Processes an object node, handling selective disclosures if the SdJwtConstants.SD_CLAIM key is present.
     *
     * @param object The object node to process.
     * @param digestMap A map of digests to their corresponding disclosures.
     * @param usedDigests A list to track digests that have already been processed and do have a disclosure. Used if every disclosure was referenced by a digest
     * @param foundDigests A set to track digests that have already been processed. Used to check if digests are reused.
     * @param depth The current recursion depth.
     * @return The processed object node.
     * @throws SdJwtVerificationException If an error occurs during processing.
     */
    private JsonNode processObjectNode(ObjectNode object,
                                        Map<String, Disclosure> digestMap,
                                        List<String> usedDigests,
                                        Set<String> foundDigests,
                                        int depth) throws SdJwtVerificationException {
        // if no _sd key present, just recurse into fields
        if (!object.has(SdJwtConstants.SD_CLAIM)) {
            Iterator<String> fields = object.propertyNames().iterator();
            List<String> names = new ArrayList<>();
            fields.forEachRemaining(names::add);
            for (String name : names) {
                object.set(name, processNode(object.get(name), digestMap, usedDigests, foundDigests, depth + 1));
            }
            return object;
        }

        // object has _sd -> process disclosures first
        JsonNode sdNode = object.get(SdJwtConstants.SD_CLAIM);
        if (!(sdNode instanceof ArrayNode sdArray)) {
            throw new SdJwtVerificationException("'_sd' claim must be a JSON array");
        }

        // snapshot original fields to avoid processing newly added fields
        List<String> originalFields = new ArrayList<>();
        object.propertyNames().iterator().forEachRemaining(originalFields::add);

        handleSdArray(object, sdArray, digestMap, usedDigests, foundDigests, depth);

        // iterate only the original fields (skip _sd) and recurse
        for (String field : originalFields) {
            if (SdJwtConstants.SD_CLAIM.equals(field)) continue;
            object.set(field, processNode(object.get(field), digestMap, usedDigests, foundDigests, depth + 1));
        }

        return object;
    }

    /**
     * Handles the array of digests in the SdJwtConstants.SD_CLAIM key, applying disclosures to the object node.
     *
     * @param object The object node to update with disclosures.
     * @param sdArray The array node containing digests.
     * @param digestMap A map of digests to their corresponding disclosures.
     * @param usedDigests A list to track digests that have already been processed and do have a disclosure. Used if every disclosure was referenced by a digest
     * @param foundDigests A set to track digests that have already been processed. Used to check if digests are reused.
     * @param depth The current recursion depth.
     * @throws SdJwtVerificationException If an error occurs during processing.
     */
    private void handleSdArray(ObjectNode object,
                                ArrayNode sdArray,
                                Map<String, Disclosure> digestMap,
                                List<String> usedDigests,
                                Set<String> foundDigests,
                                int depth) throws SdJwtVerificationException {
        for (JsonNode digestNode : sdArray) {
            String digest = digestNode.asString();

            // check if digest has already been checked (maybe not used), if so throw exception otherwise add to usedDigests (this covers step 4 of RFC 9901 7.1)
            checkAndUpdateFoundDigest(digest, foundDigests);

            if (!digestMap.containsKey(digest)) continue;

            usedDigests.add(digest);
            var disclosure = digestMap.get(digest);
            var claimName = disclosure.getClaimName();

            // 3.2.1 If the contents of the respective Disclosure is not a JSON array of three elements (salt, claim name, claim value), the SD-JWT MUST be rejected.
            if (claimName == null || disclosure.getClaimValue() == null || disclosure.getSalt() == null) {
                throw new SdJwtVerificationException("Illegal disclosure found");
            }

            // 3.2.2. If the claim name is _sd or ..., the SD-JWT MUST be rejected.
            if (claimName.equals(SdJwtConstants.SD_CLAIM) || claimName.equals(SdJwtConstants.SD_ARRAY_CLAIM)) {
                throw new SdJwtVerificationException("Illegal disclosure found with name _sd or ...");
            }

            // 3.2.3.  If the claim name already exists at the level of the _sd key, the SD-JWT MUST be rejected
            if (object.has(claimName)) {
                throw new SdJwtVerificationException("Claim name already exists at the level of the _sd key");
            }

            var claimValue = SdJwtObjectMapper.INSTANCE.convertValue(disclosure.getClaimValue(), JsonNode.class);
            object.set(claimName, processNode(claimValue, digestMap, usedDigests, foundDigests, depth + 1));
        }
    }

    /**
     * Processes an array node, handling selective disclosures for elements marked with SdJwtConstants.SD_ARRAY_CLAIM.
     *
     * @param array The array node to process.
     * @param digestMap A map of digests to their corresponding disclosures.
     * @param usedDigests A list to track digests that have already been processed and do have a disclosure. Used if every disclosure was referenced by a digest
     * @param foundDigests A set to track digests that have already been processed. Used to check if digests are reused.
     * @param depth The current recursion depth.
     * @return The processed array node.
     * @throws SdJwtVerificationException If an error occurs during processing.
     */
    private JsonNode processArrayNode(ArrayNode array,
                                       Map<String, Disclosure> digestMap,
                                       List<String> usedDigests,
                                       Set<String> foundDigests,
                                       int depth) throws SdJwtVerificationException {
        ArrayNode newArray = SdJwtObjectMapper.INSTANCE.createArrayNode();

        for (JsonNode element : array) {
            if (element.isObject() && element.has(SdJwtConstants.SD_ARRAY_CLAIM)) {
                String digest = element.get(SdJwtConstants.SD_ARRAY_CLAIM).asString();

                JsonNode value;

                // check if digest has already been checked (maybe not used), if so throw exception otherwise add to usedDigests (this covers step 4 of RFC 9901 7.1)
                checkAndUpdateFoundDigest(digest, foundDigests);

                if (digestMap.containsKey(digest)) {
                    usedDigests.add(digest);

                    var disclosure = digestMap.get(digest);

                    // For array nodes no claim names may be present. The array node value itself may be null; e.g. ["addresses", 1, null] is valid
                    if (disclosure.getClaimName() != null || disclosure.getSalt() == null) {
                        throw new SdJwtVerificationException("Illegal non-array disclosure found");
                    }

                    value = SdJwtObjectMapper.INSTANCE.convertValue(disclosure.getClaimValue(), JsonNode.class);
                } else {
                    // Deliberate deviation from RFC 9901 §7.1 step 3.d, which requires
                    // removing array elements without a matching Disclosure. Removing an element shifts every following
                    // position, so a DCQL claims path pointers addressing an element by index (e.g. ["addresses", 1])
                    // would resolve to a different element (or no element) than the issuer
                    // defined. Keeping the issuer-signed digest preserves the original positions.
                    // Consumers MUST detect these placeholders via the embedded digests on SdJwt
                    // and treat them as "not disclosed", never as claim values.
                    value = SdJwtObjectMapper.INSTANCE.convertValue(digest, JsonNode.class);
                }

                newArray.add(processNode(value, digestMap, usedDigests, foundDigests, depth + 1));
            } else {
                newArray.add(processNode(element, digestMap, usedDigests, foundDigests, depth + 1));
            }
        }

        return newArray;
    }

    private void checkAndUpdateFoundDigest(String digest, Set<String> foundDigests) throws SdJwtVerificationException {
        if (!foundDigests.add(digest)) {
            throw new SdJwtVerificationException("Digest used more than once");
        }
    }
}
