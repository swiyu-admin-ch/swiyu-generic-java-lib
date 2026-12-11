package ch.admin.bj.swiyu.sdjwtverifier;

/**
 * Configurable safety limits applied to SD-JWT disclosures <em>before</em> any parsing
 * or tree conversion of the disclosure payload takes place.
 *
 * <p>These limits protect the verifier from resource-exhaustion attacks (e.g. deeply nested
 * JSON values that would otherwise cause a {@link StackOverflowError} during tree conversion,
 * or presentations carrying an excessive number of disclosures).</p>
 *
 * <p><strong>Defaults</strong>:</p>
 * <ul>
 *   <li>{@value #DEFAULT_MAX_NESTING_DEPTH} maximum nesting depth of a disclosure value</li>
 *   <li>{@value #DEFAULT_MAX_DISCLOSURE_COUNT} maximum number of disclosures per presentation</li>
 * </ul>
 *
 * @param maxNestingDepth    maximum JSON nesting depth allowed for a disclosure (the enclosing
 *                           Disclosure array included) and for the JWT claims payload
 * @param maxDisclosureCount maximum number of disclosures allowed per presentation
 */
public record SdJwtDisclosureLimits(int maxNestingDepth, int maxDisclosureCount) {

    public static final int DEFAULT_MAX_NESTING_DEPTH = 32;
    public static final int DEFAULT_MAX_DISCLOSURE_COUNT = 1000;

    /**
     * Creates disclosure limits with the default values:
     * <ul>
     *   <li>max nesting depth: {@value #DEFAULT_MAX_NESTING_DEPTH}</li>
     *   <li>max disclosure count: {@value #DEFAULT_MAX_DISCLOSURE_COUNT}</li>
     * </ul>
     */
    public SdJwtDisclosureLimits() {
        this(DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_DISCLOSURE_COUNT);
    }

    /**
     * Creates custom disclosure limits. All values must be positive.
     *
     * @param maxNestingDepth    maximum nesting depth allowed for a disclosure value (and for the JWT claims payload)
     * @param maxDisclosureCount maximum number of disclosures allowed per presentation
     */
    public SdJwtDisclosureLimits {
        if (maxNestingDepth < 1) {
            throw new IllegalArgumentException("maxNestingDepth must be positive");
        }
        if (maxDisclosureCount < 1) {
            throw new IllegalArgumentException("maxDisclosureCount must be positive");
        }
    }

}
