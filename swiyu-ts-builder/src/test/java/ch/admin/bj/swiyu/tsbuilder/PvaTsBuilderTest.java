package ch.admin.bj.swiyu.tsbuilder;

import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import java.text.ParseException;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Blackbox unit tests for {@link PvaTsBuilder}.
 * <p>
 * Each test verifies observable output (header/payload claims) without any knowledge of
 * internal implementation details. Tests are structured according to the
 * {@code MethodName_StateUnderTest_ExpectedBehavior} convention.
 * </p>
 */
@Deprecated(forRemoval = true)
class PvaTsBuilderTest {

    private static final String VALID_KID     = "did:webvh:QmdPxnNc9MzGYZ6qcHuvi8YpDVYWW7mmefnCTPcKapNEL5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5f8a3c95-1772-4ebf-ada0-c88bafb258e1#bcs-vrs-ba3fe4cd-5e17-4ed5-af83-5e1654884b46";
    private static final String VALID_SUBJECT = "did:webvh:QmdPxnNc9MzGYZ6qcHuvi8YpDVYWW7mmefnCTPcKapNEL5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5f8a3c95-1772-4ebf-ada0-c88bafb258e1";
    private static final String VALID_JTI     = "550e8400-e29b-41d4-a716-446655440000";
    private static final Instant IAT          = Instant.ofEpochSecond(1690360968L);
    private static final Instant EXP          = Instant.ofEpochSecond(1753432968L);

    // ── Helper ────────────────────────────────────────────────────────────────

    /** Returns a fully configured builder that will pass all required-claim checks. */
    private PvaTsBuilder validBuilder() {
        return new PvaTsBuilder()
                .withKid(VALID_KID)
                .withSubject(VALID_SUBJECT)
                .withValidity(IAT, EXP)
                .withStatus(7, "https://example.com/statuslists/1")
                .withJti(VALID_JTI)
                .withAuthorizedFields(List.of("personal_administrative_number"));
    }

    // ── Header claims ─────────────────────────────────────────────────────────

    @Test
    void build_validInput_headerContainsTypPvaTs() {
        SignedJWT jwt = validBuilder().build();
        assertEquals(
                "swiyu-protected-verification-authorization-trust-statement+jwt",
                jwt.getHeader().getType().getType());
    }

    @Test
    void build_validInput_headerContainsAlgES256() {
        SignedJWT jwt = validBuilder().build();
        assertEquals("ES256", jwt.getHeader().getAlgorithm().getName());
    }

    @Test
    void build_validInput_headerContainsKid() {
        SignedJWT jwt = validBuilder().build();
        assertEquals(VALID_KID, jwt.getHeader().getKeyID());
    }

    @Test
    void build_validInput_headerContainsProfileVersion() {
        SignedJWT jwt = validBuilder().build();
        assertEquals("swiss-profile-trust:1.0.0",
                jwt.getHeader().getCustomParam("profile_version"));
    }

    // ── Payload – iss MUST NOT be present (TP2: iss no longer supported) ────────

    @Test
    void build_validInput_payloadDoesNotContainIss() throws ParseException {
        SignedJWT jwt = validBuilder().build();
        assertNull(jwt.getJWTClaimsSet().getIssuer(),
                "iss must not be present – TP2 removes iss in favour of kid header");
    }

    // ── Payload – standard claims ──────────────────────────────────────────────

    @Test
    void build_validInput_payloadContainsSub() throws ParseException {
        SignedJWT jwt = validBuilder().build();
        assertEquals(VALID_SUBJECT, jwt.getJWTClaimsSet().getSubject());
    }

    @Test
    void build_validInput_payloadContainsIatAsEpochSeconds() throws ParseException {
        SignedJWT jwt = validBuilder().build();
        assertEquals(1690360968L, jwt.getJWTClaimsSet().getIssueTime().toInstant().getEpochSecond());
    }

    @Test
    void build_validInput_payloadContainsNbfAsEpochSeconds() throws ParseException {
        SignedJWT jwt = validBuilder().build();
        assertEquals(1690360968L, jwt.getJWTClaimsSet().getNotBeforeTime().toInstant().getEpochSecond());
    }

    @Test
    void build_validInput_payloadNbfEqualsIat() throws ParseException {
        SignedJWT jwt = validBuilder().build();
        assertEquals(jwt.getJWTClaimsSet().getIssueTime(), jwt.getJWTClaimsSet().getNotBeforeTime());
    }

    @Test
    void build_validInput_payloadContainsExpAsEpochSeconds() throws ParseException {
        SignedJWT jwt = validBuilder().build();
        assertEquals(1753432968L, jwt.getJWTClaimsSet().getExpirationTime().toInstant().getEpochSecond());
    }

    @Test
    void build_validInput_payloadContainsJti() throws ParseException {
        SignedJWT jwt = validBuilder().build();
        assertEquals(VALID_JTI, jwt.getJWTClaimsSet().getJWTID());
    }

    // ── Payload – status ──────────────────────────────────────────────────────

    @Test
    @SuppressWarnings("unchecked")
    void build_validInput_payloadStatusHasCorrectStructure() throws ParseException {
        SignedJWT jwt = validBuilder().build();

        Map<String, Object> status = (Map<String, Object>) jwt.getJWTClaimsSet().getClaim("status");
        assertNotNull(status, "status claim must be present");

        Map<String, Object> statusList = (Map<String, Object>) status.get("status_list");
        assertNotNull(statusList, "status.status_list must be present");
        assertEquals(7, statusList.get("idx"));
        assertEquals("https://example.com/statuslists/1", statusList.get("uri"));
    }

    // ── Payload – authorized_fields ───────────────────────────────────────────

    @Test
    @SuppressWarnings("unchecked")
    void build_singleAuthorizedField_payloadContainsArrayWithOneEntry() throws ParseException {
        SignedJWT jwt = validBuilder().build();

        List<String> fields = (List<String>) jwt.getJWTClaimsSet().getClaim("authorized_fields");
        assertNotNull(fields);
        assertEquals(1, fields.size());
        assertEquals("personal_administrative_number", fields.getFirst());
    }

    @Test
    @SuppressWarnings("unchecked")
    void build_multipleAuthorizedFields_payloadContainsAllEntries() throws ParseException {
        SignedJWT jwt = new PvaTsBuilder()
                .withKid(VALID_KID).withSubject(VALID_SUBJECT)
                .withValidity(IAT, EXP).withStatus(7, "https://example.com/statuslists/1")
                .withJti(VALID_JTI)
                .withAuthorizedFields(List.of("personal_administrative_number", "date_of_birth"))
                .build();

        List<String> fields = (List<String>) jwt.getJWTClaimsSet().getClaim("authorized_fields");
        assertEquals(2, fields.size());
        assertTrue(fields.contains("personal_administrative_number"));
        assertTrue(fields.contains("date_of_birth"));
    }

    // ── Validation – missing required claims ──────────────────────────────────

    @Test
    void build_missingKid_throwsValidationException() {
        PvaTsBuilder builder = new PvaTsBuilder()
                .withSubject(VALID_SUBJECT)
                .withValidity(IAT, EXP).withStatus(7, "https://example.com/statuslists/1")
                .withJti(VALID_JTI)
                .withAuthorizedFields(List.of("personal_administrative_number"));
        assertThrows(TrustStatementValidationException.class, builder::build);
    }

    @Test
    void build_missingSubject_throwsValidationException() {
        PvaTsBuilder builder = new PvaTsBuilder()
                .withKid(VALID_KID)
                .withValidity(IAT, EXP).withStatus(7, "https://example.com/statuslists/1")
                .withJti(VALID_JTI)
                .withAuthorizedFields(List.of("personal_administrative_number"));
        assertThrows(TrustStatementValidationException.class, builder::build);
    }

    @Test
    void build_missingValidity_throwsValidationException() {
        PvaTsBuilder builder = new PvaTsBuilder()
                .withKid(VALID_KID).withSubject(VALID_SUBJECT)
                .withStatus(7, "https://example.com/statuslists/1")
                .withJti(VALID_JTI)
                .withAuthorizedFields(List.of("personal_administrative_number"));
        assertThrows(TrustStatementValidationException.class, builder::build);
    }

    @Test
    void build_missingStatus_throwsValidationException() {
        PvaTsBuilder builder = new PvaTsBuilder()
                .withKid(VALID_KID).withSubject(VALID_SUBJECT)
                .withValidity(IAT, EXP)
                .withJti(VALID_JTI)
                .withAuthorizedFields(List.of("personal_administrative_number"));
        assertThrows(TrustStatementValidationException.class, builder::build);
    }

    @Test
    void build_missingJti_throwsValidationException() {
        PvaTsBuilder builder = new PvaTsBuilder()
                .withKid(VALID_KID).withSubject(VALID_SUBJECT)
                .withValidity(IAT, EXP).withStatus(7, "https://example.com/statuslists/1")
                .withAuthorizedFields(List.of("personal_administrative_number"));
        assertThrows(TrustStatementValidationException.class, builder::build);
    }

    @Test
    void build_missingAuthorizedFields_throwsValidationException() {
        PvaTsBuilder builder = new PvaTsBuilder()
                .withKid(VALID_KID).withSubject(VALID_SUBJECT)
                .withValidity(IAT, EXP).withStatus(7, "https://example.com/statuslists/1")
                .withJti(VALID_JTI);
        assertThrows(TrustStatementValidationException.class, builder::build);
    }

    // ── Validation – Fail-Fast in setters ─────────────────────────────────────

    @Test
    void withJti_notUuidV4_throwsValidationException() {
        assertThrows(TrustStatementValidationException.class,
                () -> new PvaTsBuilder().withJti("not-a-uuid"));
    }

    @Test
    void withJti_uuidV1_throwsValidationException() {
        assertThrows(TrustStatementValidationException.class,
                () -> new PvaTsBuilder().withJti("550e8400-e29b-11d4-a716-446655440000"));
    }

    @Test
    void withJti_blankValue_throwsValidationException() {
        assertThrows(TrustStatementValidationException.class,
                () -> new PvaTsBuilder().withJti("  "));
    }

    @Test
    void withAuthorizedFields_emptyList_throwsValidationException() {
        assertThrows(TrustStatementValidationException.class,
                () -> new PvaTsBuilder().withAuthorizedFields(List.of()));
    }

    @Test
    void withAuthorizedFields_nullList_throwsValidationException() {
        assertThrows(TrustStatementValidationException.class,
                () -> new PvaTsBuilder().withAuthorizedFields(null));
    }

    @Test
    void withStatus_negativeIdx_throwsValidationException() {
        assertThrows(TrustStatementValidationException.class,
                () -> new PvaTsBuilder().withStatus(-1, "https://example.com/statuslists/1"));
    }

    @Test
    void withStatus_blankUri_throwsValidationException() {
        assertThrows(TrustStatementValidationException.class,
                () -> new PvaTsBuilder().withStatus(0, "  "));
    }

    // ── nbf required (RFC 7519 base spec) ─────────────────────────────────────

    @Test
    void build_validInput_payloadContainsNbf() throws ParseException {
        SignedJWT jwt = validBuilder().build();
        assertNotNull(jwt.getJWTClaimsSet().getNotBeforeTime(),
                "nbf claim must be present (required by RFC 7519)");
    }
}

