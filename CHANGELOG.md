# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [NEXT]

### Added

### Changed

### Fixed

## [4.0.0] - 2026-12-21

### Added
- `DidJwtValidator`: New `validateIssuedAt` method to check the JWT issued-at (`iat`) claim against a future time (EIDOMNI-1164)
- `swiyu-sdjwt-verifier`: New `SdJwtDisclosureLimits` record (max nesting depth, default 32; max disclosure count, default 1000) to protect the verifier against resource-exhaustion attacks via deeply nested or excessive disclosures. The limits are enforced on the raw, still-encoded disclosures and on the JWT claims payload before any parsing or JSON tree conversion takes place. Configurable via `SdJwtVcValidator(DidJwtValidator, SdJwtDisclosureLimits)` and `SdJwtParser.parseSdJwt(String, SdJwtDisclosureLimits)`; the existing `SdJwtVcValidator(DidJwtValidator)` and `SdJwtParser.parseSdJwt(String)` apply the defaults (#1594)

### Changed
- `DidJwtValidator.validateTimeClaims(String)` is now public to allow reuse of exp/nbf validation (with the validator's clock skew) without signature checks (EIDOMNI-1164)
- `swiyu-sdjwt-verifier`: `SdJwtParser.parseSdJwt` now splits the serialized SD-JWT with `limit = -1`, so `SdJwt#getParts()` keeps the trailing empty part of a presentation without a Key Binding JWT (`<JWT>~…~`) instead of dropping it. `SdJwt#getDisclosures()` accounts for it, but consumers reading `getParts()` directly now see one additional empty element (#1594)
- `swiyu-sdjwt-verifier`: `SdJwtParser.parseSdJwt(String)` now applies the default `SdJwtDisclosureLimits` and therefore rejects presentations with more than 1000 disclosures or a JSON nesting depth above 32 that were accepted before (#1594)
- Updated dependencies: Spring Boot 4.2.1, Tomcat Embed Core 11.0.30, Jackson 3.3.1

### Removed
- Removed deprecated did:tdw

## [3.5.2] - 2026-12-11

### Fixed
- Securosys Primus HSM Ed25519 keys (non-`EdECPrivateKey` implementations) are no longer rejected as "Unsupported key type".

## [3.5.1] - 2026-12-10

### Fixed
- Add missing vqPS claims to parsed object `(#1672)`

## [3.5.0] - 2026-12-04

### Changed
- Bump `didresolver` to 2.11.0 to add support for Ed25519 as specified in RFC 9864

### Fixed
- SD-JWT array element disclosures (e.g. ["addresses", 1, null]) allow now null values. Before these values were silently dropped (#1396)
- Use latest DidResolver functionality instead of custom logic (#1593)

## [3.4.0] - 2026-11-20

### Changed
- `swiyu-ts-builder`: Updated `PiaTsBuilder` length limits to match Trust Protocol 2.0 – `vct_name` max length 500 → 40, `reason` max length 50 → 1000 (#1505)
- `swiyu-ts-builder`: DID and `kid` validation in `AbstractTrustStatementBuilder` (`withSubject`, `withKid`) and `NcTlsBuilder.NonCompliantActorBuilder` now delegates to the new `DidHelper` in `swiyu-did-resolver-adapter` (#1606)

### Fixed
- Index Out of bounds is now thrown correctly instead of performing integer overflow and continuing with calculations (#1213)
- `swiyu-ts-verifier`: Fix `exp` and `iat` = null edge cases (previously mapped to 0) in `Statement` (#1507)
- `swiyu-ts-builder`: Strict RFC 3339 timestamp validation in `NonCompliantActorBuilder` constructor (requires seconds, optional fractional seconds, requires timezone offset) (#1510)
- `swiyu-ts-builder`: DID validation in `NonCompliantActorBuilder` constructor (requires valid did:tdw or did:webvh with SCID) (#1510)
- When using Ed25519 curve for creating JWTs, using `Ed25519` for JWT Header claim `alg` instead of `EdDSA` 

### Added
- `swiyu-jwe-util`: Enforce Swiss Profile compliance in `JweUtil#encrypt` by introducing additional validations for the P-256 elliptic curve, optionally verifying the use of the ECDH-ES algorithm (as alg is optional), and ensuring that the encryption method and compression algorithm meet the Swiss Profile requirements (#1509)
- `swiyu-did-resolver-adapter`: New public `DidHelper` utility exposing the swiyu DID patterns (`DID_PATTERN`, `KID_PATTERN`) plus `isValidDid(String)`/`validateDid(String, String)` and `isValidKid(String)`/`validateKid(String, String)` for reuse across libraries (#1606)

### Removed
- Functions across the entire library not used by any of the swiyu components were removed. TS-Builder lib was marked as deprecated (#1226) 

## [3.3.0] - 2026-11-09

### Fixed
- Index Out of bounds is now thrown correctly instead of performing integer overflow and continuing with calculations `(#1213)`
- `TokenStatusListVerifier` matchesIssuerIfRequired now checks for exact match of issuer instead of startsWith as indicated by the function name`(#1504)`
- Regression regarding SCID linkage between webvh and did document by updating to did-resolver 2.10.1 (#1516)

### Changed
- `swiyu-sdjwt-verifier`: Documented deliberate deviation from RFC 9901 §7.1 step 3.d for array elements. The deviation preserves array indices for OID4VP DCQL claims path pointers (#1497)

### Added
- `swiyu-sdjwt-util`: Added `aka_vcts` to the list of protected claims that cannot be selectively disclosed (#1497)

### Removed
- `swiyu-claims-path-pointer-util` library removed

## [3.2.0]

### Changed
- `swiyu-jwe-util`: Use nimbus to protect against JWE Decompression Bombs allowing catching decompression bombs inside the library during decompression (#1274) 
- `swiyu-jwe-util`: Migrate JWE Algorithm to AES256GCM (#1371)

## [3.1.1] - 2026-09-21

- Add original digests to sdjwt and re-add digests in resolved claims map to be compared in the verifier (#1258).

## [3.1.0] - 2026-09-18

- Check exact match for audience instead of set comparison (#1258)

## [3.0.0] - 2026-08-31

### Changed
- `swiyu-jwe-util`: Fixed **JWE Decompression Bomb** vulnerability in `JweUtil#decrypt` (#1117). Added new `JweDecryptionLimits` type and `decrypt(String, JWK, JweDecryptionLimits)` overload enforcing both a compressed-ciphertext limit and a new decompressed-payload limit (defaults: 20 MiB). Old overloads are deprecated but remain functional.
- `swiyu-sdjwt-builder` / `swiyu-sdjwt-verifier` / `swiyu-sdjwt-util`: New libraries for creating and verifying SD-JWT VCs (RFC 9901, Swiss Profile) in a relatively easy fashion. Replaces the never-released `swiyu-sdjwt-validator` draft, split into separate issuance/verification modules analogous to `swiyu-ts-builder`/`swiyu-ts-verifier`.
- Upgraded all modules (root parent POM and all submodules) from Java 21 to **Java 25**. 

## [2.0.0] - 2026-08-30
- Uses Jackson 3 instead of 2 (#944)
- Add Support for EdDSA (#1050)

## [1.8.4] – 2026-07-24
- Add config to disable `exp` check for testing purposes.

### Fixed
- `swiyu-dpop-util`: fixed htu validation to fail on partial path segment match (#971).

### Changed
- Updated Jackson from version 2 to 3 (#944)

## [1.8.3] – 2026-07-22
- StatusListValidator checks now kid and not iss as required by Swiss Profile

## [1.8.2] – 2026-07-21
- Add validateJwt with jwk param instead of jwkset.

## [1.7.0] – 2026-07-08

### Changed
- Separate header from body claims in trust-statement so that header claims and body claims can be distinguished and validated independently.
- JWKSet no longer used for signature checks for jwt via DidDocument, instead use the JWK from keys directly.

---

## [1.6.2] – 2026-06-03

### Changed
- Bump didresolver to 2.8.0 for security updates.

---

## [1.6.1] – 2026-05-18

### Fixed
- `swiyu-did-resolver-adapter`: bump tomcat version to 11.0.22 for security updates.

---

## [1.6.0] – 2026-05-15

### Fixed
- `swiyu-dpop-util`: Enhance htu validation to handle reverse proxy path stripping (#971).

---

## [1.5.0] – 2026-05-06

### Added

- **`swiyu-jwt-validator`** (new library): Centralized, framework-agnostic JWT validation for the swiyu ecosystem. Enforces absolute `kid`, ignores `iss` claim, validates Base Registry allowlist, and checks `exp`/`nbf` with configurable clock skew tolerance (#872).
- **`swiyu-sdjwt-validator`** (new library): SD-JWT VC validation per Swiss Profile (RFC 9901). Enforces `typ: dc+sd-jwt`, `_sd_alg: sha-256`, and prohibits registered claims in Disclosures (#872).
- `swiyu-claims-path-pointer-util`: Manifest info with version added to built JARs (#896).

### Changed

- Updated Bouncy Castle to `1.84`.
- Updated Spring Boot version due to CVE.
- Updated aggregator `swiyu-generic-java-all` to include all current libraries.

### Fixed

- `swiyu-dpop-util`: Allow more flexibility in path for `htu` comparison (#941).
- `swiyu-claims-path-pointer-util`: Sanitize requested values before validating against claims (#847).
- `swiyu-ts-builder`: Changed protected methods to public in `AbstractTrustStatementBuilder`.

### Removed

- Removed `swiyu-client-attestation-validator` library (#956).

---

## 1.4.0

### Added
- `swiyu-claims-path-pointer-util`: Utility for validating and flattening claims paths (EIDOMNI-847).
- Manifest info with version added to built JARs (EIDOMNI-896).

### Changed
- Updated Bouncy Castle to `1.84`.
- Updated `commons-lang3` to `3.20.0`.

### Fixed
- Sanitize requested values before validating against claims (EIDOMNI-847).
- Rename `validateRequestedClaim` to `validateRequestedClaims` and enhance number validation.

