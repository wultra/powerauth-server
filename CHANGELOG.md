# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Updated Spring Boot to 4.2.x
- Replaced the `swagger-annotations-jakarta` dependency with `swagger-annotations` 3.0.0, which also changes the transitive dependencies of the client and FIDO2 model libraries [(#2507)](https://github.com/wultra/powerauth-server/issues/2507)


## [2.3.0] - 2026-12-22

### Added

- Added an optional `statusReason` attribute to the operation callback; it is sent only when listed in the callback `attributes` [(#2487)](https://github.com/wultra/powerauth-server/issues/2487)
- Added an opt-in `includeDevicePublicKeys` request flag (default `false`) to the activation list, activation lookup, and v4 activation status APIs. When enabled, the response contains a `devicePublicKeys` map: `ECDSA_P256` for protocol v3, `ECDSA_P384` for v4, plus one ML-DSA key for hybrid v4 algorithms. Both keys of a hybrid activation must be verified together; a missing ML-DSA key must not lead to EC-only verification [(#2462)](https://github.com/wultra/powerauth-server/issues/2462)
- Added an optional `activationId` to the operation claim request; when present, the claim is validated against this specific activation [(#2374)](https://github.com/wultra/powerauth-server/issues/2374)


### Changed

- **Breaking:** Creating an operation is now rejected when a parameter value contains any of the Unicode bidirectional formatting characters `U+202A`-`U+202E` or `U+2066`-`U+2069` (CVE-2021-42574). The validation can be disabled with `powerauth.service.operation.validateUnicodeControlChars=false` (env `POWERAUTH_SERVER_OPERATION_VALIDATE_UNICODE_CONTROL_CHARS`) [(#2482)](https://github.com/wultra/powerauth-server/issues/2482)
- Updated the Docker base images to `jre-semeru-25-liquibase-4_10` and `jre-semeru-25_9` with glibc security fixes and the JVM DNS cache TTL set to 30 seconds
- Updated the JDBC drivers bundled in the Docker images: PostgreSQL 42.7.15, Microsoft SQL Server 13.6.3 and Oracle 23.26.4; the PostgreSQL `ssl` property now accepts only `true`, `false` or an empty value, see the migration guide


### Fixed

- Fixed `additionalData` of the create activation request not being stored with the activation; the attribute is now also available in the v4 API [(#2499)](https://github.com/wultra/powerauth-server/issues/2499)
- Restored numeric (epoch-millisecond) serialization of operation callback timestamps, which regressed to ISO-8601 strings after the Jackson 3 upgrade and broke callback consumers that parse the timestamps as numbers [(#2436)](https://github.com/wultra/powerauth-server/issues/2436)
- Fixed authenticator data deserialization when extensions are present, which could fail after the Jackson 3 upgrade [(#2444)](https://github.com/wultra/powerauth-server/issues/2444)
- Fixed the build time in `/actuator/info` showing `1980-02-01` when built with Maven 3.10 or newer [(#2468)](https://github.com/wultra/powerauth-server/issues/2468)
- Fixed `UnsupportedOperationException` during v4 vault unlock caused by building the audit info from an immutable list [(#2472)](https://github.com/wultra/powerauth-server/issues/2472)
- Fixed operation claim and approval ignoring the operation activation flag; claim now fails when the user has no active activation able to approve the operation, and approval fails when the approving activation lacks the required flag [(#2374)](https://github.com/wultra/powerauth-server/issues/2374)
- Fixed operation list returning operations that require an activation flag to an activation without any flags [(#2486)](https://github.com/wultra/powerauth-server/issues/2486)
- Changed operation list requested with an unknown `activationId` to fail with `ERR0009` instead of returning an unfiltered list [(#2486)](https://github.com/wultra/powerauth-server/issues/2486)


## [2.2.0] - 2026-07-20

### Added

- Temporary block of activation [(#2390)](https://github.com/wultra/powerauth-server/issues/2390)
- Added secure configuration store with per-application and per-activation scopes [(#2391)](https://github.com/wultra/powerauth-server/issues/2391)
- Added AAGUID for Wultra Authenticator 1.2 [(#2426)](https://github.com/wultra/powerauth-server/issues/2426)


### Changed

- Consolidated `CHANGELOG.md` to the strict Keep a Changelog 1.1.0 format and added Copilot changelog instructions [(#2398)](https://github.com/wultra/powerauth-server/issues/2398)
- Migrated to Spring Boot 4 and Jackson 3 [(#2379)](https://github.com/wultra/powerauth-server/issues/2379)
- Upgraded Docker base image to `ibm-semeru-runtimes:open-jdk-25.0.3.0-jre-noble` (OpenJDK 25) [(#2396)](https://github.com/wultra/powerauth-server/issues/2396)

[unreleased]: https://github.com/wultra/powerauth-server/compare/2.3.0...HEAD
[2.3.0]: https://github.com/wultra/powerauth-server/compare/2.2.0...2.3.0
[2.2.0]: https://github.com/wultra/powerauth-server/compare/2.1.0...2.2.0
