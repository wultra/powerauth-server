# Configuration Properties

The PowerAuth Server uses the following public configuration properties:

## Database Configuration

| Property | Default | Note |
|---|---|---|
| `spring.datasource.url` | `jdbc:postgresql://localhost:5432/powerauth` | Database JDBC URL |
| `spring.datasource.username` | `powerauth` | Database JDBC username |
| `spring.datasource.password` | `_empty_` | Database JDBC password |
| `spring.jpa.hibernate.ddl-auto` | `none` | Configuration of automatic database schema creation |
| `spring.jpa.properties.hibernate.connection.characterEncoding` | `utf8` | Character encoding |
| `spring.jpa.properties.hibernate.connection.useUnicode` | `true` | Character encoding - Unicode support |

## PowerAuth Service Configuration

| Property | Default | Note |
|---|---|---|
| `powerauth.service.applicationName` | `powerauth-server` | Application name exposed in status endpoint |
| `powerauth.service.applicationDisplayName` | `PowerAuth Server` | Application display name exposed in status endpoint |
| `powerauth.service.applicationEnvironment` | `_empty_` | Application environment exposed in status endpoint |
| `powerauth.service.restrictAccess` | `false` | Whether access to the REST API is restricted |


## Operation Configuration

| Property                                                  | Environment variable                                        | Default | Note                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
|-----------------------------------------------------------|-------------------------------------------------------------|---------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `powerauth.service.operation.validateUnicodeControlChars` | `POWERAUTH_SERVER_OPERATION_VALIDATE_UNICODE_CONTROL_CHARS` | `true`  | Whether creating an operation is rejected when any parameter value contains the Unicode bidirectional formatting characters `U+202A`-`U+202E` (LRE, RLE, PDF, LRO, RLO) and `U+2066`-`U+2069` (LRI, RLI, FSI, PDI), see [CVE-2021-42574](https://nvd.nist.gov/vuln/detail/CVE-2021-42574). Such characters can make a value look different from what is actually signed, e.g. `\u202e5000\u202c` is displayed as `0005`. Set to `false` to disable the validation; sanitization is then the responsibility of the integrating application. |


## Activation and Cryptography Configuration

| Property                                                                 | Default     | Note                                                                                                                                                                                                                                                                                                                                                                        |
|--------------------------------------------------------------------------|-------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `powerauth.service.crypto.activationValidityInMilliseconds`              | `300000`    | Default activation validity period in miliseconds                                                                                                                                                                                                                                                                                                                           |
| `powerauth.service.crypto.authenticationCodeMaxFailedAttempts`           | `5`         | Maximum failed attempts for authentication code verification                                                                                                                                                                                                                                                                                                                |
| `powerauth.service.crypto.temporaryActivationBlock.enabled`              | `false`     | Whether the temporary activation block feature is enabled. Applies to activations using cryptography protocol v4. When enabled, such activations that reach the maximum number of failed attempts are blocked for a limited time and automatically returned to the ACTIVE state. Activations using older protocol versions are blocked permanently regardless of this flag. |
| `powerauth.service.crypto.temporaryActivationBlock.periodInMilliseconds` | `300000`    | Time period (in milliseconds) for the first temporary activation block. Default 5 minutes.                                                                                                                                                                                                                                                                                  |
| `powerauth.service.crypto.temporaryActivationBlock.multiplier`           | `2`         | Multiplier applied to the temporary block period for consecutive blocks. The n-th consecutive block lasts `periodInMilliseconds * multiplier^(n-1)` ms.                                                                                                                                                                                                                     |
| `powerauth.service.crypto.requestExpirationInMilliseconds`               | `60000`     | Expiration for ECIES and MAC token requests.                                                                                                                                                                                                                                                                                                                                |
| `powerauth.service.crypto.requestExpirationInMillisecondsExtended`       | `7200000`   | Expiration for ECIES and MAC token requests for protocol versions 3.1 and older.                                                                                                                                                                                                                                                                                            |
| `powerauth.service.crypto.replayVerificationService`                     | `default`   | Request replay verification service, options: `default`, `none`                                                                                                                                                                                                                                                                                                             |
| `powerauth.service.crypto.minSupportedProtocolVersion`                   | `3`         | Minimum version of supported cryptography protocol versions (`3` or `4`)                                                                                                                                                                                                                                                                                                    |
| `powerauth.service.secureVault.enableBiometricAuthentication`            | `false`     | Whether biometric authentication is enabled when accessing Secure Vault                                                                                                                                                                                                                                                                                                     |
| `powerauth.server.db.master.encryption.algorithm`                        | `AEAD_KMAC` | Default database encryption algorithm. Supported values: `NO_ENCRYPTION`, `AES_HMAC`, `AEAD_KMAC`.                                                                                                                                                                                                                                                                          |
| `powerauth.server.db.master.encryption.key`                              | `_empty_`   | 16-byte Base64-encoded master encryption key for the legacy `AES_HMAC` algorithm.                                                                                                                                                                                                                                                                                           |
| `powerauth.server.db.master.encryption.aead-kmac.key`                    | `_empty_`   | 32-byte Base64-encoded master encryption key required for the `AEAD_KMAC` algorithm.                                                                                                                                                                                                                                                                                        |
| `powerauth.service.proximity-check.otp.length`                           | `8`         | Length of OTP generated for proximity check                                                                                                                                                                                                                                                                                                                                 |
| `powerauth.service.proximity-check.otp.step-duration`                    | `30s`       | Time-step duration used for generating and validating TOTP for the proximity check.                                                                                                                                                                                                                                                                                         |
| `powerauth.service.proximity-check.otp.step-count`                       | `1`         | Number of past time-steps used for validating TOTP for the proximity check.                                                                                                                                                                                                                                                                                                 |
| `powerauth.service.pagination.default-page-size`                         | `500`       | The default number of records per page when paginated results are requested                                                                                                                                                                                                                                                                                                 |
| `powerauth.service.pagination.default-page-number`                       | `0`         | The default page number when paginated results are requested. Page numbers start from 0                                                                                                                                                                                                                                                                                     |

## HTTP Configuration

| Property                                          | Default     | Note                                                |
|---------------------------------------------------|-------------|-----------------------------------------------------|
| `powerauth.service.http.proxy.enabled`            | `false`     | Whether proxy is enabled for outgoing HTTP requests |
| `powerauth.service.http.proxy.host`               | `127.0.0.1` | Proxy host for outgoing HTTP requests               |
| `powerauth.service.http.proxy.port`               | `8080`      | Proxy port for outgoing HTTP requests               |
| `powerauth.service.http.proxy.username`           | `_emtpy_`   | Proxy username for outgoing HTTP requests           |
| `powerauth.service.http.proxy.password`           | `_empty_`   | Proxy password for outgoing HTTP requests           |
| `powerauth.service.http.connection.timeout`       | `5s`        | HTTP connection timeout                             |
| `powerauth.service.http.response.timeout`         | `60s`       | HTTP response timeout                               |
| `powerauth.service.http.connection.max-idle-time` | `200s`      | HTTP max idle time                                  |

## Spring Vault Configuration

| Property | Default | Note |
|---|---|---|
| `spring.cloud.vault.enabled` | `false` | Whether Spring Vault integration is enabled |
| `spring.cloud.vault.kv.enabled` | `true` | Whether the Spring Vault integration uses the versioned key-value backend |

## Correlation HTTP Header Configuration

| Property | Default | Note |
|---|---|---|
| `powerauth.service.correlation-header.enabled` | `false` | Whether correlation header is enabled |
| `powerauth.service.correlation-header.name` | `X-Correlation-ID` | Correlation header name |
| `powerauth.service.correlation-header.value.validation-regexp` | `[a-zA-Z0-9\\-]{8,1024}` | Regular expression for correlation header value validation |
| `logging.pattern.console` | [See value in application.properties](https://github.com/wultra/powerauth-server/blob/develop/powerauth-java-server/src/main/resources/application.properties#docucheck-keep-link) | Logging pattern for console which includes the correlation header value |


## Monitoring and Observability

| Property                                  | Default | Note                                                                                                                                                                        |
|-------------------------------------------|---------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `management.tracing.sampling.probability` | `1.0`   | Specifies the proportion of requests that are sampled for tracing. A value of 1.0 means that 100% of requests are sampled, while a value of 0 effectively disables tracing. |

The WAR file includes the `micrometer-registry-prometheus` dependency.
Discuss its configuration with the [Spring Boot documentation](https://docs.spring.io/spring-boot/docs/3.1.x/reference/html/actuator.html#actuator.metrics).

## Scheduled Jobs Configuration

| Property                                                                    | Default         | Note                                                                                                                                        |
|-----------------------------------------------------------------------------|-----------------|---------------------------------------------------------------------------------------------------------------------------------------------|
| `powerauth.service.scheduled.job.operationCleanup`                          | `5000`          | Time delay in milliseconds between two consecutive tasks that expire long pending operations.                                               |
| `powerauth.service.scheduled.job.expireOperationsLimit`                     | `100`           | Number of long pending operations that will be set expired in single scheduled job run.                                                     |
| `powerauth.service.scheduled.job.activationsCleanup`                        | `5000`          | Time delay in milliseconds between two consecutive tasks that expire abandoned activations.                                                 |
| `powerauth.service.scheduled.job.activationsCleanup.lookBackInMilliseconds` | `3600000`       | Number of milliseconds to look back in the past when looking for abandoned activations.                                                     |
| `powerauth.service.scheduled.job.expireTemporaryActivationBlocks`           | `5000`          | Time delay in milliseconds between two consecutive tasks that expire temporary activation blocks.                                           |
| `powerauth.service.scheduled.job.uniqueValueCleanup`                        | `60000`         | Time delay in milliseconds between two consecutive tasks that delete expired unique values.                                                 |
| `powerauth.service.scheduled.job.dispatchPendingCallbackUrlEvents`          | `3000`          | Time delay in milliseconds between two consecutive tasks that try to send pending callback events that could not be dispatched immediately. |
| `powerauth.service.scheduled.job.rerunStaleCallbackUrlEvents`               | `3000`          | Time delay in milliseconds between two consecutive tasks that rerun stale callback events that got stuck during their processing.           |
| `powerauth.service.scheduled.job.callbackUrlEventsCleanupCron`              | `0 0 0 */1 * *` | Cron schedule triggering a task to clean completed callback events after their retention period has expired.                                |
| `powerauth.service.scheduled.job.fido2AuthenticatorCacheEviction`           | `3600000`       | Duration in milliseconds for which the internal cache holds details of FIDO2 Authenticator models.                                          |

## Callback URL Events Configuration

PowerAuth monitors status of operations and activations. When their status changes, configured callbacks are triggered.
The following properties allow you to configure the maximum number of attempts and the exponential backoff algorithm
for dispatching a callback event. The default values are set with respect to the behavior of previous PowerAuth version.
However, it is possible to override these defaults or configure each callback settings individually using the
Callback URL Management API.

In certain scenarios, repeatedly attempting to dispatch callback events may be pointless due to system failure on the
receiver's side. To address this, if multiple callback events with the same configuration fail consecutively, the
service temporarily halts further dispatch attempts and marks these events as failed without retrying. The number of
consecutive failures allowed before stopping dispatch is defined by the `failureThreshold` property, while the halt
period is configurable via the `failureResetTimeout` property. After this period, a callback dispatch attempt will be
made again to check the receiver's availability. If the `failureThreshold` is set to `-1`, the functionality is not
enabled.

PowerAuth dispatches a callback as soon as a change in operation or activation status is detected. Each newly created
callback is passed to a configurable thread pool executor for dispatch. Even if the thread pool's queue is full, the
callback will eventually be dispatched. Keep in mind that dispatching a callback involves database operations.
Imbalanced settings of the thread pool size and database connection pool size can lead to system disruptions.

Callback events are periodically monitored to detect any stale callback events that might have become stuck during
processing due to rare circumstances. When a currently processed callback event exceeds the defined `forceRerunPeriod`
without completion, it is automatically scheduled to be rerun. By default, the force rerun period is calculated as the
sum of the HTTP connection timeout, the HTTP response timeout, and an additional ten-second delay. This does not apply
to callback events with max attempts set to 1, such callback events are never scheduled to be rerun.

| Property                                                            | Default | Note                                                                                                                                                                                                 |
|---------------------------------------------------------------------|---------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `powerauth.service.callbacks.defaultMaxAttempts`                    | `1`     | Default maximum number of dispatch attempts for a callback event.                                                                                                                                    |
| `powerauth.service.callbacks.defaultRetentionPeriod`                | `30d`   | Default retention period of a completed callback event before deleting its record from the database table.                                                                                           |
| `powerauth.service.callbacks.defaultInitialBackoff`                 | `2s`    | Default initial backoff after an unsuccessful attempt to dispatch a callback event.                                                                                                                  |
| `powerauth.service.callbacks.maxBackoff`                            | `32s`   | The maximum allowable backoff period between successive attempts to dispatch a callback event.                                                                                                       |
| `powerauth.service.callbacks.backoffMultiplier`                     | `1.5`   | The multiplier used to calculate the backoff period.                                                                                                                                                 |
| `powerauth.service.callbacks.pendingCallbackUrlEventsDispatchLimit` | `100`   | Maximum number of pending callback events that will be dispatched in a single scheduled job run.                                                                                                     |
| `powerauth.service.callbacks.threadPoolCoreSize`                    | `1`     | Number of core threads in the thread pool used by the executor.                                                                                                                                      |
| `powerauth.service.callbacks.threadPoolMaxSize`                     | `2`     | Maximum number of threads in the thread pool used by the executor.                                                                                                                                   |
| `powerauth.service.callbacks.threadPoolQueueCapacity`               | `1000`  | Queue capacity of the thread pool used by the executor.                                                                                                                                              |
| `powerauth.service.callbacks.forceRerunPeriod`                      |         | Time period after which a currently processed callback event is considered stale and should be scheduled to rerun.                                                                                   |
| `powerauth.service.callbacks.failureThreshold`                      | `200`   | The number of consecutive failures allowed for callback events with the same configuration. If set to `-1`, unlimited number of failures is allowed.                                                 |
| `powerauth.service.callbacks.failureResetTimeout`                   | `60s`   | Time period after which a Callback URL Event will be dispatched, even if failure threshold has been reached.                                                                                         |
| `powerauth.service.callbacks.clients.cache.refreshAfterWrite`       | `5m`    | Callback REST clients are cached and automatically evicted if updated through the Callback Management API on a single node. Time-based refreshing mechanism is a fallback in clustered environments. |

The backoff period after the `N-th` attempt is calculated as follows:

```
exponentialBackoff = initialBackoff * backoffMultiplier^(N-1)
backoffPeriod = min(exponentialBackoff, maxBackoff)
```
