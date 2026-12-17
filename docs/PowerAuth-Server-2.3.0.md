# Migration from 2.2.x to 2.3.0


## Operation Parameter Validation

<!-- begin box warning -->
**Breaking change:** creating an operation is now rejected (`ERR0024` - invalid request) when any parameter value contains any of the Unicode bidirectional formatting characters `U+202A`-`U+202E` (LRE, RLE, PDF, LRO, RLO) and `U+2066`-`U+2069` (LRI, RLI, FSI, PDI).
<!-- end -->

These characters can make a value appear different from what the user actually approves (see [CVE-2021-42574](https://nvd.nist.gov/vuln/detail/CVE-2021-42574)). For example, the parameter `"amount": "\u202e5000\u202c"` would be displayed as `0005`.

The validation is **enabled by default**. Make sure your integrating application does not send these characters in operation parameters. If you need the previous behavior, disable the validation:

| Property                                                  | Environment variable                                        | Default |
|-----------------------------------------------------------|-------------------------------------------------------------|---------|
| `powerauth.service.operation.validateUnicodeControlChars` | `POWERAUTH_SERVER_OPERATION_VALIDATE_UNICODE_CONTROL_CHARS` | `true`  |

See [Configuration Properties](Configuration-Properties.md) for details. Sanitization of operation parameters remains the responsibility of the integrating application.

## Operation Activation Flag Enforcement

<!-- begin box info -->
An operation created with an `activationFlag` is now enforced in the operation claim and approval. Previously, the flag was used only for filtering operation lists.
<!-- end -->

The behavior is the same for the v3 and v4 operation APIs:

- **Claim** (`/operation/claim`) of an operation without a user now fails (`Operation was not found.`) when the user has no `ACTIVE` activation that could approve the operation. Such an activation must belong to one of the operation applications, match the operation `activationId` (if set), and have the operation `activationFlag` (if set). The operation stays unclaimed.
  - The `/operation/claim` request has a new optional `activationId`. When present, only this activation is considered: it must be `ACTIVE`, belong to the claiming user and to one of the operation applications, match the operation `activationId` (if set), and have the operation `activationFlag` (if set). It is validated for any operation (also without an activation flag) and also when the same user claims the operation repeatedly. Otherwise the claim fails with `Operation was not found.`.
  - Claiming only with `userId` is still supported (e.g., for FIDO2); the user then needs at least one suitable activation, as described above.
- **Approve** of an operation with an `activationFlag` now fails (`APPROVAL_FAILED`) unless `additionalData["activationId"]` of the approval request identifies an activation that has this flag, belongs to the operation user, and belongs to the application of the approval request. A missing or unknown `activationId` also fails the approval.

Operations without `activationFlag` and `activationId` are not affected. Make sure your integrating application passes `activationId` in the approval additional data for operations with an activation flag.

## Operation List With Activation

The operation list APIs (`/operation/list` and `/operation/list/pending`, both v3 and v4) behave as follows when the request contains `activationId`:

- An activation without any flags now lists only operations that do not require an activation flag. Previously, such an activation was also shown operations requiring a flag.
- An unknown (e.g., stale or deleted) `activationId` now fails with the `ERR0009` error (activation not found). Previously, the list was returned without filtering by the activation flags. Make sure your integrating application handles this error.

Requests without `activationId` are not affected.

## Operation Callback Status Reason

The `OPERATION_STATUS_CHANGE` callback supports a new optional attribute `statusReason` with the reason of the operation status change (currently only the reason passed when the operation is canceled), or `null` when no reason was set.

The attribute is not sent by default. To receive it, add `statusReason` to the `attributes` of the callback using the callback create or update API. Existing callbacks are not affected.

## Dependency Updates

### Docker Base Image

The Docker images are based on the updated Wultra base images `jre-semeru-25-liquibase-4_10` and `jre-semeru-25_9` with glibc security fixes. The new base image sets the JVM DNS cache TTL (`networkaddress.cache.ttl`) to 30 seconds, so DNS changes are picked up within 30 seconds. No action is required.

### JDBC Drivers

The Docker images bundle updated JDBC drivers:

| Database | Driver | Version |
|---|---|---|
| PostgreSQL | `org.postgresql:postgresql` | 42.7.15 |
| Microsoft SQL Server | `com.microsoft.sqlserver:mssql-jdbc` | 13.6.3 |
| Oracle | `com.oracle.database.jdbc:ojdbc11` | 23.26.4 |

#### PostgreSQL: `ssl` Connection Property

<!-- begin box warning -->
**Breaking change:** when the JDBC URL does not set `sslmode`, the `ssl` property now accepts only `true`, `false` or an empty value (case-insensitive). Any other value, for example `ssl=1`, `ssl=on`, `ssl=require` or `ssl=verify-full`, makes the connection fail with `Invalid ssl value` (SQLState `08001`). Previously, such values were silently treated as `sslmode=prefer`.
<!-- end -->

If your datasource URL sets `ssl` to any other value, replace it with `sslmode`:

```
jdbc:postgresql://host:5432/db?sslmode=require
```

URLs that already use `sslmode` are not affected.

#### Microsoft SQL Server: Direct Batch Execution

This applies if your JDBC URL sets `prepareMethod=none` or `scopeTempTablesToConnection` (when it selects direct execution); the default `prepexec` is not affected. With direct execution, `executeBatch()` now returns the real update counts instead of `1` for every successful entry, failures are reported as `BatchUpdateException` and batch entries returning a result set are rejected. Verify your batch operations if you use this setting.


#### Microsoft SQL Server: `setObject` Parameter Length

When the `setObject` method is called with an explicit parameter length and the value is longer than that length, the driver now throws an exception instead of silently truncating the data. If you have custom code or extensions that rely on the implicit truncation, specify a length that is large enough for the actual value.
