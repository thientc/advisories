# Spring Data JPA 4.2.0 AOT repositories can return rows outside a literal search

| GitHub advisory field | Value |
| --- | --- |
| Ecosystem | Maven |
| Package | `org.springframework.data:spring-data-jpa` |
| Affected version verified | `4.2.0` |
| Patched version | No released fix verified in this review |
| Proposed severity | Medium (5.3) for the tested application |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |

## Description

Spring Data JPA documents literal matching for derived prefix, suffix and substring searches. In version 4.2.0, ahead-of-time (AOT) repository generation changes how these searches handle input. With the same data and search term, the generated repository returned rows outside the literal match. The standard repository returned the expected rows.

## Impact

An application that accepts a caller's search term and returns matching records can disclose additional rows within the scope of that query. The proposed score reflects the unauthenticated search in the test application. The review established no bypass of an independent authorization check.

## Verification and fix

The comparison used Spring Data JPA tag `4.2.0` (commit `93669d6`) in a local Spring Boot application with synthetic data. Applying the same argument escaping used by standard repositories restored literal matching in the AOT build. The patch was verified locally.
