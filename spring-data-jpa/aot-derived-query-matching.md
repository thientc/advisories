# Spring Data JPA 4.2.0 AOT repositories can return rows outside a literal search

| GitHub advisory field | Value |
| --- | --- |
| Ecosystem | Maven |
| Package | `org.springframework.data:spring-data-jpa` |
| Affected version verified | `4.2.0` |
| Patched version | No upstream release verified in this review |
| Proposed severity | Medium (5.3), conditional on the host application exposing otherwise inaccessible records |
| Proposed CVSS v3.1 vector | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |

## Summary

A Spring Data JPA repository can return different records for the same derived finder, search term, and database after an application switches to ahead-of-time (AOT) repositories. The standard repository escapes the search argument so database pattern characters match literally. The AOT-generated repository omits that escaping. A prefix, suffix, or substring search can include unrelated records. A negated substring search can omit records that should be returned.

## Affected configuration

The verified configuration used an AOT-processed Spring Boot application running on the JVM with generated JPA repositories and PostgreSQL 16. The affected derived finder keywords are `StartingWith`, `EndingWith`, `Containing`, and `NotContaining`. For the issue to affect what a caller can read, the application must both accept caller-controlled search text and expose results whose visibility depends on the literal match.

Explicit pattern searches using `Like` and `NotLike` accept caller-supplied patterns by design. The standard repository implementation preserved literal matching in the comparison.

## Observed results

The local comparison used synthetic records, the same owner constraint, and three repository builds. The released Maven artifact and a build from tag `4.2.0` (commit `93669d6`) exhibited the same discrepancy.

| Case | Standard repository | AOT repository in 4.2.0 | AOT with local patch |
| --- | --- | --- | --- |
| Literal prefix search | Returned the expected records | Included additional records | Matched the standard result |
| Case-insensitive substring search with no literal match | Returned no records | Returned records | Returned no records |
| Negated substring search | Retained records outside the literal match | Excluded additional records | Matched the standard result |
| Independent owner constraint | Returned only the selected owner's records | Returned only the selected owner's records | Returned only the selected owner's records |

## Security impact and severity

The lab demonstrated incorrect result selection. All extra records belonged to the same owner and were already available to that caller through another listing in the test application. The test therefore established neither a confidentiality loss in that application nor a cross-tenant read.

The proposed 5.3 score describes a deployment where an unauthenticated network caller can use the search and the broader result reveals otherwise inaccessible records. That scenario accounts for low confidentiality impact. The query reads data, and the review found no integrity or availability impact. A host that applies independent access controls to every returned record needs its own impact assessment.

## Remediation and verification scope

The local patch applied the repository's argument escaping before the AOT finder constructed its search pattern. Patched AOT results agreed with the standard implementation in the tested cases, including a case-insensitive finder and a finder accepting a `CharSequence` argument. The standard repository provides a reference for a regression test that compares returned record identities across both execution modes.

Testing covered JVM AOT with the default escape character on PostgreSQL 16. Native images, custom escape characters, other databases, and other Spring Data modules remain unverified. The local patch establishes a candidate fix for the tested version. Identification of a patched release requires separate upstream verification.
