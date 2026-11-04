# Changelog

## v3.1 — Evidence Ingestion and Application Mapping

- Added HAR importer using client-side sanitization and server-side scope validation.
- Added application route inventory grouped by hostname, coarse route, method, manually tagged role and HTTP status.
- Added import history and skipped-record counts.
- Added synthetic Guest and Account A HAR fixtures.
- Added route privacy and API tests.
- Preserved all v3 functionality without changing the live review engine.

**Not implemented:** automatic IDOR or authentication-bypass detection, full behavioral replay, autonomous live pentesting or report submission.

## v4.0 — Authorization Intelligence (offline, policy-informed)
- Add explicit per-program allow/deny expectations for a mapped host, route, method, synthetic role and resource relationship.
- Store aggregate sanitized HAR observations with `owned`, `other`, `shared`, or `unspecified` relationship labels entered by the researcher; never infer ownership from identifiers.
- Flag limited JSON success / expected-denial contradictions as **candidate review cases**, not confirmed IDOR vulnerabilities.
- Keep ambiguous response patterns inconclusive, including 200 HTML and redirects.
- Add a separate authorization workspace and manual case-validation notes.
- Preserve v3.1 data with an additive SQLite migration and a legacy `unspecified` relationship label.
- Add 8 offline, synthetic regression tests; 48 passing tests total.
