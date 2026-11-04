# Changelog

## v3.1 — Evidence Ingestion and Application Mapping

- Added HAR importer using client-side sanitization and server-side scope validation.
- Added application route inventory grouped by hostname, coarse route, method, manually tagged role and HTTP status.
- Added import history and skipped-record counts.
- Added synthetic Guest and Account A HAR fixtures.
- Added route privacy and API tests.
- Preserved all v3 functionality without changing the live review engine.

**Not implemented:** automatic IDOR or authentication-bypass detection, full behavioral replay, autonomous live pentesting or report submission.
