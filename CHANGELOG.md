## v7.0 — Integrated local research evaluation

- Two independently structured synthetic application holdouts (project workroom, course records) with separated ground truth and patched controls.
- Reproducible release benchmark measures review-priority precision, recall, false positives, false negatives and inconclusive-case abstention.
- A known true issue missing a matching permitted control remains preliminary, exposing an intentional false negative rather than inflating recall.
- Program-isolated, read-only workflow pulse: application models, authorization/session review cases, research investigations, artifacts and manually marked findings.
- New Research evaluation UI and protected GET-only benchmark/program endpoints.
- Offline benchmark incorporated into GitHub Actions; no new database tables or live testing capabilities.
- Explicit documentation of the remaining research and public-deployment limitations.

## v6.3 — Evidence-grounded reasoning

- Added offline evidence-cited research dossiers for v6.2 policy models and observations.
- Requires a matching permitted, server-verified control to raise review priority; otherwise preliminary/abstain.
- Downgrades candidates when conflicting denials or structured human counterevidence exist.
- Explicit benign explanations, missing verification steps, and confirmation=false on every dossier.
- Added scoped API and dashboard workspace integration, synthetic patched benchmark and tests.
- No authentication replay, new database tables, external scanning or automatic disclosure.

# Changelog

## v5.1 — Local Deployment Hardening and Encrypted Backups

- Add passphrase-encrypted, authenticated SQLite backups using scrypt key derivation and AES-256-GCM. Backup snapshots use SQLite backup API and in-memory serialization (Python 3.11+), including committed WAL data; no plaintext snapshot file is saved.
- Add CLI backup verification and fail-closed extraction to a **new** file, never the active database. Refuse overwrites and symlinks; cap backup size at 256 MiB.
- Add a read-only local-security preflight: authentication, admin verifier, data-folder permissions and database integrity; this is not a cloud readiness certification.
- Restrict SQLite file permissions on POSIX when the database initializes.
- Add GitHub Actions Python regression/syntax tests, tracked-secret checks, dependency vulnerability auditing and weekly Dependabot checks.
- Add regression tests, explicit operational setup and recovery instructions. The current SQLite database is **not encrypted at rest**; v5.1 only encrypts exported backups.
- Retain localhost-only access and human-controlled live assessments. No public hosting, MFA, team roles, full-disk encryption or unrestricted automated testing is introduced.

## v5.0 — Single-Operator Security Foundation (localhost only)

- Add optional locally configured administrator authentication with scrypt password verifiers; no default credential.
- Add sessions (token hash at rest), 8-hour expiry, HttpOnly + SameSite Strict session cookies and logout revocation.
- Enforce per-session CSRF tokens for state-changing API requests when auth mode is enabled.
- Apply login attempt throttling, minimal authentication audit history, defensive response headers and non-loopback request refusal.
- Add secure launch scripts, a local sign-in screen, upgrade guide and regression tests.
- Keep existing v4.2 data and feature modules; cloud authentication, database encryption, team roles, SSO/MFA and production TLS are still future work.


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

## v4.1 — Offline Session & Business Workflow Intelligence
- Add operator-attested ordered session events and state-machine candidate analysis.
- Add manual business transition policies and evidence-based policy-mismatch review cases.
- Add dedicated dashboard view, synthetic scenarios and review workflow.
- Persist abstract event labels only; reject raw URL, cookie, secret, and body fields.
- Include regression tests and an additive migration. Existing v4.0 functionality is preserved.

## v4.2 — Collaborative Research Cases (offline)

- Added persistent `research_cases`, `research_links`, `research_notes`, and append-only `research_events` tables through an additive SQLite migration.
- Added a dedicated Research cases dashboard with human-labeled case creation, existing-evidence linking, agent summary generation, reviewer notes and a research timeline.
- Agents contribute conservative, rule-based notes for linked authorization, behavior and passive finding records; multiple evidence classes are flagged for human review, **not** interpreted as an exploit chain.
- Added deduplication, per-program source isolation, stale-reference handling, input-redaction checks and 11 regression tests.
- Preserved all v4.1 agents and bounded live assessment functionality; this version does not perform new live tests or bounty submissions.

## v5.2 — Encrypted evidence vault
- Add opt-in encrypted, program-isolated case notes, guarded by secure login and a separate passphrase.
- Fail closed on missing keys, reject credential-looking text, and support offline key rotation.
- Add synthetic encryption and isolation regression tests and migration guidance.

## v5.3 — Grounded research intelligence
- Rank offline research candidates using linked source types, stale reference checks and human counterevidence.
- Offer optional local-only Ollama commentary on abstract evidence summaries.
- Never automatically claim a vulnerability is confirmed; add synthetic evaluation tests.

## v5.4 — Safe offline tool integrations
- Import bounded Burp XML and explicitly normalized ZAP JSON response metadata into the existing scoped Application Map.
- Reject XML DTD/entity declarations and out-of-scope records; never preserve raw request/response bodies.
- Add synthetic parser regression tests; no live scanner orchestration.

## v5.5 — Offline workflow orchestration
- Add per-program, explicit opt-in local evidence-processing schedules and separate worker.
- Enforce program status/policy reviews, minimum intervals, bounded processing and notification integration.
- Never schedule live tests; keep worker in a separate process and add regression tests.

## v6.0 — Local operations and release readiness
- Add an opt-in strict workstation readiness validator, authenticated readiness API, and recovery guidance.
- Add synthetic security checks and safe launch/deployment checklist.
- Public-cloud hosting, multi-user security and autonomous live vulnerability discovery remain unsupported.

## v6.1 milestone — Synthetic authorization oracle benchmark
- Add a fully offline, in-process synthetic application with human-declared ownership/share/admin rules and seeded access-control defects.
- Add a differential classifier that requires both a verified deny policy and matching synthetic reference fingerprints before marking a candidate; unknown policies and generic 200s remain inconclusive.
- Report TP/FP/TN/FN, precision, recall, and abstentions. Add negative, positive, and patched-app regression tests.
- Explicitly exclude real credentials, network traffic, third-party replay, and claims of real-world IDOR detection.


## v6.2 — Application Intelligence
- Offline actor/role, resource/owner/sharing, and workflow-state policies with provenance.
- Conservative evidence classification and structured review results; unknown 200 responses are inconclusive.
- Program-scoped, policy-revision-bound model storage; no observation persistence.
- Dashboard, localhost APIs, independent 17-case synthetic benchmark and new regression coverage.
