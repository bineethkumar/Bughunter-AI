## v7.0 — Integrated Research and Evaluation (current roadmap milestone)

The local dashboard integrates an aggregate workflow pulse and a reproducible two-scenario synthetic holdout with patched controls. Scores explicitly account for false negatives and abstention. This closes the planned v6.1–v7.0 feature sequence, **not** the research problem of autonomous web vulnerability detection.

Follow-on work, if independently justified: blind third-party adjudication of authorized evaluation data, reproducibility across different application architectures, threat modeling of storage/deployment, and developer-experience improvements. No expectation of automatic exploit replay or publicly hosted deployment.

## v6.3 — Evidence-grounded research reasoning (implemented)

Deterministic offline hypothesis dossiers link to exact abstract policy and observation references, compare permitted controls, and flag counterevidence and missing proof. Optional local AI notes remain unverified commentary; synthetic test outcomes are not real-world validation.

# Version-by-version delivery roadmap

- **v3.0 — Delivered:** Local dashboard, authorized bounded public HTTPS checks, alerts, report review and synthetic tests.
- **v3.1 — This release:** HAR metadata import, safe route normalization, role-labeled application mapping, synthetic comparative example and verification tests. **No claims of detecting IDOR.**
- **v4.0 — Next, not built:** Explicit security policy matrix for synthetic/authorized application accounts, expected-versus-observed comparisons, reviewer-led validation workflow, precision and false-positive benchmarks.
- **v4.1 — Later:** Session-state and business-workflow modeling on controlled data with reproducible expected outcomes.
- **v4.2 — Later:** Shared case evidence and multi-agent hypothesis tracking.
- **v5.0 — Later:** Authenticated deployment, encrypted evidence storage, isolated workers, data retention controls, and broader security review.

Do not claim delivery of future roadmap capabilities.

---

# BugHunt AI — Long-Term Product Roadmap

This roadmap separates **running today** from **architecture recommended for later**, so there is no mistaken claim that a complete autonomous research service is already delivered.

## Milestone 0 — Working private v3 (delivered)

- [x] Responsive dashboard with overview, findings, programs, evidence inbox, agents, reports.
- [x] Official platform read-only program/scope previews (requires relevant account permissions).
- [x] Read-only summaries for your own HackerOne reports and Bugcrowd submissions.
- [x] Program allowlists, exclusions, automation-policy record, manual attestation.
- [x] Edit scope -> suspend processing -> manual reauthorize.
- [x] Passive HTTP, source excerpt, Semgrep, SARIF evidence analysis.
- [x] Dedup, conservative triage and grouped observations.
- [x] In-app alert inbox, agent run log and policy recheck reminders.
- [x] Offline local worker and optional local evidence drop folder.
- [x] Optional on-device LLM signal commentary.
- [x] Manual review gates, report export, optional external reference field.
- [x] Automated unit and integration tests with synthetic data.
- [x] Separate opt-in live approval and per-run confirmation for approved public HTTPS GET review.
- [x] Small request budget, robots check, safe same-host one-level link discovery, hostname/SSRF/TLS guards.
- [x] Live run history, limited evidence intake, candidate alerts and review queue integration.
- [x] Live-only signal counts do not incorporate unrelated queued evidence.
- [x] Network-related and API-authorization tests use mocks and synthetic fixtures only.

## Milestone 1 — Private production-grade workspace

- [ ] MFA/SSO and granular operator access controls; safe session management and CSRF protections.
- [ ] PostgreSQL, audited migrations, backups and restore exercises.
- [ ] End-to-end encrypted evidence storage and documented data retention.
- [ ] Signed audit log of program permission changes, analysis jobs and approvals.
- [ ] Secure credential vault for read-only platform connector secrets.
- [ ] Program policies pinned to checked revisions, time limits and manual approval.
- [ ] Accessible dashboard, full browser UI test coverage and mobile usability.

**Exit criteria:** unauthorized users cannot see private findings; backups can restore data; scope changes reliably suspend unsafe work; secrets are never included in logs.

## Milestone 2 — Better AI-assisted analysis, still evidence-based

- [ ] An isolated local sandbox for source repository analysis **only with repo-owner permission**.
- [ ] Expand SAST/SARIF normalizers and verified rule packs; source-level provenance and test fixtures.
- [ ] Model-independent factual extraction and model-generated review notes with citations back to evidence.
- [ ] Evidence normalization and semantic duplicate grouping, with explicit uncertainty.
- [ ] Controlled feedback loop: candidate -> confirmed/dismissed -> precision assessment.
- [ ] Safe synthetic test corpus and precision/recall benchmarks.

**Exit criteria:** no fabricated endpoints or attack chains; quality is measured on known synthetic test data; operators can trace every claim to supporting evidence.

## Milestone 3 — Reliable monitoring and collaboration

- [ ] Authenticated multi-researcher workspaces and reviewer assignments.
- [ ] Private email/push notifications containing safe titles and authenticated links only.
- [ ] Daily/weekly low-noise digests, duplicate cooldown, quiet hours.
- [ ] Reconciled submission state through official read-only platform APIs, with pagination/rate-limit handling.
- [ ] Dedicated review workbench with report quality checks and audit history.
- [ ] Export metrics: candidate precision, duplicates, time-to-review and policy compliance.

**Exit criteria:** a verified finding can be tracked from evidence through responsible disclosure with no uncontrolled data exfiltration.

## Milestone 4 — Program-policy-aware orchestration

- [ ] Scheduled imports from operator-approved, privately hosted repositories and CI-generated SARIF artifacts.
- [ ] Signed artifact manifests and one-time approvals for each source.
- [ ] Policy drift monitoring from official API metadata, requiring manual review of changes.
- [ ] Resource quotas, worker isolation, controls for sensitive evidence, incident response tooling.

**Exit criteria:** the workflow never automatically treats a public bounty listing as blanket testing permission. All external action integrations must respect program-specific rules; this roadmap does not authorize intrusive scanning or automated exploitation.

## Metrics to track

- Candidate acceptance rate = manually confirmed / manually reviewed.
- False positive rate = dismissed / manually reviewed.
- Duplicate reduction = deduplicated repeat signals / total candidate signals.
- Time to review and time from independent confirmation to submission.
- Policy review overdue count and outside-scope import block count.
- Human-verified evidence completeness before final reports.

## What you should expect

**Today:** a useful local control plane for research evidence, optional *manually authorized and bounded* public HTTPS inspection, AI-assisted review notes (if configured), human validation and reporting. This is not exploit-based automated penetration testing.

**Later after engineering and actual platform authorization:** a mature, private multi-agent research workspace with additional approved offline integrations and monitoring. No system can truthfully guarantee that autonomous bots will find valid bounty issues or be accepted for reward.

### v4.0 complete (offline authorization intelligence)
- Explicit human-authored access expectations across role/relationship/route.
- Offline policy comparisons and reviewer-validated candidate cases.
- Future research: deeper response semantics via permitted test fixtures, more precise resource/ownership modeling and verified behavior contracts.

### v4.1 planned
- Session-state and application workflow evidence models over non-sensitive fixtures, with non-destructive replay only in controlled test applications.

## v4.1 release milestone

Implemented offline session state transitions, abstract workflow action policy comparisons, and reviewer cases. v4.2 should add structured research-case collaboration and provenance links; it must not infer real-world exploitability from abstract events.

## v4.2 release delivered

Implemented offline research cases, evidence references, structured multi-agent annotations, review status and a local audit timeline. Automatic summaries remain deterministic and unverified. Next: optional production identity management, encrypted storage and secure deployments rather than autonomous exploitation.


## v5.0 Security Foundation delivered

- Single local administrator authentication (opt-in); cryptographically derived password verifier; expiring session and CSRF protections; login throttling, logout and audit rows.
- Loopback-only HTTP guard and defensive headers; secure local startup scripts. Tested alongside existing research modules.
- Explicitly **not production-cloud ready**: future increments need persistent identity management / MFA, TLS termination, encrypted storage and backups, isolated worker identities, secret rotation and safe remote access, migration to a team-ready database, operational metrics, and an external security review.

**Recommended next milestone:** v5.1 secured deployment prerequisites (threat modeling, MFA/SSO selection, managed secrets, encrypted backing storage, CI and integration tests) rather than exposing the local application on the open internet.


## v5.1 completed — Local hardening milestone

- [x] Encrypted SQLite **backup archives** with interactive passphrase, authenticated integrity checking, safe extraction to new file and no overwrite.
- [x] Local preflight command, restrictive Linux database file mode, GitHub Actions security checks and Dependabot config.
- [ ] Encrypted **live** database at rest (SQLCipher or managed encrypted storage); current database remains plaintext.
- [ ] OS-specific privilege/NTFS ACL review, scheduled encrypted backup retention, audited recovery runbook.
- [ ] Cloud-ready authentication (MFA/SSO), separated worker identities, TLS and isolated deployment, managed keys, multi-user RBAC, independent threat-model/security assessment.

This is not approval to expose v5.1 over the public internet.
