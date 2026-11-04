## v7.0 synthetic evaluation boundary

`benchmark.release_runner` reads only the bundled hand-authored
`benchmark/fixtures/release_holdout.json` datasets and calls the existing
`app.reasoning.assess` model. Separated ground-truth labels are used only
for scoring. There is **no network listener, target scanning, live session
capture, exploit replay or automatic report submission in the benchmark**.

`app.release_eval.pulse` reads aggregate, program-filtered SQLite counts
only after the API's existing authorization and policy-currentness checks.
`/api/release/benchmark` evaluates fixed synthetic data and
`/api/release/program` returns the scoped aggregate view. Both are GET-only
and render in the local dashboard with text-only DOM assignment.

This integration does not change the earlier local security threat model;
neither the live SQLite file nor all evidence becomes encrypted merely by
installing v7.0. See `RELEASE_EVALUATION_V7.md` for scoring assumptions.

# v5.1 — Local Deployment Hardening Addendum

`app/backup.py` uses an in-memory SQLite backup snapshot, scrypt key derivation (N=32768, r=8, p=1), and AES-256-GCM authenticated encryption, written in an exclusive new `.bhenc` file. A custom versioned header includes a random salt and nonce and is bound as associated data. Backups are limited to 256 MiB, require Python 3.11+ for `sqlite3.serialize`, and never replace a live database. Backup integrity is checked before encryption and on decryption. This protects **archive files only**, not the plaintext live SQLite database. The transient plaintext exists in process RAM while encrypting/decrypting.

`app/preflight.py` provides read-only local-security diagnostics; GitHub Actions adds regression/syntax/secret-filename/dependency checks. This is a **workstation security increment**, not public cloud readiness. Existing local-only request guards and approval gates remain unchanged. See `SECURITY_DEPLOYMENT.md` for operational controls and restore limitations.

---

# BugHunt AI v3.1 — Architecture Addendum

## Route map module

- `app/appmap.py`: offline HTTP metadata normalization, exact program-scope checks, conservative path templating, aggregation, SQLite migration, and map reads.
- `app/main.py`: `/api/app-map/import` and `/api/app-map`, with program authorization and policy-review enforcement.
- `app/static/appmap.js`: browser-local HAR parsing and sanitization before import; no raw HAR is uploaded.
- `app/static/index.html`: application-map page and manual test-role labeling.
- `tests/test_appmap.py`: synthetic fixture tests for privacy, unauthorized imports, scope filtering, role comparisons and deduplication.
- `examples/har/`: purely synthetic Guest and Account A HAR exports.

**Data model:** `app_route_observations` aggregates unique `(program, host, coarse path, HTTP method, role label, response status, content class)` with occurrence counts. `app_map_imports` stores counts of processed/skipped records and synthetic role labels. No raw evidence is stored.

**No live interaction:** v3.1 application mapping does not issue target requests and does not alter the separate v3 live review guardrails.

**Threat-model limitations:** The route vocabulary is intentionally coarse; two distinct unknown routes can collapse to one template. Roles are user-labeled and not authenticated or independently verified. Status codes alone cannot establish ownership, authorization, vulnerability, or impact. The import endpoint is not a production multi-user service; keep the application local and do not expose localhost via unauthenticated port forwarding.

---

# BugHunt AI v3 — Architecture, Agent Roles and Trust Boundaries

## Design intent

A **single-operator, localhost-only** research workspace for legal and permitted HackerOne/Bugcrowd security research. The app reads program metadata using optional fixed-origin, read-only platform APIs, analyzes imported evidence, and supports manually approved **public, unauthenticated HTTPS GET-only** inspection. It does **not** perform attack payload testing, credential use, authorization bypass, account actions, exploitation or automatic report submission.

### Workflow

```mermaid
flowchart TB
  H1[HackerOne read-only researcher API] --> POL[Operator checks current program policy]
  BC[Bugcrowd read-only researcher API] --> POL
  POL --> REG[(Policy and scope registry)]
  REG --> GATE{Scope + current attestation + external automation permitted?}
  GATE -->|No| BLOCK[Block run + audit]
  GATE -->|Yes + separate live approval| PLAN[One bounded live plan, operator confirms]
  PLAN --> WEB[Safe HTTPS Inspector: GET only, public DNS and TLS pinning]
  WEB --> ROBOT[robots.txt check, depth 0/1, same-host safe links]
  ROBOT -->|Sanitized response metadata only| INBOX[(Evidence artifacts)]
  OFFLINE[Operator-provided HTTP, source, Semgrep, SARIF] --> GATE2{Scope Guardian}
  GATE2 -->|Approved| INBOX
  INBOX --> ANALYZE[Deterministic review agents + optional local Ollama]
  ANALYZE --> DEDUP[Fingerprinting and signal correlation]
  DEDUP --> FINDINGS[Needs Review inbox and alerts]
  FINDINGS --> HUMAN[Independent human validation]
  HUMAN --> REPORT[Four-check gate + Markdown draft]
  REPORT --> SUBMIT[Human submits externally]
```

**Two separate automation modes:** the **offline worker** only processes local evidence and watches a local JSON inbox, while **live review** is started individually by a user action and is never run by the worker. The browser polls only localhost for live-run status and cannot initiate target requests on its own.

## Agents and real capabilities

| Agent or control | Capability | Limit |
|---|---|---|
| Scope Guardian | Checks allowed/excluded host patterns and due policy review | Recorded scope is not proof of authorization |
| Live Scope Gate | Requires eligible non-demo program, automation marked permitted, separate live approval, fresh policy recheck, per-run confirmation | Anything restricted, prohibited, unknown or overdue is blocked |
| Safe HTTPS Inspector | Up to 10 GET-only public HTTPS requests including robots.txt, port 443, checked public IP pinned for TLS | No POST, auth, cookies, query strings, payloads, redirects or private targets |
| Link Discovery Agent | Discovers one level of same-host public-looking HTML links; applies robots policy to each | No forms or accounts, admin, API, checkout or opaque paths |
| Passive Web Analyst | Examines HTTP response headers and cookie **flags** for review signals | Missing headers are not proven vulnerabilities |
| Source Code Analyst | Parses user-provided snippets for code smells | Only offline sources; does not execute code |
| SAST Importer | Normalizes user-provided Semgrep and SARIF findings | No source-level exploitability assertions |
| Dedup & Triage | Stable fingerprints, conservative labels, suppresses exact duplicates | No semantic proof of cause |
| Evidence Correlator | Groups related signals by host and category | No automatic exploit-chain assertions |
| Notification Agent | In-app alerts for candidates and policy reviews | No push/email secrets |
| Report Guardian | Manually attested four-part checklist, validation notes, Markdown drafts | Does not submit reports or confirm correctness |
| Local AI Reviewer (optional) | Ollama comments on reduced observation metadata | Most agents are rule-based; output is advisory |

## Storage and APIs

- FastAPI + Pydantic, SQLite, responsive vanilla JS/CSS UI, local optional Ollama.
- `programs` stores operator-provided rules, scope and separate live approval.
- `policy_snapshots` records scope/policy digests and an operator's attestation note, **not** a verified archival copy of the external brief.
- `live_runs` stores program, approved seed URL, max GET count, discovery depth, results, sanitized request paths and statuses. State is `Queued`, `Running`, `Completed`, `Partial`, `Failed` or `Interrupted`.
- `artifacts` stores sanitized derived observations; `findings` stores generated candidate detections, provenance, status and reviewer notes.
- `notifications`, `activity`, `agent_runs` and `report_gate` provide workflow tracking.
- Exact host allowlist + explicit `*.domain` subdomain wildcard, with exclusions taking priority. Live page discovery remains on the same hostname as the seed, and the live seed hostname must also be an **exact** allowlist entry (wildcard-only approval is rejected).
- `GET /api/platforms/...` is read-only for official platform APIs; `POST /api/live/runs` is the operator-triggered live job endpoint.

## Security controls and limitations

1. **Program rules:** human checks each bounty brief, current announcements, permissions and scope. An asset appearing in API scope is not automatic testing permission.
2. **Independent approval gates:** a current policy attestation, an explicit `Permitted` automation setting, a second manual live approval and per-run checkbox are all required. Scope edits revoke live approval. Revocation stops subsequent target requests and blocks persistence from a request in flight where possible.
3. **SSRF and network guard:** only HTTPS on port 443 to public DNS names, with DNS resolution screened for non-global IPs and TLS pinned to the checked address. No proxies, redirects, URL credentials, non-443 ports or URL query strings are supported. These checks reduce risk, not guarantee safety across all possible DNS/infrastructure patterns.
4. **Low intensity:** single concurrent live job, maximum ten GET attempts, default 1.25s delay between page requests, robots.txt consulted and fail-closed on non-404 errors. `robots.txt` is **not** a substitute for authorization.
5. **Dangerous-looking paths:** login, admin, API, account, payment, orders, auth, signout, reset, private and many others are denied. GET can still have side effects on some systems; this parser does not prove read-only semantics of every page.
6. **Sensitive data:** URL queries are forbidden for live mode and stripped for offline artifacts; cookie **values** and HTML bodies are not intentionally retained. Sanitization is best effort, so do not use real sensitive credentials or confidential customer data in the starter.
7. **Localhost only:** the UI has no actual authentication or per-user access control. Bind exclusively to 127.0.0.1, never deploy on a public network. It has best-effort Origin and TrustedHost checks, not production-grade CSRF/session protections.
8. **Human disclosure:** all findings remain `Needs Review` until independently validated. Reports are generated as drafts for manual submission through approved platform channels. No automated exploitation, out-of-scope probing or bulk reports.
9. **Automated tests:** synthetic-only tests exercise approval gates, URL filtering, robots rules, scope changes, dedup, storage privacy and report release checks. No real bounty program is contacted in tests.

## What is explicitly not implemented

- Browser-based login flows, authenticated scanning, fuzzing, injection payloads, access-control probes, exploitation, account modification, rate-limit stress tests, security bypasses, or unrestricted crawling.
- Autonomous model-controlled networking or autonomous report submission.
- Per-program reliable announcement polling, scope policy OCR, verified permission retrieval or program-specific contractual enforcement.
- Encrypted at-rest data, external secrets vault, MFA/login, distributed queue, PostgreSQL, external notifications, production audit-log signing or internet hosting.

## Production roadmap

See `ROADMAP.md`. The next recommended phase is secure access control, durable queue processing, verified policies, encrypted evidence, additional offline static-analysis integrations and stronger AI evaluation, **before** expanding any target-network activity.

## v4.0 offline authorization policy intelligence

`app/authz.py` introduces `authz_observations`, `authz_policies`, `authz_review_cases`, and a one-time migration marker. Importing a HAR through v3.1 now also aggregates observations with a **manually verified** resource relationship: `owned`, `other`, `shared` or `unspecified`. Legacy observations are migrated once under `unspecified` only, because ownership cannot be inferred from URL strings or status codes.

The new UI in `app/static/authz.js` lets a researcher choose an observed host/route/method, a synthetic test role, a resource relationship, an expected allow/deny result, and a source category for that expectation. The server validates program authorization, policy freshness, and scope and only accepts exact already-observed coarse route templates. It performs **no network requests**.

`POST /api/authz/evaluate?program_id=` compares the explicit expectation to sanitized observations. An expected denial paired with a JSON `200`, `201`, or `202` produces a **Needs Review** case; it does not prove protected data was returned, since applications may return JSON error messages with HTTP 200. `401` and `403` are treated as consistent with deny; `302`, `404`, `204`, and HTML `200` remain inconclusive. Cases may be independently validated or dismissed by the researcher with notes. This module does not create or submit bounty reports or change the main findings workflow.

Privacy: no identifiers, raw URLs, cookies, body content or credentials are stored by these features. Do not enter real personal identities as role labels. Database constraints prevent cross-program case updates. After program scope changes, previously configured rules for newly excluded hosts are skipped by evaluation.

## v4.1 behavior analysis layer

`app/behavior.py` adds four new tables (`behavior_batches`, `behavior_events`, `behavior_policies`, `behavior_cases`) through idempotent SQLite DDL. Each imported ordered scenario is partitioned by program, batch, and abstract session label. Explicit workflow rules match typed role/action/from/to state tuples. Session candidates are raised only when manually attested server-response outcomes follow a recorded successful termination event, or indicate a foreign resource after recorded authentication. UI-only responses remain inconclusive.

No HTTP traffic or sandbox execution is triggered by v4.1 endpoints. The review state is separate from findings and has no automatic report-submission path. Safety boundaries: per-program scope authorization and policy freshness for writes; strict input field allowlists and label syntax; no raw identities, credentials, URLs or responses; cross-program filtering; short scenario limits; and human evidence requirements to mark a case validated. A previous case is removed if its underlying workflow rule changes, avoiding stale interpretations.

The rules are hypotheses over operator-supplied data; their performance is not measured against real vulnerability benchmarks.

## v4.2 — Structured collaborative research ledger

`app/research.py` adds four standalone, additive tables: `research_cases` for a program-scoped abstract investigation, `research_links` for typed references to existing candidate records, `research_notes` for human/agent contributions, and `research_events` as an append-only local timeline. Source references are resolved within the same program when linked and again during analysis. Missing or removed references are explicitly marked unavailable, not silently counted as active evidence.

The correlation pass only summarizes linked source classes (`authz_case`, `behavior_case`, `finding`) and refuses to equate multiple candidate records with successful exploitation. Automatic notes are regenerated idempotently and cannot be impersonated by clients; human notes persist. The `In Review` and `Closed` transitions require independent reviewer notes.

Routes: `GET /api/research/overview`, `POST /api/research/cases`, `GET /api/research/cases/{id}`, `POST /api/research/cases/{id}/evidence`, `/notes`, `/analyze`, `/state`. Writes recheck program authorization and policy recency. Browser UI is `app/static/research.js` and the `Research cases` navigation section.

This is not a remote synchronization service and does not enable multi-user editing, LLM-directed exploitation, arbitrary code execution, active scanning, external report submissions or production authentication. A future release can add auditable, permissioned collaborative identities and an export format.


## v5.0 Security Foundation (not production deployment)

`app/security.py` defines a single-admin, opt-in local authentication boundary. Administrator setup is CLI-only: `python -m app.security setup-admin`. The password is never saved; its local verifier uses a random 16-byte salt and Python `hashlib.scrypt` (N=16384, r=8, p=1). Credential rotation revokes active sessions. The verifier lives in the ignored `data/.admin_credentials.json` file; the SQLite `security_sessions` table holds only a hash of the random session token, a per-session CSRF token and expiry. `security_login_failures` rate-limits the single local operator. `security_audit` captures action names and timestamps only.

Middleware rejects non-loopback peers, protects dashboard and API paths, checks session cookies and CSRF for writes, retains the original Origin restriction, and adds CSP, frame denial, nosniff, no-referrer and no-store headers. Unauthenticated clients can access only the minimal sign-in assets and status/health endpoints. The browser sends a CSRF header for API writes after sign-in, and offers a sign-out button. No OAuth tokens or external platform credentials are stored in the admin tables.

**Threat boundaries:** Designed for one trusted operator on Windows/macOS/Linux with loopback HTTP or SSH tunneling. The secure launcher refuses to start without admin configuration. The existing development launcher remains unauthenticated for backwards compatibility, so read the setup guide carefully. The worker has direct access to the local database and is trusted. SQLite has no at-rest encryption here; backups must be secured separately. This version does not include multi-user RBAC, MFA, key management, signed external job agents, hardened TLS reverse proxies or an internet-facing deployment checklist. A cloud launch must not be claimed as complete.


## v6.2 — Offline application intelligence
The app/application_model.py module holds strict abstract models of actors, owners, resource grants, and workflow allow/deny rules. Rule provenance gates conclusions. An authorization candidate requires matching SHA-256 record fingerprints under a verified deny rule. A workflow candidate requires an attested server-side change under a verified deny rule. Unverified rules abstain. SQLite persists only the program-scoped model, version-bound to current policy/scope. The new API is protected by existing localhost authentication and policy approval checks; evaluations do not persist observations and never issue network requests.
