# BugHunt AI v7.1 (PR) — Controlled Offline Authorization Intake

The v7.1 development branch adds a **local-lab-only offline authorization evidence review** to the existing Local browser lab dashboard. It reuses the v6.2/v6.3 deterministic policy and evidence logic, previews fictional two-identity controls without persisting them, and (with explicit operator approval) sends only `review_priority` leads to **Findings → Needs Review**. It never confirms vulnerabilities or contacts Juice Shop from the new endpoints. **This is not live IDOR detection or authenticated browser replay.** See [V7_1_LOCAL_AUTHORIZATION_REVIEW.md](V7_1_LOCAL_AUTHORIZATION_REVIEW.md).

---

# BugHunt AI v7.0 — Integrated Local Research and Synthetic Evaluation

**v7.0 completes the current planned development roadmap.** The dashboard now includes a read-only **Research evaluation** workspace combining program-scoped research activity gates with a fixed, independently structured synthetic access-control benchmark. Run `python -m benchmark.release_runner` and `python -m benchmark.release_runner --patched`. See `RELEASE_EVALUATION_V7.md` and `UPGRADE_FROM_V6_3.md`.

**Important:** v7.0 is a local-first AI-assisted research tool, not an autonomous vulnerability hunter, external audit certification or safely internet-deployable platform. Its known-violation holdout deliberately reveals one false negative. All research leads require independent human validation.

---

# BugHunt AI v6.3 — Evidence-grounded offline research dossiers

The Application model workspace now generates traceable offline review dossiers using documented policy rules, permitted control observations, analyst counterevidence, and safe abstentions. Open the workspace, load the synthetic example and select **Build research dossier**. Run the synthetic test harness with `python -m benchmark.reasoning_runner` and `python -m benchmark.reasoning_runner --patched`. Review `UPGRADE_FROM_V6_2.md` for the full trust model. This is not a live IDOR scanner, proof of impact, or automatic bounty submission. Local Ollama commentary remains optional and cannot override structured conclusions.

---

# BugHunt AI v6.2 — Application Intelligence

New: explicit role, resource ownership, sharing and workflow models with manually attested policy provenance. The offline analyzer identifies review candidates only when verified rules conflict with matching synthetic record evidence or documented server-side workflow changes. Unknown or ambiguous observations are inconclusive.

Try the Application intelligence dashboard with the synthetic example, or run python -m benchmark.application_runner. Review UPGRADE_FROM_V6_1.md before upgrading. No live authenticated request replay or automatic bug reports are included.

---

# BugHunt AI v5.1 — Local Security and Backup Hardening

**Use the secure localhost launcher** from v5.0 and run `python -m app.preflight` to check local security prerequisites. On **Python 3.11+**, create an authenticated encrypted SQLite snapshot with `python -m app.backup create`, verify it with `python -m app.backup verify <file.bhenc>`, or extract it to a **new** file with `python -m app.backup extract <file.bhenc> --output restored.sqlite3`. The tool prompts for a passphrase; do not supply passphrases through CLI arguments or commit backups. See `UPGRADE_FROM_V5_0.md` and `SECURITY_DEPLOYMENT.md` for Windows/Linux commands and recovery safeguards.

**Trust boundary:** the **backup** is encrypted, but the running SQLite database, derived observations and local admin verifier are *not* encrypted. The dashboard is still localhost-only, single-operator software; no cloud or internet deployment is supported. v5.1 adds CI regression and dependency-audit checks, not a production security certification.

## v5.0 — Security Foundation (local workstation)

**v5.0 adds an opt-in administrator sign-in boundary** for the existing research dashboard; it does not yet enable safe public deployment. Install the dependencies, run `python -m app.security setup-admin`, and use `run_secure_windows.bat` or `./run_secure_linux_mac.sh`. Then open `http://127.0.0.1:8000` and sign in. See `UPGRADE_FROM_V4_2.md` for Windows/Linux steps, preserving existing SQLite data, password rotation, threat model and release limitations.

Current security features include salted scrypt password verification, expiring local sessions, HttpOnly session cookies, strict SameSite policy, per-session CSRF protection, login throttling, logout revocation, security response headers and an authentication audit table. No raw credentials are committed to GitHub. The original startup scripts remain as unauthenticated, loopback-only compatibility mode. **Do not expose either mode directly to the internet** or use it as a hosted multi-user platform.

## Previous releases and research capabilities

# BugHunt AI v4.1 — Session & Workflow Intelligence

> **Local-only research application.** The v4.1 module analyzes *manually attested abstract events* collected in authorized test environments. It is not a live pentester, an automated authentication tester, or proof of a vulnerability. It does not use cookies, session tokens, raw requests, response bodies, or other secrets. Keep the unauthenticated dashboard bound to localhost.

## What's new in v4.1

- Offline **Session & workflow** workspace in the sidebar.
- Ordered session-state reasoning: login, logout/expiry and subsequent abstract protected-read observations.
- Explicitly declared business-workflow allow/deny transition rules (role, workflow, action, from/to state).
- Unverified research cases for attested server-side post-logout access, possible foreign-resource access and expected-deny workflow outcomes.
- UI-only or unknown outcomes are inconclusive; no submission is made to HackerOne or Bugcrowd.
- Additive SQLite tables, synthetic fixtures and regression tests preserving all v4.0 modules.

## Quick start on Windows

1. Stop the old dashboard/worker, and **back up** `data/bughunt.sqlite3`.
2. Copy your data directory into v4.1 as described in `UPGRADE_FROM_V4_0.md`.
3. Run `run_windows.bat` from this release folder (Python 3.10+).
4. Visit `http://127.0.0.1:8000` and select **Session & workflow**.
5. Select `Demo Sandbox`. Import `examples/behavior/session_logout_synthetic.json` with scenario label `Demo session`.
6. Select **Evaluate stored evidence**. Expect one *unverified* post-logout review candidate.
7. Import `examples/behavior/workflow_synthetic.json`; add rule `purchase` / role `Member` / `approve` / `requested` → `approved` / expected **deny** / source `test_plan`.
8. Evaluate again. Expect a second *unverified* workflow candidate. None represents a live vulnerability.

To validate the installation: `python -m pip install -r requirements-dev.txt` and `python -m unittest discover -s tests -q`.

## Abstract event format

See the three `.json` examples under `examples/behavior/`. Import files contain an `events` array. Each event must include **exactly** these keys:

`kind`, `session_label`, `actor_label`, `action`, `outcome`, `evidence_source`, `resource_relation`, `workflow_name`, `from_state`, `to_state`.

- Session actions: `login`, `logout`, `expire`, `protected_read`. Leave workflow fields `""`.
- Workflow actions: `request`, `approve`, `fulfill`, `cancel`, `refund`, `update`, `submit`, `complete`.
- Outcomes: `allowed`, `denied`, `unknown`; evidence sources: `server_response`, `browser_ui`, `manual_note`.
- Resource relation: `self`, `other`, `shared`, `unspecified` (human-labeled, not automatically discovered).
- Use **synthetic** short actor/session labels. Never enter a real person’s name, email, bearer token, session identifier, URL or HTTP body.
- A server response labeled `allowed` is **your observation**, not independently corroborated by the software. Mislabeling produces false positives.

Endpoints: `POST /api/behavior/import`, `POST /api/behavior/policies`, `GET /api/behavior/overview?program_id=N`, `POST /api/behavior/evaluate?program_id=N`, `POST /api/behavior/cases/{case_id}/review`.

## Detection limitations

The workflow engine makes **no external requests**, and cannot establish actual resource ownership, protected-content delivery, session invalidation, monetary impact or whether a state transition was permitted. UI-only observations never become post-logout candidates. Independent verification of authorization and program eligibility remains mandatory. This module has not been benchmarked against real-world bounty findings.

---

# BugHunt AI v3.1 — Application Mapping Release

> **Purpose:** A local-first security research workstation with a controlled **opt-in live HTTPS review** for individually approved public program assets. It also processes imported evidence, monitors program rules, prepares reports, and requires human verification. Live mode only performs a bounded number of non-authenticated, GET-only checks. It never attempts exploitation, state changes, or automated bounty submissions. Most agents are deterministic; Ollama is an optional local AI reviewer. **Not safe to expose on the internet: optional localhost-only administrator sign-in is not production identity management.**


## NEW in v3.1 — Application Map from offline HAR evidence

**This release deliberately focuses on one milestone**: ingesting previously captured HAR files and mapping observed application routes. It does **not** claim IDOR, authorization-bypass, or business-logic detection. Those need additional verified security rules and are the next research milestone. Everything from v3 (programs, reports, local agents, controlled live HTTPS review) remains available.

### Quick start on Windows

1. Extract `BugHunt_AI_V3_1_Application_Mapping.zip` into your working folder.
2. Open the `bughunt_ai_v3_1` folder; double-click `run_windows.bat` (Python 3.10+).
3. Open `http://127.0.0.1:8000` (local computer only).
4. Click **Application map** in the left navigation.
5. Select an **approved** program. For a first dry run, select **Demo Sandbox**.
6. For a safe demo, choose `examples/har/guest_demo.har`, set role label `Guest`, and click **Import offline HAR metadata**.
7. Import `examples/har/member_demo.har` with role label `Account A`.
8. Inspect the grouped route inventory. One synthetic project route will have different observed status codes across roles. **That variation is not a confirmed vulnerability.**

To map your own captures, export a HAR from a browser or other authorized source, review what it contains, and import it with an appropriate **test role label**. HAR files may contain passwords, tokens, cookies, private URLs, or sensitive responses; do not share unredacted HAR files or import them to a remote service. The importer runs in your local browser and sends **only** reduced route metadata to the local API; it ignores request/response headers, bodies, query strings and cookies. Unknown route segments are replaced with `{value}` to limit leakage of account IDs and names. Never use a real person's name as the role label.

| v3.1 field | Stored? |
|---|---|
| Approved hostname, coarse route template, HTTP method | Yes |
| Numeric HTTP response status and broad media type class | Yes |
| Manually entered role label and sample counts | Yes |
| Raw path parameters, query strings, fragments | No |
| Request/response bodies, authorization headers, cookies | No |
| HAR raw entry JSON / original HAR file | No |
| New vulnerability finding solely from HAR map | **No** |

Scope rules are enforced again on the backend. Ineligible external hosts and invalid methods/statuses are skipped and counted; if all supplied records are ineligible the import is rejected without storage. There is a limit of **1,200 HAR entries per file**, **8 MB** local file size (browser UI), and one import at a time. These limits do not guarantee that an arbitrary HAR is safe to handle; examine sensitive evidence and keep your environment local.

Backend endpoint: `POST /api/app-map/import` accepts `program_id`, `role_label`, and a `records` list consisting only of `{url,method,status,content_type}`. `GET /api/app-map?program_id=1` returns the route inventory and import history. Raw HAR is not accepted by the endpoint. The app rejects unapproved programs or overdue scope attestations. Data persists in a new SQLite table and old v3 data is not deleted.

**To upgrade an existing v3 installation and preserve your data**, see `UPGRADE_FROM_V3.md` before starting the new application.

### What this milestone does not do

It does not crawl websites, replay HAR requests, guess resource IDs, bypass authentication, launch Burp, or infer exploitability. Differences between roles can be caused by legitimate permissions, caching, request context, or different resources. Version 4.0 will focus on manually specified expected-access policies and verifiable contradictions in synthetic/authorized data before any claims of automatic authorization analysis.

---

## 1. What is included in v3

- Program-center for HackerOne, Bugcrowd, internal labs and private programs.
- Read-only official researcher API previews for accessible program listings and scope.
- Read-only views of **your own** HackerOne report summaries and Bugcrowd submission summaries (where the account/API permissions allow it).
- Policy re-attestation, policy history, overdue review reminders; changing scope disables program authorization until reviewed again.
- Scope/exclusion guardian controls every imported evidence artifact and every processing run.
- Offline HTTP header, source excerpt, Semgrep JSON, and **SARIF JSON** analysis.
- In-app notification inbox for candidate findings, status changes, scope blocks and due policy reviews.
- Signal groups by program, hostname and broad analysis category; clustering is not a claim of common cause.
- Analysis run history; offline worker with opt-in polling and optional watch folder.
- Four required, explicitly human-attested checks before marking a manually confirmed finding as **Reported**.
- Full Markdown report export with both validation and checklist status; actual external submissions remain manual.
- **Live assessments:** one-click-per-run approval, separate per-program live attestation, HTTPS GET-only public page review, robots.txt compliance, fixed 2–10 request budget and 1.25-second delays between page requests.
- Same-host one-level link discovery from approved HTML pages; no forms, cookies, authentication, URL parameters, admin/account/login paths, redirects, scripts, POST, or exploit payloads.
- DNS check rejects private or mixed private/public addresses, and TLS connects to the checked IP with the original hostname for certificate validation; still not a guarantee of safety across all infrastructure setups.
- Live results become sanitized HTTP metadata artifacts and are processed by the existing review queue. Per-run counts include only that run's imported evidence.
- Dashboard shows live run status, request counts, discovered paths, warnings, and candidate findings; no live scan scheduling or continuous target polling.

## 2. Windows setup — fastest path

Requires **Python 3.10 or newer**. Extract the ZIP, then double-click `run_windows.bat`. The script creates a virtual environment, installs `requirements.txt`, and launches the server bound to **127.0.0.1**.

Open **http://127.0.0.1:8000** in your browser. Do **not** forward port 8000 or expose it to your network: v3 has **no login or production encryption layer**.

Alternative PowerShell commands from the extracted `bughunt_ai_v3` directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Your SQLite database is created under `data/bughunt.sqlite3` on first use. All demo data is synthetic and confined to `demo.example.test`.

### Try the working demo

1. On **Overview**, click **Run agents**. The demo ships with three queued example artifacts.
2. Open **Findings**: each result is **Needs Review**, never confirmed automatically.
3. Open **Signal groups**: multiple indicators associated with the same demo host are grouped for convenient review.
4. Open **Alerts**: new candidate finding notifications are listed, and can be marked read.
5. Open **Automation hub**: inspect the audit history of agent runs and optional local scheduling preferences.
6. Open a finding: add human validation notes, save the release checklist, and download its draft. Confirmation requires sufficient validation notes; marking **Reported** additionally requires completion of all four checklist items. A checklist does **not** prove a vulnerability.

## 3. Connect your HackerOne / Bugcrowd account (optional)

**The app does not require API credentials to function.** To enable read-only integration, configure only the accounts for which you have official researcher API access. Set credentials in the terminal/environment, not the browser and not committed source code.

Example PowerShell session:

```powershell
$env:BUGHUNT_H1_API_USERNAME = "YOUR_H1_API_IDENTIFIER"
$env:BUGHUNT_H1_API_TOKEN = "YOUR_H1_API_TOKEN"
$env:BUGHUNT_BC_API_AUTH = "Token YOUR_BC_USERNAME:YOUR_BC_API_SECRET"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- Navigate to **Programs → Preview platform scopes** for accessible program metadata and in-scope asset previews.
- Navigate to **Report center → View my platform submissions** for a read-only first-page summary of existing reports/submissions.
- Official platform API calls are only `GET` requests to fixed HackerOne and Bugcrowd API endpoints. The **separate, operator-approved live assessment module** can send minimal GET requests directly to authorized program web hosts. API previews are transient and are not stored in the application database.
- API previews may be incomplete or paginated and cannot substitute for the program brief and current rules. **Nothing returned by the API constitutes automatic testing permission.**
- Bugcrowd's API requires available account access and appropriate scopes. For engagement previews use `read:engagement_list`; for submission summaries `read:submissions`. Accounts may need identity verification.

Official sources:
- HackerOne Hacker API: https://api.hackerone.com/getting-started-hacker-api/
- HackerOne Hacker API resources: https://api.hackerone.com/hacker-resources/
- Bugcrowd Hacker API: https://docs.bugcrowd.com/hacker-api/getting-started/
- Bugcrowd authentication/scopes: https://docs.bugcrowd.com/hacker-api/authentication/

## 4. Add a real authorized program

Go to **Programs → Add program**, and record:

- Platform, program name, program handle/engagement identifier (if applicable), and the official **HTTPS** policy link.
- **Exact approved web hostnames** (for example `authorized.example.test`) and explicit exclusions. The `*.domain` wildcard is supported for subdomains only, never the apex and never unrelated suffixes. Complex IP/mobile/application asset scopes are not automatically supported by the matching engine.
- Actual program automation rules: `Unknown`, `Prohibited`, `Restricted`, or `Permitted`. This setting is **necessary but insufficient** for live mode. It must be explicitly `Permitted`, the policy recheck must be current, and you must separately approve live review and each run.
- Policy notes and operator attestation after reading the current program rules.

**Scope changes matter.** Use **Edit scope** on a program card. Changes immediately suspend live approval and further evidence import/processing for that program. Then click **Reauthorize program** and document which official rules you reviewed. The system records policy/scope digests and a timestamp for the operator's attestation.

Policies expire for local reminder purposes after the configured interval (default 30 days). The app cannot independently prove that an external program's rules have not changed. Recheck official program information before any real research.

## 5. Evidence import — offline only

Import previously collected, authorized evidence from **Evidence inbox → Import evidence**, or by submitting to `POST /api/artifacts`.

Supported artifact types:

| Kind | Supplied object | What agents do |
|---|---|---|
| `http` | `{"headers": {"Header": "value"}}` | Passive response/security header indicators and session-cookie attribute observations |
| `source` | `{"path":"src/app.py","content":"..."}` | Conservative offline source-pattern review; raw excerpts not retained |
| `semgrep` | Standard Semgrep JSON containing `results` | Extracts rule/path/line/metadata; raw source lines not retained |
| `sarif` | SARIF JSON containing `runs[].results[]` | Extracts rule/path/line/metadata; raw source lines not retained |

Every artifact envelope includes `program_id`, `kind`, `asset`, and `payload`. `asset` must be an approved HTTP(S) URL, and all query-string and fragment data are removed before persistence.

Example offline file (for the **Demo Sandbox only**):

```json
{
  "program_id": 1,
  "asset": "https://demo.example.test/app",
  "kind": "http",
  "payload": {
    "headers": {
      "Content-Type": "text/html; charset=UTF-8",
      "Set-Cookie": "session_id=synthetic-only; Path=/; SameSite=Lax"
    }
  }
}
```

HTTP missing-header signals and code-pattern matches are **review leads** rather than bounty-eligible vulnerabilities. Human verification and demonstrated impact are mandatory prior to disclosure.

### Optional watch folder and continuous worker

The **Automation hub** lets you enable:

- **Automatic evidence processing** — only processes data already saved in the local queue.
- **Watch local drop folder** — optionally imports local `.json` evidence envelopes from `data/incoming/` under the same scope checks. Files must be regular files, no symlinks, and 1 MiB or smaller. **Successfully imported drops are deleted from the inbox**; rejected files remain so you can correct them. Keep your own source backups when needed.
- **Candidate alerts** — local notification records, without emailing private finding details.
- **Policy review interval** — reminder interval between 7 and 365 days.

After saving preferences, open a **second terminal** with the project environment activated:

```bash
python -m app.worker --interval 60
```

The worker only operates while this process is running. For a single offline processing pass, use:

```bash
python -m app.worker --once
```

The **offline worker** never makes target website requests, attempts exploitation, or submits reports. It cannot start live assessment runs. Placing a file in the inbox does not bypass program authorization/scope checks.

## 6. Controlled live HTTPS assessment

**This is a read-only website configuration review, not an autonomous penetration-testing agent.** The operator must have actual permission from the program and must manually review the current published program rules. An asset being in scope does not by itself permit automation. Review the current program brief, relevant announcement or pause status, permitted techniques, and applicable rate limits. **Do not use live mode on a program that prohibits or restricts automation without explicit permission for this exact activity.**

From **Live assessments** in the left navigation:

1. Under **Programs**, create an actual permitted program with an official HTTPS program-policy URL and its exact allowed web hosts. **For live runs, list the precise seed hostname explicitly**; a wildcard such as `*.example.org` is intentionally insufficient. Confirm the rules. Set automation to `Permitted` **only if you independently verified that read-only automated access is permitted**.
2. Record program authorization or reattest via **Review current rules**.
3. In **Live assessments**, select the program and click **Approve read-only live runs**. Enter a meaningful note specifying what the program allows.
4. Enter a simple HTTPS seed page, such as `https://approved.example.org/`. Select a total budget between **2 and 10 HTTP requests**, inclusive of the `robots.txt` request. Choose either the seed page only, or seed plus one level of links on the same hostname.
5. Check the per-run authorization checkbox and click **Start approved run**. This single run is explicitly triggered by you. It is not scheduled by the worker.
6. Inspect the run history, candidate findings, and notifications. Verify the candidates independently. A missing header alone is usually not evidence of an exploitable issue.
7. Use **Revoke live approval** to suspend any additional requests between pages. Changing program rules also suspends live approval.

### Boundaries enforced by the code

- Only an **exact hostname** on the program allowlist is eligible for live testing; wildcard scope entries alone cannot authorize new live destinations.
- HTTPS, public DNS hostname and port 443 only. Rejects direct IP URLs, local/private/mixed DNS results, embedded URL credentials, queries/fragments, encoded paths, hidden account/checkout/login/admin paths and deep/opaque segments.
- GET only, with browser cookies and authentication omitted, with certificate verification and DNS-address pinning. No redirects followed, no form submissions, no scripts executed, no request bodies or injected test payloads.
- Checks `robots.txt`; fails closed when unavailable (other than a 404), denies the seed or discovered page when disallowed, and stops on policy/approval changes.
- Counts attempts towards the run budget, including failed requests; one page at a time at least 1 second apart (default 1.25 seconds), maximum one level of same-host link discovery.
- Does not retain page HTML or raw Set-Cookie values. Stores approved page paths, status codes, and sanitized derived evidence; outbound DNS/TLS requests do involve the live target.
- Reuses the same conservative local HTTP metadata analyzer as the offline evidence workflow; none of the generated candidates are automatically confirmed or submitted.

**Important limitations:** `robots.txt` is a crawler preference, not testing authorization. A URL can implement a state-changing GET despite appearing ordinary; the path guard is a best-effort restriction. DNS checks and a public certificate do not prove ownership or program eligibility. A GET-only review still creates traffic and may be logged. The tool must not be deployed publicly without authentication, session protection, and stronger production-level controls.

### Live API (localhost only)

| Route | Purpose |
|---|---|
| `POST /api/programs/{id}/live-approval` | Record or revoke separate live permission with review note |
| `POST /api/live/runs` | Start one bounded, confirmed run; server checks scope and permission |
| `GET /api/live/runs` | List run summaries |
| `GET /api/live/runs/{id}` | Inspect sanitized paths, status codes and warnings |

Live network tests are deliberately mocked by the test suite. Automated tests never contact external bounty targets.

## 7. Optional local AI reviewer

The deterministic reviewers do not require an LLM. If you install and run Ollama on your own computer and have a compatible model available, you can enable an **additional local generative review note**:

```powershell
$env:BUGHUNT_LLM_ENABLED = "1"
$env:BUGHUNT_LLM_MODEL = "YOUR_INSTALLED_LOCAL_MODEL_NAME"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Ollama requests go only to `http://127.0.0.1:11434/api/generate`; they include a reduced detection summary and do not include the original raw source/cookie value. AI output is not proof, must be reviewed, and may be incomplete or inaccurate. With Ollama disabled, **the platform is still fully functional**, but calling every agent a generative AI bot would be misleading.

## 8. Review, reports, and your external submissions

Workflow:

```text
Official program rules -> manual scope attestation -> either offline evidence import
  OR a separately approved, bounded live HTTPS GET review -> Scope Guardian
  -> Sanitized evidence intake -> Analysis -> Dedup and signal groups
  -> Alerts + review inbox -> Human validation -> Report checklist
  -> Markdown report export -> Manual HackerOne / Bugcrowd submission
```

New signals are **Needs Review**. You can dismiss them or independently confirm them with validation notes. To label a finding `Reported` within your local tracker, it must first be `Confirmed` and the human must attest that:

1. Current scope and program rules are checked.
2. Evidence is independently verified.
3. Actual observed impact is documented.
4. Sensitive information is redacted.

This workflow tracks a claim about **your** manual review; it cannot prove those checks were correct. After you submit through the platform's official workflow, record its external ID in the optional reference field. This app has **no automatic report-submission API**.

## 9. Built-in API endpoints

Interactive API docs: `http://127.0.0.1:8000/api/docs` (local only).

| Resource | Routes |
|---|---|
| Dashboard | `GET /api/summary`, `/api/digest`, `/api/activity` |
| Programs | `GET/POST /api/programs`, `PUT /api/programs/{id}` |
| Policy | `POST /api/programs/{id}/review-policy`, `GET /api/programs/{id}/policy-history` |
| Evidence | `GET/POST /api/artifacts`, `POST /api/process` |
| Analysis | `GET /api/findings`, `/api/correlations`, `/api/agents`, `/api/runs` |
| Review and reports | `POST /api/findings/{id}/review`, `GET/PUT /api/findings/{id}/gate`, `GET /api/findings/{id}/report` |
| Settings | `GET/PUT /api/settings` |
| Alerts | `GET /api/notifications`, `POST /api/notifications/{id}/read`, `POST /api/notifications/read-all` |
| Live read-only review | `POST /api/programs/{id}/live-approval`, `POST /api/live/runs`, `GET /api/live/runs`, `/api/live/runs/{id}` |
| HackerOne read-only | `GET /api/platforms/hackerone/programs`, `.../scope/{handle}`, `.../my-reports` |
| Bugcrowd read-only | `GET /api/platforms/bugcrowd/engagements`, `.../scope/{id}`, `.../my-submissions` |

## 10. Run the tests

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

The tests use synthetic data; they do not connect to real bounty targets.

## 11. Limitations and privacy

- **Not internet-deployable as-is:** optional single-operator local authentication exists (v5.0+), but MFA, multi-user access control, production secret management, database encryption at rest, signed artifact provenance and multi-tenant isolation do not. Backups can be encrypted with a unique passphrase (v5.1). Keep the server bound to localhost and the live database on a private device.
- SQLite is suitable for a **single local operator**, not distributed long-running research teams.
- Incoming artifact content is processed in memory and derived observations are stored. Redaction is best-effort, not a guarantee that confidential details cannot appear in labels or messages. Avoid uploading sensitive customer data, actual session tokens or private researcher credentials.
- External platform API credentials are provided via environment variables and are never persisted to SQLite; read-only API content is previewed only.
- No intrusive exploitation, authentication checks, vulnerability payload testing, autonomous multi-stage penetration testing, or automated bounty submission exists. Only small, individually authorized GET-only HTTPS reviews are available.
- No guaranteed payout/eligibility, no AI proof of vulnerability, and no claim of full policy compliance without a human review.
- The UI was designed for desktop/mobile browsers; browser visual checks may vary by environment.

For production-grade version requirements and the phased roadmap, see `ARCHITECTURE.md` and `ROADMAP.md`.

## v4.0: Authorization intelligence (offline)

**Authorization rules** is a new workspace built on v3.1's HAR application map. It does not independently discover IDORs, access private data, log in, or run security tests. It compares *explicit, human-entered policy expectations* with aggregate, previously collected HTTP observations to identify possible contradictions that require independent validation.

To try the synthetic demo on the `Demo Sandbox` program:

1. In **Application map**, import `examples/authz/member_owned.har` as role `Member`, relationship `owned`.
2. Import `examples/authz/member_other_denied.har` as role `Member`, relationship `other`.
3. In **Authorization rules**, choose `GET demo.example.test/api/{version}/projects/{value}`, role `Member`, relationship `other`, expected decision `deny`, policy source `test_plan`, then save.
4. Evaluate offline evidence: the synthetic denied response (`403`) is consistent with the declared rule.
5. Import `examples/authz/member_other_unexpected.har` using role `Member` and relationship `other`. Re-evaluate to create one **Needs Review** policy contradiction for synthetic HTTP `200` JSON.
6. Record independent verification evidence before marking any review case as Validated. The presence of `200` JSON is insufficient by itself to establish unauthorized data access.

Legacy v3.1 imports are preserved with relationship `unspecified`. Reimport approved synthetic/test-account evidence with verified relationship labels to evaluate specific ownership policies.

The new API endpoints are `POST /api/authz/policies`, `GET /api/authz/policies`, `POST /api/authz/evaluate`, and `POST /api/authz/cases/{id}/review`. These endpoints work only on the locally bound application. The module does not automatically submit HackerOne or Bugcrowd reports.

Migration guide: see `UPGRADE_FROM_V3_1.md`.

## v4.2: Research cases and agent collaboration

The **Research cases** workspace groups independently created review candidates from earlier versions into a case timeline. Select an authorized program, create a short investigation title and synthetic resource tag, optionally attach existing internal review/finding IDs, and click **Analyze linked references**. The deterministic Authorization, Behavior, Correlation and Triage contributors add cautions and summarize source types. Add your own sanitized observation, counter-evidence, or hypothesis, then document an independent review before closing the case.

No HAR contents, cookies, session identifiers, URLs or personally identifying values are accepted in the new note fields. Results are **not confirmed vulnerabilities**, and v4.2 has no new active target-testing or external reporting code. See `UPGRADE_FROM_V4_1.md` for migration instructions.

## v5.2: optional encrypted evidence vault

The v5.2 endpoints under `/api/vault/records` store curated case notes with authenticated AES-256-GCM using a unique salt and nonce per record, with a passphrase derived via scrypt. They require **secure administrator login** and the process-secret `BUGHUNT_VAULT_PASSPHRASE`. Existing observations, findings, and the underlying SQLite database remain unencrypted. Back up your vault passphrase separately. See `UPGRADE_FROM_V5_1.md`.

## v5.3 — Grounded research intelligence

`GET /api/intelligence/cases/{case_id}?program_id=N` returns a program-scoped candidate review, evidence references, stale-link detection, counterevidence counts, and validation questions. Optional `include_local_llm=true` asks the existing local Ollama reviewer to comment on sanitized metadata, never credentials, raw HTTP bodies, or URLs. This is NOT an exploit-finding engine; rankings do not confirm vulnerabilities.

## v5.4 — Offline security tool exports

`POST /api/tool-exports/import` accepts Burp Suite XML `items/item` export metadata or a **normalized** ZAP JSON `messages[]` array with `url`, `method`, `status`, and `contentType`. The endpoint requires an authorized program and current policy review. It reads no request bodies, cookies, or response bodies, discards original exports immediately, and stores only the existing coarse `app_map` route model. Max export: 1 MB / 1200 records. This is an API workflow; there is not yet a native Burp or ZAP controller. Semgrep, SARIF, and HAR importers remain available.

## v5.5 — Per-program offline schedules

After registering an authorized program and reviewing its policy, create a schedule with `POST /api/schedules` (program_id, interval_minutes >=15, confirmed=true). Start the **separate** worker `python -m app.schedule_worker --poll-seconds 60`. It processes a maximum of 50 already-imported queued artifacts per program per interval and uses the existing scope/policy guard. `GET /api/schedules` lists schedules; POST `/api/schedules/{id}/pause?program_id=N` disables them. `GET /api/schedules/history?program_id=N` shows results. No live scans, targets, or external reports are scheduled. Stop the process to stop automation.

## v6.0 — Local operations readiness

Run `python -m app.readiness --strict` from the virtual environment to check secure login, credentials, SQLite integrity and file permissions; use `GET /api/ops/readiness` after logging in to secure mode. Readiness explicitly reports that **public deployment is unsupported**. This version consolidates an offline workflow: evidence vault (v5.2), grounded reasoning (v5.3), offline exports (v5.4) and per-program scheduling (v5.5). No claim is made that autonomous bug discovery or Internet-ready hosting is implemented. See `RELEASE_CHECKLIST_V6.md`.


## v6.1 benchmark milestone — Offline Authorization Oracle

Run `python -m benchmark.runner` for a deterministic, **in-process synthetic** authorization test fixture or `python -m benchmark.runner --patched` for the corrected application. The benchmark compares explicit ownership policy with simulated response fingerprints, flags two seeded exposure candidates, and abstains on missing policy or generic HTTP-200 responses. Run `python -m unittest discover -s tests -q` for the complete regression suite. See `benchmark/README.md` and `UPGRADE_FROM_V6_0.md`. This module makes no network requests and does not attempt authenticated replay against bounty sites. Benchmark metrics are not evidence of real-world detection quality.
