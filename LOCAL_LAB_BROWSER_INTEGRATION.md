# BugHunt AI ↔ BugHunt LiveBrowser: local Juice Shop integration

These are separate repositories. BugHunt AI stores research observations and review candidates; BugHunt-LiveBrowser operates a disposable read-only Playwright Chromium on your own local OWASP Juice Shop.

**No public-target browser automation or cross-account replay is supported.** This release does not discover IDOR, SQL injection, or XSS. Existing authorization reasoning in BugHunt still accepts manually verified, sanitized observations offline.

## Windows setup (clone from GitHub onto your lab computer)

Requirements: Python 3.11 or 3.13, Git, Docker Desktop. Install both repositories as siblings.

```powershell
git clone https://github.com/bineethkumar/Bughunter-AI.git
git clone https://github.com/bineethkumar/BugHunt-LiveBrowser.git
cd Bughunter-AI
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e ..\BugHunt-LiveBrowser
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
```

In another terminal, start OWASP Juice Shop on the fixed loopback origin:

```powershell
docker pull bkimminich/juice-shop
docker run --rm --name juice-shop-lab -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Set up your BugHunt local administrator once and start securely:

```powershell
.\.venv\Scripts\python.exe -m app.security setup-admin
.\run_secure_windows.bat
```

Open http://127.0.0.1:8000. Create a Program with platform **Internal lab**, exact approved hostname **127.0.0.1**, no exclusions, and automation policy **Permitted** for your local controlled instance. Check authorization only if you own/control the lab. Open **Local browser lab** in the sidebar, verify engine status, and explicitly launch a run of 1–4 pages.

Any sanitized informational signals appear in **Findings → Needs Review**, never as Confirmed or Reported. The existing review and report gates still apply. Duplicate signals are not re-created.

## Implementation details and limitations

- Fixed browser origin: http://127.0.0.1:3000. No remote URL input.
- Browser profiles are disposable. No credentials, authenticated account navigation, session replay, injection testing, raw headers, bodies or cookies are persisted.
- Human permission is checked before and after each run. Programs with expired policy review or disallowed scope are blocked.
- Reports are normalized against an allowlisted, minimal schema; raw browser traces and other unexpected fields are discarded.
- The separate LiveBrowser package must be installed into the same virtual environment as BugHunt AI.
- Current regression tests mock browser output. GitHub CI does not assert successful operation against a running Juice Shop container.
- A successful run proves controlled browser observation and review-queue integration, not real vulnerability detection or OWASP coverage.

## Next milestone

Use independently obtained, sanitized local training observations and known legitimate/denied controls to evaluate the existing deterministic authorization engine. Record false positives and false negatives. Do not claim real IDOR detection until it has been independently verified.
