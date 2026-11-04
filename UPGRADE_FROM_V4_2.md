# Upgrade from BugHunt AI v4.2 to v5.0 Security Foundation

The upgrade keeps all existing tables, programs, artifacts, review cases, and previous feature modules. **Do not replace the existing SQLite database** with a demo database.

## Preparation

1. Stop the dashboard and any running worker, then back up `data/bughunt.sqlite3` to a private location.
2. Copy your existing `data` directory into the v5.0 folder before starting it.
3. Install project requirements in a Python virtual environment (`run_windows.bat` or `run_linux_mac.sh` can set up local dependencies).
4. Decide between *local compatibility mode* and *authenticated local mode* below.

## Recommended: authenticated local mode (Windows)

Open PowerShell in the new project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m app.security setup-admin
```

Enter a **new, unique administrator password of at least 14 characters**, then start `run_secure_windows.bat` and open `http://127.0.0.1:8000`. Password input is hidden and is never written to source code. The local verifier is stored in the ignored `data/.admin_credentials.json` file using salted scrypt; avoid uploading that file or your database anywhere public.

To rotate the admin password and revoke existing login sessions:

```powershell
.\.venv\Scripts\python.exe -m app.security rotate-admin
```

## Authenticated local mode (Linux/macOS)

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m app.security setup-admin
./run_secure_linux_mac.sh
```

## Local compatibility mode

The original `run_windows.bat` / `run_linux_mac.sh` remain for backwards compatibility. They **do not enable authentication**. Use only on a trusted workstation. Both modes bind Uvicorn to 127.0.0.1, and v5.0 additionally rejects non-loopback HTTP peers.

## What changed

- Authenticated mode is enabled only when `BUGHUNT_AUTH_REQUIRED=1` is set by the secure launcher (or by your own environment). With no configured admin it fails closed.
- Browser sign-in issues an HttpOnly session cookie and a separate per-session CSRF cookie. State-changing API calls require a corresponding `X-CSRF-Token` header.
- Sessions expire after eight hours; logout revokes the session. Login failures are rate-limited on a single-workstation basis.
- New security audit rows record authentication events without logging raw passwords, tokens, or IP addresses.
- Additional response hardening headers and Unix filesystem permission restrictions are applied.
- All existing v4.2 research screens, read-only live assessments and worker integrations remain available behind the new local authentication boundary.

## Limits: not an Internet deployment

This release is not production/multi-user ready. It does **not** provide encrypted SQLite data at rest, MFA, encrypted backups, team RBAC, trusted reverse-proxy configuration, hosted secrets management, or audited TLS deployment. The app still uses a local SQLite database. Secure cookie flags are set for HTTPS requests, but the local launcher uses HTTP loopback only. Never run the dashboard on a public interface or expose it directly to the internet.

## Validate

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -q
```

Tests use only synthetic evidence. Use the sign-in page to confirm login, logout, wrong-password rejection and the original research cases. The worker remains a local process with filesystem access and **must** run only on your trusted machine.
