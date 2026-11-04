# Upgrade from v5.0 to v5.1 (Windows / Linux)

This release is **additive**. Existing program records, candidates, and review history remain in your SQLite database. v5.1 has **no destructive schema migration**. Stop the dashboard and worker before replacing app files. Back up the old data folder separately before the update and never commit it to GitHub.

## Prerequisites

- Local installation of the existing v5.0 project, **not** a publicly exposed server.
- Python 3.11 or newer for `app.backup` (the dashboard can still use Python 3.10). Install new dependencies: `python -m pip install -r requirements.txt` inside `.venv`.
- Run the secure launcher after configuring an admin verifier with `python -m app.security setup-admin` if not already configured.
- Keep your encrypted backup passphrase in a private password manager. Lost passphrases cannot be recovered. The backup does not include `.admin_credentials.json`, environment credentials, or external files; those must be recovered separately.

## Windows PowerShell (from the project root)

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:BUGHUNT_AUTH_REQUIRED = '1'
.\.venv\Scripts\python.exe -m app.preflight
.\.venv\Scripts\python.exe -m app.backup create
```

The backup CLI prompts for a new backup passphrase twice and prints the resulting `.bhenc` path under `data/backups/`. If `app.preflight` shows a local permission warning on Windows, review your NTFS permissions manually.

## Linux / Kali / macOS (project root)

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
export BUGHUNT_AUTH_REQUIRED=1
python -m app.preflight
python -m app.backup create
```

## Verify and restore safely

```bash
python -m app.backup verify data/backups/YOUR_FILE.bhenc
python -m app.backup extract data/backups/YOUR_FILE.bhenc --output data/restore-candidate.sqlite3
```

The restore command **never overwrites** the active `bughunt.sqlite3`; it creates a new, integrity-checked file. Do not rename/replace databases while the app or worker is running. To use the recovered database, stop all processes, retain a private copy of the current database, verify the candidate, then manually swap files. SQLite WAL/SHM files from an old active database must not be blindly mixed with the extracted file. See `SECURITY_DEPLOYMENT.md`.

## CI

The new `.github/workflows/security-checks.yml` runs unit tests on Python 3.11/3.13, JavaScript syntax checks, a tracked-secret filename gate, and `pip-audit` for resolved production dependencies. The workflow runs on pull requests; treat red checks as blockers for merging, and review Dependabot upgrades separately. This does not substitute for a manual security review.

**Important limitations:** backups use a 256 MiB cap and require sufficient RAM for an in-memory snapshot. Backups encrypt a point-in-time SQLite image, not the live database, attachments, files outside SQLite, or program API credentials in environment variables. Neither this release nor the preflight command authorizes internet deployment or changes the live assessment safety controls.
