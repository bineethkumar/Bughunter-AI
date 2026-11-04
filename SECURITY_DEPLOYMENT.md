# BugHunt AI v5.1 Security and Recovery Operations

## What is and is not protected

**Protected:** A user-created `.bhenc` export of a single SQLite database is authenticated and encrypted with AES-256-GCM and a unique randomly salted scrypt-derived key. Tampering or an incorrect passphrase causes verification failure. The CLI uses SQLite's backup API to include committed WAL state and avoids a plaintext on-disk temporary backup.

**Not protected:** `data/bughunt.sqlite3` itself, OS swap/crash dumps, screenshot or browser caches, derived observations before database insertion, and credential files. The CLI does not back up `.admin_credentials.json` or platform API environment variables. Backups can be copied off-device **only** according to program rules and organizational policy. Encrypt the host disk as a separate layer. Use a password manager for your unique backup passphrase and test restores on non-sensitive sample data.

## Local threat model

Designed for **one operator at 127.0.0.1**, with opt-in v5.0 admin authentication. No trust is placed in forwarded headers. Security controls reduce local misuse but do **not** provide a managed SSO/MFA system, per-user authorization, HTTPS reverse proxy, isolated distributed workers, team tenancy, hardware-backed key storage or public cloud deployment approval.

The default non-auth launcher exists for backward compatibility. For normal use run the secure launcher (`run_secure_windows.bat` or `./run_secure_linux_mac.sh`) and **never forward/open port 8000 publicly**. Do not use an unauthenticated reverse proxy or `0.0.0.0` binding.

## Encrypted database snapshots

1. Stop unrelated heavy jobs; backup may run while SQLite has readers/writers, but it captures a committed snapshot only.
2. Run `python -m app.backup create` (Python 3.11+, `cryptography` installed). Enter a **unique 14+ character passphrase** twice at the prompt; never type it in a shell command or configuration file.
3. Record the returned `data/backups/bughunt-*.bhenc` filename privately. Verify it using `python -m app.backup verify PATH` and the same passphrase.
4. Store encrypted backups separately from the research workstation. Do not commit them. On Linux the CLI creates new backup files with mode `0600` and the default backup folder with `0700`; on Windows, review inherited NTFS ACLs.
5. Recovery: `python -m app.backup extract PATH --output data/restore-candidate.sqlite3`. This creates a **new** file only and checks the SQLite header/integrity before writing it. **Stop both the web app and worker**, back up the current database, and only then perform a deliberate manual replacement if necessary. Do not mix old `-wal`/`-shm` sidecars with the extracted database.

There is no automatic backup scheduler or retention policy. Backups are memory-bound and limited to **256 MiB of SQLite data** in this release. If the passphrase is lost, there is no account recovery for the archive. A malicious local administrator, compromised operating system, or running malware can still read the live database.

## Local preflight

Run `BUGHUNT_AUTH_REQUIRED=1 python -m app.preflight` (Linux/macOS) or `$env:BUGHUNT_AUTH_REQUIRED='1'; python -m app.preflight` (PowerShell). It checks the opt-in login flag, admin-verifier presence, database health and POSIX data permissions, and reminds you that cloud deployment is not supported. It does **not** inspect real port exposure, Windows ACLs, TLS settings, complete secret storage, or code security.

## GitHub checks and release policy

- CI runs Python regression tests on 3.11 and 3.13, syntax validation for JS and Python, a check for inadvertently tracked local credentials/backups, and a dependency vulnerability audit.
- `.github/dependabot.yml` proposes weekly Python dependency and GitHub Actions updates. Human review is required before accepting them.
- Keep GitHub repositories free of real program response bodies, user data, credentials and `.bhenc` backups.
- Do not mark a release production-ready because CI is green. Before a hosted deployment add HTTPS termination, managed identity with MFA/SSO, user/tenant boundaries, secure database/key storage, egress isolation, worker identity, centralized logs, disaster recovery testing, CI secret scanning and independent security assessment.
