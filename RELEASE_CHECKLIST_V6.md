# BugHunt AI v6.0 release verification

- [ ] Validate the Python 3.11 and 3.13 regression CI checks and dependency audit.
- [ ] Back up the database with a unique passphrase; verify extraction to a *new* file.
- [ ] Ensure secure administrator login is on; no default accounts or passwords.
- [ ] Run `python -m app.readiness --strict`; resolve failures.
- [ ] Verify privacy: imported exports never leave raw token/cookie/body values in SQLite.
- [ ] Review each authorized program's scope and automation restrictions.
- [ ] Confirm offline scheduler never starts a live assessment or submits reports.
- [ ] Test demo program, evidence vault, case linking, and manual report gate.
- [ ] Keep the server bound to 127.0.0.1; **do not publish the dashboard to the internet**.
- [ ] Document recovery, operator runbook, and repository release tag after merge.

## Remaining production gaps

Full-database encryption, key-vault infrastructure, MFA, multiple users, audited remote workers, centralized secrets, network TLS/SSO, continuous monitoring and external penetration testing are not implemented. The release milestone is **local workstation readiness**, not a cloud-ready security operations SaaS. Real bug discovery is not guaranteed.
