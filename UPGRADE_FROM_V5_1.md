# Upgrade from v5.1 to v5.2 — Encrypted Evidence Vault

1. Stop BugHunt AI dashboard and worker; back up the existing database with `python -m app.backup create`.
2. Update the source and dependencies. Use `python -m pip install -r requirements.txt` in the project's virtualenv.
3. Enable the existing secure login mode and configure an administrator password. The new vault routes refuse legacy unsecured mode.
4. Set `BUGHUNT_VAULT_PASSPHRASE` as a **process-scoped secret** of at least 20 characters. Do not put it in Git or a repository .env file. Keep an offline recovery copy in a password manager; losing the passphrase means losing access to vault notes.
5. Launch the secure server and use `/api/vault/records` with your normal authenticated browser session. CSRF protection applies to writes.
6. Existing plaintext SQLite tables are **not encrypted**. Only new records stored in `vault_records.ciphertext` are encrypted. Migrations do not rewrite legacy records.
7. Vault rotation is available as `app.vault.rotate(connection, old, new)` for offline maintenance, with the server stopped. Take a verified encrypted backup first.

Do not expose the localhost application publicly. Deleting SQLite rows is not a forensic guarantee of media erasure.
