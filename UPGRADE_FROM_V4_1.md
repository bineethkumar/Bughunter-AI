# Upgrade from v4.1 to v4.2

BugHunt AI v4.2 adds a **Research cases** dashboard and separate offline collaborative research ledger. It keeps the v4.1 database and existing functionality.

1. Stop the dashboard and any background worker.
2. Back up `data/bughunt.sqlite3` to a private location **outside your Git repository**.
3. Update the source code, leaving your existing `data` folder untouched.
4. Install the unchanged dependencies (`python -m pip install -r requirements.txt` inside your `.venv` environment).
5. Start the dashboard with `run_windows.bat` (Windows) or `run_linux_mac.sh` (Linux).
6. Open **Research cases**, select your approved program, create a synthetic-tagged investigation, optionally link existing review candidates, and run **Analyze linked references**.
7. Run local tests: `python -m unittest discover -s tests -q`.

## Security and limitations

- v4.2 does **not** collect, replay, or manipulate live network requests. The existing v3 read-only live module is unchanged.
- Research cases link existing **finding**, **authorization review**, or **behavior review** rows by internal ID. They do not copy HTTP bodies, cookies, account identifiers or raw evidence.
- Only abstract resource tags such as `project_alpha` are accepted. Do not paste real account IDs, authentication tokens, customer information or URL strings into titles or notes.
- The automated agent contributions are fixed-rule metadata summaries. They are **not autonomous discovery or proof** of unauthorized access.
- `Closed` is a case-organization state, not a verified or submitted vulnerability status.
- The dashboard remains localhost-only without production authentication. Do not expose it on a public interface.
