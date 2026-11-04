# Upgrade BugHunt AI v4.0 to v4.1

1. Stop your old BugHunt AI web process, optional worker and Ollama integration.
2. Create a backup of `data/bughunt.sqlite3` **outside the checkout**. Never commit database or `.env` files to GitHub.
3. Pull the merged v4.1 code (or extract the v4.1 release) and retain the same local `data/` directory or set `BUGHUNT_DATA_DIR` to the location of the existing database.
4. Run the normal startup script. `behavior.migrate` creates four new tables without replacing prior data.
5. Open the new **Session & workflow** page and import only redacted, synthetic-label event sequences.
6. Run `python -m unittest discover -s tests -q` in a separate virtual environment to confirm the local installation.

V4.1 stores **no real session cookies or identifiers**. Do not expose the app to the internet; authentication and secure multi-user deployment are future work.
