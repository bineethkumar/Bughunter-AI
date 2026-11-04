# Upgrade from v3.1 to v4.0

1. Stop the dashboard process and any evidence worker.
2. Back up the existing `data/bughunt.sqlite3` in a private folder outside your repository.
3. Pull the new `main` branch after reviewing/merging the v4.0 pull request.
4. Reuse your existing local `data` folder; start the application with `run_windows.bat` or `run_linux_mac.sh`.
5. Open **Application map** to label resource relationships on newly imported HAR sessions.
6. Open **Authorization rules** to select a mapped route, label a test role/resource relationship, and declare an expected `allow` or `deny` action.
7. Click **Evaluate offline evidence** to see possible contradictions and independent review tasks.

Migration is additive: v3.1 routes, programs, findings and reports are retained. Older HAR imports are tagged `unspecified` because ownership cannot be inferred. Reimport synthetic or authorized test evidence with a verified relationship to use the richer v4.0 analysis. No raw response bodies, tokens, query strings, or resource IDs are persisted by this feature.

The feature does not run active tests and cannot prove an IDOR from HTTP status codes alone. Do not put the unauthenticated localhost dashboard on an accessible network.
