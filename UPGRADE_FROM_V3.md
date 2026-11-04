# Upgrade from BugHunt AI v3 to v3.1 (Windows)

1. Stop the existing v3 dashboard and worker processes. Do not modify the database while either process is running.
2. Back up your old `bughunt_ai_v3\data` directory and keep the backup somewhere safe.
3. Extract v3.1 into a **different** folder, for example `C:\BugHuntAI\bughunt_ai_v3_1`.
4. To keep existing programs, findings, and settings, copy the old `data` folder to `C:\BugHuntAI\bughunt_ai_v3_1\data`. If the new folder already contains a `data` directory, back it up before replacing it. Never overwrite your original v3 database.
5. From `bughunt_ai_v3_1`, double-click `run_windows.bat`. The app migrates SQLite schema on startup without deleting existing findings.
6. Browse to `http://127.0.0.1:8000`, select **Application map**, and try the two included synthetic HAR files.
7. Keep using v3 if you run into a migration issue; your old folder remains unchanged.

If you use a custom `BUGHUNT_DATA_DIR`, point it at a copy of that directory rather than moving the original. API tokens are configured separately as environment variables and should never be put in the `data` folder or uploaded to source control.
