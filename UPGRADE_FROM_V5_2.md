# v5.3 upgrade from v5.2

Stop the dashboard and worker; take and verify an encrypted backup. Upgrade the Python source without replacing the `data` directory, and relaunch secure mode. No database migration is needed for the read-only intelligence endpoint. Use `GET /api/intelligence/cases/{case_id}?program_id=N` with an existing research case. The optional `include_local_llm=true` requires a local Ollama installation, is advisory, and never validates exploitability. Complete synthetic tests before use.
