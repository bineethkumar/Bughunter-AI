# Upgrade v5.3 → v5.4

Stop your local server and worker. Back up your existing database and verify the backup before upgrading. Copy the updated source and run the Python regression suite. The new `/api/tool-exports/import` endpoint is optional and adds no schema migration. Use an authorized, already collected Burp XML export or normalized ZAP JSON data; never commit or upload raw exports to public repositories. Existing API metadata, observations, research cases and vault records are preserved.
