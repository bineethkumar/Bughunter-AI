#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -d .venv ]; then python3 -m venv .venv; fi
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m app.security check-admin
BUGHUNT_AUTH_REQUIRED=1 exec python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
