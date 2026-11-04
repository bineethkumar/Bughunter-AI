"""Read-only localhost deployment preflight; does not make the app cloud-ready."""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
from pathlib import Path
from urllib.parse import quote

from . import security


def evaluate() -> dict:
    checks: list[dict] = []

    def add(name: str, status: str, detail: str):
        checks.append({'check': name, 'status': status, 'detail': detail})

    add('authentication', 'pass' if security.auth_required() else 'fail',
        'Opt-in administrator authentication must be enabled (BUGHUNT_AUTH_REQUIRED=1).')
    add('administrator_verifier', 'pass' if security.configured() else 'fail',
        'Local administrator verifier must be configured.')
    data = security.data_dir()
    if not data.exists():
        add('data_directory', 'fail', 'Local data directory has not been created.')
    elif data.is_symlink() or not data.is_dir():
        add('data_directory', 'fail', 'Data directory must be a real directory, not a symlink.')
    elif os.name == 'nt':
        add('data_directory', 'warning', 'Check NTFS ACLs manually; POSIX file mode checks do not apply.')
    elif data.stat().st_mode & 0o077:
        add('data_directory', 'fail', 'Data directory grants access to group/other users; restrict to 0700.')
    else:
        add('data_directory', 'pass', 'Local data directory has restrictive POSIX permissions.')

    db = data / 'bughunt.sqlite3'
    if not db.exists():
        add('database', 'warning', 'Database not created yet; start the app locally to initialize it.')
    elif db.is_symlink() or not db.is_file():
        add('database', 'fail', 'Database must be a regular file.')
    else:
        try:
            uri = 'file:' + quote(db.resolve().as_posix(), safe='/:') + '?mode=ro'
            conn = sqlite3.connect(uri, uri=True)
            try:
                healthy = conn.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
            finally:
                conn.close()
            add('database', 'pass' if healthy else 'fail',
                'SQLite quick_check succeeded.' if healthy else 'SQLite integrity check failed.')
        except sqlite3.Error:
            add('database', 'fail', 'SQLite database could not be validated.')
    if db.exists() and os.name != 'nt' and not db.is_symlink() and db.is_file():
        add('database_permissions', 'fail' if db.stat().st_mode & 0o077 else 'pass',
            'Database should be readable only by the operating-system owner.')

    add('binding', 'pass', 'Use run_secure_* to bind Uvicorn to 127.0.0.1; do not expose port 8000.')
    add('cloud_readiness', 'warning', 'Local-only application: no TLS termination, MFA, RBAC, or multi-tenant isolation.')
    return {'ready_for_local_secure_mode': not any(c['status'] == 'fail' for c in checks),
            'ready_for_public_deployment': False, 'checks': checks}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check local BugHunt security prerequisites')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    result = evaluate()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for item in result['checks']:
            print(f"[{item['status'].upper()}] {item['check']}: {item['detail']}")
        print('Public deployment ready: NO (not supported in v5.1)')
    return 0 if result['ready_for_local_secure_mode'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
