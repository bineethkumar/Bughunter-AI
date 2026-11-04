"""Reject accidentally committed private or executable local-runtime artifacts."""
from __future__ import annotations
import subprocess
import sys
from pathlib import PurePosixPath


def forbidden(path: str) -> bool:
    p = PurePosixPath(path.lower())
    name = p.name
    if 'data' in p.parts and (name.endswith(('.sqlite3', '.db', '.bhenc')) or name.startswith('.admin_credentials')):
        return True
    if any(piece in p.parts for piece in ('.venv', '__pycache__', '.pytest_cache')):
        return True
    if name in ('.env', '.env.local', '.admin_credentials.json', 'id_rsa', 'id_ed25519'):
        return True
    if name.endswith(('.sqlite3', '.db', '.pem', '.p12', '.pfx', '.key')):
        return True
    return False


def main():
    process = subprocess.run(['git', 'ls-files', '-z'], check=True, capture_output=True)
    paths = [p.decode('utf-8') for p in process.stdout.split(b'\0') if p]
    bad = [p for p in paths if forbidden(p)]
    if bad:
        print('Refusing tracked local secrets or runtime files:', file=sys.stderr)
        for path in bad:
            print(' - ' + path, file=sys.stderr)
        return 1
    print(f'Tracked-file safety check passed ({len(paths)} paths).')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
