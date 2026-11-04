"""Opt-in, localhost-first operator login and request protections.

The threat model is a single operator on a trusted workstation. This is *not*
a multi-tenant identity system and does not make the app Internet deployable.
"""
from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import ipaddress
from contextlib import contextmanager
import time
from pathlib import Path
from typing import Optional

from fastapi import Request
from fastapi.responses import FileResponse, JSONResponse, Response

SESSION_COOKIE = 'bughunt_session'
CSRF_COOKIE = 'bughunt_csrf'
SESSION_SECONDS = 8 * 60 * 60
MAX_ATTEMPTS = 5
WINDOW_SECONDS = 15 * 60
KDF_N = 2**14


def auth_required() -> bool:
    return os.getenv('BUGHUNT_AUTH_REQUIRED', '').strip().lower() in ('1', 'true', 'yes')


def data_dir() -> Path:
    return Path(os.getenv('BUGHUNT_DATA_DIR', str(Path(__file__).resolve().parent.parent / 'data'))).resolve()


def credentials_path() -> Path:
    return data_dir() / '.admin_credentials.json'


def _kdf(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode('utf-8'), salt=salt, n=KDF_N, r=8, p=1, dklen=32)


def store_password(password: str) -> None:
    """CLI uses this to set a verifier without storing plaintext secrets."""
    if len(password) < 14 or len(password) > 512:
        raise ValueError('Choose an administrator password between 14 and 512 characters')
    data_dir().mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != 'nt':
        data_dir().chmod(0o700)
    salt = secrets.token_bytes(16)
    entry = {'version': 1, 'algorithm': 'scrypt', 'salt': salt.hex(), 'digest': _kdf(password, salt).hex()}
    dest = credentials_path()
    temp = dest.with_name(dest.name + '.tmp')
    fd = os.open(str(temp), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(entry, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, dest)
        if os.name != 'nt':
            os.chmod(dest, 0o600)
    finally:
        if temp.exists():
            temp.unlink()


def configured() -> bool:
    return credentials_path().is_file()


def _verify(password: str) -> bool:
    try:
        entry = json.loads(credentials_path().read_text(encoding='utf-8'))
        if entry.get('version') != 1 or entry.get('algorithm') != 'scrypt':
            return False
        salt = bytes.fromhex(entry['salt'])
        expected = bytes.fromhex(entry['digest'])
        if len(salt) != 16 or len(expected) != 32:
            return False
        return hmac.compare_digest(_kdf(password, salt), expected)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        return False


def migrate(conn: sqlite3.Connection) -> None:
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS security_sessions (
            token_hash TEXT PRIMARY KEY,
            csrf_token TEXT NOT NULL,
            issued_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS security_login_failures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_hash TEXT NOT NULL,
            attempted_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_security_failures ON security_login_failures(ip_hash, attempted_at);
        CREATE TABLE IF NOT EXISTS security_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            recorded_at INTEGER NOT NULL
        );
    ''')


@contextmanager
def _connect():
    db = data_dir() / 'bughunt.sqlite3'
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db, timeout=10)
    try:
        # FastAPI calls migrate() at startup. Avoid DDL on every API request.
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _audit(conn: sqlite3.Connection, action: str, now: int) -> None:
    conn.execute('INSERT INTO security_audit(action, recorded_at) VALUES (?,?)', (action, now))


def _client_key(request: Request) -> str:
    # Deliberately ignores client-supplied forwarding headers.
    return _digest(request.client.host if request.client else 'unknown')


def _session(request: Request) -> Optional[dict]:
    raw = request.cookies.get(SESSION_COOKIE, '')
    if len(raw) < 30 or len(raw) > 160:
        return None
    with _connect() as conn:
        row = conn.execute('SELECT csrf_token, expires_at FROM security_sessions WHERE token_hash=?',
                           (_digest(raw),)).fetchone()
        if not row:
            return None
        if int(row[1]) <= int(time.time()):
            conn.execute('DELETE FROM security_sessions WHERE token_hash=?', (_digest(raw),))
            return None
    return {'csrf': row[0]}


def loopback_client(request: Request) -> bool:
    """Refuse non-local HTTP clients even if Uvicorn was bound too broadly."""
    host = request.client.host if request.client else ''
    if host == 'testclient':  # FastAPI TestClient's non-network local peer
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def enforce(request: Request, static_dir: Path) -> Optional[Response]:
    """Middleware gate: return Response to block, or None to continue."""
    if not auth_required():
        return None
    path = request.url.path
    if path == '/api/security/health':
        return None
    if path == '/api/security/status':
        return None
    if path == '/api/security/login' and request.method == 'POST':
        return None
    session = _session(request)
    if session is None:
        if request.method == 'GET' and path == '/':
            return FileResponse(static_dir / 'login.html')
        if request.method == 'GET' and path in ('/static/login.css', '/static/login.js'):
            return None
        return JSONResponse({'detail': 'Administrator login required'}, status_code=401)
    # Strict CSRF protection on every authenticated state-changing operation.
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        csrf_header = request.headers.get('x-csrf-token', '')
        csrf_cookie = request.cookies.get(CSRF_COOKIE, '')
        if not csrf_header or not csrf_cookie or not (hmac.compare_digest(csrf_header, session['csrf'])
                                                     and hmac.compare_digest(csrf_cookie, session['csrf'])):
            return JSONResponse({'detail': 'Missing or invalid CSRF token'}, status_code=403)
    return None


def _cookie_options(request: Request) -> dict:
    return {'httponly': True, 'samesite': 'strict', 'secure': request.url.scheme == 'https',
            'path': '/', 'max_age': SESSION_SECONDS}


def login(request: Request, password: str) -> Response:
    if not auth_required():
        return JSONResponse({'detail': 'Login is not enabled'}, status_code=409)
    if not configured():
        return JSONResponse({'detail': 'Administrator has not been configured on this workstation'}, status_code=503)
    now = int(time.time())
    ip_key = _client_key(request)
    with _connect() as conn:
        conn.execute('DELETE FROM security_login_failures WHERE attempted_at < ?', (now - WINDOW_SECONDS,))
        n = conn.execute('SELECT count(*) FROM security_login_failures WHERE ip_hash=?', (ip_key,)).fetchone()[0]
        if n >= MAX_ATTEMPTS:
            return JSONResponse({'detail': 'Too many attempts; retry later'}, status_code=429,
                                headers={'Retry-After': str(WINDOW_SECONDS)})
        if not _verify(password):
            conn.execute('INSERT INTO security_login_failures(ip_hash, attempted_at) VALUES (?,?)', (ip_key, now))
            _audit(conn, 'login_failed', now)
            return JSONResponse({'detail': 'Invalid credentials'}, status_code=401)
        conn.execute('DELETE FROM security_login_failures WHERE ip_hash=?', (ip_key,))
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        conn.execute('DELETE FROM security_sessions WHERE expires_at <= ?', (now,))
        conn.execute('INSERT INTO security_sessions(token_hash,csrf_token,issued_at,expires_at) VALUES (?,?,?,?)',
                     (_digest(token), csrf, now, now + SESSION_SECONDS))
        _audit(conn, 'login_success', now)
    response = JSONResponse({'ok': True, 'expires_in_seconds': SESSION_SECONDS})
    response.set_cookie(SESSION_COOKIE, token, **_cookie_options(request))
    opts = _cookie_options(request)
    opts['httponly'] = False  # browser JS needs CSRF token; session token stays HttpOnly.
    response.set_cookie(CSRF_COOKIE, csrf, **opts)
    return response


def logout(request: Request) -> Response:
    token = request.cookies.get(SESSION_COOKIE, '')
    with _connect() as conn:
        if token:
            conn.execute('DELETE FROM security_sessions WHERE token_hash=?', (_digest(token),))
        _audit(conn, 'logout', int(time.time()))
    response = JSONResponse({'ok': True})
    response.delete_cookie(SESSION_COOKIE, path='/')
    response.delete_cookie(CSRF_COOKIE, path='/')
    return response


def run_cli() -> int:
    command = sys.argv[1] if len(sys.argv) > 1 else ''
    if command == 'check-admin':
        if configured():
            print('Administrator verifier found. Start with BUGHUNT_AUTH_REQUIRED=1.')
            return 0
        print('No administrator configured. Run: python -m app.security setup-admin', file=sys.stderr)
        return 2
    if command in ('setup-admin', 'rotate-admin'):
        if configured() and command == 'setup-admin':
            print('Already configured; run rotate-admin to replace credentials.', file=sys.stderr)
            return 2
        password = getpass.getpass('New admin password (14+ characters): ')
        repeated = getpass.getpass('Repeat admin password: ')
        if not hmac.compare_digest(password, repeated):
            print('Passwords do not match.', file=sys.stderr)
            return 2
        try:
            store_password(password)
            # Rotating credentials must terminate all existing sessions.
            if command == 'rotate-admin':
                with _connect() as conn:
                    migrate(conn)
                    conn.execute('DELETE FROM security_sessions')
                    _audit(conn, 'credentials_rotated', int(time.time()))
        except ValueError as e:
            print(str(e), file=sys.stderr)
            return 2
        finally:
            del password, repeated
        print('Admin verifier stored locally. No password was saved.')
        return 0
    print('Usage: python -m app.security [setup-admin | rotate-admin | check-admin]')
    return 2


if __name__ == '__main__':
    raise SystemExit(run_cli())
