"""Encrypted, point-in-time SQLite backup and offline extraction.

Backups use SQLite's backup API into memory, scrypt for passphrase derivation,
and authenticated AES-256-GCM. No plaintext database backup is written to disk.

This tool protects the exported *backup file*. The live SQLite database remains
unencrypted and this application remains localhost-only, single-operator software.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import security

MAGIC = b'BUGHUNT-AESGCM-v1\0'
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32
KDF_N = 1 << 15
KDF_R = 8
KDF_P = 1
MAX_DATABASE_BYTES = 256 * 1024 * 1024
MAX_BACKUP_BYTES = MAX_DATABASE_BYTES + 4096
PASSWORD_MIN_LENGTH = 14


class BackupError(Exception):
    """A safe, user-presentable backup error (never includes secret values)."""


def _supported_python() -> None:
    if not hasattr(sqlite3.Connection, 'serialize') or not hasattr(sqlite3.Connection, 'deserialize'):
        raise BackupError('Encrypted backups need Python 3.11+ with SQLite serialization enabled')


def _key(password: str, salt: bytes) -> bytes:
    if len(password) < PASSWORD_MIN_LENGTH:
        raise BackupError(f'Use a unique backup passphrase of at least {PASSWORD_MIN_LENGTH} characters')
    return hashlib.scrypt(password.encode('utf-8'), salt=salt, n=KDF_N, r=KDF_R,
                          p=KDF_P, dklen=KEY_BYTES, maxmem=128 * 1024 * 1024)


def _sqlite_integrity(data: bytes) -> int:
    _supported_python()
    if not data.startswith(b'SQLite format 3\x00'):
        raise BackupError('Not a SQLite database image')
    try:
        conn = sqlite3.connect(':memory:')
        try:
            conn.deserialize(data)
            state = conn.execute('PRAGMA quick_check').fetchone()
            if state is None or state[0] != 'ok':
                raise BackupError('SQLite integrity check failed')
            tables = conn.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
            return int(tables)
        finally:
            conn.close()
    except (sqlite3.DatabaseError, sqlite3.OperationalError) as exc:
        raise BackupError('Invalid or damaged SQLite database image') from exc


def _snapshot(source_db: Path) -> bytes:
    _supported_python()
    if not source_db.is_file() or source_db.is_symlink():
        raise BackupError('Database is missing or is not a regular file')
    # sqlite3.backup reads a coherent snapshot, including committed WAL content.
    uri = 'file:' + quote(source_db.resolve().as_posix(), safe='/:') + '?mode=ro'
    try:
        src = sqlite3.connect(uri, uri=True, timeout=10)
        dest = sqlite3.connect(':memory:')
        try:
            src.backup(dest, pages=256, sleep=0.05)
            # SQLite's backup API can carry WAL-mode header flags (bytes 18–19)
            # into an in-memory image even though WAL files do not accompany it.
            # The consistent backed-up page image is standalone; set the normal
            # rollback-journal header version so in-memory deserialize can open it.
            image = bytearray(dest.serialize())
            if image[:16] == b'SQLite format 3\x00' and image[18:20] == b'\x02\x02':
                image[18:20] = b'\x01\x01'
            image = bytes(image)
        finally:
            dest.close()
            src.close()
    except sqlite3.Error as exc:
        raise BackupError('Cannot take a consistent SQLite snapshot') from exc
    if not image or len(image) > MAX_DATABASE_BYTES:
        raise BackupError('Database is empty or exceeds the 256 MiB encrypted-backup limit')
    _sqlite_integrity(image)
    return image


def _safe_output(destination: Path, data: bytes) -> Path:
    """Create a new destination, refusing to overwrite or follow symlinks."""
    dest = Path(destination).expanduser().absolute()
    if dest.is_symlink() or dest.exists():
        raise BackupError('Output already exists; choose a new filename (nothing was overwritten)')
    if not dest.parent.is_dir() or dest.parent.is_symlink():
        raise BackupError('The output parent directory must already exist and not be a symlink')
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    flags |= getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(dest, flags, 0o600)
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
        if os.name != 'nt':
            os.chmod(dest, 0o600)
    except FileExistsError as exc:
        raise BackupError('Output already exists; nothing was overwritten') from exc
    except OSError as exc:
        raise BackupError('Cannot write the requested output file') from exc
    return dest


def create_backup(password: str, output: Path | None = None, source_db: Path | None = None) -> Path:
    db = Path(source_db) if source_db is not None else security.data_dir() / 'bughunt.sqlite3'
    image = _snapshot(db)
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    header = MAGIC + salt + nonce
    encrypted = AESGCM(_key(password, salt)).encrypt(nonce, image, header)
    if output is None:
        directory = security.data_dir() / 'backups'
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != 'nt':
            os.chmod(directory, 0o700)
        suffix = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        output = directory / f'bughunt-{suffix}-{os.urandom(3).hex()}.bhenc'
    return _safe_output(Path(output), header + encrypted)


def _decrypt(archive: Path, password: str) -> bytes:
    source = Path(archive).expanduser()
    if source.is_symlink() or not source.is_file():
        raise BackupError('Encrypted backup is missing or is not a regular file')
    if source.stat().st_size > MAX_BACKUP_BYTES:
        raise BackupError('Backup exceeds the 256 MiB encrypted-backup limit')
    data = source.read_bytes()
    header_len = len(MAGIC) + SALT_BYTES + NONCE_BYTES
    if not data.startswith(MAGIC) or len(data) < header_len + 16:
        raise BackupError('Unrecognized or truncated backup file')
    salt = data[len(MAGIC):len(MAGIC) + SALT_BYTES]
    nonce = data[len(MAGIC) + SALT_BYTES:header_len]
    try:
        decoded = AESGCM(_key(password, salt)).decrypt(nonce, data[header_len:], data[:header_len])
    except (InvalidTag, ValueError) as exc:
        raise BackupError('Wrong passphrase or corrupted backup (authentication failed)') from exc
    _sqlite_integrity(decoded)
    return decoded


def verify_backup(archive: Path, password: str) -> int:
    """Decrypt in memory and validate the SQLite image; return table count."""
    return _sqlite_integrity(_decrypt(archive, password))


def extract_backup(archive: Path, password: str, output: Path) -> Path:
    """Extract only to a new, never-existing file. Never replaces the running DB."""
    target = Path(output).expanduser().absolute()
    active = (security.data_dir() / 'bughunt.sqlite3').absolute()
    if target == active:
        raise BackupError('Cannot extract over the active database; extract to a NEW path instead')
    # Decrypt before opening an output file; an invalid archive leaves no output.
    image = _decrypt(archive, password)
    return _safe_output(target, image)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='BugHunt encrypted SQLite backups (Python 3.11+)')
    sub = parser.add_subparsers(dest='action', required=True)
    backup = sub.add_parser('create', help='Create an encrypted point-in-time backup')
    backup.add_argument('--output', type=Path, help='New .bhenc path (default: data/backups)')
    verify = sub.add_parser('verify', help='Verify backup authentication and database integrity')
    verify.add_argument('archive', type=Path)
    extract = sub.add_parser('extract', help='Extract backup to a NEW SQLite file for offline restore')
    extract.add_argument('archive', type=Path)
    extract.add_argument('--output', type=Path, required=True, help='NEW path; never the active database')
    args = parser.parse_args(argv)
    try:
        _supported_python()
        password = getpass.getpass('Backup passphrase (not echoed or stored): ')
        if args.action == 'create':
            confirm = getpass.getpass('Repeat backup passphrase: ')
            if not hmac.compare_digest(password, confirm):
                raise BackupError('Passphrases did not match')
            result = create_backup(password, args.output)
            print(f'Encrypted backup created: {result}')
        elif args.action == 'verify':
            tables = verify_backup(args.archive, password)
            print(f'Authenticated backup and SQLite integrity verified ({tables} tables)')
        else:
            result = extract_backup(args.archive, password, args.output)
            print(f'Extracted offline database: {result}')
            print('STOP BugHunt server and worker before manually switching databases.')
        return 0
    except (BackupError, OSError, MemoryError) as exc:
        print('Backup error: ' + (str(exc) if isinstance(exc, BackupError) else 'Operation failed'), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
