"""Opt-in encrypted metadata vault. The application's existing SQLite tables are NOT encrypted."""
from __future__ import annotations
import hashlib
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_NOTE_BYTES = 8192
_BAD = re.compile(r'(?i)\b(?:bearer\s+\S+|authorization\s*:|set-cookie\s*:|cookie\s*:|password\s*[:=]|api[_-]?key\s*[:=])')

class VaultError(ValueError):
    pass

def migrate(conn: sqlite3.Connection) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS vault_records(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        label TEXT NOT NULL,
        salt BLOB NOT NULL, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL,
        created_at TEXT NOT NULL
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_program ON vault_records(program_id, id)")

def require_passphrase() -> str:
    phrase = os.environ.get("BUGHUNT_VAULT_PASSPHRASE", "")
    if len(phrase) < 20 or len(phrase) > 512:
        raise VaultError("Configure BUGHUNT_VAULT_PASSPHRASE (20-512 characters) for this process")
    return phrase

def _key(phrase: str, salt: bytes) -> bytes:
    if len(phrase) < 20:
        raise VaultError("Vault passphrase must be at least 20 characters")
    return hashlib.scrypt(phrase.encode("utf-8"), salt=salt, n=2**15, r=8, p=1, dklen=32,
                          maxmem=128 * 1024 * 1024)

def _aad(program_id: int, label: str) -> bytes:
    return json.dumps(["bughunt-vault-v1", program_id, label], separators=(",", ":")).encode()

def _valid_label(label: str) -> str:
    if not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9 _.-]{3,80}", label):
        raise VaultError("Use a short abstract label without hostnames, identifiers or secrets")
    return label

def _valid_note(note: str) -> bytes:
    if not isinstance(note, str):
        raise VaultError("Evidence note must be text")
    data = note.encode("utf-8")
    if not 8 <= len(data) <= MAX_NOTE_BYTES or _BAD.search(note):
        raise VaultError("Use 8-8192 bytes of curated evidence notes; never include credentials or raw cookies")
    return data

def _encrypt(program_id: int, label: str, content: bytes, phrase: str):
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    blob = AESGCM(_key(phrase, salt)).encrypt(nonce, content, _aad(program_id, label))
    return salt, nonce, blob

def store(conn: sqlite3.Connection, program_id: int, label: str, note: str, phrase: str) -> int:
    _valid_label(label)
    content = _valid_note(note)
    if not conn.execute("SELECT 1 FROM programs WHERE id=?", (program_id,)).fetchone():
        raise VaultError("Program not found")
    salt, nonce, blob = _encrypt(program_id, label, content, phrase)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return int(conn.execute(
        "INSERT INTO vault_records(program_id,label,salt,nonce,ciphertext,created_at) VALUES(?,?,?,?,?,?)",
        (program_id, label, salt, nonce, blob, now)).lastrowid)

def list_records(conn: sqlite3.Connection, program_id: int) -> list[dict]:
    return [dict(id=r[0], label=r[1], created_at=r[2]) for r in conn.execute(
        "SELECT id,label,created_at FROM vault_records WHERE program_id=? ORDER BY id DESC LIMIT 200",
        (program_id,))]

def retrieve(conn: sqlite3.Connection, program_id: int, record_id: int, phrase: str) -> dict:
    row = conn.execute(
        "SELECT label,salt,nonce,ciphertext FROM vault_records WHERE id=? AND program_id=?",
        (record_id, program_id)).fetchone()
    if not row:
        raise VaultError("Evidence record not found in this program")
    label, salt, nonce, blob = row
    try:
        content = AESGCM(_key(phrase, salt)).decrypt(nonce, blob, _aad(program_id, label))
    except (InvalidTag, ValueError) as exc:
        raise VaultError("Cannot decrypt vault record; wrong passphrase or modified data") from exc
    return {"id":record_id, "label":label, "note":content.decode("utf-8")}

def delete(conn: sqlite3.Connection, program_id: int, record_id: int) -> bool:
    conn.execute("PRAGMA secure_delete=ON")
    result = conn.execute("DELETE FROM vault_records WHERE id=? AND program_id=?",
                          (record_id, program_id))
    return result.rowcount == 1

def rotate(conn: sqlite3.Connection, old_phrase: str, new_phrase: str) -> int:
    """Offline, whole-vault rotation. Caller must commit only after this completes."""
    if len(new_phrase) < 20 or old_phrase == new_phrase:
        raise VaultError("Use a different passphrase with at least 20 characters")
    rows = conn.execute("SELECT id,program_id FROM vault_records ORDER BY id").fetchall()
    decrypted = [(rid, pid, retrieve(conn, pid, rid, old_phrase)) for rid, pid in rows]
    for rid, pid, item in decrypted:
        salt, nonce, blob = _encrypt(pid, item["label"], item["note"].encode(), new_phrase)
        conn.execute("UPDATE vault_records SET salt=?,nonce=?,ciphertext=? WHERE id=?",
                     (salt, nonce, blob, rid))
    return len(decrypted)
