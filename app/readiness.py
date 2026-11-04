"""v6.0 local workstation readiness checks. Never claims public-cloud readiness."""
from __future__ import annotations
import argparse
import json
import os
import sqlite3
import stat
from pathlib import Path
from . import security

def inspect(db_path: Path | None = None) -> dict:
    base=security.data_dir()
    db=Path(db_path) if db_path is not None else base/"bughunt.sqlite3"
    checks=[]
    def put(key: str, ok: bool, message: str):
        checks.append({"key":key,"ok":bool(ok),"message":message})
    auth=security.auth_required()
    put("secure_login_enabled",auth,
        "Secure administrator login is enabled" if auth else "Use the secure startup script")
    credentials=security.configured()
    put("admin_configured",credentials,"Administrator verifier present" if credentials
        else "Configure an administrator password before sensitive use")
    db_valid=False
    vault_rows=0
    if db.is_file() and not db.is_symlink():
        try:
            conn=sqlite3.connect("file:"+db.resolve().as_posix()+"?mode=ro",uri=True,timeout=3)
            try:
                quick=conn.execute("PRAGMA quick_check").fetchone()
                db_valid=bool(quick and quick[0]=="ok")
                if db_valid and conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vault_records'").fetchone():
                    vault_rows=conn.execute("SELECT count(*) FROM vault_records").fetchone()[0]
            finally:
                conn.close()
        except (sqlite3.Error, ValueError, OSError):
            pass
    put("database_integrity",db_valid,"SQLite quick_check passed" if db_valid
        else "Database missing, unreadable or integrity check failed")
    if os.name!="nt" and db.exists():
        mode=stat.S_IMODE(db.stat().st_mode)
        put("database_permissions",mode & 0o077 == 0,
            "Database permissions restrict group/other access" if mode & 0o077 == 0
            else "Restrict SQLite database permissions (0600 recommended)")
    if vault_rows:
        phrase=os.getenv("BUGHUNT_VAULT_PASSPHRASE","")
        put("vault_unlock_available",len(phrase)>=20,
            "Vault unlock secret is configured" if len(phrase)>=20
            else "Encrypted vault records exist but no unlock passphrase is configured")
    passed=all(c["ok"] for c in checks)
    backup_count=0
    backup_dir=base/"backups"
    if backup_dir.is_dir():
        backup_count=sum(1 for p in backup_dir.glob("*.bhenc") if p.is_file() and not p.is_symlink())
    return {
        "profile":"local_single_operator",
        "local_secure_ready":passed,
        "public_deployment_supported":False,
        "checks":checks,
        "encrypted_backup_count":backup_count,
        "advisories":[
            "Backup presence does not prove recovery: verify archives independently with the backup CLI.",
            "Existing SQLite research tables remain plaintext; use OS full-disk encryption for sensitive records.",
            "This service is restricted to localhost; reverse-proxy or cloud deployment is NOT approved.",
            "No MFA, multi-tenant roles, or isolated remote workers have been implemented.",
        ],
    }

def main(argv=None):
    parser=argparse.ArgumentParser(description="Local secure workstation readiness; not an internet deployment validator")
    parser.add_argument("--strict",action="store_true",help="Return nonzero when local security checks fail")
    args=parser.parse_args(argv)
    report=inspect()
    print(json.dumps(report,indent=2))
    return 0 if not args.strict or report["local_secure_ready"] else 2

if __name__=="__main__":
    raise SystemExit(main())
