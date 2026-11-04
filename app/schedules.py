"""Program-scoped schedules for already-imported offline evidence. No live scan jobs."""
from __future__ import annotations
import time
from datetime import datetime, timezone
from . import operations

MIN_MINUTES = 15
MAX_MINUTES = 7 * 24 * 60

def migrate(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS offline_schedules(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      program_id INTEGER NOT NULL REFERENCES programs(id),
      interval_minutes INTEGER NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0,
      next_due_at INTEGER NOT NULL,
      last_status TEXT NOT NULL DEFAULT 'Never run'
    );
    CREATE INDEX IF NOT EXISTS idx_offline_schedules_due ON offline_schedules(enabled,next_due_at);
    CREATE TABLE IF NOT EXISTS offline_schedule_runs(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      schedule_id INTEGER NOT NULL REFERENCES offline_schedules(id),
      status TEXT NOT NULL,
      processed INTEGER NOT NULL DEFAULT 0,
      new_candidates INTEGER NOT NULL DEFAULT 0,
      run_at TEXT NOT NULL
    );
    """)

def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

def create(conn, program_id: int, minutes: int, confirmed: bool, now: int | None = None):
    if not confirmed:
        raise ValueError("Explicit approval required for local offline scheduling")
    if type(minutes) is not int or not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise ValueError("Interval must be 15–10080 minutes")
    p=conn.execute("SELECT * FROM programs WHERE id=?",(program_id,)).fetchone()
    if not p or not p["authorized"]:
        raise ValueError("Authorized program required")
    if operations.policy_due(p, operations.get_settings(conn)["policy_review_days"]):
        raise ValueError("Program policy review is overdue")
    stamp=int(time.time()) if now is None else now
    rid=conn.execute(
        "INSERT INTO offline_schedules(program_id,interval_minutes,enabled,next_due_at) VALUES(?,?,1,?)",
        (program_id,minutes,stamp)).lastrowid
    return {"id":rid,"program_id":program_id,"interval_minutes":minutes}

def pause(conn, schedule_id: int, program_id: int):
    row=conn.execute("UPDATE offline_schedules SET enabled=0,last_status='Paused by operator' "
                     "WHERE id=? AND program_id=?",(schedule_id,program_id))
    return row.rowcount == 1

def list_schedules(conn, program_id: int):
    return [dict(x) for x in conn.execute(
        "SELECT id,program_id,interval_minutes,enabled,next_due_at,last_status "
        "FROM offline_schedules WHERE program_id=? ORDER BY id DESC",(program_id,))]

def claim(conn, now: int | None = None):
    """Call with BEGIN IMMEDIATE; grants a single bounded due job."""
    stamp=int(time.time()) if now is None else now
    row=conn.execute(
        "SELECT * FROM offline_schedules WHERE enabled=1 AND next_due_at<=? "
        "ORDER BY next_due_at,id LIMIT 1",(stamp,)).fetchone()
    if not row:
        return None
    p=conn.execute("SELECT * FROM programs WHERE id=?",(row["program_id"],)).fetchone()
    next_due=stamp+row["interval_minutes"]*60
    if not p or not p["authorized"] or operations.policy_due(
        p, operations.get_settings(conn)["policy_review_days"]
    ):
        conn.execute("UPDATE offline_schedules SET enabled=0,last_status='Paused by policy' WHERE id=?",
                     (row["id"],))
        return {"id":row["id"],"program_id":row["program_id"],"paused":True,"artifact_ids":[]}
    conn.execute("UPDATE offline_schedules SET next_due_at=?,last_status='Claimed' WHERE id=?",
                 (next_due,row["id"]))
    ids=[r["id"] for r in conn.execute(
        "SELECT id FROM artifacts WHERE program_id=? AND status='Queued' ORDER BY id LIMIT 50",
        (row["program_id"],))]
    return {"id":row["id"],"program_id":row["program_id"],"paused":False,"artifact_ids":ids}

def finish(conn, job: dict, result: dict | None, status: str):
    processed=int((result or {}).get("processed",0))
    created=int((result or {}).get("new_findings",0))
    conn.execute("INSERT INTO offline_schedule_runs(schedule_id,status,processed,new_candidates,run_at) "
                 "VALUES(?,?,?,?,?)",(job["id"],status,processed,created,_timestamp()))
    conn.execute("UPDATE offline_schedules SET last_status=? WHERE id=?",(status,job["id"]))
    return {"schedule_id":job["id"],"status":status,"processed":processed,"new_findings":created}
