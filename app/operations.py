"""Local-first workflow orchestration and notifications.

Only sanitized, already imported evidence is processed. No website scanning.
All database mutations are performed in the caller's transaction.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def migrate(c) -> None:
    c.executescript('''
    CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      kind TEXT NOT NULL, level TEXT NOT NULL, title TEXT NOT NULL,
      description TEXT NOT NULL, finding_id INTEGER,
      is_read INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
      dedupe_key TEXT NOT NULL UNIQUE
    );
    CREATE TABLE IF NOT EXISTS agent_runs (
      id INTEGER PRIMARY KEY AUTOINCREMENT, trigger_kind TEXT NOT NULL,
      status TEXT NOT NULL, processed INTEGER NOT NULL, created INTEGER NOT NULL,
      duplicates INTEGER NOT NULL, blocked INTEGER NOT NULL,
      duration_ms INTEGER NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS workspace_settings (
      key TEXT PRIMARY KEY, value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS policy_snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      program_id INTEGER NOT NULL REFERENCES programs(id),
      policy_digest TEXT NOT NULL, scope_digest TEXT NOT NULL,
      review_note TEXT NOT NULL, reviewed_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS report_gate (
      finding_id INTEGER PRIMARY KEY REFERENCES findings(id),
      scope_verified INTEGER NOT NULL DEFAULT 0,
      evidence_verified INTEGER NOT NULL DEFAULT 0,
      impact_verified INTEGER NOT NULL DEFAULT 0,
      redacted INTEGER NOT NULL DEFAULT 0,
      external_reference TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL
    );
    ''')
    c.execute("INSERT OR IGNORE INTO workspace_settings(key,value) VALUES('auto_process','false')")
    c.execute("INSERT OR IGNORE INTO workspace_settings(key,value) VALUES('notify_on_new','true')")
    c.execute("INSERT OR IGNORE INTO workspace_settings(key,value) VALUES('watch_inbox','false')")
    c.execute("INSERT OR IGNORE INTO workspace_settings(key,value) VALUES('policy_review_days','30')")


def get_settings(c) -> dict:
    s = {r['key']: r['value'] for r in c.execute('SELECT key,value FROM workspace_settings')}
    return {
        'auto_process': s.get('auto_process') == 'true',
        'notify_on_new': s.get('notify_on_new') == 'true',
        'watch_inbox': s.get('watch_inbox') == 'true',
        'policy_review_days': int(s.get('policy_review_days', '30')),
        'mode': 'offline-worker-with-opt-in-live-review',
    }


def save_settings(c, auto_process: bool, notify_on_new: bool, policy_review_days: int, watch_inbox: bool = False) -> dict:
    if not 7 <= policy_review_days <= 365:
        raise ValueError('Policy review frequency must be between 7 and 365 days')
    for k, val in {'auto_process': str(auto_process).lower(),
                   'notify_on_new': str(notify_on_new).lower(),
                   'watch_inbox': str(watch_inbox).lower(),
                   'policy_review_days': str(policy_review_days)}.items():
        c.execute('INSERT INTO workspace_settings(key,value) VALUES (?,?) '
                  'ON CONFLICT(key) DO UPDATE SET value=excluded.value', (k, val))
    return get_settings(c)


def alert(c, *, kind: str, level: str, title: str, description: str,
          dedupe_key: str, finding_id: int | None = None) -> None:
    c.execute('''INSERT OR IGNORE INTO notifications
      (kind,level,title,description,finding_id,is_read,created_at,dedupe_key)
      VALUES (?,?,?,?,?,0,?,?)''',
      (kind[:40], level[:16], title[:140], description[:320], finding_id,
       now(), dedupe_key[:200]))


def snapshot_policy(c, program_id: int, review_note: str) -> dict:
    """Manual attestation based on the CURRENT locally recorded program policy.

    This is not an independent claim that the external policy has been checked.
    """
    p = c.execute('SELECT * FROM programs WHERE id=?', (program_id,)).fetchone()
    if p is None:
        raise ValueError('Program not found')
    if len(review_note.strip()) < 15:
        raise ValueError('Enter a meaningful note stating what you reviewed')
    policy = json.dumps({'url': p['policy_url'], 'automation': p['automation_policy'],
                         'notes': p['policy_notes']}, sort_keys=True)
    scope = json.dumps({'allowed': json.loads(p['allowed_hosts']),
                        'excluded': json.loads(p['excluded_hosts'])}, sort_keys=True)
    pd = hashlib.sha256(policy.encode()).hexdigest()
    sd = hashlib.sha256(scope.encode()).hexdigest()
    c.execute('INSERT INTO policy_snapshots(program_id,policy_digest,scope_digest,review_note,reviewed_at) '
              'VALUES (?,?,?,?,?)', (program_id, pd, sd, review_note.strip()[:1000], now()))
    c.execute('UPDATE programs SET policy_checked_at=? WHERE id=?', (now(), program_id))
    return {'program_id': program_id, 'reviewed_at': now(), 'policy_digest': pd[:12], 'scope_digest': sd[:12]}


def policy_due(program, days: int = 30) -> bool:
    if program['platform'] == 'Local Demo':
        return False
    stamp = program['policy_checked_at']
    if not stamp:
        return True
    try:
        previous = datetime.fromisoformat(stamp)
        if previous.tzinfo is None:
            previous = previous.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - previous > timedelta(days=days)
    except (ValueError, TypeError):
        return True


def policy_reminders(c) -> int:
    settings = get_settings(c)
    due = 0
    for p in c.execute('SELECT * FROM programs WHERE authorized=1'):
        if policy_due(p, settings['policy_review_days']):
            due += 1
            # One reminder per date; unread older alerts remain in inbox.
            alert(c, kind='policy', level='Warning', title='Program policy review due',
                  description=f'Recheck the official rules and scope for {p["name"]} before relying on cached information.',
                  dedupe_key=f'policy:{p["id"]}:{datetime.now(timezone.utc).date()}')
    return due


def category(kind: str) -> str:
    if kind.startswith('header.') or kind.startswith('cookie.'):
        return 'HTTP configuration'
    if kind.startswith('code.'):
        return 'Source review'
    if kind.startswith('semgrep.'):
        return 'Static analysis'
    if kind.startswith('sarif.'):
        return 'Static analysis'
    return 'Other'


def correlations(c) -> list[dict]:
    """Group independent observations by program + hostname + broad category.

    Correlated does not imply common root cause or confirmed exploitability.
    """
    buckets = {}
    for f in c.execute('''SELECT f.id,f.program_id,f.asset,f.kind,f.status,p.name program_name
        FROM findings f JOIN programs p ON p.id=f.program_id'''):
        host = (urlsplit(f['asset']).hostname or f['asset']).lower()
        key = (f['program_id'], host, category(f['kind']))
        bucket = buckets.setdefault(key, {'program_id': f['program_id'],
            'program_name': f['program_name'], 'host': host, 'category': key[2],
            'findings': [], 'unreviewed': 0})
        bucket['findings'].append(f['id'])
        if f['status'] == 'Needs Review':
            bucket['unreviewed'] += 1
    return sorted((dict(v, count=len(v['findings'])) for v in buckets.values() if len(v['findings']) >= 2),
                  key=lambda x: (-x['unreviewed'], -x['count']))[:100]


def digest(c) -> dict:
    return {
        'new_candidates': c.execute("SELECT count(*) n FROM findings WHERE status='Needs Review'").fetchone()['n'],
        'confirmed': c.execute("SELECT count(*) n FROM findings WHERE status='Confirmed'").fetchone()['n'],
        'report_drafts': c.execute("SELECT count(*) n FROM findings WHERE status IN ('Needs Review','Confirmed')").fetchone()['n'],
        'queued': c.execute("SELECT count(*) n FROM artifacts WHERE status='Queued'").fetchone()['n'],
        'unread': c.execute('SELECT count(*) n FROM notifications WHERE is_read=0').fetchone()['n'],
        'policy_due': sum(policy_due(p, get_settings(c)['policy_review_days']) for p in c.execute('SELECT * FROM programs WHERE authorized=1')),
        'last_run': dict(row) if (row := c.execute('SELECT * FROM agent_runs ORDER BY id DESC LIMIT 1').fetchone()) else None,
    }
