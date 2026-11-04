"""v4.0 offline authorization-policy reasoning over sanitized, role-labeled HAR observations.

Does not send network traffic, perform active authorization tests, infer ownership from
URLs, or conclude that a response status is proof of access to protected content.
"""
from __future__ import annotations

import re
import sqlite3
from collections import Counter

from . import appmap
from .engine import canonical_host, in_scope

RELATIONS = ('unspecified', 'owned', 'other', 'shared')
EXPECTATIONS = ('allow', 'deny')
POLICY_SOURCES = ('operator_defined', 'program_policy', 'test_plan')
ROLE_RE = re.compile(r'[A-Za-z0-9 _-]{1,32}\Z')
TEMPLATE_RE = re.compile(r'/[a-z0-9{}_-]*(?:/[a-z0-9{}_-]+)*\Z')


def migrate(conn):
    """Additive migration. v3.1 tables remain intact and existing observations survive."""
    conn.executescript('''
      CREATE TABLE IF NOT EXISTS authz_migration_meta (key TEXT PRIMARY KEY);
      CREATE TABLE IF NOT EXISTS authz_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        host TEXT NOT NULL,
        route_template TEXT NOT NULL,
        method TEXT NOT NULL,
        role_label TEXT NOT NULL,
        resource_relation TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        content_class TEXT NOT NULL,
        sample_count INTEGER NOT NULL,
        last_seen TEXT NOT NULL,
        UNIQUE(program_id,host,route_template,method,role_label,resource_relation,status_code,content_class)
      );
      CREATE INDEX IF NOT EXISTS idx_authz_observations_program ON authz_observations(program_id);
      CREATE TABLE IF NOT EXISTS authz_policies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        host TEXT NOT NULL,
        route_template TEXT NOT NULL,
        method TEXT NOT NULL,
        role_label TEXT NOT NULL,
        resource_relation TEXT NOT NULL,
        expectation TEXT NOT NULL,
        policy_source TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(program_id,host,route_template,method,role_label,resource_relation)
      );
      CREATE TABLE IF NOT EXISTS authz_review_cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        policy_id INTEGER NOT NULL REFERENCES authz_policies(id) ON DELETE CASCADE,
        observed_status INTEGER NOT NULL,
        content_class TEXT NOT NULL,
        sample_count INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'Needs Review',
        reviewer_notes TEXT NOT NULL DEFAULT '',
        first_seen TEXT NOT NULL,
        last_evaluated TEXT NOT NULL,
        UNIQUE(policy_id,observed_status,content_class)
      );
    ''')
    # Carry over legacy aggregates exactly once, labeled as unspecified ownership.
    migrated = conn.execute("SELECT 1 FROM authz_migration_meta WHERE key='from_v3_1'").fetchone()
    if not migrated:
        conn.execute('''INSERT OR IGNORE INTO authz_observations
            (program_id,host,route_template,method,role_label,resource_relation,
             status_code,content_class,sample_count,last_seen)
            SELECT program_id,host,route_template,method,role_label,'unspecified',
                   status_code,content_class,sample_count,last_seen
            FROM app_route_observations''')
        conn.execute("INSERT INTO authz_migration_meta(key) VALUES ('from_v3_1')")


def observe_import(conn, *, program_id: int, role: str, relation: str, records: list[dict],
                   allowed: list[str], excluded: list[str], timestamp: str) -> int:
    """Record only aggregate sanitized metadata after appmap.ingest() succeeds."""
    if relation not in RELATIONS:
        raise ValueError('Resource relationship must be unspecified, owned, other or shared')
    counts = Counter()
    for item in records:
        record, _ = appmap.normalized_record(item, allowed, excluded)
        if record is None:
            continue
        counts[(record['host'], record['route'], record['method'],
                record['status'], record['content_class'])] += 1
    for (host, route, method, status, content_class), count in counts.items():
        conn.execute('''INSERT INTO authz_observations
            (program_id,host,route_template,method,role_label,resource_relation,
             status_code,content_class,sample_count,last_seen)
            VALUES (?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(program_id,host,route_template,method,role_label,
                        resource_relation,status_code,content_class)
            DO UPDATE SET sample_count=sample_count+excluded.sample_count,
                          last_seen=excluded.last_seen''',
            (program_id, host, route, method, role, relation,
             status, content_class, count, timestamp))
    return sum(counts.values())


def validate_policy(*, host: str, route: str, method: str, role: str, relation: str,
                    expectation: str, source: str, allowed: list[str], excluded: list[str]):
    if not isinstance(host, str) or len(host) > 253:
        raise ValueError('Invalid hostname')
    try:
        exact_host = canonical_host(f'https://{host}')
    except (ValueError, TypeError) as e:
        raise ValueError('Invalid hostname') from e
    if exact_host != host.lower() or ':' in host or '/' in host:
        raise ValueError('Hostname must be a canonical exact hostname, without URL or port')
    if not in_scope(f'https://{exact_host}/', allowed, excluded):
        raise ValueError('Hostname is not in the program allowed scope')
    if not isinstance(route, str) or len(route) > 300 or not TEMPLATE_RE.fullmatch(route):
        raise ValueError('Use a sanitized mapped route, not a raw identifier or URL')
    if method not in appmap.METHODS:
        raise ValueError('Unsupported HTTP method')
    if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
        raise ValueError('Use a short synthetic role label')
    if relation not in RELATIONS or expectation not in EXPECTATIONS or source not in POLICY_SOURCES:
        raise ValueError('Invalid resource relation, expected decision or policy source')
    return exact_host


def save_policy(conn, *, program_id: int, host: str, route: str, method: str,
                role: str, relation: str, expectation: str, source: str,
                allowed: list[str], excluded: list[str], timestamp: str) -> int:
    host = validate_policy(host=host, route=route, method=method, role=role,
                           relation=relation, expectation=expectation, source=source,
                           allowed=allowed, excluded=excluded)
    # Only explicit mappings already observed in the selected program can become policy rules.
    found = conn.execute('''SELECT 1 FROM app_route_observations
        WHERE program_id=? AND host=? AND route_template=? AND method=? LIMIT 1''',
        (program_id, host, route, method)).fetchone()
    if not found:
        raise ValueError('Import an authorized observation for this host/route/method first')
    old = conn.execute('''SELECT id,expectation,policy_source FROM authz_policies
         WHERE program_id=? AND host=? AND route_template=? AND method=?
           AND role_label=? AND resource_relation=?''',
         (program_id, host, route, method, role, relation)).fetchone()
    conn.execute('''INSERT INTO authz_policies
       (program_id,host,route_template,method,role_label,resource_relation,
        expectation,policy_source,updated_at)
       VALUES (?,?,?,?,?,?,?,?,?)
       ON CONFLICT(program_id,host,route_template,method,role_label,resource_relation)
       DO UPDATE SET expectation=excluded.expectation,
                     policy_source=excluded.policy_source,updated_at=excluded.updated_at''',
       (program_id, host, route, method, role, relation, expectation, source, timestamp))
    row = conn.execute('''SELECT id FROM authz_policies
         WHERE program_id=? AND host=? AND route_template=? AND method=?
           AND role_label=? AND resource_relation=?''',
         (program_id, host, route, method, role, relation)).fetchone()
    if old and (old['expectation'] != expectation or old['policy_source'] != source):
        conn.execute('DELETE FROM authz_review_cases WHERE policy_id=?',(row['id'],))
    return row['id']


def evaluate(conn, *, program_id: int, timestamp: str, allowed: list[str], excluded: list[str]):
    """Create *candidate* review cases only for explicit deny + 2xx JSON records.

    Even JSON 200 may be an error object or a simulated response. Validation is mandatory.
    """
    rules = [dict(r) for r in conn.execute('''SELECT * FROM authz_policies
         WHERE program_id=? ORDER BY id''', (program_id,))]
    candidates, inconclusive, consistent, unobserved, revoked_scope = [], [], 0, 0, 0
    for rule in rules:
        if not in_scope(f"https://{rule['host']}/", allowed, excluded):
            revoked_scope += 1
            continue
        observations = [dict(r) for r in conn.execute('''SELECT status_code,content_class,sample_count
            FROM authz_observations
            WHERE program_id=? AND host=? AND route_template=? AND method=?
                  AND role_label=? AND resource_relation=?''',
            (program_id, rule['host'], rule['route_template'], rule['method'],
             rule['role_label'], rule['resource_relation']))]
        if not observations:
            unobserved += 1
            continue
        for obs in observations:
            status, content = obs['status_code'], obs['content_class']
            item = {'policy_id':rule['id'],'host':rule['host'],
                    'route':rule['route_template'],'method':rule['method'],
                    'role_label':rule['role_label'],
                    'resource_relation':rule['resource_relation'],
                    'expected':rule['expectation'],'status':status,
                    'content_class':content,'samples':obs['sample_count']}
            if rule['expectation']=='deny' and status in (200,201,202) and content=='JSON':
                conn.execute('''INSERT INTO authz_review_cases
                     (program_id,policy_id,observed_status,content_class,sample_count,
                      first_seen,last_evaluated) VALUES (?,?,?,?,?,?,?)
                     ON CONFLICT(policy_id,observed_status,content_class)
                     DO UPDATE SET sample_count=excluded.sample_count,
                                   last_evaluated=excluded.last_evaluated''',
                     (program_id,rule['id'],status,content,obs['sample_count'],timestamp,timestamp))
                case = conn.execute('''SELECT id,state,reviewer_notes FROM authz_review_cases
                     WHERE policy_id=? AND observed_status=? AND content_class=?''',
                     (rule['id'],status,content)).fetchone()
                item.update({'case_id':case['id'],'state':case['state'],
                             'reason':'A JSON success status was observed where the manually declared rule expects denial. This is not proof that protected data was returned.'})
                candidates.append(item)
            elif (rule['expectation']=='deny' and status in (401,403)) or (
                 rule['expectation']=='allow' and status in (200,201,202) and content=='JSON'):
                consistent += 1
            else:
                item['reason'] = ('Status or content type does not establish an access-control result; '
                                  'HTML 200 can be a login page, and 404/redirects may hide access decisions.')
                inconclusive.append(item)
    return {'program_id':program_id,'rules_count':len(rules),'candidate_count':len(candidates),
            'consistent_observations':consistent,'inconclusive':inconclusive[:200],
            'unobserved_rules':unobserved,'revoked_scope_rules':revoked_scope,'candidates':candidates[:200],
            'disclaimer':'Candidates are offline policy/response contradictions, not confirmed IDORs. Status-only evidence cannot establish data access; manual review is required.'}


def get_policy_rules(conn, program_id: int):
    return [dict(r) for r in conn.execute('''SELECT id,host,route_template,method,role_label,
         resource_relation,expectation,policy_source,updated_at FROM authz_policies
         WHERE program_id=? ORDER BY id DESC''',(program_id,))]


def review_case(conn, *, program_id: int, case_id: int, state: str, notes: str):
    if state not in ('Needs Review','Dismissed','Validated'):
        raise ValueError('Invalid review status')
    if state == 'Validated' and len(notes.strip()) < 40:
        raise ValueError('Validation requires at least 40 characters of independent evidence notes')
    result = conn.execute('''UPDATE authz_review_cases SET state=?, reviewer_notes=?
         WHERE id=? AND program_id=?''', (state,notes[:3000],case_id,program_id))
    if not result.rowcount:
        raise LookupError('Authorization case not found')
    return {'case_id':case_id,'state':state}
