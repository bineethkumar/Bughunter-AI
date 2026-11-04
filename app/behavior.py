"""Offline session and business-workflow reasoning over operator-attested abstract events.

This module makes no HTTP requests. It does not accept cookies, session tokens, raw
requests, URLs, personal data or response bodies. It outputs unverified review leads.
"""
from __future__ import annotations

import re
from collections import Counter

ROLE_RE = re.compile(r'[A-Za-z0-9 _-]{1,32}\Z')
TOKEN_RE = re.compile(r'[a-z][a-z0-9_]{0,31}\Z')
SESSION_ACTIONS = frozenset({'login', 'logout', 'protected_read', 'expire'})
WORKFLOW_ACTIONS = frozenset({'request', 'approve', 'fulfill', 'cancel', 'refund', 'update', 'submit', 'complete'})
OUTCOMES = frozenset({'allowed', 'denied', 'unknown'})
SOURCES = frozenset({'server_response', 'browser_ui', 'manual_note'})
RELATIONS = frozenset({'self', 'other', 'shared', 'unspecified'})
REVIEW_STATES = frozenset({'Needs Review', 'Dismissed', 'Validated'})
MAX_EVENTS = 120
EVENT_FIELDS = frozenset({'kind', 'session_label', 'actor_label', 'action', 'outcome',
                          'evidence_source', 'resource_relation', 'workflow_name',
                          'from_state', 'to_state'})


def migrate(conn):
    conn.executescript('''
      CREATE TABLE IF NOT EXISTS behavior_batches (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        scenario_label TEXT NOT NULL, total_events INTEGER NOT NULL, created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS behavior_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        batch_id INTEGER NOT NULL REFERENCES behavior_batches(id),
        event_order INTEGER NOT NULL, kind TEXT NOT NULL,
        session_label TEXT NOT NULL, actor_label TEXT NOT NULL,
        action TEXT NOT NULL, outcome TEXT NOT NULL,
        evidence_source TEXT NOT NULL, resource_relation TEXT NOT NULL,
        workflow_name TEXT NOT NULL, from_state TEXT NOT NULL, to_state TEXT NOT NULL,
        UNIQUE(batch_id,event_order)
      );
      CREATE INDEX IF NOT EXISTS idx_behavior_batch ON behavior_events(batch_id);
      CREATE TABLE IF NOT EXISTS behavior_policies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        workflow_name TEXT NOT NULL, role_label TEXT NOT NULL,
        action TEXT NOT NULL, from_state TEXT NOT NULL, to_state TEXT NOT NULL,
        expected TEXT NOT NULL, source TEXT NOT NULL, updated_at TEXT NOT NULL,
        UNIQUE(program_id,workflow_name,role_label,action,from_state,to_state)
      );
      CREATE TABLE IF NOT EXISTS behavior_cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        event_id INTEGER NOT NULL REFERENCES behavior_events(id),
        check_code TEXT NOT NULL, policy_id INTEGER REFERENCES behavior_policies(id),
        state TEXT NOT NULL DEFAULT 'Needs Review',
        reviewer_notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
        UNIQUE(event_id,check_code)
      );
    ''')


def validate_role(value, field):
    if not isinstance(value, str) or not ROLE_RE.fullmatch(value):
        raise ValueError(f'{field}: use a short synthetic label (letters, digits, spaces, _ or -)')
    return value


def validate_token(value, field):
    if not isinstance(value, str) or not TOKEN_RE.fullmatch(value):
        raise ValueError(f'{field}: use a lowercase abstract identifier (a-z, 0-9, _)')
    return value


def validate_event(item):
    if not isinstance(item, dict) or set(item) != EVENT_FIELDS:
        raise ValueError('Only the documented abstract event fields are accepted; no raw HAR/URL/secret fields')
    if item['kind'] not in ('session', 'workflow'):
        raise ValueError('Unsupported event kind')
    if item['outcome'] not in OUTCOMES or item['evidence_source'] not in SOURCES:
        raise ValueError('Unsupported outcome or evidence source')
    if item['resource_relation'] not in RELATIONS:
        raise ValueError('Invalid relationship')
    validate_role(item['session_label'], 'session_label')
    validate_role(item['actor_label'], 'actor_label')
    if item['kind'] == 'session':
        if item['action'] not in SESSION_ACTIONS:
            raise ValueError('Invalid session action')
        if any(item[k] != '' for k in ('workflow_name', 'from_state', 'to_state')):
            raise ValueError('Session events do not accept workflow fields')
    else:
        if item['action'] not in WORKFLOW_ACTIONS:
            raise ValueError('Invalid workflow action')
        for k in ('workflow_name', 'from_state', 'to_state'):
            validate_token(item[k], k)
    return item


def ingest(conn, *, program_id, scenario_label, events, timestamp):
    validate_role(scenario_label, 'scenario_label')
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS:
        raise ValueError(f'Provide between 1 and {MAX_EVENTS} abstract events')
    validated = [validate_event(item) for item in events]
    cur = conn.execute('''INSERT INTO behavior_batches(program_id,scenario_label,total_events,created_at)
          VALUES (?,?,?,?)''', (program_id, scenario_label, len(validated), timestamp))
    batch_id = cur.lastrowid
    for i, e in enumerate(validated):
        conn.execute('''INSERT INTO behavior_events
           (batch_id,event_order,kind,session_label,actor_label,action,outcome,evidence_source,
            resource_relation,workflow_name,from_state,to_state)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
           (batch_id, i, e['kind'], e['session_label'], e['actor_label'], e['action'],
            e['outcome'], e['evidence_source'], e['resource_relation'],
            e['workflow_name'], e['from_state'], e['to_state']))
    return {'batch_id':batch_id, 'accepted':len(validated),
            'message':'Only abstract labels and attested outcomes were saved; no raw evidence or tokens.'}


def save_policy(conn, *, program_id, workflow_name, role_label, action,
                from_state, to_state, expected, source, timestamp):
    for key, value in (('workflow_name', workflow_name), ('from_state', from_state), ('to_state', to_state)):
        validate_token(value, key)
    validate_role(role_label, 'role_label')
    if action not in WORKFLOW_ACTIONS or expected not in ('allow', 'deny') or source not in (
        'operator_defined', 'program_policy', 'test_plan'):
        raise ValueError('Invalid action, expected result or policy source')
    key = (program_id, workflow_name, role_label, action, from_state, to_state)
    old = conn.execute('''SELECT id, expected, source FROM behavior_policies
       WHERE program_id=? AND workflow_name=? AND role_label=? AND action=?
         AND from_state=? AND to_state=?''', key).fetchone()
    if old and (old['expected'] != expected or old['source'] != source):
        conn.execute('DELETE FROM behavior_cases WHERE policy_id=?', (old['id'],))
    conn.execute('''INSERT INTO behavior_policies
        (program_id,workflow_name,role_label,action,from_state,to_state,expected,source,updated_at)
        VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(program_id,workflow_name,role_label,action,from_state,to_state)
        DO UPDATE SET expected=excluded.expected,source=excluded.source,updated_at=excluded.updated_at''',
        (*key, expected, source, timestamp))
    return conn.execute('''SELECT id FROM behavior_policies WHERE program_id=? AND workflow_name=?
       AND role_label=? AND action=? AND from_state=? AND to_state=?''', key).fetchone()['id']


def get_policies(conn, program_id):
    return [dict(r) for r in conn.execute('SELECT * FROM behavior_policies WHERE program_id=? ORDER BY id', (program_id,))]


def get_batches(conn, program_id):
    return [dict(r) for r in conn.execute('SELECT * FROM behavior_batches WHERE program_id=? ORDER BY id DESC LIMIT 40', (program_id,))]


def _case(conn, program_id, event_id, check_code, policy_id, timestamp):
    conn.execute('''INSERT OR IGNORE INTO behavior_cases(program_id,event_id,check_code,policy_id,created_at)
      VALUES (?,?,?,?,?)''', (program_id, event_id, check_code, policy_id, timestamp))
    return conn.execute('SELECT id,state FROM behavior_cases WHERE event_id=? AND check_code=?',
                        (event_id, check_code)).fetchone()


def evaluate(conn, *, program_id, timestamp):
    """Check only manually labeled observations; candidates do not prove vulnerabilities."""
    events = [dict(r) for r in conn.execute('''SELECT e.*,b.program_id,b.scenario_label FROM behavior_events e
      JOIN behavior_batches b ON b.id=e.batch_id WHERE b.program_id=?
      ORDER BY b.id,e.event_order''', (program_id,))]
    policies = get_policies(conn, program_id)
    rules = {(p['workflow_name'], p['role_label'], p['action'], p['from_state'], p['to_state']):p
             for p in policies}
    sessions = {}
    candidates, inconclusive = [], []
    stats = Counter()
    for e in events:
        stream = (e['batch_id'], e['session_label'])
        state = sessions.setdefault(stream, {'phase':'unknown', 'actor':None})
        code = None
        policy_id = None
        server_allowed = e['evidence_source'] == 'server_response' and e['outcome'] == 'allowed'
        if e['kind'] == 'session':
            if e['action'] == 'login':
                if server_allowed:
                    state.update(phase='authenticated', actor=e['actor_label'])
                else:
                    state.update(phase='unknown', actor=None)
            elif e['action'] in ('logout', 'expire'):
                if server_allowed:
                    state.update(phase='terminated', actor=None)
                else:
                    state.update(phase='unknown', actor=None)
            elif e['action'] == 'protected_read':
                if server_allowed and state['phase'] == 'terminated':
                    code = 'possible_post_logout_access'
                elif server_allowed and state['phase'] == 'authenticated' and e['resource_relation'] == 'other':
                    code = 'possible_cross_account_access'
                elif not server_allowed:
                    inconclusive.append({'event_id':e['id'], 'reason':'Denied, UI-only or unknown data is not proof of protected access'})
        else:
            key = (e['workflow_name'], e['actor_label'], e['action'], e['from_state'], e['to_state'])
            rule = rules.get(key)
            if not rule:
                stats['no_matching_rule'] += 1
            elif rule['expected'] == 'deny' and server_allowed:
                code, policy_id = 'possible_workflow_policy_mismatch', rule['id']
            elif rule['expected'] == 'allow' and e['outcome'] == 'denied':
                inconclusive.append({'event_id':e['id'], 'reason':'Denied expected-allow transition is not necessarily a security flaw'})
        if code:
            record = _case(conn, program_id, e['id'], code, policy_id, timestamp)
            candidates.append({'case_id':record['id'], 'state':record['state'], 'check_code':code,
                               'batch_id':e['batch_id'], 'scenario_label':e['scenario_label'],
                               'event_order':e['event_order'], 'actor_label':e['actor_label'],
                               'action':e['action'], 'outcome':e['outcome'],
                               'resource_relation':e['resource_relation'],
                               'workflow_name':e['workflow_name'],
                               'from_state':e['from_state'], 'to_state':e['to_state']})
    return {'program_id':program_id, 'events_evaluated':len(events), 'policy_count':len(policies),
            'candidate_count':len(candidates), 'candidates':candidates,
            'inconclusive':inconclusive[:100], 'no_matching_rule':stats['no_matching_rule'],
            'disclaimer':'All events are operator-labeled. Status/outcome labels cannot establish access, impact, or exploitability.'}


def review(conn, *, program_id, case_id, state, notes):
    if state not in REVIEW_STATES:
        raise ValueError('Invalid review state')
    if state == 'Validated' and len(notes.strip()) < 40:
        raise ValueError('Independent verification requires at least 40 characters of reviewer notes')
    row = conn.execute('SELECT id FROM behavior_cases WHERE program_id=? AND id=?',
                       (program_id, case_id)).fetchone()
    if not row:
        raise LookupError('Review case not found')
    conn.execute('UPDATE behavior_cases SET state=?,reviewer_notes=? WHERE id=?',
                 (state, notes[:3000], case_id))
    return {'case_id':case_id,'state':state}
