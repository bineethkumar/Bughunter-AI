"""v4.2: offline collaboration ledger for researcher-supplied abstract case labels.

No target requests, exploit planning, raw traffic, credentials or external submissions.
Sources remain separate references; all derived analysis is explicitly unverified.
"""
from __future__ import annotations

import re

CATEGORIES = frozenset({'authorization', 'session', 'workflow', 'configuration', 'other'})
STATES = frozenset({'Open', 'In Review', 'Closed'})
SOURCES = {'authz_case': 'authz_review_cases', 'behavior_case': 'behavior_cases', 'finding': 'findings'}
AGENTS = frozenset({'authorization', 'behavior', 'correlation', 'triage', 'human'})
NOTE_TYPES = frozenset({'observation', 'counterevidence', 'hypothesis', 'review'})
CODES = frozenset({'policy_mismatch', 'session_transition', 'workflow_transition', 'passive_signal',
                   'shared_program', 'cross_source', 'review_needed', 'human_note', 'caution'})
LABEL = re.compile(r'[a-z][a-z0-9_]{0,31}\Z')
TITLES = re.compile(r'[A-Za-z0-9 _.,():-]{4,80}\Z')
BAD_NOTES = re.compile(r'https?://|\bwww\.|\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b|\b(?:Bearer|Authorization|Cookie|Set-Cookie|password|token|secret|api_key)\b|\b(?:\d{1,3}\.){3}\d{1,3}\b', re.I)


def migrate(conn):
    conn.executescript('''
      CREATE TABLE IF NOT EXISTS research_cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        title TEXT NOT NULL, category TEXT NOT NULL, resource_tag TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'Open', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_research_cases_program ON research_cases(program_id);
      CREATE TABLE IF NOT EXISTS research_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES research_cases(id) ON DELETE CASCADE,
        source_kind TEXT NOT NULL, source_id INTEGER NOT NULL, linked_at TEXT NOT NULL,
        UNIQUE(case_id,source_kind,source_id)
      );
      CREATE TABLE IF NOT EXISTS research_notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES research_cases(id) ON DELETE CASCADE,
        agent TEXT NOT NULL, note_type TEXT NOT NULL, code TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS research_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER NOT NULL REFERENCES research_cases(id) ON DELETE CASCADE,
        action TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL
      );
    ''')


def _tag(v, field):
    if not isinstance(v, str) or not LABEL.fullmatch(v):
        raise ValueError(f'{field} must be a short lowercase abstract tag, not a real identifier')
    return v


def _notes(v, field='note', *, allow_blank=False):
    if not isinstance(v, str) or len(v) > 700 or (not allow_blank and len(v.strip()) < 8):
        raise ValueError(f'{field} must be 8–700 characters')
    if BAD_NOTES.search(v) or any(ord(c) < 32 and c not in '\n\t' for c in v):
        raise ValueError(f'{field} must not contain URLs, personal data, tokens or credentials')
    return v.strip()


def _case(conn, program_id, case_id):
    row = conn.execute('SELECT * FROM research_cases WHERE id=? AND program_id=?', (case_id, program_id)).fetchone()
    if not row:
        raise LookupError('Research case not found in this program')
    return dict(row)


def _event(conn, case_id, action, detail, timestamp):
    conn.execute('INSERT INTO research_events(case_id,action,detail,created_at) VALUES (?,?,?,?)',
                 (case_id, action, detail[:140], timestamp))


def create_case(conn, *, program_id, title, category, resource_tag, timestamp):
    if not isinstance(title, str) or not TITLES.fullmatch(title) or BAD_NOTES.search(title):
        raise ValueError('Title must be 4–80 plain characters without URLs or secrets')
    if category not in CATEGORIES:
        raise ValueError('Unknown case category')
    _tag(resource_tag, 'resource_tag')
    cur = conn.execute('''INSERT INTO research_cases(program_id,title,category,resource_tag,created_at,updated_at)
       VALUES (?,?,?,?,?,?)''', (program_id,title,category,resource_tag,timestamp,timestamp))
    _event(conn,cur.lastrowid,'created','Case created from operator-supplied abstract labels',timestamp)
    return {'case_id':cur.lastrowid, 'state':'Open'}


def _source(conn, program_id, source_kind, source_id):
    if source_kind not in SOURCES or type(source_id) is not int or source_id < 1:
        raise ValueError('Unsupported source type or source ID')
    table = SOURCES[source_kind]
    row = conn.execute(f'SELECT id FROM {table} WHERE id=? AND program_id=?',(source_id,program_id)).fetchone()
    if row is None:
        raise LookupError('Evidence reference not found in the selected program')
    return {'kind':source_kind,'id':source_id}


def available_sources(conn, program_id, limit=100):
    # Only previously derived metadata/candidates; never raw HAR events or secrets.
    rows=[]
    for kind, table in SOURCES.items():
        for r in conn.execute(f'SELECT id FROM {table} WHERE program_id=? ORDER BY id DESC LIMIT ?', (program_id,limit)):
            rows.append({'kind':kind,'id':r['id'],'label':f'{kind.replace("_", " ")} #{r["id"]}'})
    return rows[:limit*3]


def link_source(conn, *, program_id, case_id, source_kind, source_id, timestamp):
    case = _case(conn,program_id,case_id)
    _source(conn, program_id, source_kind, source_id)
    before = conn.total_changes
    conn.execute('''INSERT OR IGNORE INTO research_links(case_id,source_kind,source_id,linked_at) VALUES (?,?,?,?)''',
                 (case_id,source_kind,source_id,timestamp))
    changed = conn.total_changes > before
    if changed:
        _event(conn,case_id,'evidence_linked',f'{source_kind} #{source_id} referenced (not copied)',timestamp)
        conn.execute('UPDATE research_cases SET updated_at=? WHERE id=?',(timestamp,case_id))
    return {'case_id':case['id'],'linked':changed,'source_kind':source_kind,'source_id':source_id}


def add_note(conn, *, program_id, case_id, agent, note_type, code, note, timestamp):
    _case(conn,program_id,case_id)
    if agent not in AGENTS or note_type not in NOTE_TYPES or code not in CODES:
        raise ValueError('Agent, note type and code must use documented values')
    if agent != 'human':
        raise ValueError('Only the application can add automatic agent notes')
    if code != 'human_note':
        raise ValueError('Human notes must use human_note')
    clean=_notes(note)
    cur=conn.execute('''INSERT INTO research_notes(case_id,agent,note_type,code,note,created_at)
          VALUES (?,?,?,?,?,?)''',(case_id,agent,note_type,code,clean,timestamp))
    _event(conn,case_id,'human_note',f'Human {note_type} note #{cur.lastrowid}',timestamp)
    return {'note_id':cur.lastrowid}


def analyze(conn, *, program_id, case_id, timestamp):
    case=_case(conn,program_id,case_id)
    links = [dict(x) for x in conn.execute('SELECT * FROM research_links WHERE case_id=? ORDER BY id',(case_id,))]
    kinds={l['source_kind'] for l in links if _source_exists(conn,program_id,l)}
    notes=[]
    if 'authz_case' in kinds:
        notes.append(('authorization','observation','policy_mismatch','An authorization review candidate is linked; actual access is unverified.'))
    if 'behavior_case' in kinds:
        notes.append(('behavior','observation','session_transition' if case['category']=='session' else 'workflow_transition',
                     'A behavior review candidate is linked; outcomes are operator-labeled and unverified.'))
    if 'finding' in kinds:
        notes.append(('triage','observation','passive_signal','A passive finding is linked; it does not establish exploitability.'))
    if len(kinds)>1:
        notes.append(('correlation','hypothesis','cross_source',
                     'More than one source class is linked. This is a reference correlation, not independent confirmation.'))
    notes.append(('triage','review','review_needed','Human validation and current program policy review are required before disclosure.'))
    # Replace only automatic notes, preserve human notes + their audit entries.
    conn.execute("DELETE FROM research_notes WHERE case_id=? AND agent!='human'",(case_id,))
    for agent,typ,code,comment in notes:
        conn.execute('''INSERT INTO research_notes(case_id,agent,note_type,code,note,created_at)
                        VALUES(?,?,?,?,?,?)''',(case_id,agent,typ,code,comment,timestamp))
    _event(conn,case_id,'analyzed',f'{len(kinds)} available source categories, {len(notes)} derived notes',timestamp)
    conn.execute('UPDATE research_cases SET updated_at=? WHERE id=?',(timestamp,case_id))
    return {'case_id':case_id,'source_classes':sorted(kinds),'notes_generated':len(notes),
            'disclaimer':'Agents summarize linked metadata only. These are unverified signals; no real vulnerability, causal chain, or exploit has been verified.'}


def _source_exists(conn, program_id, link):
    try:
        _source(conn,program_id,link['source_kind'],link['source_id'])
        return True
    except (LookupError,ValueError):
        return False


def change_state(conn, *, program_id, case_id, state, review_note, timestamp):
    case=_case(conn,program_id,case_id)
    if state not in STATES:
        raise ValueError('Invalid research case state')
    if state in ('In Review','Closed') and len(review_note.strip()) < 40:
        raise ValueError('A review decision needs at least 40 characters of independent human notes')
    clean=_notes(review_note, 'review_note', allow_blank=state=='Open')
    conn.execute('UPDATE research_cases SET state=?,updated_at=? WHERE id=?',(state,timestamp,case_id))
    if clean:
        add_note(conn,program_id=program_id,case_id=case_id,agent='human',note_type='review',code='human_note',note=clean,timestamp=timestamp)
    _event(conn,case_id,'state_changed',f'{case["state"]} → {state}',timestamp)
    return {'case_id':case_id,'state':state}


def list_cases(conn,program_id):
    return [dict(x) for x in conn.execute('''SELECT c.*,
        (SELECT count(*) FROM research_links l WHERE l.case_id=c.id) evidence_count,
        (SELECT count(*) FROM research_notes n WHERE n.case_id=c.id) note_count
        FROM research_cases c WHERE c.program_id=? ORDER BY c.updated_at DESC,c.id DESC LIMIT 200''',(program_id,))]


def get_case(conn, *, program_id, case_id):
    case=_case(conn,program_id,case_id)
    case['links']=[dict(x) for x in conn.execute('SELECT id,source_kind,source_id,linked_at FROM research_links WHERE case_id=? ORDER BY id',(case_id,))]
    for link in case['links']:
        link['exists'] = _source_exists(conn,program_id,link)
    case['notes']=[dict(x) for x in conn.execute('SELECT * FROM research_notes WHERE case_id=? ORDER BY id',(case_id,))]
    case['timeline']=[dict(x) for x in conn.execute('SELECT * FROM research_events WHERE case_id=? ORDER BY id DESC LIMIT 100',(case_id,))]
    return case
