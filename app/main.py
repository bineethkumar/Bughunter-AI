"""BugHunt AI: localhost-only research workstation with optional authorized read-only HTTPS reviews."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .engine import canonical_host, extract, fingerprint, in_scope, report_text
from .llm import is_enabled, local_review
from . import platforms, operations, live, appmap, authz, behavior, research, security, vault, intelligence, tool_exports, schedules, readiness
from . import application_model, reasoning, release_eval, lab_browser_bridge, lab_authz_review

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv('BUGHUNT_DATA_DIR', str(ROOT.parent / 'data'))).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
if os.name != 'nt':
    DATA_DIR.chmod(0o700)
DB = DATA_DIR / 'bughunt.sqlite3'

app = FastAPI(title='BugHunt AI — Authorized Security Research', docs_url='/api/docs', redoc_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['localhost', '127.0.0.1', 'testserver', '[::1]'])
app.mount('/static', StaticFiles(directory=str(ROOT / 'static')), name='static')

@app.middleware('http')
async def security_headers(request, call_next):
    # Never accept a bare session cookie as authorization for cross-site writes.
    denied = (PlainTextResponse('Local access only', status_code=403)
              if not security.loopback_client(request) else security.enforce(request, ROOT / 'static'))
    if denied is None and request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        origin = request.headers.get('origin', '')
        if origin and origin not in ('http://localhost:8000', 'http://127.0.0.1:8000'):
            denied = PlainTextResponse('Cross-site write blocked', status_code=403)
    response = denied if denied is not None else await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'"
    )
    if request.url.path.startswith('/api/') or request.url.path == '/':
        response.headers['Cache-Control'] = 'no-store'
    return response


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


@contextmanager
def connect():
    conn = sqlite3.connect(DB, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def asdict(r):
    return dict(r) if r is not None else None


def event(conn, kind: str, message: str):
    conn.execute('INSERT INTO activity(kind,message,created_at) VALUES (?,?,?)',
                 (kind, message[:300], stamp()))


def init_db():
    with connect() as conn:
        conn.executescript('''
        CREATE TABLE IF NOT EXISTS programs (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           name TEXT NOT NULL, platform TEXT NOT NULL, policy_url TEXT,
           allowed_hosts TEXT NOT NULL, excluded_hosts TEXT NOT NULL,
           policy_notes TEXT NOT NULL DEFAULT '', authorized INTEGER NOT NULL DEFAULT 0,
           automation_policy TEXT NOT NULL DEFAULT 'Unknown',
           platform_program_id TEXT NOT NULL DEFAULT '',
           policy_checked_at TEXT NOT NULL DEFAULT '',
           created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS artifacts (
           id INTEGER PRIMARY KEY AUTOINCREMENT, program_id INTEGER NOT NULL REFERENCES programs(id),
           asset TEXT NOT NULL, kind TEXT NOT NULL, observations TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'Queued', created_at TEXT NOT NULL, processed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS findings (
           id INTEGER PRIMARY KEY AUTOINCREMENT, program_id INTEGER NOT NULL REFERENCES programs(id),
           artifact_id INTEGER NOT NULL REFERENCES artifacts(id), asset TEXT NOT NULL,
           title TEXT NOT NULL, kind TEXT NOT NULL, details TEXT NOT NULL,
           evidence TEXT NOT NULL, remediation TEXT NOT NULL, location TEXT NOT NULL,
           severity TEXT NOT NULL, confidence TEXT NOT NULL, source TEXT NOT NULL,
           status TEXT NOT NULL DEFAULT 'Needs Review', validation_notes TEXT NOT NULL DEFAULT '',
           fingerprint TEXT NOT NULL UNIQUE, ai_review TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS activity (
           id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
           message TEXT NOT NULL, created_at TEXT NOT NULL
        );
        ''')
        program_cols = [r[1] for r in conn.execute('PRAGMA table_info(programs)')]
        for column, definition in (
            ('automation_policy', "TEXT NOT NULL DEFAULT 'Unknown'"),
            ('platform_program_id', "TEXT NOT NULL DEFAULT ''"),
            ('policy_checked_at', "TEXT NOT NULL DEFAULT ''"),
        ):
            if column not in program_cols:
                conn.execute(f'ALTER TABLE programs ADD COLUMN {column} {definition}')
        cols = [r[1] for r in conn.execute('PRAGMA table_info(findings)')]
        if 'ai_review' not in cols:
            conn.execute("ALTER TABLE findings ADD COLUMN ai_review TEXT NOT NULL DEFAULT ''")
        operations.migrate(conn)
        appmap.migrate(conn)
        authz.migrate(conn)
        behavior.migrate(conn)
        research.migrate(conn)
        security.migrate(conn)
        vault.migrate(conn)
        schedules.migrate(conn)
        application_model.migrate(conn)
        for col, definition in [('live_approved', 'INTEGER NOT NULL DEFAULT 0'),
                                ('live_approval_note', "TEXT NOT NULL DEFAULT ''"),
                                ('live_approved_at', "TEXT NOT NULL DEFAULT ''")]:
            if col not in program_cols:
                conn.execute(f'ALTER TABLE programs ADD COLUMN {col} {definition}')
        conn.executescript('''CREATE TABLE IF NOT EXISTS live_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            program_id INTEGER NOT NULL REFERENCES programs(id),
            seed_url TEXT NOT NULL, request_limit INTEGER NOT NULL,
            depth INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'Queued',
            requests_made INTEGER NOT NULL DEFAULT 0,
            artifacts_created INTEGER NOT NULL DEFAULT 0,
            findings_created INTEGER NOT NULL DEFAULT 0,
            pages_json TEXT NOT NULL DEFAULT '[]',
            errors_json TEXT NOT NULL DEFAULT '[]',
            started_at TEXT NOT NULL, finished_at TEXT
        );''')
        conn.execute("UPDATE live_runs SET status='Interrupted', finished_at=? WHERE status IN ('Running','Queued')", (stamp(),))
        row = conn.execute('SELECT count(*) as n FROM programs').fetchone()
        if row['n'] == 0:
            cur = conn.execute('''INSERT INTO programs
                (name,platform,policy_url,allowed_hosts,excluded_hosts,policy_notes,authorized,created_at)
                VALUES (?,?,?,?,?,?,?,?)''',
                ('Demo Sandbox', 'Local Demo', '', json.dumps(['demo.example.test']),
                 json.dumps([]), 'Synthetic example assets only. No public scanning.', 1, stamp()))
            pid = cur.lastrowid
            demo = [
                {'kind':'http','asset':'https://demo.example.test/account','payload':{
                    'headers':{'Content-Type':'text/html; charset=UTF-8',
                               'Set-Cookie':'session_id=fake-demo-value; Path=/; SameSite=Lax',
                               'X-Powered-By':'DemoServer'}}},
                {'kind':'source','asset':'https://demo.example.test/repository','payload':{
                    'path':'src/settings.py',
                    'content':'APP_NAME = "Demo"\n# synthetic teaching example\ndebug = True\n'}},
                {'kind':'semgrep','asset':'https://demo.example.test/repository','payload':{
                    'results':[{'check_id':'demo.insecure-config', 'path':'src/server.py',
                                'start':{'line':18},
                                'extra':{'severity':'WARNING','message':'Demo configuration needs security review.'}}]}}
            ]
            for art in demo:
                obs = extract(art['kind'], art['payload'], art['asset'])
                conn.execute('INSERT INTO artifacts(program_id,asset,kind,observations,status,created_at) VALUES (?,?,?,?,?,?)',
                             (pid, art['asset'], art['kind'], json.dumps(obs), 'Queued', stamp()))
            event(conn, 'system', 'Demo sandbox initialized with three queued synthetic evidence artifacts')

    if os.name != 'nt' and DB.exists():
        DB.chmod(0o600)


class ProgramIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    platform: str = Field(default='Other', max_length=60)
    policy_url: str = Field(default='', max_length=500)
    allowed_hosts: list[str]
    excluded_hosts: list[str] = Field(default_factory=list)
    policy_notes: str = Field(default='', max_length=2000)
    authorized: bool = False
    automation_policy: str = 'Unknown'
    platform_program_id: str = Field(default='', max_length=90)


class ArtifactIn(BaseModel):
    program_id: int
    kind: str
    asset: str = Field(max_length=800)
    payload: dict


class HarRecordIn(BaseModel):
    url: str = Field(max_length=2048)
    method: str = Field(max_length=12)
    status: int
    content_type: str = Field(default='', max_length=120)


class HarMapImportIn(BaseModel):
    program_id: int
    role_label: str = Field(default='Unlabeled', min_length=1, max_length=32)
    resource_relation: str = Field(default='unspecified')
    records: list[HarRecordIn] = Field(min_length=1, max_length=appmap.MAX_RECORDS)


class AuthzPolicyIn(BaseModel):
    program_id: int
    host: str = Field(min_length=1, max_length=253)
    route_template: str = Field(min_length=1, max_length=300)
    method: str = Field(min_length=3, max_length=8)
    role_label: str = Field(min_length=1, max_length=32)
    resource_relation: str = 'unspecified'
    expected: str
    policy_source: str = 'operator_defined'


class AuthzReviewIn(BaseModel):
    program_id: int
    state: str
    reviewer_notes: str = Field(default='', max_length=3000)



class BehaviorEventIn(BaseModel):
    # Extra fields are refused to avoid accidentally accepting raw HAR/cookie data.
    model_config = {'extra': 'forbid'}
    kind: str
    session_label: str = Field(min_length=1, max_length=32)
    actor_label: str = Field(min_length=1, max_length=32)
    action: str
    outcome: str
    evidence_source: str
    resource_relation: str = 'unspecified'
    workflow_name: str = ''
    from_state: str = ''
    to_state: str = ''


class BehaviorImportIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int
    scenario_label: str = Field(min_length=1, max_length=32)
    events: list[BehaviorEventIn] = Field(min_length=1, max_length=behavior.MAX_EVENTS)


class BehaviorPolicyIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int
    workflow_name: str
    role_label: str
    action: str
    from_state: str
    to_state: str
    expected: str
    source: str = 'operator_defined'


class BehaviorReviewIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int
    state: str
    reviewer_notes: str = Field(default='', max_length=3000)



# v4.2: structured offline research cases; no raw traffic or personal identifiers.
class ResearchCaseIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int
    title: str = Field(min_length=4, max_length=80)
    category: str
    resource_tag: str = Field(min_length=1, max_length=32)

class ResearchLinkIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int
    source_kind: str
    source_id: int = Field(ge=1)

class ResearchNoteIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int
    note_type: str = 'observation'
    note: str = Field(min_length=8, max_length=700)

class ResearchStateIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int
    state: str
    review_note: str = Field(default='', max_length=700)

class ReviewIn(BaseModel):
    status: str
    validation_notes: str = Field(default='', max_length=3000)


class SettingsIn(BaseModel):
    auto_process: bool = False
    notify_on_new: bool = True
    watch_inbox: bool = False
    policy_review_days: int = Field(default=30, ge=7, le=365)


class PolicyAttestationIn(BaseModel):
    review_note: str = Field(min_length=15, max_length=1000)
    authorize: bool = False


class ReportGateIn(BaseModel):
    scope_verified: bool = False
    evidence_verified: bool = False
    impact_verified: bool = False
    redacted: bool = False
    external_reference: str = Field(default='', max_length=120)


class LiveApprovalIn(BaseModel):
    approved: bool
    note: str = Field(min_length=30, max_length=1000)


class LiveRequestIn(BaseModel):
    program_id: int
    seed_url: str = Field(min_length=12, max_length=350)
    request_limit: int = Field(default=6, ge=2, le=live.MAX_REQUESTS)
    depth: int = Field(default=1, ge=0, le=1)
    confirmed: bool = False


class ProgramChangeIn(BaseModel):
    allowed_hosts: list[str]
    excluded_hosts: list[str] = Field(default_factory=list)
    policy_notes: str = Field(default='', max_length=2000)
    policy_url: str = Field(default='', max_length=500)
    automation_policy: str = 'Unknown'


def clean_asset(url: str) -> str:
    try:
        canonical_host(url)
        parsed = urlsplit(url.strip())
        # Never persist query parameters/fragments, which can contain secrets.
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or '/', '', ''))
    except ValueError as e:
        raise HTTPException(422, detail=str(e)) from e


@app.get('/')
def index():
    return FileResponse(ROOT / 'static' / 'index.html')


class AdminLoginIn(BaseModel):
    password: str = Field(min_length=1, max_length=512)


@app.get('/api/security/health')
def security_health():
    # Keep this endpoint anonymous but never reveal program, user or database data.
    return {'service': 'bughunt-ai', 'status': 'ok'}


@app.get('/api/security/status')
def security_status():
    return {'auth_required': security.auth_required(), 'admin_configured': security.configured()}


@app.post('/api/security/login')
def security_login(request: Request, data: AdminLoginIn):
    return security.login(request, data.password)


@app.post('/api/security/logout')
def security_logout(request: Request):
    return security.logout(request)


@app.get('/api/summary')
def summary():
    with connect() as c:
        return {
            'programs': c.execute('SELECT count(*) n FROM programs').fetchone()['n'],
            'queued': c.execute("SELECT count(*) n FROM artifacts WHERE status='Queued'").fetchone()['n'],
            'processed': c.execute("SELECT count(*) n FROM artifacts WHERE status='Processed'").fetchone()['n'],
            'findings': c.execute('SELECT count(*) n FROM findings').fetchone()['n'],
            'review': c.execute("SELECT count(*) n FROM findings WHERE status='Needs Review'").fetchone()['n'],
            'confirmed': c.execute("SELECT count(*) n FROM findings WHERE status='Confirmed'").fetchone()['n'],
            'local_llm': is_enabled(),
            'severity': [dict(x) for x in c.execute('SELECT severity, count(*) n FROM findings GROUP BY severity')],
            'sources': [dict(x) for x in c.execute('SELECT source, count(*) n FROM findings GROUP BY source')],
            'notifications_unread': c.execute('SELECT count(*) n FROM notifications WHERE is_read=0').fetchone()['n'],
            'runs': c.execute('SELECT count(*) n FROM agent_runs').fetchone()['n'],
            'live_runs': c.execute('SELECT count(*) n FROM live_runs').fetchone()['n'],
        }


@app.get('/api/agents')
def agents():
    return [
        {'name':'Scope Guardian','role':'Checks approved programs, hosts, and exclusions','state':'Enforced'},
        {'name':'Passive Web Analyst','role':'Reviews supplied HTTP response metadata, no requests sent','state':'Ready'},
        {'name':'Source Code Analyst','role':'Flags code smells in provided excerpts','state':'Ready'},
        {'name':'SAST Importer','role':'Normalizes Semgrep JSON signals','state':'Ready'},
        {'name':'HAR Application Mapper','role':'Imports offline HAR metadata and groups routes by method, response and manually labeled role; makes no vulnerability claims','state':'Ready'},
        {'name':'Authorization Policy Analyst','role':'Compares manually declared role/resource expectations with sanitized HAR status patterns; all candidates require independent validation','state':'Offline review'},
        {'name':'Dedup & Triage','role':'Merges repeat signals and applies conservative risk labels','state':'Ready'},
        {'name':'Evidence Correlator','role':'Groups related independent signals for your review; never asserts attack chains','state':'Ready'},
        {'name':'Notification Agent','role':'Creates safe in-app alerts for new candidate findings and policy reminders','state':'Ready'},
        {'name':'Report Guardian','role':'Checks human verification and disclosure checklist before marking reported','state':'Ready'},
        {'name':'Reporting Assistant','role':'Prepares evidence-bound drafts with human review gates','state':'Ready'},
        {'name':'Live Scope Gate','role':'Second approval for permitted, public HTTPS read-only checks','state':'Approval required'},
        {'name':'Safe HTTPS Inspector','role':'Bounded GET-only reviews, public DNS and TLS validation','state':'Opt-in'},
        {'name':'Link Discovery Agent','role':'Follows a few safe same-host links; obeys robots and ignores forms','state':'Opt-in'},
    ]


@app.get('/api/programs')
def programs():
    with connect() as c:
        items = []
        for r in c.execute('SELECT * FROM programs ORDER BY id DESC'):
            d = asdict(r)
            d['allowed_hosts'] = json.loads(d['allowed_hosts'])
            d['excluded_hosts'] = json.loads(d['excluded_hosts'])
            d['authorized'] = bool(d['authorized'])
            d['finding_count'] = c.execute('SELECT count(*) n FROM findings WHERE program_id=?',(d['id'],)).fetchone()['n']
            d['policy_due'] = operations.policy_due(d, operations.get_settings(c)['policy_review_days'])
            d['live_approved'] = bool(d['live_approved'])
            items.append(d)
        return items


@app.post('/api/programs', status_code=201)
def create_program(p: ProgramIn):
    if not p.allowed_hosts:
        raise HTTPException(422, detail='At least one allowed hostname is required')
    if p.automation_policy not in ('Unknown','Prohibited','Restricted','Permitted'):
        raise HTTPException(422,detail='Automation policy must be Unknown, Prohibited, Restricted, or Permitted')
    if p.platform in ('HackerOne','Bugcrowd') and p.authorized and not p.policy_url:
        raise HTTPException(422,detail='A program policy URL is required for bounty programs')
    if p.policy_url and (urlsplit(p.policy_url).scheme != 'https' or not urlsplit(p.policy_url).hostname):
        raise HTTPException(422,detail='Policy URL must be a valid HTTPS website')
    for host in p.allowed_hosts + p.excluded_hosts:
        host = host.strip().lower()
        if (not host or '/' in host or ':' in host or '?' in host or host == '*'
                or ('*' in host and not host.startswith('*.')) or host.count('*') > 1):
            raise HTTPException(422, detail=f'Invalid hostname pattern: {host}')
    with connect() as c:
        cur = c.execute('''INSERT INTO programs
                (name, platform, policy_url, allowed_hosts, excluded_hosts, policy_notes, authorized,
                 automation_policy, platform_program_id, policy_checked_at, created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
                (p.name.strip(), p.platform, p.policy_url, json.dumps(p.allowed_hosts),
                 json.dumps(p.excluded_hosts), p.policy_notes, int(p.authorized),
                 p.automation_policy, p.platform_program_id.strip(), stamp() if p.authorized else '', stamp()))
        event(c, 'program', f'Program added: {p.name.strip()} ({"approved for offline review" if p.authorized else "pending authorization"})')
        if p.authorized:
            operations.snapshot_policy(c, cur.lastrowid, 'Initial operator scope and policy attestation')
        return {'id':cur.lastrowid}


@app.get('/api/platforms/status')
def platform_status():
    return platforms.configured()


@app.get('/api/platforms/hackerone/programs')
def hackerone_programs():
    return platforms.hackerone_programs()


@app.get('/api/platforms/hackerone/scope/{handle}')
def hackerone_scope(handle: str):
    return platforms.hackerone_scope(handle)


@app.get('/api/platforms/bugcrowd/engagements')
def bugcrowd_engagements():
    return platforms.bugcrowd_engagements()


@app.get('/api/platforms/bugcrowd/scope/{engagement_id}')
def bugcrowd_scope(engagement_id: str):
    return platforms.bugcrowd_scope(engagement_id)


@app.post('/api/artifacts', status_code=201)
def add_artifact(a: ArtifactIn):
    if a.kind not in ('http','source','semgrep','sarif'):
        raise HTTPException(422, detail='Allowed evidence types: http, source, semgrep, sarif')
    asset = clean_asset(a.asset)
    with connect() as c:
        program = c.execute('SELECT * FROM programs WHERE id=?',(a.program_id,)).fetchone()
        if program is None:
            raise HTTPException(404, detail='Program not found')
        if not program['authorized']:
            raise HTTPException(403, detail='Program authorization must be affirmed before importing evidence')
        if operations.policy_due(program, operations.get_settings(c)['policy_review_days']):
            raise HTTPException(403, detail='Program policy review is due; reconfirm the scope before importing evidence')
        if not in_scope(asset, json.loads(program['allowed_hosts']), json.loads(program['excluded_hosts'])):
            raise HTTPException(403, detail='Asset is outside this program\'s allowed scope or is excluded')
        try:
            observations = extract(a.kind, a.payload, asset)
        except ValueError as e:
            raise HTTPException(422, detail=str(e)) from e
        # Store derived findings only. Never store raw source or HTTP cookie values.
        cur = c.execute('INSERT INTO artifacts(program_id,asset,kind,observations,status,created_at) VALUES (?,?,?,?,?,?)',
                        (a.program_id,asset,a.kind,json.dumps(observations),'Queued',stamp()))
        event(c,'intake',f'Imported {a.kind} evidence for approved asset {canonical_host(asset)} ({len(observations)} observations)')
        return {'artifact_id':cur.lastrowid, 'observations':len(observations), 'message':'Only sanitized observations retained; raw input discarded'}


@app.post('/api/app-map/import', status_code=201)
def import_har_map(data: HarMapImportIn):
    """Import only sanitized HAR metadata. Never stores raw HAR/cookies/bodies."""
    with connect() as c:
        program = c.execute('SELECT * FROM programs WHERE id=?',(data.program_id,)).fetchone()
        if program is None:
            raise HTTPException(404, detail='Program not found')
        if not program['authorized']:
            raise HTTPException(403, detail='Program authorization must be affirmed')
        if operations.policy_due(program, operations.get_settings(c)['policy_review_days']):
            raise HTTPException(403, detail='Program policy review is due')
        if data.resource_relation not in authz.RELATIONS:
            raise HTTPException(422, detail='Invalid resource relationship')
        try:
            result = appmap.ingest(c, program_id=data.program_id, role=data.role_label,
                records=[x.model_dump() for x in data.records],
                allowed=json.loads(program['allowed_hosts']),
                excluded=json.loads(program['excluded_hosts']), timestamp=stamp())
            authz.observe_import(c, program_id=data.program_id, role=data.role_label,
                relation=data.resource_relation, records=[x.model_dump() for x in data.records],
                allowed=json.loads(program['allowed_hosts']),
                excluded=json.loads(program['excluded_hosts']), timestamp=stamp())
        except ValueError as exc:
            raise HTTPException(422, detail=str(exc)) from exc
        event(c,'app-map',f'Imported {result["accepted"]} sanitized route observations into program #{data.program_id}')
        return result


@app.get('/api/app-map')
def get_app_map(program_id: int):
    with connect() as c:
        program = c.execute('SELECT id,name FROM programs WHERE id=?',(program_id,)).fetchone()
        if program is None:
            raise HTTPException(404,detail='Program not found')
        data = appmap.get_map(c, program_id)
        data['program_name'] = program['name']
        return data


@app.post('/api/authz/policies', status_code=201)
def add_authz_policy(payload: AuthzPolicyIn):
    with connect() as c:
        program = c.execute('SELECT * FROM programs WHERE id=?',(payload.program_id,)).fetchone()
        if program is None:
            raise HTTPException(404, detail='Program not found')
        if not program['authorized']:
            raise HTTPException(403, detail='Program is not authorized')
        if operations.policy_due(program, operations.get_settings(c)['policy_review_days']):
            raise HTTPException(403, detail='Program policy review is due')
        try:
            rule_id = authz.save_policy(c, program_id=payload.program_id,
                host=payload.host, route=payload.route_template, method=payload.method,
                role=payload.role_label, relation=payload.resource_relation,
                expectation=payload.expected, source=payload.policy_source,
                allowed=json.loads(program['allowed_hosts']),
                excluded=json.loads(program['excluded_hosts']), timestamp=stamp())
        except ValueError as exc:
            raise HTTPException(422, detail=str(exc)) from exc
        event(c,'authz',f'Updated manual authorization rule #{rule_id} for program #{payload.program_id}')
        return {'policy_id':rule_id,'message':'Policy rule saved; no active tests performed.'}


@app.get('/api/authz/policies')
def list_authz_policies(program_id: int):
    with connect() as c:
        if c.execute('SELECT id FROM programs WHERE id=?',(program_id,)).fetchone() is None:
            raise HTTPException(404, detail='Program not found')
        return authz.get_policy_rules(c,program_id)


@app.post('/api/authz/evaluate')
def evaluate_authz(program_id: int):
    with connect() as c:
        program = c.execute('SELECT * FROM programs WHERE id=?',(program_id,)).fetchone()
        if program is None:
            raise HTTPException(404, detail='Program not found')
        if not program['authorized']:
            raise HTTPException(403, detail='Program is not authorized')
        if operations.policy_due(program, operations.get_settings(c)['policy_review_days']):
            raise HTTPException(403, detail='Program policy review is due')
        return authz.evaluate(c,program_id=program_id,timestamp=stamp(),
            allowed=json.loads(program['allowed_hosts']),
            excluded=json.loads(program['excluded_hosts']))


@app.post('/api/authz/cases/{case_id}/review')
def review_authz_case(case_id: int, payload: AuthzReviewIn):
    with connect() as c:
        program = c.execute('SELECT authorized FROM programs WHERE id=?',(payload.program_id,)).fetchone()
        if program is None:
            raise HTTPException(404, detail='Program not found')
        if not program['authorized']:
            raise HTTPException(403, detail='Program is not authorized')
        try:
            result = authz.review_case(c,program_id=payload.program_id,case_id=case_id,
                                       state=payload.state,notes=payload.reviewer_notes)
        except ValueError as exc:
            raise HTTPException(422, detail=str(exc)) from exc
        except LookupError as exc:
            raise HTTPException(404, detail=str(exc)) from exc
        event(c,'authz',f'Authorization case #{case_id} marked {payload.state}')
        return result



# v4.1: offline, operator-labeled session and business workflow intelligence.
def _behavior_program(conn, program_id: int, *, for_write: bool = True):
    program = conn.execute('SELECT * FROM programs WHERE id=?',(program_id,)).fetchone()
    if program is None:
        raise HTTPException(404, 'Program not found')
    if for_write:
        if not program['authorized']:
            raise HTTPException(403, 'Program must be authorized')
        if operations.policy_due(program,operations.get_settings(conn)['policy_review_days']):
            raise HTTPException(403,'Program policy review is due')
    return program


@app.post('/api/behavior/import', status_code=201)
def import_behavior(data: BehaviorImportIn):
    with connect() as conn:
        _behavior_program(conn,data.program_id)
        try:
            result = behavior.ingest(conn,program_id=data.program_id,
                scenario_label=data.scenario_label,
                events=[x.model_dump() for x in data.events],timestamp=stamp())
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc
        event(conn,'behavior',f'Imported {result["accepted"]} abstract events for program #{data.program_id}')
        return result


@app.post('/api/behavior/policies', status_code=201)
def save_behavior_policy(data: BehaviorPolicyIn):
    with connect() as conn:
        _behavior_program(conn,data.program_id)
        try:
            policy_id=behavior.save_policy(conn,program_id=data.program_id,
                workflow_name=data.workflow_name,role_label=data.role_label,
                action=data.action,from_state=data.from_state,to_state=data.to_state,
                expected=data.expected,source=data.source,timestamp=stamp())
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc
        event(conn,'behavior',f'Updated workflow expectation #{policy_id} for program #{data.program_id}')
        return {'policy_id':policy_id,'message':'Stored an operator-defined expectation; no live tests performed'}


@app.get('/api/behavior/overview')
def behavior_overview(program_id: int):
    with connect() as conn:
        program=_behavior_program(conn,program_id,for_write=False)
        return {'program_id':program_id,'program_name':program['name'],
                'policies':behavior.get_policies(conn,program_id),
                'batches':behavior.get_batches(conn,program_id)}


@app.post('/api/behavior/evaluate')
def evaluate_behavior(program_id: int):
    with connect() as conn:
        _behavior_program(conn,program_id)
        return behavior.evaluate(conn,program_id=program_id,timestamp=stamp())


@app.post('/api/behavior/cases/{case_id}/review')
def review_behavior(case_id: int,data: BehaviorReviewIn):
    with connect() as conn:
        _behavior_program(conn,data.program_id)
        try:
            result=behavior.review(conn,program_id=data.program_id,case_id=case_id,
                state=data.state,notes=data.reviewer_notes)
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc
        except LookupError as exc:
            raise HTTPException(404,str(exc)) from exc
        event(conn,'behavior',f'Behavior case #{case_id} marked {data.state}')
        return result



# v4.2: offline collaboration ledger. Writes require current program approval.
@app.get('/api/research/overview')
def research_overview(program_id: int):
    with connect() as conn:
        _behavior_program(conn,program_id,for_write=False)
        return {'cases':research.list_cases(conn,program_id),
                'sources':research.available_sources(conn,program_id),
                'disclaimer':'Source linking and multi-agent notes do not establish vulnerabilities.'}

@app.post('/api/research/cases', status_code=201)
def research_create(data: ResearchCaseIn):
    with connect() as conn:
        _behavior_program(conn,data.program_id)
        try:
            result=research.create_case(conn,program_id=data.program_id,title=data.title,
                category=data.category,resource_tag=data.resource_tag,timestamp=stamp())
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc
        event(conn,'research',f'Created research case #{result["case_id"]} for program #{data.program_id}')
        return result

@app.get('/api/research/cases/{case_id}')
def research_detail(case_id: int,program_id: int):
    with connect() as conn:
        _behavior_program(conn,program_id,for_write=False)
        try:
            return research.get_case(conn,program_id=program_id,case_id=case_id)
        except LookupError as exc:
            raise HTTPException(404,str(exc)) from exc

@app.post('/api/research/cases/{case_id}/evidence',status_code=201)
def research_link(case_id: int,data:ResearchLinkIn):
    with connect() as conn:
        _behavior_program(conn,data.program_id)
        try:
            return research.link_source(conn,program_id=data.program_id,case_id=case_id,
                source_kind=data.source_kind,source_id=data.source_id,timestamp=stamp())
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc
        except LookupError as exc:
            raise HTTPException(404,str(exc)) from exc

@app.post('/api/research/cases/{case_id}/notes',status_code=201)
def research_note(case_id: int,data:ResearchNoteIn):
    with connect() as conn:
        _behavior_program(conn,data.program_id)
        try:
            return research.add_note(conn,program_id=data.program_id,case_id=case_id,
                agent='human',note_type=data.note_type,code='human_note',note=data.note,timestamp=stamp())
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc
        except LookupError as exc:
            raise HTTPException(404,str(exc)) from exc

@app.post('/api/research/cases/{case_id}/analyze')
def research_analyze(case_id: int,program_id: int):
    with connect() as conn:
        _behavior_program(conn,program_id)
        try:
            return research.analyze(conn,program_id=program_id,case_id=case_id,timestamp=stamp())
        except LookupError as exc:
            raise HTTPException(404,str(exc)) from exc

@app.post('/api/research/cases/{case_id}/state')
def research_review(case_id: int,data:ResearchStateIn):
    with connect() as conn:
        _behavior_program(conn,data.program_id)
        try:
            return research.change_state(conn,program_id=data.program_id,case_id=case_id,
                state=data.state,review_note=data.review_note,timestamp=stamp())
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc
        except LookupError as exc:
            raise HTTPException(404,str(exc)) from exc

@app.get('/api/artifacts')
def artifacts():
    with connect() as c:
        return [dict(x) for x in c.execute('''SELECT a.id,a.kind,a.asset,a.status,a.created_at,a.processed_at,p.name program_name
            FROM artifacts a JOIN programs p ON p.id=a.program_id ORDER BY a.id DESC LIMIT 150''')]


@app.post('/api/process')
def process_queued(trigger: str = 'manual', artifact_ids: list[int] | None = None):
    """Analyze the stored, sanitized inbox. Does NOT fetch targets or URLs."""
    if trigger not in ('manual', 'worker'):
        raise HTTPException(422, detail='Unsupported agent trigger')
    begun = time.perf_counter()
    created = duplicates = processed = blocked = 0
    with connect() as c:
        # A single local worker normally runs; IMMEDIATE also serializes concurrent invocations.
        c.execute('BEGIN IMMEDIATE')
        operations.policy_reminders(c)
        if artifact_ids is None:
            queued = c.execute("SELECT * FROM artifacts WHERE status='Queued' ORDER BY id LIMIT 100").fetchall()
        else:
            # Only process artifacts from this live run; don't claim unrelated findings.
            approved_ids = sorted({int(x) for x in artifact_ids if int(x) > 0})[:100]
            queued = (c.execute('SELECT * FROM artifacts WHERE status="Queued" AND id IN (' +
                                ','.join('?' for _ in approved_ids) + ') ORDER BY id', approved_ids).fetchall()
                      if approved_ids else [])
        for a in queued:
            program = c.execute('SELECT * FROM programs WHERE id=?', (a['program_id'],)).fetchone()
            if not program or not program['authorized'] or not in_scope(
                a['asset'], json.loads(program['allowed_hosts']), json.loads(program['excluded_hosts'])
            ):
                c.execute("UPDATE artifacts SET status='Blocked',processed_at=? WHERE id=?", (stamp(), a['id']))
                event(c, 'policy', f'Artifact #{a["id"]} blocked by scope guardian')
                operations.alert(c, kind='policy', level='Warning', title='Evidence blocked by scope policy',
                                 description=f'Artifact #{a["id"]} is not eligible for local processing.',
                                 dedupe_key=f'blocked:{a["id"]}')
                blocked += 1
                continue
            if operations.policy_due(program, operations.get_settings(c)['policy_review_days']):
                blocked += 1  # Deferred while the policy needs manual re-attestation.
                continue
            for ob in json.loads(a['observations']):
                key = fingerprint(a['program_id'], a['asset'], ob)
                cur = c.execute("""INSERT OR IGNORE INTO findings
                    (program_id,artifact_id,asset,title,kind,details,evidence,remediation,location,
                     severity,confidence,source,status,validation_notes,fingerprint,ai_review,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (a['program_id'],a['id'],a['asset'],ob['title'],ob['kind'],ob['details'],ob['evidence'],
                     ob['remediation'],ob['location'],ob['severity'],ob['confidence'],ob['source'],
                     'Needs Review','',key,local_review(ob),stamp(),stamp()))
                if cur.rowcount == 1:
                    created += 1
                    if operations.get_settings(c)['notify_on_new']:
                        operations.alert(c, kind='finding', level='Notice', title='New candidate requires review',
                                         description=f'An offline analysis signal needs review in program #{a["program_id"]}.',
                                         dedupe_key=f'finding:{cur.lastrowid}', finding_id=cur.lastrowid)
                else:
                    duplicates += 1
            c.execute("UPDATE artifacts SET status='Processed', processed_at=? WHERE id=?", (stamp(),a['id']))
            processed += 1
        duration_ms = int((time.perf_counter() - begun) * 1000)
        c.execute("""INSERT INTO agent_runs(trigger_kind,status,processed,created,duplicates,blocked,duration_ms,created_at)
                 VALUES (?,?,?,?,?,?,?,?)""",
                  (trigger, 'Completed', processed, created, duplicates, blocked, duration_ms, stamp()))
        if queued:
            event(c, 'agents', f'Offline run: {processed} artifacts processed, {created} new signals, '
                               f'{duplicates} duplicates, {blocked} deferred/blocked')
    return {'processed':processed, 'new_findings':created, 'duplicates':duplicates,
            'blocked_or_deferred':blocked, 'duration_ms':duration_ms}


@app.get('/api/findings')
def findings(status: str = 'all', program_id: int = 0):
    sql = '''SELECT f.*,p.name program_name FROM findings f JOIN programs p ON p.id=f.program_id WHERE 1=1'''
    args = []
    if status != 'all':
        sql += ' AND f.status=?'
        args.append(status)
    if program_id:
        sql += ' AND f.program_id=?'
        args.append(program_id)
    sql += " ORDER BY CASE f.severity WHEN 'Critical' THEN 5 WHEN 'High' THEN 4 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 2 ELSE 1 END DESC, f.id DESC LIMIT 500"
    with connect() as c:
        return [dict(x) for x in c.execute(sql,args)]


@app.get('/api/findings/{finding_id}')
def finding(finding_id: int):
    with connect() as c:
        r = c.execute('''SELECT f.*,p.name program_name FROM findings f
                 JOIN programs p ON p.id=f.program_id WHERE f.id=?''',(finding_id,)).fetchone()
        if not r:
            raise HTTPException(404,detail='Finding not found')
        return dict(r)


@app.post('/api/findings/{finding_id}/review')
def review(finding_id: int, data: ReviewIn):
    allowed = ('Needs Review','Confirmed','Dismissed','Reported')
    if data.status not in allowed:
        raise HTTPException(422, detail='Unsupported review state')
    with connect() as c:
        row = c.execute('SELECT * FROM findings WHERE id=?',(finding_id,)).fetchone()
        if not row:
            raise HTTPException(404,detail='Finding not found')
        if data.status == 'Confirmed' and len(data.validation_notes.strip()) < 25:
            raise HTTPException(422, detail='Write at least 25 characters of manual validation evidence before confirming')
        if data.status == 'Reported' and row['status'] not in ('Confirmed','Reported'):
            raise HTTPException(422,detail='Only manually confirmed findings can be marked Reported')
        if data.status == 'Reported':
            gate = c.execute('SELECT * FROM report_gate WHERE finding_id=?',(finding_id,)).fetchone()
            if gate is None or not all(gate[k] for k in ('scope_verified','evidence_verified','impact_verified','redacted')):
                raise HTTPException(422,detail='Complete all four manual report checks before marking Reported')
        notes = data.validation_notes.strip() or row['validation_notes']
        c.execute('UPDATE findings SET status=?,validation_notes=?,updated_at=? WHERE id=?',
                  (data.status,notes,stamp(),finding_id))
        event(c,'review',f'Finding #{finding_id} marked {data.status} by local operator')
        operations.alert(c, kind='review', level='Info', title='Finding review status changed',
                         description=f'Finding #{finding_id} is now {data.status}.',
                         dedupe_key=f'review:{finding_id}:{data.status}:{stamp()}')
    return {'ok':True}


@app.get('/api/findings/{finding_id}/report')
def export_report(finding_id: int):
    with connect() as c:
        r = c.execute('SELECT * FROM findings WHERE id=?',(finding_id,)).fetchone()
        if not r:
            raise HTTPException(404, detail='Finding not found')
        p = c.execute('SELECT * FROM programs WHERE id=?',(r['program_id'],)).fetchone()
        gate = c.execute('SELECT * FROM report_gate WHERE finding_id=?',(finding_id,)).fetchone()
        footer = ('\n## Human report checks\n\n' + '\n'.join(
            ('- [x] ' if gate and gate[key] else '- [ ] ') + label
            for key,label in [('scope_verified','Current scope checked'),('evidence_verified','Evidence independently verified'),
                              ('impact_verified','Observed impact checked'),('redacted','Sensitive details redacted')]) + '\n')
        return PlainTextResponse(report_text(dict(r),dict(p)) + footer,media_type='text/markdown',
                                 headers={'Content-Disposition':f'attachment; filename="finding-{finding_id}-draft.md"'})


@app.get('/api/activity')
def activity():
    with connect() as c:
        return [dict(x) for x in c.execute('SELECT * FROM activity ORDER BY id DESC LIMIT 100')]


init_db()
if os.name != 'nt' and DB.exists():
    DB.chmod(0o600)


@app.get('/api/settings')
def settings_get():
    with connect() as c:
        return operations.get_settings(c)


@app.put('/api/settings')
def settings_update(s: SettingsIn):
    with connect() as c:
        settings = operations.save_settings(c, s.auto_process, s.notify_on_new, s.policy_review_days, s.watch_inbox)
        event(c, 'settings', 'Offline processing preferences updated')
        return settings


@app.get('/api/notifications')
def notifications(unread_only: bool = False):
    with connect() as c:
        sql = 'SELECT id,kind,level,title,description,finding_id,is_read,created_at FROM notifications'
        if unread_only:
            sql += ' WHERE is_read=0'
        return [dict(r) for r in c.execute(sql + ' ORDER BY id DESC LIMIT 150')]


@app.post('/api/notifications/{notification_id}/read')
def mark_notification_read(notification_id: int):
    with connect() as c:
        r = c.execute('UPDATE notifications SET is_read=1 WHERE id=?',(notification_id,))
        if not r.rowcount:
            raise HTTPException(404, 'Notification not found')
        return {'ok':True}


@app.post('/api/notifications/read-all')
def mark_all_read():
    with connect() as c:
        count = c.execute('UPDATE notifications SET is_read=1 WHERE is_read=0').rowcount
        return {'read':count}


@app.get('/api/runs')
def run_history():
    with connect() as c:
        return [dict(r) for r in c.execute('SELECT * FROM agent_runs ORDER BY id DESC LIMIT 100')]


@app.get('/api/correlations')
def correlation_groups():
    with connect() as c:
        return operations.correlations(c)


@app.get('/api/digest')
def digest():
    with connect() as c:
        return operations.digest(c)


@app.post('/api/programs/{program_id}/review-policy')
def review_policy(program_id: int, record: PolicyAttestationIn):
    with connect() as c:
        try:
            result = operations.snapshot_policy(c, program_id, record.review_note)
        except ValueError as err:
            raise HTTPException(422, str(err)) from err
        if record.authorize:
            c.execute('UPDATE programs SET authorized=1 WHERE id=?', (program_id,))
        event(c, 'policy', f'Operator re-reviewed program #{program_id} policy manually')
        return result


@app.get('/api/programs/{program_id}/policy-history')
def policy_history(program_id: int):
    with connect() as c:
        return [dict(r) for r in c.execute("""SELECT id,policy_digest,scope_digest,review_note,reviewed_at
            FROM policy_snapshots WHERE program_id=? ORDER BY id DESC LIMIT 30""",(program_id,))]


@app.get('/api/findings/{finding_id}/gate')
def get_report_gate(finding_id: int):
    with connect() as c:
        if not c.execute('SELECT 1 FROM findings WHERE id=?',(finding_id,)).fetchone():
            raise HTTPException(404,'Finding not found')
        r = c.execute('SELECT * FROM report_gate WHERE finding_id=?',(finding_id,)).fetchone()
        return dict(r) if r else {'finding_id':finding_id,'scope_verified':False,
          'evidence_verified':False,'impact_verified':False,'redacted':False,'external_reference':''}


@app.put('/api/findings/{finding_id}/gate')
def save_report_gate(finding_id: int, data: ReportGateIn):
    with connect() as c:
        if not c.execute('SELECT 1 FROM findings WHERE id=?',(finding_id,)).fetchone():
            raise HTTPException(404,'Finding not found')
        c.execute("""INSERT INTO report_gate
              (finding_id,scope_verified,evidence_verified,impact_verified,redacted,external_reference,updated_at)
              VALUES (?,?,?,?,?,?,?) ON CONFLICT(finding_id) DO UPDATE SET
              scope_verified=excluded.scope_verified,evidence_verified=excluded.evidence_verified,
              impact_verified=excluded.impact_verified,redacted=excluded.redacted,
              external_reference=excluded.external_reference,updated_at=excluded.updated_at""",
              (finding_id, int(data.scope_verified), int(data.evidence_verified),
               int(data.impact_verified), int(data.redacted),data.external_reference.strip(),stamp()))
        event(c,'report',f'Report checklist updated for finding #{finding_id}')
        return {'ok':True}


@app.get('/api/platforms/hackerone/my-reports')
def hackerone_my_reports():
    return platforms.hackerone_my_reports()


@app.get('/api/platforms/bugcrowd/my-submissions')
def bugcrowd_my_submissions():
    return platforms.bugcrowd_my_submissions()


@app.put('/api/programs/{program_id}')
def change_program(program_id: int, data: ProgramChangeIn):
    if data.automation_policy not in ('Unknown', 'Prohibited', 'Restricted', 'Permitted'):
        raise HTTPException(422, 'Unsupported program automation rule')
    if not data.allowed_hosts:
        raise HTTPException(422, 'At least one allowed host is required')
    for host in data.allowed_hosts + data.excluded_hosts:
        host = host.strip().lower()
        if (not host or '/' in host or ':' in host or '?' in host or host == '*' or
            ('*' in host and not host.startswith('*.')) or host.count('*') > 1):
            raise HTTPException(422, f'Invalid hostname: {host}')
    if data.policy_url and (urlsplit(data.policy_url).scheme != 'https' or not urlsplit(data.policy_url).hostname):
        raise HTTPException(422, 'Policy URL must be a valid HTTPS website')
    with connect() as c:
        old = c.execute('SELECT * FROM programs WHERE id=?', (program_id,)).fetchone()
        if old is None:
            raise HTTPException(404, 'Program not found')
        if old['platform'] in ('HackerOne','Bugcrowd') and not data.policy_url:
            raise HTTPException(422,'A program policy URL is required for bounty programs')
        c.execute('''UPDATE programs SET allowed_hosts=?, excluded_hosts=?, policy_url=?, policy_notes=?,
                     automation_policy=?, authorized=0, live_approved=0, live_approval_note='',
                     live_approved_at='', policy_checked_at='' WHERE id=?''',
                  (json.dumps(data.allowed_hosts), json.dumps(data.excluded_hosts),data.policy_url,
                   data.policy_notes, data.automation_policy, program_id))
        event(c,'policy',f'Program #{program_id} rules edited; offline analysis suspended pending manual reauthorization')
        operations.alert(c,kind='policy',level='Warning',title='Program needs renewed approval',
                         description=f'Program #{program_id} rules changed. Reattest the current policy before importing or analyzing data.',
                         dedupe_key=f'edit:{program_id}:{stamp()}')
        return {'id':program_id,'authorized':False,'message':'Scope changed; manual authorization is required'}


# Live checks are never scheduled by the offline worker. They require one explicit
# operator click per bounded run, plus a separate, current per-program approval.
LIVE_POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix='bughunt-live')


def live_eligibility(program, c, target: str | None = None):
    if not program or not program['authorized'] or not program['live_approved']:
        raise ValueError('Both program authorization and separate live approval are required')
    if program['platform'] == 'Local Demo':
        raise ValueError('Synthetic demo programs cannot send network requests')
    if program['automation_policy'] != 'Permitted':
        raise ValueError('Program automation must be explicitly permitted; Restricted/Unknown/Prohibited is blocked')
    if program['platform'] in ('HackerOne','Bugcrowd') and not program['policy_url']:
        raise ValueError('An official program policy URL is required')
    if operations.policy_due(program, operations.get_settings(c)['policy_review_days']):
        raise ValueError('The policy re-attestation is overdue; live review is suspended')
    if target:
        safe = live.safe_url(target)
        allowed = json.loads(program['allowed_hosts'])
        if not in_scope(safe, allowed, json.loads(program['excluded_hosts'])):
            raise ValueError('Live target is outside scope or excluded')
        # Wildcard scopes are fine for offline evidence, but should never enable
        # live traffic to arbitrary subdomains implicitly. Pin an exact host.
        target_host = urlsplit(safe).hostname
        if target_host not in {h.strip().lower().rstrip('.') for h in allowed if not h.startswith('*.')}:
            raise ValueError('Live testing requires the exact hostname in the program allowlist')


@app.post('/api/programs/{program_id}/live-approval')
def approve_live(program_id: int, data: LiveApprovalIn):
    with connect() as c:
        p = c.execute('SELECT * FROM programs WHERE id=?',(program_id,)).fetchone()
        if not p:
            raise HTTPException(404,'Program not found')
        if data.approved:
            if not p['authorized'] or p['platform'] == 'Local Demo' or p['automation_policy'] != 'Permitted':
                raise HTTPException(403,'Program must be authorized, non-demo and explicitly allow automation')
            if p['platform'] in ('HackerOne','Bugcrowd') and not p['policy_url']:
                raise HTTPException(403,'Official program policy URL required')
            if operations.policy_due(p, operations.get_settings(c)['policy_review_days']):
                raise HTTPException(403,'Policy review is overdue')
        c.execute('UPDATE programs SET live_approved=?, live_approval_note=?, live_approved_at=? WHERE id=?',
                  (int(data.approved),data.note.strip(),stamp() if data.approved else '',program_id))
        event(c,'live',f'Live access {"approved" if data.approved else "revoked"} for program #{program_id}')
        return {'program_id':program_id,'live_approved':data.approved}


@app.get('/api/live/runs')
def list_live_runs():
    with connect() as c:
        return [dict(r) for r in c.execute('''SELECT l.*, p.name program_name FROM live_runs l
           JOIN programs p ON p.id=l.program_id ORDER BY l.id DESC LIMIT 75''')]


@app.get('/api/live/runs/{run_id}')
def get_live_run(run_id: int):
    with connect() as c:
        r = c.execute('SELECT * FROM live_runs WHERE id=?',(run_id,)).fetchone()
        if r is None:
            raise HTTPException(404,'Run not found')
        d = dict(r)
        d['pages'] = json.loads(d.pop('pages_json'))
        d['errors'] = json.loads(d.pop('errors_json'))
        return d


def _run_live(run_id: int):
    from .engine import extract
    program_id = None
    imported = 0
    imported_ids = []
    result = {'requests':0,'pages':[], 'errors':[]}
    try:
        with connect() as c:
            r = c.execute('SELECT * FROM live_runs WHERE id=?',(run_id,)).fetchone()
            program_id = r['program_id']
            c.execute("UPDATE live_runs SET status='Running' WHERE id=?",(run_id,))
            seed = r['seed_url']
            limit, depth = r['request_limit'],r['depth']
        def current_permission(url):
            with connect() as conn:
                p = conn.execute('SELECT * FROM programs WHERE id=?',(program_id,)).fetchone()
                try:
                    live_eligibility(p, conn, url)
                    return True
                except ValueError:
                    return False
        def import_safe_headers(url, response):
            nonlocal imported
            # Never persist page bodies, cookie values, or response header values.
            if 200 <= response.status < 300:
                artifact = add_artifact(ArtifactIn(program_id=program_id,kind='http',asset=url,
                                                   payload={'headers':response.headers}))
                imported_ids.append(artifact['artifact_id'])
                imported += 1
        with connect() as c:
            p = c.execute('SELECT * FROM programs WHERE id=?',(program_id,)).fetchone()
            live_eligibility(p,c,seed)
            allowed = json.loads(p['allowed_hosts'])
            excluded = json.loads(p['excluded_hosts'])
        result = live.perform_review(seed,allowed,excluded,limit=limit,depth=depth,
                                     on_page=import_safe_headers,continue_check=current_permission)
        # The existing worker/LLM only sees sanitized observations.
        processed = process_queued('manual', imported_ids)
        created = processed['new_findings']
        status = 'Completed' if not result['errors'] else 'Partial'
        with connect() as c:
            c.execute('''UPDATE live_runs SET status=?,requests_made=?,artifacts_created=?,
                findings_created=?,pages_json=?,errors_json=?,finished_at=? WHERE id=?''',
                (status,result['requests'],imported,created,json.dumps(result['pages']),
                 json.dumps(result['errors']),stamp(),run_id))
            operations.alert(c,kind='live',level='Notice',title='Read-only live review finished',
                description=f'Live run #{run_id}: {result["requests"]} requests, {imported} analyzed responses, {created} new candidates.',
                dedupe_key=f'live:{run_id}')
            event(c,'live',f'Live review #{run_id} finished ({status}, {result["requests"]} requests)')
    except Exception as exc:
        with connect() as c:
            c.execute('UPDATE live_runs SET status=?,requests_made=?,artifacts_created=?,pages_json=?,errors_json=?,finished_at=? WHERE id=?',
                      ('Failed',result['requests'],imported,json.dumps(result['pages']),
                       json.dumps(result['errors']+[f'Failed: {type(exc).__name__}']),stamp(),run_id))
            event(c,'live',f'Live review #{run_id} failed safely ({type(exc).__name__})')


@app.post('/api/live/runs',status_code=202)
def start_live_run(plan: LiveRequestIn):
    if not plan.confirmed:
        raise HTTPException(403,'Explicit approval of this individual read-only run is required')
    try:
        seed = live.safe_url(plan.seed_url)
    except ValueError as e:
        raise HTTPException(422,str(e)) from e
    with connect() as c:
        c.execute('BEGIN IMMEDIATE')
        p = c.execute('SELECT * FROM programs WHERE id=?',(plan.program_id,)).fetchone()
        if not p:
            raise HTTPException(404,'Program not found')
        try:
            live_eligibility(p,c,seed)
        except ValueError as e:
            raise HTTPException(403,str(e)) from e
        if c.execute("SELECT 1 FROM live_runs WHERE status IN ('Queued','Running')").fetchone():
            raise HTTPException(409,'Another live review is in progress; only one is allowed')
        cur = c.execute('''INSERT INTO live_runs(program_id,seed_url,request_limit,depth,started_at)
                        VALUES (?,?,?,?,?)''',(plan.program_id,seed,plan.request_limit,plan.depth,stamp()))
        run_id=cur.lastrowid
        event(c,'live',f'Operator started bounded HTTPS review #{run_id} for program #{plan.program_id}')
    LIVE_POOL.submit(_run_live,run_id)
    return {'run_id':run_id,'status':'Queued','message':'Permissioned read-only run scheduled locally'}


# v5.2: Optional encrypted, program-scoped research note vault.
class VaultNoteIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int = Field(ge=1)
    label: str = Field(min_length=3, max_length=80)
    note: str = Field(min_length=8, max_length=8192)

def _vault_guard() -> str:
    if not security.auth_required():
        raise HTTPException(403, 'Secure login mode is required for the evidence vault')
    try:
        return vault.require_passphrase()
    except vault.VaultError as exc:
        raise HTTPException(503, str(exc)) from exc

@app.post('/api/vault/records', status_code=201)
def vault_create_record(data: VaultNoteIn):
    phrase=_vault_guard()
    with connect() as c:
        try:
            rid=vault.store(c,data.program_id,data.label,data.note,phrase)
        except vault.VaultError as exc:
            raise HTTPException(422,str(exc)) from exc
    return {'id':rid, 'stored_encrypted':True}

@app.get('/api/vault/records')
def vault_records(program_id: int):
    _vault_guard()
    with connect() as c:
        return {'records':vault.list_records(c,program_id)}

@app.get('/api/vault/records/{record_id}')
def vault_record(record_id: int, program_id: int):
    phrase=_vault_guard()
    with connect() as c:
        try:
            return vault.retrieve(c,program_id,record_id,phrase)
        except vault.VaultError as exc:
            raise HTTPException(404,str(exc)) from exc

@app.delete('/api/vault/records/{record_id}')
def vault_delete_record(record_id: int, program_id: int):
    _vault_guard()
    with connect() as c:
        if not vault.delete(c,program_id,record_id):
            raise HTTPException(404,'Record not found')
    return {'deleted':True}


# v5.3: Evidence-linked candidate assessment; no autonomous confirmation.
@app.get('/api/intelligence/cases/{case_id}')
def intelligence_case(case_id: int, program_id: int, include_local_llm: bool = False):
    with connect() as c:
        try:
            result = intelligence.assess(c, program_id, case_id)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
    if include_local_llm:
        result['local_ai_note'] = intelligence.local_narrative(result)
    return result


# v5.4: Explicitly supported offline Burp XML and normalized ZAP JSON imports.
class ToolExportIn(BaseModel):
    model_config = {'extra': 'forbid'}
    program_id: int = Field(ge=1)
    role_label: str = Field(default='Unlabeled', min_length=1, max_length=32)
    export_type: str
    export_text: str = Field(min_length=1, max_length=tool_exports.MAX_INPUT)

@app.post('/api/tool-exports/import', status_code=201)
def import_tool_export(data: ToolExportIn):
    with connect() as c:
        program=c.execute('SELECT * FROM programs WHERE id=?',(data.program_id,)).fetchone()
        if not program: raise HTTPException(404,'Program not found')
        if not program['authorized']: raise HTTPException(403,'Program authorization required')
        if operations.policy_due(program, operations.get_settings(c)['policy_review_days']):
            raise HTTPException(403,'Program policy review required')
        try:
            records=tool_exports.parse_export(data.export_type,data.export_text)
            result=appmap.ingest(c,program_id=data.program_id,role=data.role_label,
                records=records,allowed=json.loads(program['allowed_hosts']),
                excluded=json.loads(program['excluded_hosts']),timestamp=stamp())
        except (tool_exports.ImportErrorSafe,ValueError) as exc:
            raise HTTPException(422,str(exc)) from exc
        event(c,'tool-import',f'Imported {result["accepted"]} approved route observations from offline export')
    return {**result, 'export_type':data.export_type,
        'disclaimer':'Tool observations are metadata, not validated security vulnerabilities.'}


# v5.5: explicit, per-program offline schedules only (never schedules live runs).
class ScheduleIn(BaseModel):
    model_config = {'extra':'forbid'}
    program_id: int = Field(ge=1)
    interval_minutes: int = Field(ge=15,le=10080)
    confirmed: bool = False

@app.post('/api/schedules', status_code=201)
def schedule_create(data:ScheduleIn):
    with connect() as c:
        try:
            return schedules.create(c,data.program_id,data.interval_minutes,data.confirmed)
        except ValueError as exc:
            raise HTTPException(422,str(exc)) from exc

@app.get('/api/schedules')
def schedule_list(program_id:int):
    with connect() as c: return {"schedules":schedules.list_schedules(c,program_id)}

@app.post('/api/schedules/{schedule_id}/pause')
def schedule_pause(schedule_id:int, program_id:int):
    with connect() as c:
        if not schedules.pause(c,schedule_id,program_id):
            raise HTTPException(404,"Schedule not found in this program")
    return {"paused":True}

@app.get('/api/schedules/history')
def schedule_history(program_id:int):
    with connect() as c:
        return {"runs":[dict(r) for r in c.execute(
          "SELECT r.* FROM offline_schedule_runs r JOIN offline_schedules s ON r.schedule_id=s.id "
          "WHERE s.program_id=? ORDER BY r.id DESC LIMIT 100",(program_id,))]}


# v6.0: local-only deployment readiness report, protected by secure login mode.
@app.get('/api/ops/readiness')
def ops_readiness():
    if not security.auth_required():
        raise HTTPException(403,"Secure administrator login must be enabled")
    return readiness.inspect(DB)


# v6.2: Offline application intelligence; no request replay or credential handling.
class ApplicationModelIn(BaseModel):
    model_config = {"extra":"forbid"}
    program_id: int = Field(ge=1)
    model: dict

class ApplicationObservationsIn(BaseModel):
    model_config = {"extra":"forbid"}
    observations: list[dict] = Field(max_length=250)

def _current_model_program(conn, program_id):
    p=conn.execute("SELECT * FROM programs WHERE id=?",(program_id,)).fetchone()
    if p is None:
        raise HTTPException(404,"Program not found")
    if not p["authorized"] or operations.policy_due(p,operations.get_settings(conn)["policy_review_days"]):
        raise HTTPException(403,"Current program authorization and policy review required")
    return p

@app.post("/api/application-models",status_code=201)
def create_application_model(payload:ApplicationModelIn):
    with connect() as c:
        _current_model_program(c,payload.program_id)
        try: record=application_model.save_model(c,payload.program_id,payload.model)
        except application_model.ModelError as exc: raise HTTPException(422,str(exc)) from exc
        event(c,"application-model",f"Created offline application model #{record['id']} in program #{payload.program_id}")
        return record

@app.get("/api/application-models")
def list_application_models(program_id:int):
    with connect() as c:
        _current_model_program(c,program_id)
        return {"models":application_model.list_models(c,program_id)}

@app.get("/api/application-models/{model_id}")
def get_application_model(model_id:int,program_id:int):
    with connect() as c:
        _current_model_program(c,program_id)
        try:return {"model":application_model.get_model(c,program_id,model_id)}
        except LookupError as exc:raise HTTPException(404,str(exc)) from exc
        except application_model.ModelError as exc:raise HTTPException(409,str(exc)) from exc

@app.post("/api/application-models/{model_id}/evaluate")
def evaluate_application_model(model_id:int,program_id:int,payload:ApplicationObservationsIn):
    with connect() as c:
        _current_model_program(c,program_id)
        try:
            model=application_model.get_model(c,program_id,model_id)
            result=application_model.evaluate(model,payload.observations)
        except LookupError as exc:raise HTTPException(404,str(exc)) from exc
        except application_model.ModelError as exc:raise HTTPException(422,str(exc)) from exc
        event(c,"application-model",f"Evaluated {result['total']} offline model observations for case #{model_id}")
        return result


# v6.3: evidence-cited, offline research dossiers. No observations are persisted.
class ReasoningDossierIn(BaseModel):
    model_config = {"extra":"forbid"}
    observations: list[dict] = Field(max_length=250)
    counterevidence: list[dict] = Field(default_factory=list,max_length=50)

@app.post("/api/application-models/{model_id}/reason")
def reason_application_model(model_id:int, program_id:int, payload:ReasoningDossierIn,
                             include_local_llm:bool=False):
    with connect() as c:
        _current_model_program(c,program_id)
        try:
            model=application_model.get_model(c,program_id,model_id)
            result=reasoning.assess(model,payload.observations,payload.counterevidence)
        except LookupError as exc:
            raise HTTPException(404,str(exc)) from exc
        except (application_model.ModelError, reasoning.ReasoningError) as exc:
            raise HTTPException(422,str(exc)) from exc
        event(c,"reasoning",f"Offline dossier reviewed {result['total']} abstract observations in model #{model_id}")
    if include_local_llm:
        result["local_commentary"]=reasoning.local_commentary(result)
    return result


# v7.0: synthetic release evaluation + isolated, read-only research pulse.
@app.get("/api/release/benchmark")
def release_benchmark(patched:bool=False):
    from benchmark.release_runner import run
    return run(patched=patched)

@app.get("/api/release/program")
def release_program(program_id:int):
    with connect() as c:
        _current_model_program(c,program_id)
        return release_eval.pulse(c,program_id)


# Local Juice Shop browser integration. Only an explicitly approved loopback
# Internal lab is eligible. The separate browser package is installed opt-in.
class LocalLabBrowserRunIn(BaseModel):
    model_config = {"extra": "forbid"}
    program_id: int = Field(ge=1)
    max_pages: int = Field(default=4, ge=1, le=4)
    confirm: bool = False


@app.get("/api/lab-browser/status")
def local_lab_browser_status():
    from importlib.util import find_spec
    try:
        installed = find_spec("bughunt_browser") is not None
    except (ImportError, ValueError):
        installed = False
    return {
        "available": installed,
        "target": "http://127.0.0.1:3000/",
        "mode": "fixed_local_juice_shop_only",
        "max_pages": 4,
        "review_required": True,
        "note": "Install the separate BugHunt-LiveBrowser project into this environment. "
                "No external targets, session replay, or confirmed vulnerability claims.",
    }


@app.post("/api/lab-browser/run", status_code=201)
def run_local_lab_browser(payload: LocalLabBrowserRunIn):
    if not payload.confirm:
        raise HTTPException(422, "Confirm this is your own local training application before launching")
    with connect() as c:
        program = _current_model_program(c, payload.program_id)
        try:
            lab_browser_bridge.require_local_program(program)
        except lab_browser_bridge.LabBridgeError as exc:
            raise HTTPException(403, str(exc)) from exc

    try:
        observations = lab_browser_bridge.collect(payload.max_pages)
    except RuntimeError as exc:
        # Only known package-availability errors are exposed, never browser URLs.
        raise HTTPException(503, "The separate BugHunt-LiveBrowser package is not installed") from exc
    except TimeoutError as exc:
        raise HTTPException(504, "The bounded local browser run exceeded its time budget") from exc
    except lab_browser_bridge.LabBridgeError as exc:
        raise HTTPException(422, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(502, "Local browser run failed; verify Chromium and Juice Shop on port 3000") from exc

    with connect() as c:
        # Recheck permission AFTER browser execution, in case the approved
        # program changed or expired before any evidence would be saved.
        program = _current_model_program(c, payload.program_id)
        try:
            lab_browser_bridge.require_local_program(program)
        except lab_browser_bridge.LabBridgeError as exc:
            raise HTTPException(403, str(exc)) from exc
        result = lab_browser_bridge.store(c, payload.program_id, observations, created_at=stamp())
        event(c, "lab-browser",
              f"Local lab agent reviewed {result['pages_observed']} pages: "
              f"{result['findings_created']} new informational signals for human validation")
        return result


# v7.1: deterministic offline authorization comparison for the controlled local
# training program. These endpoints do not contact Juice Shop or browser agents.
# Separate human confirmation is required before importing any review leads.
class LocalLabAuthzIn(BaseModel):
    model_config = {"extra": "forbid"}
    program_id: int = Field(ge=1)
    model_id: int = Field(ge=1)
    observations: list[dict] = Field(min_length=1, max_length=24)
    counterevidence: list[dict] = Field(default_factory=list, max_length=12)
    confirm: bool = False


def _local_lab_authz_evaluate(payload: LocalLabAuthzIn):
    with connect() as c:
        program = _current_model_program(c, payload.program_id)
        try:
            lab_browser_bridge.require_local_program(program)
        except lab_browser_bridge.LabBridgeError as exc:
            raise HTTPException(403, str(exc)) from exc
        try:
            model = application_model.get_model(c, payload.program_id, payload.model_id)
            return lab_authz_review.review(model, payload.observations, payload.counterevidence)
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except (lab_authz_review.LocalAuthzReviewError, application_model.ModelError,
                reasoning.ReasoningError) as exc:
            raise HTTPException(422, str(exc)) from exc


@app.post("/api/lab-browser/authz/preview")
def local_lab_authz_preview(payload: LocalLabAuthzIn):
    """Dry-run structured abstract observations. Nothing is stored."""
    return _local_lab_authz_evaluate(payload)


@app.post("/api/lab-browser/authz/submit", status_code=201)
def local_lab_authz_submit(payload: LocalLabAuthzIn):
    """Manually submit offline review leads into the human-validation queue."""
    if not payload.confirm:
        raise HTTPException(422, "Explicit confirmation required to store offline review candidates")
    reviewed = _local_lab_authz_evaluate(payload)
    with connect() as c:
        program = _current_model_program(c, payload.program_id)
        try:
            lab_browser_bridge.require_local_program(program)
            # Recheck the model against the current program policy after
            # completing analysis, before committing the review artifact.
            application_model.get_model(c, payload.program_id, payload.model_id)
        except lab_browser_bridge.LabBridgeError as exc:
            raise HTTPException(403, str(exc)) from exc
        except (LookupError, application_model.ModelError) as exc:
            raise HTTPException(409, "Policy or model changed; re-review the local lab") from exc
        saved = lab_authz_review.store(
            c, payload.program_id, payload.model_id, reviewed, created_at=stamp())
        event(c, "lab-authz",
              f"Offline authorization review stored for model #{payload.model_id}: "
              f"{saved['created']} new unverified leads, "
              f"{saved['duplicates']} duplicate leads")
    return {"review": reviewed, "saved": saved}
