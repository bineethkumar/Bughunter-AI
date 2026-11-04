"""v3.1: offline, privacy-minimizing application endpoint mapping from HAR metadata.

No network traffic, no request/response bodies, no cookies or authorization headers
are required or retained. Route mapping does NOT infer security vulnerabilities.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from urllib.parse import urlsplit, unquote

from .engine import canonical_host, in_scope

MAX_RECORDS = 1200
MAX_SEGMENTS = 12
METHODS = frozenset({'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'})
# Privacy over recall: a small set of route vocabulary is preserved. Everything
# else is replaced with a placeholder, including customer names and secrets.
ROUTE_WORDS = frozenset('''api v1 v2 v3 v4 graphql users user me accounts account profile profiles
settings session sessions auth login logout register registration oauth callback verify
projects project tasks task tickets ticket issues issue comments comment notes note
orders order invoices invoice items item products product carts cart checkout billing
payment payments subscriptions subscription plans plan workspaces workspace
organizations organization orgs org members member teams team employees employee
roles role permissions permission groups group admin public private data documents
document files file attachments attachment images image media uploads upload download
reports report analytics dashboard metrics health status versions version events event
logs log audit audits notifications notification preferences preference requests
request approvals approval benefits benefit coverage dependents dependent search filter
list details detail view edit create update delete export import jobs job clients client
applications application services service resources resource categories category
addresses address inventory collections collection messages message
'''.split())
METHOD_TO_CLASS = {'GET': 'Read', 'HEAD': 'Read', 'OPTIONS': 'Read', 'POST': 'Write',
                   'PUT': 'Write', 'PATCH': 'Write', 'DELETE': 'Write'}


def route_template(url: str) -> tuple[str, str]:
    """Return host and coarse route template without path identifiers or query data."""
    host = canonical_host(url)
    p = urlsplit(url)
    if p.scheme.lower() not in ('http', 'https'):
        raise ValueError('Unsupported URL scheme')
    if p.port and p.port not in (80, 443):
        raise ValueError('Unsupported URL port for mapping')
    parts = []
    for segment in (p.path or '/').split('/'):
        if not segment:
            continue
        decoded = unquote(segment)
        # Only a reviewed vocabulary can ever be persisted verbatim.
        word = decoded.lower()
        if re.fullmatch(r'v\d{1,2}', word) or word == '{version}':
            parts.append('{version}')
        elif word in ROUTE_WORDS or word in ('{value}', '{more}'):
            parts.append(word)
        else:
            parts.append('{value}')
        if len(parts) >= MAX_SEGMENTS:
            parts.append('{more}')
            break
    return host, '/' + '/'.join(parts)


def content_class(value: str) -> str:
    """Discard MIME parameters and unrecognized media types."""
    v = value.lower().split(';', 1)[0].strip()[:80]
    if v in ('application/json','application/problem+json') or v.endswith('+json'):
        return 'JSON'
    if v == 'text/html':
        return 'HTML'
    if v in ('application/xml','text/xml') or v.endswith('+xml'):
        return 'XML'
    if v.startswith('image/'):
        return 'Image'
    if v == 'text/plain':
        return 'Text'
    return 'Other'


def normalized_record(item: dict, allowed: list[str], excluded: list[str]):
    """Return sanitized record or (None, reason). Never return raw URL."""
    if not isinstance(item, dict):
        return None, 'invalid'
    try:
        url = item.get('url', '')
        if not isinstance(url, str) or len(url) > 2048:
            return None, 'invalid'
        if not in_scope(url, allowed, excluded):
            return None, 'out_of_scope'
        host, route = route_template(url)
        method = item.get('method', '')
        if not isinstance(method, str) or method.upper() not in METHODS:
            return None, 'invalid'
        status = item.get('status')
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            return None, 'invalid'
        ct = item.get('content_type','')
        if not isinstance(ct,str):
            ct = ''
        return {'host':host, 'route':route, 'method':method.upper(),
                'status':status, 'content_class':content_class(ct)}, None
    except (ValueError, TypeError, OverflowError):
        return None, 'invalid'


def migrate(conn):
    conn.executescript('''
      CREATE TABLE IF NOT EXISTS app_route_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        host TEXT NOT NULL,
        route_template TEXT NOT NULL,
        method TEXT NOT NULL,
        role_label TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        content_class TEXT NOT NULL,
        sample_count INTEGER NOT NULL DEFAULT 1,
        last_seen TEXT NOT NULL,
        UNIQUE(program_id,host,route_template,method,role_label,status_code,content_class)
      );
      CREATE INDEX IF NOT EXISTS idx_app_route_program ON app_route_observations(program_id);
      CREATE TABLE IF NOT EXISTS app_map_imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL REFERENCES programs(id),
        role_label TEXT NOT NULL,
        provided INTEGER NOT NULL,
        accepted INTEGER NOT NULL,
        excluded INTEGER NOT NULL,
        invalid INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );
    ''')


def ingest(conn, *, program_id: int, role: str, records: list[dict], allowed: list[str],
           excluded: list[str], timestamp: str) -> dict:
    if not records or len(records) > MAX_RECORDS:
        raise ValueError(f'Provide between 1 and {MAX_RECORDS} sanitized HAR records')
    if not isinstance(role, str) or not re.fullmatch(r'[A-Za-z0-9 _-]{1,32}',role):
        raise ValueError('Use a short synthetic role label (letters, numbers, space, - or _)')
    counts = Counter()
    grouped = Counter()
    for item in records:
        value, why = normalized_record(item, allowed, excluded)
        if value is None:
            counts[why] += 1
            continue
        counts['accepted'] += 1
        key = (value['host'],value['route'],value['method'],value['status'],value['content_class'])
        grouped[key] += 1
    if not counts['accepted']:
        raise ValueError('No valid in-scope HTTP records were found; nothing stored')
    for (host,route,method,status,content),n in grouped.items():
        conn.execute('''INSERT INTO app_route_observations
            (program_id,host,route_template,method,role_label,status_code,content_class,sample_count,last_seen)
            VALUES (?,?,?,?,?,?,?,?,?)
            ON CONFLICT(program_id,host,route_template,method,role_label,status_code,content_class)
            DO UPDATE SET sample_count=sample_count+excluded.sample_count,last_seen=excluded.last_seen''',
            (program_id,host,route,method,role,status,content,n,timestamp))
    conn.execute('''INSERT INTO app_map_imports
           (program_id,role_label,provided,accepted,excluded,invalid,created_at)
           VALUES (?,?,?,?,?,?,?)''',
         (program_id,role,len(records),counts['accepted'],counts['out_of_scope'],counts['invalid'],timestamp))
    return {'provided':len(records),'accepted':counts['accepted'],
            'out_of_scope_skipped':counts['out_of_scope'],'invalid_skipped':counts['invalid'],
            'unique_observations':len(grouped),
            'warning':'These are observed routes, not verified authorization issues.'}


def get_map(conn,program_id):
    records = [dict(r) for r in conn.execute('''SELECT host,route_template,method,role_label,
           status_code,content_class,sample_count FROM app_route_observations
           WHERE program_id=? ORDER BY host,route_template,method,role_label,status_code''',(program_id,))]
    routes = {}
    for r in records:
        key = (r['host'],r['route_template'],r['method'])
        if key not in routes:
            routes[key] = {'host':key[0],'route':key[1],'method':key[2],
                           'roles':{},'samples':0,'method_class':METHOD_TO_CLASS[key[2]]}
        dst = routes[key]
        dst['samples'] += r['sample_count']
        role = dst['roles'].setdefault(r['role_label'], {'statuses':{}, 'samples':0})
        status = str(r['status_code'])
        role['statuses'][status] = role['statuses'].get(status,0)+r['sample_count']
        role['samples'] += r['sample_count']
    mapped = list(routes.values())
    for item in mapped:
        item['role_variation'] = len({tuple(sorted(r['statuses'].keys())) for r in item['roles'].values()}) > 1
    history = [dict(r) for r in conn.execute('''SELECT role_label,provided,accepted,excluded,invalid,created_at
        FROM app_map_imports WHERE program_id=? ORDER BY id DESC LIMIT 20''',(program_id,))]
    return {
        'program_id': program_id,
        'routes': mapped[:400],
        'total_routes': len(mapped),
        'total_observations': sum(r['sample_count'] for r in records),
        'role_labels': sorted({r['role_label'] for r in records}),
        'role_variations': sum(1 for m in mapped if m['role_variation']),
        'imports': history,
        'disclaimer': 'Role-dependent response differences are not evidence of a vulnerability. HAR is observational; auth and access policies are not inferred.'
    }
