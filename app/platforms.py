"""Read-only Bugcrowd/HackerOne researcher API access for scope *preview* only.

No target hosts are contacted. No program can become authorized from an API response.
Tokens are supplied via environment variables and never persisted or returned.
"""
from __future__ import annotations

import base64
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, build_opener, HTTPRedirectHandler

from fastapi import HTTPException

_IDENTIFIER = re.compile(r'^[a-zA-Z0-9_-]{2,90}$')
_MAX_BODY = 512 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise HTTPError(request.full_url, code, 'Redirect refused for API credential safety', headers, fp)


def configured():
    return {
        'hackerone': bool(os.getenv('BUGHUNT_H1_API_USERNAME') and os.getenv('BUGHUNT_H1_API_TOKEN')),
        'bugcrowd': bool(os.getenv('BUGHUNT_BC_API_AUTH')),
        'mode': 'Read-only program metadata; no target testing or report submission'
    }


def api_get(platform: str, path: str) -> dict:
    """Call fixed trusted API origins only, never user-provided URLs."""
    if platform == 'hackerone':
        user, token = os.getenv('BUGHUNT_H1_API_USERNAME'), os.getenv('BUGHUNT_H1_API_TOKEN')
        if not user or not token:
            raise HTTPException(503, 'HackerOne API is not configured; set environment variables first')
        base = 'https://api.hackerone.com/v1/hackers/'
        auth = 'Basic ' + base64.b64encode((user + ':' + token).encode()).decode()
    elif platform == 'bugcrowd':
        token = os.getenv('BUGHUNT_BC_API_AUTH')
        if not token:
            raise HTTPException(503, 'Bugcrowd Hacker API is not configured; set environment variables first')
        if not token.startswith('Token ') or '\n' in token or '\r' in token:
            raise HTTPException(503, 'Bugcrowd credential must have format: Token username:password')
        base = 'https://hacker-api.bugcrowd.com/v1/'
        auth = token
    else:
        raise HTTPException(400, 'Unknown platform')
    if not re.fullmatch(r'[a-zA-Z0-9_/-]+', path) or '..' in path:
        raise HTTPException(422, 'Invalid platform API path')
    req = Request(base + path, headers={'Accept': 'application/json', 'Authorization': auth,
                                        'User-Agent': 'BugHuntAI-Local/1.1'}, method='GET')
    try:
        with build_opener(NoRedirect).open(req, timeout=12) as result:
            raw = result.read(_MAX_BODY + 1)
        if len(raw) > _MAX_BODY:
            raise HTTPException(502, 'API response too large for safe preview')
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError('API returned non-object JSON')
        return data
    except HTTPError as e:
        if e.code == 429:
            raise HTTPException(429, 'Platform API rate limit reached; try later') from e
        if e.code in (301, 302, 303, 307, 308):
            raise HTTPException(502, 'API redirect refused; check API documentation') from e
        if e.code in (401, 403):
            raise HTTPException(e.code, 'Platform API credentials unavailable or lack the required permission') from e
        raise HTTPException(502, f'Platform API returned HTTP {e.code}') from e
    except (URLError, TimeoutError, ValueError, json.JSONDecodeError) as e:
        raise HTTPException(502, 'Platform API could not be reached or returned invalid JSON') from e


def _id(value: str) -> str:
    if not _IDENTIFIER.fullmatch(value):
        raise HTTPException(422, 'Invalid program handle or engagement ID')
    return value


def hackerone_programs():
    data = api_get('hackerone', 'programs')
    items = []
    for p in data.get('data', [])[:100]:
        a = p.get('attributes') or {}
        items.append({'id': str(a.get('handle', p.get('id', ''))), 'name': str(a.get('name', ''))[:150],
                      'url': str(a.get('url', ''))[:400]})
    return {'programs': items, 'pagination_note':'This is the first page, not necessarily every program.'}


def hackerone_scope(handle: str):
    handle = _id(handle)
    scopes = api_get('hackerone', 'programs/' + quote(handle) + '/structured_scopes')
    exclusions = api_get('hackerone', 'programs/' + quote(handle) + '/scope_exclusions')
    findings = []
    for r in scopes.get('data', [])[:100]:
        a = r.get('attributes') or {}
        findings.append({'asset_type': a.get('asset_type'), 'asset_identifier': str(a.get('asset_identifier', ''))[:400],
                         'eligible_for_submission': bool(a.get('eligible_for_submission')),
                         'eligible_for_bounty': bool(a.get('eligible_for_bounty')),
                         'instructions': str(a.get('instruction') or '')[:500]})
    excluded_categories = []
    for r in exclusions.get('data', [])[:100]:
        a = r.get('attributes') or {}
        excluded_categories.append({'category': str(a.get('category', ''))[:150],
                                    'details': str(a.get('details', ''))[:500]})
    return {'platform':'HackerOne','program_handle':handle,'scopes':findings,
            'scope_exclusions':excluded_categories,
            'pagination_note':'Only first 100 records shown. Verify all pages and read full program policy manually.',
            'authorized':False, 'requires_manual_policy_review':True}


def bugcrowd_engagements():
    data = api_get('bugcrowd', 'engagements')
    items = []
    for e in data.get('data', [])[:100]:
        a = e.get('attributes') or {}
        items.append({'id': str(e.get('id','')), 'name': str(a.get('name') or a.get('title') or a.get('code') or e.get('id',''))[:150]})
    return {'engagements':items,'pagination':data.get('pagination',{}),
            'pagination_note':'Review pagination before relying on an account-wide inventory.'}


def bugcrowd_scope(engagement_id: str):
    engagement_id = _id(engagement_id)
    data = api_get('bugcrowd', 'engagements/' + quote(engagement_id) + '/scope')
    # Preserve the API's hierarchy for manual inspection: target group eligibility and
    # individual target exclusions are too important to infer from a generic host list.
    return {'platform':'Bugcrowd', 'engagement_id':engagement_id,
            'scope_preview':data, 'authorized':False, 'requires_manual_policy_review':True,
            'note':'Inspect the entire program brief, target groups, exceptions, and automation limits before approving hosts.'}


def hackerone_my_reports():
    """Read only the authenticated researcher's own report summaries."""
    data = api_get('hackerone', 'me/reports')
    items = []
    for item in data.get('data', [])[:100]:
        a = item.get('attributes') or {}
        program = ((item.get('relationships') or {}).get('program') or {}).get('data') or {}
        pa = program.get('attributes') or {}
        items.append({'id': str(item.get('id', ''))[:100],
                      'title': str(a.get('title') or '')[:160],
                      'state': str(a.get('state') or a.get('substate') or 'Unknown')[:80],
                      'program': str(pa.get('name') or pa.get('handle') or '')[:150]})
    return {'platform': 'HackerOne', 'reports': items,
            'note': 'Read-only first page of your own reports. Do not rely on this as the complete history.'}


def bugcrowd_my_submissions():
    """Read-only summary for the logged-in researcher; no report bodies stored."""
    data = api_get('bugcrowd', 'submissions')
    items = []
    for item in data.get('data', [])[:100]:
        items.append({'id': str(item.get('id', ''))[:100],
                      'title': str(item.get('title') or '')[:160],
                      'state': str(item.get('state') or '')[:80],
                      'severity': str(item.get('severity') or '')[:50],
                      'engagement_id': str(item.get('engagement_id') or '')[:100],
                      'needs_action': bool(item.get('needs_action'))})
    return {'platform': 'Bugcrowd', 'submissions': items,
            'pagination': data.get('pagination') or {},
            'note': 'Read-only first page of your submissions. API requires read:submissions scope.'}
