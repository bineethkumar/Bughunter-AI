"""Offline, passive analysis of user-provided artifacts only. No target network I/O."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from urllib.parse import urlsplit

MAX_CODE_CHARS = 90_000
MAX_OBSERVATIONS = 150


def canonical_host(url: str) -> str:
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise ValueError('Asset must be a valid http:// or https:// URL')
    if parsed.username or parsed.password:
        raise ValueError('Do not put credentials in asset URLs')
    return parsed.hostname.lower().rstrip('.')


def in_scope(url: str, allowed: list[str], excluded: list[str]) -> bool:
    host = canonical_host(url)

    def matches(pattern: str) -> bool:
        p = pattern.strip().lower().rstrip('.')
        if p.startswith('*.'):
            # Wildcards match subdomains only, not the apex or unrelated suffixes.
            suffix = p[1:]
            return host.endswith(suffix) and host != p[2:]
        return host == p

    return any(matches(p) for p in allowed) and not any(matches(p) for p in excluded)


def make_observation(kind: str, title: str, details: str, severity: str,
                     confidence: str, evidence: str, location: str, remediation: str,
                     source: str) -> dict:
    return dict(kind=kind, title=title, details=details, severity=severity,
                confidence=confidence, evidence=evidence[:500], location=location[:400],
                remediation=remediation, source=source)


def redact(text: str) -> str:
    """Defense in depth only; caller must avoid importing confidential data."""
    text = re.sub(r'(?im)\b(authorization|cookie|set-cookie|x-api-key)\s*:\s*[^\r\n]+',
                  r'\1: [REDACTED]', text)
    text = re.sub(r'(?i)\bbearer\s+[a-z0-9._~+/-]{8,}', 'Bearer [REDACTED]', text)
    text = re.sub(r'(?im)\b(password|secret|api[_-]?key|token)\s*[:=]\s*["\']?[^\s"\',;]{5,}',
                  r'\1=[REDACTED]', text)
    text = re.sub(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '[REDACTED_EMAIL]', text)
    text = re.sub(r'\b\d{3}-\d{2}-\d{4}\b', '[REDACTED_ID]', text)
    return text


def passive_http(payload: dict, asset: str) -> list[dict]:
    if not isinstance(payload, dict):
        raise ValueError('HTTP payload must be an object')
    headers = payload.get('headers') or {}
    if not isinstance(headers, dict):
        raise ValueError('headers must be a JSON object')
    h = {str(k).lower().strip(): v for k, v in headers.items()}
    observations = []
    def add(kind, title, details, severity, evidence, remedy):
        observations.append(make_observation(kind, title, details, severity,
                                             'Low', evidence, asset, remedy, 'Passive HTTP Review'))

    if asset.lower().startswith('https://') and not h.get('strict-transport-security'):
        add('header.hsts', 'HSTS header not observed',
            'HTTPS response lacks an observed Strict-Transport-Security header. This is a configuration review item; exploitability is not established.',
            'Low', 'Strict-Transport-Security: absent in supplied response headers',
            'Review HSTS policy, prerequisites, and deployment across relevant hosts.')
    if not h.get('content-security-policy'):
        add('header.csp', 'CSP header not observed',
            'No Content-Security-Policy was observed. This is defense-in-depth information, not proof of XSS.',
            'Info', 'Content-Security-Policy: absent in supplied response headers',
            'Assess whether a restrictive, application-compatible CSP is appropriate.')
    if not h.get('x-content-type-options'):
        add('header.nosniff', 'X-Content-Type-Options not observed',
            'No nosniff directive was observed. Impact depends on response content types and browser behavior.',
            'Info', 'X-Content-Type-Options: absent in supplied response headers',
            'Consider X-Content-Type-Options: nosniff and correct MIME types.')

    cookies = h.get('set-cookie', [])
    if isinstance(cookies, str):
        cookies = [cookies]
    if isinstance(cookies, list):
        for raw in cookies[:15]:
            if not isinstance(raw, str):
                continue
            name = raw.split('=', 1)[0].strip()[:80]
            low = name.lower()
            if not any(x in low for x in ('session', 'sessid', 'jsessionid', 'auth', 'token', 'sid', 'jwt')):
                continue
            # Values never leave the request payload.
            flags = [x.strip().lower() for x in raw.split(';')[1:]]
            for attr, flag, kind in [('Secure', 'secure', 'cookie.secure'),
                                     ('HttpOnly', 'httponly', 'cookie.httponly'),
                                     ('SameSite', 'samesite=', 'cookie.samesite')]:
                found = any(x == flag or (flag.endswith('=') and x.startswith(flag)) for x in flags)
                if not found:
                    add(kind, f'Session-like cookie missing {attr} attribute',
                        f'The supplied Set-Cookie metadata for cookie {name} did not show {attr}; review actual cookie purpose and browser security context.',
                        'Low' if attr != 'SameSite' else 'Info',
                        f'Cookie name: {name}; {attr} attribute not observed (value intentionally omitted)',
                        f'Review the cookie and configure {attr} appropriately for its purpose.')
    if h.get('x-powered-by'):
        add('header.technology', 'Technology identifier exposed in response',
            'The response includes an X-Powered-By header. Usually informational and not a standalone vulnerability.',
            'Info', 'X-Powered-By header observed (value withheld)',
            'Consider minimizing unnecessary technology banners if permitted by the application.')
    return observations


CODE_RULES = [
    (r'\bdebug\s*=\s*True\b', 'code.debug', 'Debug mode enabled in source',
     'Potential debug setting observed; verify that this is reachable in a production configuration.', 'Medium',
     'Disable debug behavior for production and protect detailed error information.'),
    (r'\bshell\s*=\s*True\b', 'code.shell', 'Shell-enabled subprocess usage',
     'Shell execution appears in the supplied code. Data flow and input controls require manual review.', 'Medium',
     'Avoid shell=True where possible and keep arguments as structured arrays.'),
    (r'\bdangerouslySetInnerHTML\b|\.innerHTML\s*=', 'code.dom', 'Direct HTML rendering pattern',
     'Direct HTML rendering can be unsafe when supplied untrusted data; no injection path has been established.', 'Medium',
     'Prefer safe templating and escape or sanitize untrusted input where necessary.'),
    (r'\beval\s*\(', 'code.eval', 'Dynamic evaluation call',
     'Dynamic evaluation is present. Inspect whether untrusted input can reach this location.', 'Medium',
     'Avoid evaluating input-derived strings and choose safer parsing or dispatch patterns.'),
    (r'\bverify\s*=\s*False\b', 'code.tls', 'TLS verification disabled in source',
     'A TLS verification override appears in code. Verify whether it can run outside local tests.', 'Low',
     'Enforce certificate validation for production outbound connections.'),
]


def source_review(payload: dict, asset: str) -> list[dict]:
    content = payload.get('content', '')
    if not isinstance(content, str):
        raise ValueError('content must be text')
    if len(content) > MAX_CODE_CHARS:
        raise ValueError(f'Source excerpt too large (max {MAX_CODE_CHARS} characters)')
    path = str(payload.get('path', 'source excerpt'))[:250]
    found = []
    for n, line in enumerate(content.splitlines(), 1):
        for pattern, kind, title, detail, severity, remedy in CODE_RULES:
            if re.search(pattern, line, re.IGNORECASE):
                found.append(make_observation(kind, title, detail, severity, 'Low',
                                              f'Pattern observed at {path}, line {n}; source snippet not retained',
                                              f'{asset} · {path}:{n}', remedy, 'Code Review'))
                if len(found) >= MAX_OBSERVATIONS:
                    return found
    return found


def semgrep_import(payload: dict, asset: str) -> list[dict]:
    items = payload.get('results', [])
    if not isinstance(items, list):
        raise ValueError('Semgrep payload must contain results array')
    found = []
    for item in items[:MAX_OBSERVATIONS]:
        if not isinstance(item, dict):
            continue
        path = str(item.get('path', 'source'))[:180]
        line = item.get('start', {})
        line = line.get('line', '?') if isinstance(line, dict) else '?'
        rule = str(item.get('check_id', 'static-analysis'))[:120]
        extra = item.get('extra', {}) if isinstance(item.get('extra'), dict) else {}
        level = str(extra.get('severity', 'WARNING')).upper()
        severity = {'ERROR': 'Medium', 'WARNING': 'Low', 'INFO': 'Info'}.get(level, 'Low')
        description = redact(str(extra.get('message', 'Static analysis rule match'))[:500])
        found.append(make_observation('semgrep.' + rule, f'Static analysis: {rule}',
                                      description + ' (Not yet validated for exploitability.)', severity,
                                      'Low', f'Semgrep rule {rule} matched at {path}:{line}; source content withheld',
                                      f'{asset} · {path}:{line}',
                                      'Inspect the matched code and the surrounding data flow; follow the rule-specific remediation.',
                                      'Semgrep Import'))
    return found


def sarif_import(payload: dict, asset: str) -> list[dict]:
    """Normalize SARIF 2.1 static-analysis metadata without keeping source text."""
    runs = payload.get('runs') or []
    if not isinstance(runs, list):
        raise ValueError('SARIF must have a runs array')
    observations = []
    for run in runs[:10]:
        if not isinstance(run, dict):
            continue
        results = run.get('results') or []
        if not isinstance(results, list):
            continue
        for r in results:
            if not isinstance(r, dict):
                continue
            rule = re.sub(r'[^a-zA-Z0-9._-]', '_', str(r.get('ruleId') or 'sast-rule'))[:100]
            level = str(r.get('level') or 'warning').lower()
            severity = {'error': 'Medium', 'warning': 'Low', 'note': 'Info', 'none': 'Info'}.get(level, 'Low')
            message = r.get('message') or {}
            detail = redact(str(message.get('text') or 'SARIF result needs human review'))[:500] if isinstance(message, dict) else 'SAST result needs human review'
            locations = r.get('locations') or []
            physical = ((locations[0].get('physicalLocation') or {}) if locations and isinstance(locations[0], dict) else {})
            path = str((physical.get('artifactLocation') or {}).get('uri') or 'source')[:150]
            region = physical.get('region') or {}
            line = str(region.get('startLine') or '?') if isinstance(region, dict) else '?'
            observations.append(make_observation('sarif.'+rule, 'Static analysis: '+rule,
                detail+' (Requires validation; no exploitability established.)', severity, 'Low',
                f'SARIF rule {rule} detected at {path}:{line}; source lines not retained',
                f'{asset} · {path}:{line}',
                'Inspect the matched code and verify the data flow and environment.', 'SARIF Import'))
            if len(observations) >= MAX_OBSERVATIONS:
                return observations
    return observations


def extract(kind: str, payload: dict, asset: str) -> list[dict]:
    if kind == 'http':
        return passive_http(payload, asset)
    if kind == 'source':
        return source_review(payload, asset)
    if kind == 'semgrep':
        return semgrep_import(payload, asset)
    if kind == 'sarif':
        return sarif_import(payload, asset)
    raise ValueError('Unsupported artifact kind')


def fingerprint(program_id: int, asset: str, observation: dict) -> str:
    # Generic HTTP headers dedupe per asset; source observations use path/line.
    key = json.dumps([program_id, asset.lower(), observation['kind'], observation['location']],
                     separators=(',', ':'), sort_keys=True)
    return hashlib.sha256(key.encode()).hexdigest()


def report_text(f: dict, program: dict) -> str:
    status = f['status']
    approved = status in ('Confirmed', 'Reported')
    header = 'MANUALLY CONFIRMED — REVIEW BEFORE SUBMISSION' if approved else 'DRAFT — UNVERIFIED, NOT READY FOR SUBMISSION'
    validation = f.get('validation_notes') or 'No independent validation has been recorded.'
    return f'''# {f['title']}

> {header}

**Program:** {program['name']}  
**Platform:** {program.get('platform','Other')}  
**Official program rules:** {program.get('policy_url') or 'Not provided'}  
**External automation rule:** {program.get('automation_policy','Unknown')}  
**Rules last attested:** {program.get('policy_checked_at') or 'Not recorded'}  
**Asset:** {f['asset']}  
**Location:** {f['location']}  
**Suggested severity:** {f['severity']} (preliminary)  
**Detection confidence:** {f['confidence']}  
**Source:** {f['source']}  
**Review status:** {status}

## Summary

{f['details']}

## Evidence available

{f['evidence']}

## Human validation notes

{validation}

## Reproduction and impact

Add personally verified, authorized, minimally invasive reproduction steps and observed impact. Do not claim impact based solely on this automated signal. Remove this reminder only after validation.

## Remediation guidance

{f['remediation']}

## Responsible disclosure checklist

- [ ] Target and technique fall inside the current program policy
- [ ] Finding is independently reproduced using permitted methods
- [ ] Impact and severity are supported by actual evidence
- [ ] All personal data, access tokens, and confidential material are removed
- [ ] Report is reviewed before submission through the program's designated channel
'''
