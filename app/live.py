"""Permission-bound, low-volume public HTTPS review.

Not an exploitation tool: no authentication, POST, redirect following, payloads,
parameter probing, form submissions, or arbitrary ports. Public DNS is validated,
then the resolved IP is pinned for the TLS connection to reduce SSRF exposure.
"""
from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.robotparser import RobotFileParser

from .engine import in_scope

AGENT = 'BugHuntAI-AuthorizedReadOnly/1.0'
MAX_REQUESTS = 10
MIN_INTERVAL_SECONDS = 1.0
MAX_BODY_BYTES = 100_000
BLOCKED_SEGMENTS = frozenset({
    'login','logout','log-in','log-out','signin','signout','register','signup','api',
    'admin','account','user','users','profile','auth','oauth','callback','password',
    'reset','billing','payment','checkout','cart','order','orders','delete',
    'unsubscribe','export','download','private','webhook','tokens','keys',
    'settings','purchase','subscriptions','invite','session','sessions',
})


def safe_url(url: str) -> str:
    """Allow only ordinary public-facing HTTPS web pages; never URL parameters."""
    if not isinstance(url, str) or len(url) > 350:
        raise ValueError('URL must be a short HTTPS page URL')
    try:
        p = urlsplit(url.strip())
        host = p.hostname
        port = p.port
    except ValueError as exc:
        raise ValueError('Invalid hostname or port') from exc
    if p.scheme != 'https' or not host or p.username or p.password or (port not in (None, 443)):
        raise ValueError('Only HTTPS on port 443 without embedded credentials is allowed')
    if '%' in p.path or '\\' in p.path or p.query or p.fragment:
        raise ValueError('URL parameters, fragments and encoded paths are not allowed')
    if not re.fullmatch(r'[a-zA-Z0-9.-]+', host) or host.startswith('-') or host.endswith('-'):
        raise ValueError('Invalid public DNS hostname')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError('Direct IP targets are not supported')
    if host.lower() in {'localhost','local','internal'} or '.' not in host:
        raise ValueError('A public DNS hostname is required')
    path = p.path or '/'
    if len(path) > 180 or '//' in path or not re.fullmatch(r'[a-zA-Z0-9/_.~-]*', path):
        raise ValueError('Only simple, non-parameterized page paths are supported')
    segments = [s.lower() for s in path.split('/') if s]
    if any(s in ('.','..') or s in BLOCKED_SEGMENTS or len(s) > 40 for s in segments):
        raise ValueError('Login, account, state-changing and opaque paths are excluded')
    if len(segments) > 3 or any(re.search(r'\d{18,}', s) for s in segments):
        raise ValueError('Deep or identifier-like paths are excluded')
    # Always canonicalize the host to prevent trailing dots / casing trickery.
    return urlunsplit(('https',host.lower().rstrip('.'),path,'',''))


def public_address(host: str) -> str:
    """Reject when ANY DNS result is non-global; choose one checked address."""
    try:
        answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError('Target DNS could not be resolved') from exc
    ips = {result[4][0] for result in answers}
    if not ips or not all(ipaddress.ip_address(ip).is_global for ip in ips):
        raise ValueError('Target DNS resolves to a non-public or mixed public/private address')
    return sorted(ips)[0]


class PinnedTLSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, timeout: int):
        super().__init__(host, 443, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self):
        raw = socket.create_connection((self._pinned_ip, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


@dataclass
class SafeResponse:
    status: int
    headers: dict
    body: bytes


def fetch_public_https(url: str, timeout: int = 5) -> SafeResponse:
    target = safe_url(url)
    p = urlsplit(target)
    ip = public_address(p.hostname)
    c = PinnedTLSConnection(p.hostname, ip, timeout)
    try:
        # No credentials, cookies, parameters, body or redirect-following.
        c.request('GET', p.path or '/', headers={
            'User-Agent': AGENT, 'Accept': 'text/html,text/plain;q=0.7',
            'Connection': 'close', 'Host': p.hostname,
        })
        r = c.getresponse()
        merged = {}
        for key, value in r.getheaders():
            if key.lower() == 'set-cookie':
                merged.setdefault('Set-Cookie', []).append(value)
            else:
                merged[key] = value[:1000]
        return SafeResponse(r.status, merged, r.read(MAX_BODY_BYTES + 1)[:MAX_BODY_BYTES])
    finally:
        c.close()


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'a' and a.get('href'):
            self.links.append(a['href'])
        elif tag == 'form':
            self.forms.append({'method': (a.get('method') or 'GET').upper(), 'action': a.get('action') or ''})


def discover_links(base: str, content: bytes, allowed: list, excluded: list) -> list[str]:
    parser = LinkParser()
    parser.feed(content.decode('utf-8', errors='replace'))
    host = urlsplit(base).hostname
    candidates = []
    for href in parser.links[:150]:
        try:
            url = safe_url(urljoin(base, href))
            if urlsplit(url).hostname != host or not in_scope(url, allowed, excluded):
                continue
            if url != base and url not in candidates:
                candidates.append(url)
        except (ValueError, TypeError):
            continue
    return candidates[:MAX_REQUESTS]


def robots_policy(robots_body: bytes, status: int):
    """Return a robots policy or None when rules cannot be evaluated safely."""
    if status == 404:
        return lambda target: True
    if status != 200:
        return None  # Fail closed for other results, including redirects/5xx.
    parser = RobotFileParser()
    parser.parse(robots_body.decode('utf-8', errors='replace').splitlines())
    return lambda target: parser.can_fetch(AGENT, target)


def robots_allows(robots_body: bytes, target: str, status: int) -> bool:
    policy = robots_policy(robots_body, status)
    return bool(policy and policy(target))


def perform_review(seed: str, allowed: list[str], excluded: list[str],
                   limit: int = 6, depth: int = 1, interval_seconds: float = 1.25,
                   fetcher=fetch_public_https, on_page=None, continue_check=None,
                   pause=time.sleep) -> dict:
    """Synchronous bounded review; network fetcher replaceable for deterministic tests."""
    seed = safe_url(seed)
    if not in_scope(seed, allowed, excluded):
        raise ValueError('Seed URL is outside the approved scope')
    if not 2 <= limit <= MAX_REQUESTS or depth not in (0,1) or interval_seconds < MIN_INTERVAL_SECONDS:
        raise ValueError('Unsupported request budget or depth')
    done, pages, errors, robots_response = 0, [], [], None
    queue = [seed]
    robots_url = f'https://{urlsplit(seed).hostname}/robots.txt'
    robots_allow = None
    try:
        if continue_check and not continue_check(robots_url):
            raise ValueError('Live approval or program policy changed')
        done += 1
        robots_response = fetcher(robots_url)
        robots_allow = robots_policy(robots_response.body, robots_response.status)
        pages.append({'path':'/robots.txt','status':robots_response.status,'type':'robots'})
    except Exception as exc:
        errors.append('Robots check failed: ' + type(exc).__name__)
    if not robots_allow or not robots_allow(seed):
        return {'requests':done,'pages':pages,'errors':errors + ['Review stopped: robots permission unavailable or denied']}

    while queue and done < limit:
        url = queue.pop(0)
        if not robots_allow(url):
            errors.append('Skipped a page excluded by robots.txt')
            continue
        if continue_check and not continue_check(url):
            errors.append('Review stopped: program authorization or scope changed')
            break
        pause(interval_seconds)
        done += 1  # Budget all attempted requests, including timeouts/failures.
        try:
            response = fetcher(url)
        except Exception as exc:
            # No target content or arbitrary exception messages in stored logs.
            errors.append(f'Request failed for page {len(pages)+1}: {type(exc).__name__}')
            continue
        path = urlsplit(url).path
        pages.append({'path':path,'status':response.status,'type':'page'})
        if 300 <= response.status < 400:
            continue  # never follow redirects, even when apparently in scope
        if continue_check and not continue_check(url):
            errors.append('Review stopped: program authorization revoked during request')
            break
        if on_page:
            on_page(url, response)
        content_type = next((str(v) for k, v in response.headers.items() if k.lower() == 'content-type'), '')
        if depth and url == seed and 200 <= response.status < 300 and 'text/html' in content_type.lower():
            links = discover_links(url, response.body, allowed, excluded)
            for link in links:
                if link not in queue and link != seed:
                    queue.append(link)
    return {'requests':done,'pages':pages,'errors':errors}
