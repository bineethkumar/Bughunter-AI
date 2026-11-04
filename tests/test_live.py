"""No external network traffic: deterministic tests for live guardrails and workflow."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import app.main as main
from app import live


class ReadOnlyNetworkPolicyTests(unittest.TestCase):
    def test_rejects_unsafe_urls(self):
        rejected = (
            'http://example.org/', 'https://example.org:8443/',
            'https://user:pass@example.org/', 'https://127.0.0.1/',
            'https://localhost/', 'https://example.org/search?q=test',
            'https://example.org/#frag', 'https://example.org/%61dmin',
            'https://example.org/login', 'https://example.org/api/users',
            'https://example.org/user/settings', 'https://example.org/../admin',
            'https://example.org/a\\b', 'https://example.org/order/checkout',
            'file:///etc/passwd', 'https://example.org:99999',
        )
        for url in rejected:
            with self.subTest(url=url), self.assertRaises(ValueError):
                live.safe_url(url)
        self.assertEqual(live.safe_url('https://EXAMPLE.org/'), 'https://example.org/')

    def test_links_stay_on_same_host_and_public_pages(self):
        page = b'''<a href="/about">About</a><a href="https://elsewhere.net/">Elsewhere</a>
                  <a href="/private">Private</a><a href="/search?q=foo">Query</a>
                  <a href="/guide">Guide</a><a href="/guide">Repeat</a>
                  <form method="POST" action="/checkout"></form>'''
        out = live.discover_links('https://site.example.org/',page,['site.example.org'],['blocked.example.org'])
        self.assertEqual(out,['https://site.example.org/about','https://site.example.org/guide'])

    def test_rejects_private_and_mixed_dns_answers(self):
        def record(ip): return (2,1,6,'',(ip,443))
        with mock.patch.object(live.socket,'getaddrinfo',return_value=[record('127.0.0.1')]):
            with self.assertRaises(ValueError): live.public_address('anything.example.org')
        with mock.patch.object(live.socket,'getaddrinfo',return_value=[record('8.8.8.8'),record('10.0.0.1')]):
            with self.assertRaises(ValueError): live.public_address('anything.example.org')
        with mock.patch.object(live.socket,'getaddrinfo',return_value=[record('8.8.8.8')]):
            self.assertEqual(live.public_address('anything.example.org'),'8.8.8.8')

    def test_honors_robots_per_page_and_keeps_budget(self):
        host='https://lab.example.org'
        requested=[]
        replies={
            host+'/robots.txt':live.SafeResponse(200,{},b'User-agent: *\nDisallow: /blocked\n'),
            host+'/':live.SafeResponse(200,{'content-type':'text/html'},b'<a href="/good">OK</a><a href="/blocked">Blocked by robots</a><a href="/login">Login</a>'),
            host+'/good':live.SafeResponse(200,{'Content-Type':'text/plain'},b'Safe'),
        }
        def fetch(url):requested.append(url);return replies[url]
        out=live.perform_review(host+'/', ['lab.example.org'], [], limit=5,fetcher=fetch,pause=lambda s:None)
        self.assertEqual(out['requests'],3)
        self.assertEqual(requested,[host+'/robots.txt',host+'/',host+'/good'])
        self.assertTrue(any('robots.txt' in x for x in out['errors']))
        self.assertEqual(len(out['pages']),3)

    def test_no_robots_or_failed_seed_is_not_probed(self):
        host='https://lab.example.org'
        for status,content in [(403,b''),(302,b''),(200,b'User-agent: *\nDisallow: /\n')]:
            with self.subTest(status=status):
                calls=[]
                def fetch(url):calls.append(url);return live.SafeResponse(status,{},content)
                out=live.perform_review(host+'/', ['lab.example.org'], [], fetcher=fetch,pause=lambda _:None)
                self.assertEqual(out['requests'],1)
                self.assertEqual(calls,[host+'/robots.txt'])
                self.assertTrue(out['errors'])

    def test_failed_requests_count_and_revocation_stops_next_page(self):
        host='https://lab.example.org'
        calls=[]
        def failing(url):
            calls.append(url)
            if url.endswith('/robots.txt'):return live.SafeResponse(404,{},b'')
            raise TimeoutError('synthetic timeout')
        result=live.perform_review(host+'/', ['lab.example.org'], [], limit=2,fetcher=failing,pause=lambda _:None)
        self.assertEqual(result['requests'],2)
        self.assertEqual(len(calls),2)
        checks=[]
        def policy(url):checks.append(url);return len(checks)<3
        def fetch(url):return live.SafeResponse(404 if url.endswith('robots.txt') else 200,{},b'')
        output=live.perform_review(host+'/', ['lab.example.org'], [],
                                   fetcher=fetch,continue_check=policy,pause=lambda _:None)
        self.assertTrue(any('revoked' in x for x in output['errors']))

    def test_limits_and_scope_enforced_even_with_fake_fetcher(self):
        for limit,depth,interval in [(1,0,1.25),(11,0,1.25),(4,2,1.25),(4,0,0.01)]:
            with self.subTest(limit=limit,depth=depth,interval=interval),self.assertRaises(ValueError):
                live.perform_review('https://lab.example.org/',['lab.example.org'],[],limit=limit,depth=depth,interval_seconds=interval)
        with self.assertRaises(ValueError):
            live.perform_review('https://unrelated.example.net/',['lab.example.org'],[],limit=2)


class LiveApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old_db,self.old_dir=main.DB,main.DATA_DIR
        main.DATA_DIR=Path(self.tmp.name)
        main.DB=main.DATA_DIR/'local.sqlite3'
        main.init_db()
        self.client=TestClient(main.app)

    def tearDown(self):
        main.DB, main.DATA_DIR=self.old_db,self.old_dir
        self.tmp.cleanup()

    def add_program(self, policy='Permitted'):
        body={'name':'Synthetic Authorized Lab','platform':'Private program',
              'policy_url':'https://policy.example.org/security',
              'allowed_hosts':['lab.example.org'], 'excluded_hosts':['excluded.lab.example.org'],
              'policy_notes':'Synthetic test authorization only, no external network',
              'automation_policy':policy,'authorized':True}
        r=self.client.post('/api/programs',json=body)
        self.assertEqual(r.status_code,201,r.text)
        return r.json()['id']

    def approve(self,program_id):
        return self.client.post(f'/api/programs/{program_id}/live-approval',json={
            'approved':True,'note':'Synthetic laboratory explicit permission for read-only safe GET-only checks.'})

    def test_demo_and_policy_restrictions(self):
        demo=self.client.post('/api/live/runs',json={'program_id':1,'seed_url':'https://demo.example.test/','confirmed':True})
        self.assertEqual(demo.status_code,403)
        pid=self.add_program('Restricted')
        self.assertEqual(self.approve(pid).status_code,403)
        self.assertEqual(self.client.post('/api/live/runs',json={'program_id':pid,'seed_url':'https://lab.example.org/','confirmed':True}).status_code,403)

    def test_confirmation_scope_approval_and_revocation(self):
        pid=self.add_program()
        plan={'program_id':pid,'seed_url':'https://lab.example.org/','confirmed':True}
        self.assertEqual(self.client.post('/api/live/runs',json=plan).status_code,403)
        self.assertEqual(self.approve(pid).status_code,200)
        self.assertEqual(self.client.post('/api/live/runs',json={**plan,'confirmed':False}).status_code,403)
        self.assertEqual(self.client.post('/api/live/runs',json={**plan,'seed_url':'https://excluded.lab.example.org/'}).status_code,403)
        self.assertEqual(self.client.post('/api/live/runs',json={**plan,'seed_url':'https://lab.example.org/login'}).status_code,422)
        self.assertEqual(self.client.post(f'/api/programs/{pid}/live-approval',json={
            'approved':False,'note':'Operator revoked live permission for this synthetic test program.'}).status_code,200)
        self.assertEqual(self.client.post('/api/live/runs',json=plan).status_code,403)

    def test_live_workflow_is_isolated_from_unrelated_queued_evidence(self):
        pid=self.add_program()
        self.assertEqual(self.approve(pid).status_code,200)
        def synthetic_review(seed,allowed,excluded,limit,depth,on_page,continue_check):
            self.assertTrue(continue_check(seed))
            on_page(seed,live.SafeResponse(200,{'Content-Type':'text/html','Set-Cookie':'session=SECRET-NOT-STORED; Path=/'},b'<h1>Test</h1>'))
            return {'requests':2,'pages':[{'path':'/robots.txt','status':404,'type':'robots'},
                                         {'path':'/','status':200,'type':'page'}],'errors':[]}
        with mock.patch.object(main.live,'perform_review',side_effect=synthetic_review), \
             mock.patch.object(main.LIVE_POOL,'submit',side_effect=lambda fn,*args:fn(*args)):
            r=self.client.post('/api/live/runs',json={'program_id':pid,'seed_url':'https://lab.example.org/',
                'request_limit':2,'depth':0,'confirmed':True})
        self.assertEqual(r.status_code,202,r.text)
        rid=r.json()['run_id']
        details=self.client.get(f'/api/live/runs/{rid}').json()
        self.assertEqual(details['status'],'Completed')
        self.assertEqual(details['requests_made'],2)
        self.assertEqual(details['artifacts_created'],1)
        self.assertGreaterEqual(details['findings_created'],1)
        self.assertEqual(len(details['pages']),2)
        self.assertTrue(any(x['kind']=='http' and x['status']=='Processed' for x in self.client.get('/api/artifacts').json()))
        # The three demo sandbox artifacts from initial setup remain queued;
        # live execution must NOT process or count unrelated queued evidence.
        self.assertEqual(sum(x['status']=='Queued' for x in self.client.get('/api/artifacts').json()),3)
        db=main.DB.read_bytes().decode('utf-8','ignore')
        self.assertNotIn('SECRET-NOT-STORED',db)
        self.assertTrue(any(x['kind']=='live' for x in self.client.get('/api/notifications').json()))

    def test_wildcard_scope_cannot_authorize_arbitrary_live_subdomains(self):
        pid=self.add_program()
        self.approve(pid)
        p=next(x for x in self.client.get('/api/programs').json() if x['id']==pid)
        changed={key:p[key] for key in ('allowed_hosts','excluded_hosts','policy_url','policy_notes','automation_policy')}
        changed['allowed_hosts']=['*.example.org']
        self.client.put(f'/api/programs/{pid}',json=changed)
        self.client.post(f'/api/programs/{pid}/review-policy',json={
            'review_note':'Reviewed wildcard policy in synthetic test data.', 'authorize':True})
        self.approve(pid)
        plan={'program_id':pid,'seed_url':'https://lab.example.org/','confirmed':True}
        reply=self.client.post('/api/live/runs',json=plan)
        self.assertEqual(reply.status_code,403)
        self.assertIn('exact hostname',reply.text)

    def test_scoping_edit_revokes_live_permissions(self):
        pid=self.add_program();self.approve(pid)
        p=next(x for x in self.client.get('/api/programs').json() if x['id']==pid)
        body={key:p[key] for key in ('allowed_hosts','excluded_hosts','policy_url','policy_notes','automation_policy')}
        body['excluded_hosts']=['added.lab.example.org']
        self.assertEqual(self.client.put(f'/api/programs/{pid}',json=body).status_code,200)
        p2=next(x for x in self.client.get('/api/programs').json() if x['id']==pid)
        self.assertFalse(p2['live_approved'])
        self.assertFalse(p2['authorized'])


if __name__=='__main__':unittest.main()
