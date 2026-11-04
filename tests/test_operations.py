"""Integration checks for local-only workflow, guardrails, policy and notifications."""
import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

import app.main as main
import app.inbox as inbox
from app.engine import sarif_import


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_db, self.old_dir, self.old_inbox_dir = main.DB, main.DATA_DIR, inbox.DATA_DIR
        main.DB = Path(self.temp.name) / 'private.sqlite3'
        main.DATA_DIR = Path(self.temp.name)
        inbox.DATA_DIR = main.DATA_DIR
        main.init_db()
        self.client = TestClient(main.app)

    def tearDown(self):
        main.DB, main.DATA_DIR, inbox.DATA_DIR = self.old_db, self.old_dir, self.old_inbox_dir
        self.temp.cleanup()

    def test_notification_and_run_correlation(self):
        r = self.client.post('/api/process').json()
        self.assertGreater(r['new_findings'], 0)
        notifications = self.client.get('/api/notifications').json()
        self.assertGreater(len(notifications), 0)
        self.assertTrue(all('fake-demo-value' not in n['description'] for n in notifications))
        self.assertEqual(self.client.get('/api/runs').json()[0]['trigger_kind'], 'manual')
        groups = self.client.get('/api/correlations').json()
        self.assertTrue(any(g['count'] >= 2 for g in groups))
        result = self.client.post('/api/notifications/read-all').json()
        self.assertGreater(result['read'], 0)
        self.assertEqual(self.client.get('/api/summary').json()['notifications_unread'], 0)

    def test_release_gate_requires_all_four_manual_checks(self):
        self.client.post('/api/process')
        fid = self.client.get('/api/findings').json()[0]['id']
        self.client.post(f'/api/findings/{fid}/review', json={'status':'Confirmed',
            'validation_notes':'I independently reviewed the synthetic evidence and checked applicable context.'})
        self.assertEqual(self.client.post(f'/api/findings/{fid}/review',json={'status':'Reported'}).status_code,422)
        body = {'scope_verified':True,'evidence_verified':True,'impact_verified':True,
                'redacted':True,'external_reference':'DEMO-123'}
        self.assertEqual(self.client.put(f'/api/findings/{fid}/gate',json=body).status_code,200)
        self.assertEqual(self.client.post(f'/api/findings/{fid}/review',json={'status':'Reported'}).status_code,200)
        exported=self.client.get(f'/api/findings/{fid}/report').text
        self.assertIn('[x] Current scope checked',exported)
        self.assertNotIn('fake-demo-value',exported)

    def test_scope_edit_suspends_until_reauthorized(self):
        body={'name':'Lab Program','platform':'Private program','policy_url':'https://example.org/rules',
              'allowed_hosts':['a.example.test'],'excluded_hosts':[],
              'policy_notes':'User-reviewed synthetic lab policy','automation_policy':'Prohibited','authorized':True}
        pid=self.client.post('/api/programs',json=body).json()['id']
        changed={k:body[k] for k in ('allowed_hosts','excluded_hosts','policy_notes','policy_url','automation_policy')}
        changed['allowed_hosts']=['b.example.test']
        self.assertFalse(self.client.put(f'/api/programs/{pid}',json=changed).json()['authorized'])
        artifact={'program_id':pid,'asset':'https://b.example.test','kind':'http','payload':{'headers':{}}}
        self.assertEqual(self.client.post('/api/artifacts',json=artifact).status_code,403)
        attested=self.client.post(f'/api/programs/{pid}/review-policy',json={
            'review_note':'Reviewed new synthetic scope and excluded assets.', 'authorize':True})
        self.assertEqual(attested.status_code,200)
        self.assertEqual(self.client.post('/api/artifacts',json=artifact).status_code,201)
        self.assertEqual(self.client.post('/api/artifacts',json={**artifact,'asset':'https://a.example.test'}).status_code,403)
        self.assertEqual(len(self.client.get(f'/api/programs/{pid}/policy-history').json()), 2)

    def test_watched_local_drop_and_sanitized_storage(self):
        self.client.put('/api/settings',json={'auto_process':True,'watch_inbox':True,
            'notify_on_new':True,'policy_review_days':30})
        watch = inbox.inbox_directory()
        drop = watch/'example.json'
        drop.write_text(json.dumps({'program_id':1,'kind':'http','asset':'https://demo.example.test/auth',
             'payload':{'headers':{'Set-Cookie':'sessionid=very-private-cookie-value; Path=/'}}}))
        import app.worker as worker
        result = worker.tick()
        self.assertEqual(result['imported'],1)
        self.assertFalse(drop.exists())
        self.assertGreater(result['new_findings'],0)
        self.assertNotIn('very-private-cookie-value',main.DB.read_bytes().decode('utf-8','ignore'))
        # Outside scope remains unprocessed, and original file is not deleted.
        bad=watch/'bad.json'
        bad.write_text(json.dumps({'program_id':1,'kind':'http','asset':'https://outside.example.test',
                                   'payload':{'headers':{}}}))
        self.assertEqual(worker.tick()['failed'],1)
        self.assertTrue(bad.exists())

    def test_sarif_offline_import_does_not_retain_code(self):
        data={'runs':[{'results':[{'ruleId':'synthetic.rule','level':'warning',
            'message':{'text':'Potentially unsafe source configuration'},
            'locations':[{'physicalLocation':{'artifactLocation':{'uri':'src/main.py'},
                                              'region':{'startLine':17}}}]}]}]}
        observations=sarif_import(data,'https://demo.example.test/repository')
        self.assertEqual(observations[0]['kind'],'sarif.synthetic.rule')
        r=self.client.post('/api/artifacts',json={'program_id':1,'kind':'sarif',
            'asset':'https://demo.example.test/repository','payload':data})
        self.assertEqual(r.status_code,201)
        self.client.post('/api/process')
        self.assertTrue(any(x['source']=='SARIF Import' for x in self.client.get('/api/findings').json()))


if __name__=='__main__':
    unittest.main()
