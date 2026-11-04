"""v4.1 behavior intelligence tests use only synthetic, offline fixtures."""
import json
import sqlite3
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from app import behavior
from app.main import app, init_db

ROOT = Path(__file__).resolve().parent.parent
STAMP = '2026-01-01T00:00:00Z'


def _conn():
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    conn.execute('CREATE TABLE programs (id INTEGER PRIMARY KEY, authorized INTEGER NOT NULL DEFAULT 1)')
    conn.execute('INSERT INTO programs(id) VALUES (1),(2)')
    behavior.migrate(conn)
    return conn


class BehaviorEngineTests(unittest.TestCase):
    def setUp(self):
        self.conn = _conn()

    def tearDown(self):
        self.conn.close()

    def load(self, fixture):
        return json.loads((ROOT/'examples'/'behavior'/fixture).read_text())['events']

    def test_post_logout_server_evidence_generates_review_case(self):
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo session',
                        events=self.load('session_logout_synthetic.json'),timestamp=STAMP)
        result=behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)
        self.assertEqual(result['candidate_count'],1)
        self.assertEqual(result['candidates'][0]['check_code'],'possible_post_logout_access')
        self.assertEqual(result['events_evaluated'],4)

    def test_repeated_evaluation_preserves_review(self):
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo session',
                        events=self.load('session_logout_synthetic.json'),timestamp=STAMP)
        c=behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)['candidates'][0]
        behavior.review(self.conn,program_id=1,case_id=c['case_id'],state='Validated',
           notes='Synthetic, independently reviewed response metadata; actual access would require verification.')
        second=behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)
        self.assertEqual(second['candidate_count'],1)
        self.assertEqual(second['candidates'][0]['state'],'Validated')
        self.assertEqual(self.conn.execute('SELECT count(*) FROM behavior_cases').fetchone()[0],1)

    def test_ui_only_post_logout_is_inconclusive(self):
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo session',
                        events=self.load('session_browser_ui_only.json'),timestamp=STAMP)
        result=behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)
        self.assertEqual(result['candidate_count'],0)
        self.assertEqual(len(result['inconclusive']),1)

    def test_new_login_resets_terminated_session(self):
        events=self.load('session_logout_synthetic.json')
        events.insert(3, {**events[0], 'actor_label':'Account B'})
        behavior.ingest(self.conn,program_id=1,scenario_label='Switch synthetic',events=events,timestamp=STAMP)
        result=behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)
        self.assertEqual(result['candidate_count'],0)

    def test_cross_account_candidate_requires_server_attestation(self):
        events=self.load('session_logout_synthetic.json')[:2]
        events[1]['resource_relation']='other'
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo session',events=events,timestamp=STAMP)
        result=behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)
        self.assertEqual(result['candidates'][0]['check_code'],'possible_cross_account_access')

    def test_expected_denial_with_reported_server_success_is_a_candidate(self):
        behavior.save_policy(self.conn,program_id=1,workflow_name='purchase',
            role_label='Member',action='approve',from_state='requested',to_state='approved',
            expected='deny',source='test_plan',timestamp=STAMP)
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo workflow',
                        events=self.load('workflow_synthetic.json'),timestamp=STAMP)
        result=behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)
        self.assertEqual(result['candidate_count'],1)
        self.assertEqual(result['candidates'][0]['check_code'],'possible_workflow_policy_mismatch')

    def test_permitted_workflow_does_not_flag(self):
        behavior.save_policy(self.conn,program_id=1,workflow_name='purchase',
            role_label='Member',action='approve',from_state='requested',to_state='approved',
            expected='allow',source='test_plan',timestamp=STAMP)
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo workflow',
                        events=self.load('workflow_synthetic.json'),timestamp=STAMP)
        self.assertEqual(behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)['candidate_count'],0)

    def test_policy_changed_drops_stale_cases(self):
        key=dict(program_id=1,workflow_name='purchase',role_label='Member',action='approve',
                 from_state='requested',to_state='approved',source='test_plan',timestamp=STAMP)
        behavior.save_policy(self.conn,**key,expected='deny')
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo workflow',
                        events=self.load('workflow_synthetic.json'),timestamp=STAMP)
        self.assertEqual(behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)['candidate_count'],1)
        behavior.save_policy(self.conn,**key,expected='allow')
        self.assertEqual(behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)['candidate_count'],0)
        self.assertEqual(self.conn.execute('SELECT count(*) FROM behavior_cases').fetchone()[0],0)

    def test_secret_and_raw_url_rejected_and_not_saved(self):
        events=self.load('session_logout_synthetic.json')
        events[0]['authorization']='Bearer synthetic-token'
        with self.assertRaises(ValueError):
            behavior.ingest(self.conn,program_id=1,scenario_label='Safe',events=events,timestamp=STAMP)
        self.assertEqual(self.conn.execute('SELECT count(*) FROM behavior_batches').fetchone()[0],0)
        events[0].pop('authorization')
        events[0]['actor_label']='person@example.com'
        with self.assertRaises(ValueError):
            behavior.ingest(self.conn,program_id=1,scenario_label='Safe',events=events,timestamp=STAMP)

    def test_cross_program_data_isolation(self):
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo',
                        events=self.load('session_logout_synthetic.json'),timestamp=STAMP)
        self.assertEqual(behavior.evaluate(self.conn,program_id=2,timestamp=STAMP)['events_evaluated'],0)
        self.assertEqual(behavior.get_batches(self.conn,2),[])

    def test_reviewer_cannot_validate_without_notes(self):
        behavior.ingest(self.conn,program_id=1,scenario_label='Demo',
                        events=self.load('session_logout_synthetic.json'),timestamp=STAMP)
        case=behavior.evaluate(self.conn,program_id=1,timestamp=STAMP)['candidates'][0]
        with self.assertRaises(ValueError):
            behavior.review(self.conn,program_id=1,case_id=case['case_id'],state='Validated',notes='fine')
        with self.assertRaises(LookupError):
            behavior.review(self.conn,program_id=2,case_id=case['case_id'],state='Dismissed',notes='')


class BehaviorIntegrationTests(unittest.TestCase):
    def test_dashboard_and_python_api_are_wired(self):
        init_db()
        client=TestClient(app)
        res=client.get('/')
        self.assertEqual(res.status_code,200)
        self.assertIn('id="view-behavior"',res.text)
        self.assertIn('src="/static/behavior.js"',res.text)
        self.assertEqual(client.get('/api/behavior/overview',params={'program_id':1}).status_code,200)
        self.assertEqual(client.post('/api/behavior/import',json={
            'program_id':1,'scenario_label':'bad','events':[{'kind':'session','cookie':'secret'}]
        }).status_code,422)

if __name__=='__main__':unittest.main()

class FullBehaviorApiTests(unittest.TestCase):
    def test_import_policy_evaluate_review_through_local_api(self):
        import tempfile
        import app.main as main_mod
        original=main_mod.DB
        with tempfile.TemporaryDirectory() as folder:
            main_mod.DB=Path(folder)/'test.sqlite3'
            try:
                main_mod.init_db()
                client=TestClient(main_mod.app)
                demo=next(p for p in client.get('/api/programs').json() if p['name']=='Demo Sandbox')
                pid=demo['id']
                events=json.loads((ROOT/'examples/behavior/workflow_synthetic.json').read_text())['events']
                imported=client.post('/api/behavior/import',json={
                    'program_id':pid,'scenario_label':'Safe demo','events':events})
                self.assertEqual(imported.status_code,201,imported.text)
                rule=client.post('/api/behavior/policies',json={
                    'program_id':pid,'workflow_name':'purchase','role_label':'Member',
                    'action':'approve','from_state':'requested','to_state':'approved',
                    'expected':'deny','source':'test_plan'})
                self.assertEqual(rule.status_code,201,rule.text)
                evaluated=client.post(f'/api/behavior/evaluate?program_id={pid}')
                self.assertEqual(evaluated.status_code,200,evaluated.text)
                self.assertEqual(evaluated.json()['candidate_count'],1)
                case=evaluated.json()['candidates'][0]
                denied=client.post(f'/api/behavior/cases/{case["case_id"]}/review',json={
                    'program_id':pid,'state':'Validated','reviewer_notes':'too short'})
                self.assertEqual(denied.status_code,422)
                good=client.post(f'/api/behavior/cases/{case["case_id"]}/review',json={
                    'program_id':pid,'state':'Validated',
                    'reviewer_notes':'Independently checked a synthetic example only; no actual target or impact is claimed.'})
                self.assertEqual(good.status_code,200,good.text)
                self.assertEqual(client.post(f'/api/behavior/evaluate?program_id={pid}').json()['candidates'][0]['state'],'Validated')
            finally:
                main_mod.DB=original
