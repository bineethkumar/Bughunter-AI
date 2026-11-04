"""v4.0 policy/observations tests. All targets and labels here are synthetic.

No network security tests occur: TestClient exercises the localhost application.
"""
import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient

from app import authz
import app.main as main


class AuthorizationReasoningTests(unittest.TestCase):
    ROUTE = '/api/{version}/projects/{value}'
    HOST = 'demo.example.test'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = (main.DB, main.DATA_DIR)
        main.DATA_DIR = Path(self.tmp.name)
        main.DB = main.DATA_DIR / 'authz_test.sqlite3'
        main.init_db()
        self.client = TestClient(main.app)

    def tearDown(self):
        main.DB, main.DATA_DIR = self.old
        self.tmp.cleanup()

    def import_role(self, role='Member', relation='other', status=200, content='application/json',
                    path='/api/v1/projects/8482?token=TOP_SECRET_123'):
        return self.client.post('/api/app-map/import', json={
            'program_id':1,'role_label':role,'resource_relation':relation,
            'records':[{'url':f'https://{self.HOST}{path}', 'method':'GET',
                        'status':status,'content_type':content}]
        })

    def policy(self, role='Member', relation='other', expected='deny', source='test_plan',
               host=HOST, route=ROUTE):
        return self.client.post('/api/authz/policies',json={
            'program_id':1,'host':host,'route_template':route,'method':'GET',
            'role_label':role,'resource_relation':relation,
            'expected':expected,'policy_source':source
        })

    def evaluate(self):
        return self.client.post('/api/authz/evaluate?program_id=1')

    def test_synthetic_foreign_resource_json_success_becomes_unverified_candidate(self):
        self.assertEqual(self.import_role().status_code,201)
        saved=self.policy()
        self.assertEqual(saved.status_code,201,saved.text)
        result=self.evaluate()
        self.assertEqual(result.status_code,200,result.text)
        body=result.json()
        self.assertEqual(body['rules_count'],1)
        self.assertEqual(body['candidate_count'],1)
        case=body['candidates'][0]
        self.assertEqual(case['resource_relation'],'other')
        self.assertEqual(case['expected'],'deny')
        self.assertEqual(case['state'],'Needs Review')
        self.assertIn('not proof',case['reason'])
        # The importer retains neither IDs nor query tokens nor response bodies.
        raw=main.DB.read_bytes()
        for secret in (b'TOP_SECRET_123',b'8482'):
            self.assertNotIn(secret,raw)
        self.assertEqual(self.client.get('/api/findings').json(),[])
        again=self.evaluate().json()
        self.assertEqual(again['candidate_count'],1)
        self.assertEqual(again['candidates'][0]['case_id'],case['case_id'])

    def test_owned_success_and_other_denial_are_consistent(self):
        self.assertEqual(self.import_role(relation='owned',status=200).status_code,201)
        self.assertEqual(self.import_role(relation='other',status=403).status_code,201)
        self.assertEqual(self.policy(relation='owned',expected='allow').status_code,201)
        self.assertEqual(self.policy(relation='other',expected='deny').status_code,201)
        x=self.evaluate().json()
        self.assertEqual(x['candidate_count'],0)
        self.assertEqual(x['consistent_observations'],2)
        self.assertEqual(len(x['inconclusive']),0)

    def test_html_200_204_302_and_404_not_claimed_as_access(self):
        for status,ctype in ((200,'text/html'),(204,'application/json'),
                             (302,'text/html'),(404,'application/json')):
            self.assertEqual(self.import_role(status=status,content=ctype).status_code,201)
        self.assertEqual(self.policy().status_code,201)
        result=self.evaluate().json()
        self.assertEqual(result['candidate_count'],0)
        self.assertEqual(len(result['inconclusive']),4)

    def test_relation_and_role_require_exact_match(self):
        self.assertEqual(self.import_role(role='Member',relation='other').status_code,201)
        self.assertEqual(self.policy(role='Guest',relation='other').status_code,201)
        self.assertEqual(self.policy(role='Member',relation='owned').status_code,201)
        result=self.evaluate().json()
        self.assertEqual(result['candidate_count'],0)
        self.assertEqual(result['unobserved_rules'],2)

    def test_validation_gate_review_persists_and_policy_change_invalidates_case(self):
        self.import_role()
        self.policy()
        case=self.evaluate().json()['candidates'][0]
        url=f'/api/authz/cases/{case["case_id"]}/review'
        short=self.client.post(url,json={'program_id':1,'state':'Validated','reviewer_notes':'Just a 200.'})
        self.assertEqual(short.status_code,422)
        note='Synthetic two-account test independently compared expected ownership against returned document contents.'
        valid=self.client.post(url,json={'program_id':1,'state':'Validated','reviewer_notes':note})
        self.assertEqual(valid.status_code,200,valid.text)
        self.assertEqual(self.evaluate().json()['candidates'][0]['state'],'Validated')
        update=self.policy(expected='allow')
        self.assertEqual(update.status_code,201,update.text)
        result=self.evaluate().json()
        self.assertEqual(result['candidate_count'],0)
        with main.connect() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM authz_review_cases').fetchone()[0],0)

    def test_rejects_unmapped_route_excluded_host_and_invalid_context(self):
        self.import_role()
        attempts=[
            self.policy(host='another.example.test'),
            self.policy(route='/api/{version}/not-mapped/{value}'),
            self.policy(route='/users/SECRET_TOKEN'),
            self.client.post('/api/app-map/import',json={
                'program_id':1,'role_label':'Member','resource_relation':'foreign_real_customer',
                'records':[{'url':'https://demo.example.test/api/users/1','method':'GET','status':200}]})
        ]
        self.assertTrue(all(r.status_code==422 for r in attempts),[(r.status_code,r.text) for r in attempts])

    def test_unapproved_program_blocks_rules_import_and_evaluation(self):
        created=self.client.post('/api/programs',json={'name':'Not authorized','platform':'test',
            'allowed_hosts':['blocked.example.org'],'authorized':False})
        self.assertEqual(created.status_code,201,created.text)
        pid=created.json()['id']
        observation=self.client.post('/api/app-map/import',json={'program_id':pid,
            'role_label':'Member','records':[{'url':'https://blocked.example.org/','method':'GET','status':200}]})
        self.assertEqual(observation.status_code,403)
        self.assertEqual(self.client.post('/api/authz/evaluate',params={'program_id':pid}).status_code,403)
        policy=self.client.post('/api/authz/policies',json={'program_id':pid,'host':'blocked.example.org',
            'route_template':'/','method':'GET','role_label':'Member','expected':'deny'})
        self.assertEqual(policy.status_code,403)

    def test_legacy_v31_migration_runs_once(self):
        self.import_role(relation='unspecified')
        with main.connect() as c:
            first=c.execute("SELECT SUM(sample_count) FROM authz_observations WHERE resource_relation='unspecified'").fetchone()[0]
        main.init_db()
        with main.connect() as c:
            second=c.execute("SELECT SUM(sample_count) FROM authz_observations WHERE resource_relation='unspecified'").fetchone()[0]
        self.assertEqual(first,second)


if __name__=='__main__':
    unittest.main()
