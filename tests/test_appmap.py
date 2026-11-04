"""v3.1 offline HAR mapping tests. No external network access."""
import json
import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from app import appmap
import app.main as main


class RouteMappingUnitTests(unittest.TestCase):
    def test_url_redaction_uses_coarse_templates(self):
        cases = (
            ('https://app.example.org/api/v1/users/123?token=VERY_SECRET', '/api/{version}/users/{value}'),
            ('https://app.example.org/documents/alice.smith@example.org', '/documents/{value}'),
            ('https://app.example.org/projects/9ad07fdd-a4f8-4b94-85f4-b4d5858b5e34', '/projects/{value}'),
            ('https://app.example.org/reset-password/SUPER_PRIVATE_TOKEN', '/{value}/{value}'),
            ('https://app.example.org/', '/'),
        )
        for url,template in cases:
            with self.subTest(url=url):
                self.assertEqual(appmap.route_template(url),('app.example.org',template))

    def test_rejects_not_in_scope_or_malformed(self):
        allow=['app.example.org'];exclude=['blocked.app.example.org']
        for rec, expected in [
            ({'url':'https://app.example.org.attacker.net/','method':'GET','status':200},'out_of_scope'),
            ({'url':'https://blocked.app.example.org/','method':'GET','status':200},'out_of_scope'),
            ({'url':'file:///etc/passwd','method':'GET','status':200},'invalid'),
            ({'url':'https://app.example.org/a','method':'TRACE','status':200},'invalid'),
            ({'url':'https://app.example.org/a','method':'GET','status':999},'invalid'),
            ({'url':'https://app.example.org:4444/a','method':'GET','status':200},'invalid'),
        ]:
            with self.subTest(rec=rec):
                value,reason=appmap.normalized_record(rec,allow,exclude)
                self.assertIsNone(value)
                self.assertEqual(reason,expected)


class AppMapApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old_db,self.old_dir=main.DB,main.DATA_DIR
        main.DATA_DIR=Path(self.tmp.name)
        main.DB=main.DATA_DIR/'local.sqlite3'
        main.init_db()
        self.client=TestClient(main.app)

    def tearDown(self):
        main.DB,main.DATA_DIR=self.old_db,self.old_dir
        self.tmp.cleanup()

    def import_role(self,role,status,extra=None):
        records=[
            {'url':'https://demo.example.test/api/v1/projects/8721?token=PRIVATEQUERY', 'method':'GET','status':status,'content_type':'application/json; charset=utf-8'},
            {'url':'https://demo.example.test/api/v1/projects/5392?token=ANOTHER_PRIVATE', 'method':'GET','status':status,'content_type':'application/json'},
            {'url':'https://not-approved.example.test/path', 'method':'GET','status':200},
        ] + (extra or [])
        return self.client.post('/api/app-map/import',json={'program_id':1,'role_label':role,'records':records})

    def test_import_maps_roles_and_never_retains_secrets(self):
        guest=self.import_role('Guest',403)
        self.assertEqual(guest.status_code,201,guest.text)
        self.assertEqual(guest.json()['accepted'],2)
        self.assertEqual(guest.json()['out_of_scope_skipped'],1)
        member=self.import_role('Account A',200)
        self.assertEqual(member.status_code,201,member.text)
        result=self.client.get('/api/app-map?program_id=1').json()
        self.assertEqual(result['total_routes'],1)
        self.assertEqual(result['role_variations'],1)
        self.assertEqual(result['total_observations'],4)
        route=result['routes'][0]
        self.assertEqual(route['route'],'/api/{version}/projects/{value}')
        self.assertEqual(route['roles']['Guest']['statuses'],{'403':2})
        self.assertEqual(route['roles']['Account A']['statuses'],{'200':2})
        self.assertTrue(route['role_variation'])
        # Raw tokens and resource identifiers must not appear anywhere on disk.
        db_bytes=main.DB.read_bytes()
        for secret in [b'PRIVATEQUERY',b'ANOTHER_PRIVATE',b'8721',b'5392']:
            self.assertNotIn(secret,db_bytes)
        self.assertEqual(len(self.client.get('/api/findings').json()),0)

    def test_unauthorized_program_and_all_external_entries_blocked(self):
        created=self.client.post('/api/programs',json={
            'name':'Unapproved', 'platform':'Internal lab',
            'allowed_hosts':['unapproved.example.org'],'authorized':False
        })
        self.assertEqual(created.status_code,201)
        body={'program_id':created.json()['id'],'role_label':'Guest','records':[
            {'url':'https://unapproved.example.org/', 'method':'GET','status':200}
        ]}
        self.assertEqual(self.client.post('/api/app-map/import',json=body).status_code,403)
        external=self.client.post('/api/app-map/import',json={**body,'program_id':1})
        self.assertEqual(external.status_code,422)

    def test_duplicate_import_aggregates(self):
        self.import_role('Guest',200)
        self.import_role('Guest',200)
        resp=self.client.get('/api/app-map?program_id=1').json()
        self.assertEqual(resp['total_observations'],4)
        self.assertEqual(resp['total_routes'],1)
        self.assertEqual(resp['role_variations'],0)

    def test_invalid_role_and_batch(self):
        record={'url':'https://demo.example.test/','method':'GET','status':200}
        invalid=self.client.post('/api/app-map/import',json={
            'program_id':1,'role_label':'My real name@example.org', 'records':[record]})
        self.assertEqual(invalid.status_code,422)
        over=self.client.post('/api/app-map/import',json={
            'program_id':1,'role_label':'Guest','records':[record]*1201})
        self.assertEqual(over.status_code,422)

if __name__=='__main__': unittest.main()
