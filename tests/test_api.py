import os
import tempfile
import unittest

TEST_DB=tempfile.TemporaryDirectory()
os.environ['BUGHUNT_DATA_DIR']=TEST_DB.name
from fastapi.testclient import TestClient
from app.main import app


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client=TestClient(app)

    def test_demo_processing_and_dedup(self):
        before=self.client.get('/api/summary').json()
        self.assertGreaterEqual(before['queued'],3)
        result=self.client.post('/api/process').json()
        self.assertGreaterEqual(result['new_findings'],1)
        self.assertEqual(self.client.post('/api/process').json()['new_findings'],0)
        self.assertGreaterEqual(self.client.get('/api/summary').json()['review'],1)

    def test_scope_and_confirmation_gate(self):
        r=self.client.post('/api/artifacts',json={'program_id':1,'kind':'http','asset':'https://demo.example.test.bad.invalid/', 'payload':{'headers':{}}})
        self.assertEqual(r.status_code,403)
        r=self.client.post('/api/artifacts',json={'program_id':1,'kind':'http','asset':'https://demo.example.test/home?token=private', 'payload':{'headers':{}}})
        self.assertEqual(r.status_code,201)
        self.assertTrue(all('token=private' not in a['asset'] for a in self.client.get('/api/artifacts').json()))
        self.client.post('/api/process')
        findings=self.client.get('/api/findings').json()
        self.assertGreater(len(findings),0)
        fid=findings[0]['id']
        r=self.client.post(f'/api/findings/{fid}/review',json={'status':'Confirmed','validation_notes':'not enough'})
        self.assertEqual(r.status_code,422)
        r=self.client.post(f'/api/findings/{fid}/review',json={'status':'Confirmed','validation_notes':'I manually reviewed the configuration and recorded relevant evidence.'})
        self.assertEqual(r.status_code,200)
        report=self.client.get(f'/api/findings/{fid}/report').text
        self.assertIn('MANUALLY CONFIRMED',report)


if __name__ == '__main__':
    unittest.main()
