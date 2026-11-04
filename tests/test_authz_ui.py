"""Static tests for the v4.0 authorization view."""
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app

ROOT=Path(__file__).resolve().parent.parent

class AuthorizationUiTests(unittest.TestCase):
    def test_local_dashboard_exposes_authz_workspace(self):
        response=TestClient(app).get('/')
        self.assertEqual(response.status_code,200)
        self.assertIn('id="view-authz"',response.text)
        self.assertIn('id="authz-program"',response.text)
        self.assertIn('src="/static/authz.js"',response.text)
        self.assertIn('id="map-resource-relation"',response.text)

    def test_browser_module_exists_and_avoids_live_api(self):
        code=(ROOT/'app/static/authz.js').read_text()
        self.assertIn('/api/authz/policies',code)
        self.assertIn('/api/authz/evaluate',code)
        self.assertNotIn('/api/live/',code)

if __name__=='__main__':
    unittest.main()
