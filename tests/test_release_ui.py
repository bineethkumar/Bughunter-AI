"""v6.0 release tools dashboard structure and API wiring tests."""
import unittest
from fastapi.testclient import TestClient
from app.main import app

class ReleaseToolsUiTests(unittest.TestCase):
    def test_local_dashboard_includes_release_tools(self):
        client=TestClient(app)
        html=client.get('/').text
        self.assertIn('data-view="release-tools"',html)
        self.assertIn('id="view-release-tools"',html)
        self.assertIn('id="rt-vault-form"',html)
        self.assertIn('id="rt-import-form"',html)
        self.assertIn('id="rt-reason-form"',html)
        self.assertIn('id="rt-schedule-form"',html)
        self.assertIn('/static/release_tools.js',html)
        self.assertEqual(client.get('/static/release_tools.js').status_code,200)
