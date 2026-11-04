import os
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import preflight, security


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        if os.name != 'nt':
            self.root.chmod(0o700)
        self.env = patch.dict(os.environ, {'BUGHUNT_DATA_DIR': str(self.root), 'BUGHUNT_AUTH_REQUIRED': '1'})
        self.env.start()
        self.addCleanup(self.env.stop)
        security.store_password('synthetic-admin-password-more-than-14')
        with closing(sqlite3.connect(self.root / 'bughunt.sqlite3')) as db, db:
            db.execute('CREATE TABLE synthetic(s TEXT)')
        if os.name != 'nt':
            (self.root / 'bughunt.sqlite3').chmod(0o600)

    def test_secure_local_configuration(self):
        report = preflight.evaluate()
        self.assertTrue(report['ready_for_local_secure_mode'])
        self.assertFalse(report['ready_for_public_deployment'])
        self.assertEqual([x for x in report['checks'] if x['status']=='fail'], [])

    def test_unauthenticated_mode_is_flagged(self):
        with patch.dict(os.environ, {'BUGHUNT_AUTH_REQUIRED': '0'}):
            report = preflight.evaluate()
        self.assertFalse(report['ready_for_local_secure_mode'])
        self.assertIn('authentication', [x['check'] for x in report['checks'] if x['status']=='fail'])

    @unittest.skipIf(os.name == 'nt', 'POSIX mode check')
    def test_permissions_are_checked(self):
        self.root.chmod(0o755)
        report = preflight.evaluate()
        self.assertFalse(report['ready_for_local_secure_mode'])
        self.root.chmod(0o700)


if __name__ == '__main__':
    unittest.main()
