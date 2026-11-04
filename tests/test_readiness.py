"""Synthetic release-readiness evaluations. Do not access external websites."""
import os
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from app import readiness, security
from app import main as application

class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.env=patch.dict(os.environ,{"BUGHUNT_DATA_DIR":self.temp.name,
            "BUGHUNT_AUTH_REQUIRED":"0","BUGHUNT_VAULT_PASSPHRASE":""})
        self.env.start()
        self.db=Path(self.temp.name)/"bughunt.sqlite3"
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("CREATE TABLE local_fixture(value TEXT)")
        if os.name != "nt":
            self.db.chmod(0o600)
    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_denies_false_readiness_without_login(self):
        report=readiness.inspect(self.db)
        self.assertFalse(report["local_secure_ready"])
        self.assertFalse(report["public_deployment_supported"])
        self.assertFalse(next(x["ok"] for x in report["checks"] if x["key"]=="secure_login_enabled"))

    def test_local_ready_with_auth_and_credential_verifier(self):
        with patch.dict(os.environ,{"BUGHUNT_AUTH_REQUIRED":"1"}):
            security.store_password("unique-long-synthetic-password-2026")
            report=readiness.inspect(self.db)
            self.assertTrue(report["local_secure_ready"],report)
            self.assertFalse(report["public_deployment_supported"])

    def test_corrupted_db_fails_closed(self):
        self.db.write_bytes(b"bad-database-not-valid")
        with patch.dict(os.environ,{"BUGHUNT_AUTH_REQUIRED":"1"}):
            security.store_password("unique-long-synthetic-password-2026")
            report=readiness.inspect(self.db)
            self.assertFalse(report["local_secure_ready"])
            self.assertFalse(next(x["ok"] for x in report["checks"] if x["key"]=="database_integrity"))

    def test_encrypted_vault_requires_unlock_passphrase(self):
        with closing(sqlite3.connect(self.db)) as c, c:
            c.execute("CREATE TABLE vault_records(id INTEGER PRIMARY KEY)")
            c.execute("INSERT INTO vault_records(id) VALUES(1)")
        with patch.dict(os.environ,{"BUGHUNT_AUTH_REQUIRED":"1"}):
            security.store_password("unique-long-synthetic-password-2026")
            report=readiness.inspect(self.db)
            self.assertFalse(report["local_secure_ready"])
            self.assertTrue(any(x["key"]=="vault_unlock_available" for x in report["checks"]))

    def test_readiness_api_requires_secure_mode(self):
        previous=application.DB
        try:
            application.DB=self.db
            client=TestClient(application.app)
            self.assertEqual(client.get("/api/ops/readiness").status_code,403)
        finally:
            application.DB=previous
