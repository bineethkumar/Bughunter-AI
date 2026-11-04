"""Regression tests for the optional single-operator authentication boundary."""
import os
import sqlite3
from contextlib import closing
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from app import security
from app.main import app


class OperatorSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.original = os.environ.get('BUGHUNT_DATA_DIR')
        os.environ['BUGHUNT_DATA_DIR'] = cls.tmp.name
        # Create the SQLite tables before enabling the auth middleware.
        with closing(sqlite3.connect(os.path.join(cls.tmp.name, 'bughunt.sqlite3'))) as conn, conn:
            security.migrate(conn)
        security.store_password('synthetic-testing-password-is-long')

    @classmethod
    def tearDownClass(cls):
        if cls.original is None:
            os.environ.pop('BUGHUNT_DATA_DIR', None)
        else:
            os.environ['BUGHUNT_DATA_DIR'] = cls.original
        cls.tmp.cleanup()

    def setUp(self):
        self.patcher = patch.dict(os.environ, {'BUGHUNT_AUTH_REQUIRED':'1'})
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.client = TestClient(app)
        with closing(sqlite3.connect(os.path.join(self.tmp.name, 'bughunt.sqlite3'))) as conn, conn:
            conn.execute('DELETE FROM security_login_failures')
            conn.execute('DELETE FROM security_sessions')

    def sign_in(self):
        response = self.client.post('/api/security/login', json={'password':'synthetic-testing-password-is-long'})
        self.assertEqual(response.status_code,200)
        return response

    def token(self):
        return self.client.cookies.get('bughunt_csrf')

    def test_unauthenticated_access_is_denied(self):
        self.assertEqual(self.client.get('/api/summary').status_code,401)
        self.assertEqual(self.client.post('/api/process').status_code,401)
        self.assertEqual(self.client.get('/api/findings/1/report').status_code,401)
        self.assertEqual(self.client.get('/static/app.js').status_code,401)
        self.assertIn('Operator sign in',self.client.get('/').text)
        self.assertEqual(self.client.get('/static/login.js').status_code,200)

    def test_session_cookie_and_csrf_required(self):
        r=self.sign_in()
        cookie=r.headers.get('set-cookie','')
        self.assertIn('httponly',cookie.lower())
        self.assertIn('samesite=strict',cookie.lower())
        self.assertEqual(self.client.get('/').status_code,200)
        self.assertEqual(self.client.get('/api/summary').status_code,200)
        self.assertEqual(self.client.post('/api/process').status_code,403)
        self.assertEqual(self.client.post('/api/process',headers={'X-CSRF-Token':'bad'}).status_code,403)
        self.assertEqual(self.client.post('/api/process',headers={'X-CSRF-Token':self.token()}).status_code,200)

    def test_logout_revokes_session(self):
        self.sign_in()
        self.assertEqual(self.client.post('/api/security/logout',headers={'X-CSRF-Token':self.token()}).status_code,200)
        self.assertEqual(self.client.get('/api/findings').status_code,401)

    def test_invalid_login_throttle(self):
        for i in range(security.MAX_ATTEMPTS):
            self.assertEqual(self.client.post('/api/security/login',json={'password':'wrong-password'}).status_code,401)
        self.assertEqual(self.client.post('/api/security/login',json={'password':'synthetic-testing-password-is-long'}).status_code,429)

    def test_expired_session_and_origin_rejection(self):
        self.sign_in()
        with closing(sqlite3.connect(os.path.join(self.tmp.name,'bughunt.sqlite3'))) as conn, conn:
            conn.execute('UPDATE security_sessions SET expires_at=0')
        self.assertEqual(self.client.get('/api/summary').status_code,401)
        self.assertEqual(self.client.post('/api/security/login',headers={'Origin':'https://unrelated.invalid'},json={'password':'synthetic-testing-password-is-long'}).status_code,403)

    def test_refuses_non_loopback_clients(self):
        # Even a Host: localhost header does not make a remote socket local.
        remote = TestClient(app, client=('203.0.113.7', 50000))
        self.assertEqual(remote.get('/api/security/health').status_code, 403)
        self.assertEqual(remote.post('/api/security/login', json={'password':'synthetic-testing-password-is-long'}).status_code,403)

    def test_https_cookies_are_secure(self):
        encrypted = TestClient(app, base_url='https://testserver')
        r = encrypted.post('/api/security/login',json={'password':'synthetic-testing-password-is-long'})
        self.assertEqual(r.status_code, 200)
        self.assertIn('secure', r.headers.get('set-cookie','').lower())
        self.assertEqual(encrypted.get('/api/summary').status_code,200)

    def test_csrf_from_different_session_rejected(self):
        self.sign_in()
        first = self.token()
        second_client = TestClient(app)
        r = second_client.post('/api/security/login',json={'password':'synthetic-testing-password-is-long'})
        self.assertEqual(r.status_code,200)
        self.assertEqual(second_client.post('/api/process', headers={'X-CSRF-Token': first}).status_code,403)

    def test_secure_headers_and_disabled_login_path(self):
        r=self.client.get('/api/security/status')
        self.assertEqual(r.status_code,200)
        self.assertIn("frame-ancestors 'none'",r.headers.get('Content-Security-Policy',''))
        self.assertEqual(r.headers.get('X-Frame-Options'),'DENY')
        with patch.dict(os.environ, {'BUGHUNT_AUTH_REQUIRED':'0'}):
            self.assertEqual(self.client.post('/api/security/login',json={'password':'something'}).status_code,409)


if __name__=='__main__': unittest.main()
