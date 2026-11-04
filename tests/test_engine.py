import unittest

from app.engine import canonical_host, in_scope, passive_http, source_review, semgrep_import, fingerprint, report_text


class ScopeTests(unittest.TestCase):
    def test_exact_scope_prevents_suffix_confusion(self):
        self.assertTrue(in_scope('https://app.example.test/account', ['app.example.test'], []))
        self.assertFalse(in_scope('https://app.example.test.attacker.invalid/', ['app.example.test'], []))

    def test_wildcard_does_not_include_apex_or_suffix(self):
        self.assertTrue(in_scope('https://a.example.test/', ['*.example.test'], []))
        self.assertFalse(in_scope('https://example.test/', ['*.example.test'], []))
        self.assertFalse(in_scope('https://a.example.test.attacker.invalid/', ['*.example.test'], []))

    def test_exclusions_override_allow(self):
        self.assertFalse(in_scope('https://admin.example.test/', ['*.example.test'], ['admin.example.test']))

    def test_credentials_and_non_web_uris_rejected(self):
        for uri in ['file:///etc/passwd', 'https://user:pass@example.test/', 'not-a-url']:
            with self.assertRaises(ValueError):
                canonical_host(uri)


class DetectionTests(unittest.TestCase):
    def test_cookie_values_never_enter_evidence(self):
        observations = passive_http({'headers':{'Set-Cookie':'session_id=VERY_PRIVATE_SECRET; Path=/'}}, 'https://demo.example.test/')
        self.assertTrue(any(x['kind']=='cookie.secure' for x in observations))
        self.assertTrue(any(x['kind']=='cookie.httponly' for x in observations))
        self.assertNotIn('VERY_PRIVATE_SECRET', repr(observations))

    def test_source_excerpt_retention(self):
        observations = source_review({'path':'src/server.py', 'content':'debug = True\npassword = supersecretvalue'},
                                     'https://demo.example.test/repository')
        self.assertEqual(len(observations),1)
        self.assertNotIn('supersecretvalue',repr(observations))
        self.assertEqual(observations[0]['kind'],'code.debug')

    def test_semgrep_import_only_alert_metadata(self):
        observations = semgrep_import({'results':[{'check_id':'rule-x', 'path':'src/test.py',
                         'start':{'line':12},'extra':{'message':'Review this','severity':'ERROR', 'lines':'PRIVATE_CODE'}}]},
                         'https://demo.example.test/repository')
        self.assertEqual(len(observations),1)
        self.assertEqual(observations[0]['severity'],'Medium')
        self.assertNotIn('PRIVATE_CODE',repr(observations))

    def test_fingerprint_stable(self):
        ob=passive_http({'headers':{}},'https://demo.example.test/')[0]
        self.assertEqual(fingerprint(1,'https://demo.example.test/',ob),fingerprint(1,'https://demo.example.test/',ob))

    def test_report_unverified_label(self):
        report=report_text({'title':'Signal','status':'Needs Review','program_id':1,'asset':'https://demo.example.test/',
                            'location':'/', 'severity':'Low','confidence':'Low','source':'passive',
                            'details':'Review','evidence':'Header not present','validation_notes':'','remediation':'Review settings'},
                           {'name':'Demo'})
        self.assertIn('UNVERIFIED',report)
        self.assertIn('independently reproduced',report)


if __name__ == '__main__':
    unittest.main()
