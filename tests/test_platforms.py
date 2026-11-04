import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from app import platforms
from app.main import ProgramIn


class PlatformConnectorTests(unittest.TestCase):
    def test_status_does_not_expose_tokens(self):
        with patch.dict(os.environ, {'BUGHUNT_H1_API_USERNAME':'demo-user',
                                     'BUGHUNT_H1_API_TOKEN':'super-secret-demo',
                                     'BUGHUNT_BC_API_AUTH':'Token demo:other-secret'}):
            status = platforms.configured()
        self.assertTrue(status['hackerone'])
        self.assertTrue(status['bugcrowd'])
        self.assertNotIn('super-secret', str(status))
        self.assertNotIn('other-secret', str(status))

    def test_api_requires_credentials(self):
        with patch.dict(os.environ, {'BUGHUNT_H1_API_USERNAME':'', 'BUGHUNT_H1_API_TOKEN':'',
                                     'BUGHUNT_BC_API_AUTH':''}):
            with self.assertRaises(HTTPException) as cm:
                platforms.api_get('hackerone','programs')
            self.assertEqual(cm.exception.status_code,503)

    def test_identifier_rejects_malicious_path(self):
        for value in ['../other','one?bad=1','https://example.com','%2e%2e','']:
            with self.assertRaises(HTTPException):
                platforms._id(value)

    @patch('app.platforms.api_get')
    def test_hackerone_scope_is_unapproved_and_scoped(self, get):
        get.side_effect = [
            {'data':[{'attributes':{'asset_type':'URL','asset_identifier':'https://allowed.example.com',
                       'eligible_for_submission':True,'eligible_for_bounty':False,'instruction':'Scope limited'}}]},
            {'data':[{'attributes':{'category':'Missing Headers','details':'Excluded by policy'}}]}
        ]
        preview = platforms.hackerone_scope('example-company')
        self.assertFalse(preview['authorized'])
        self.assertTrue(preview['requires_manual_policy_review'])
        self.assertFalse(preview['scopes'][0]['eligible_for_bounty'])
        self.assertEqual(len(preview['scope_exclusions']),1)
        self.assertEqual(get.call_count,2)

    @patch('app.platforms.api_get')
    def test_bugcrowd_scope_is_not_approved(self,get):
        get.return_value={'data':{'attributes':{'target_groups':['test-group']}}}
        p=platforms.bugcrowd_scope('d28-64f')
        self.assertFalse(p['authorized'])
        self.assertEqual(p['scope_preview']['data']['attributes']['target_groups'][0],'test-group')

    def test_program_input_default_policy_unknown(self):
        p=ProgramIn(name='Testing only',platform='HackerOne',allowed_hosts=['demo.example.test'])
        self.assertEqual(p.automation_policy,'Unknown')


if __name__=='__main__':
    unittest.main()
