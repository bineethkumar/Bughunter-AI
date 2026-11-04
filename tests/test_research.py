"""v4.2 research collaboration tests; synthetic and offline."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from app import research

STAMP='2026-01-01T00:00:00+00:00'


def memory_db():
    c=sqlite3.connect(':memory:');c.row_factory=sqlite3.Row;c.execute('PRAGMA foreign_keys=ON')
    c.executescript('''
      CREATE TABLE programs (id INTEGER PRIMARY KEY, authorized INTEGER);
      INSERT INTO programs VALUES (1,1),(2,1);
      CREATE TABLE authz_review_cases (id INTEGER PRIMARY KEY, program_id INTEGER);
      CREATE TABLE behavior_cases (id INTEGER PRIMARY KEY, program_id INTEGER);
      CREATE TABLE findings (id INTEGER PRIMARY KEY, program_id INTEGER);
      INSERT INTO authz_review_cases VALUES (1,1),(2,2);
      INSERT INTO behavior_cases VALUES (1,1),(2,2);
      INSERT INTO findings VALUES (1,1),(2,2);
    ''')
    research.migrate(c)
    return c


class ResearchEngineTests(unittest.TestCase):
    def setUp(self):
        self.c=memory_db()
        self.case=research.create_case(self.c,program_id=1,title='Synthetic access boundary',
                category='authorization',resource_tag='sample_resource',timestamp=STAMP)['case_id']

    def tearDown(self):self.c.close()

    def test_migration_idempotent_and_legacy_data_untouched(self):
        research.migrate(self.c)
        self.assertEqual(len(research.list_cases(self.c,1)),1)
        self.assertEqual(self.c.execute('SELECT count(*) FROM findings').fetchone()[0],2)

    def test_link_deduplicated_and_audited(self):
        args=dict(program_id=1,case_id=self.case,source_kind='authz_case',source_id=1,timestamp=STAMP)
        self.assertTrue(research.link_source(self.c,**args)['linked'])
        self.assertFalse(research.link_source(self.c,**args)['linked'])
        case=research.get_case(self.c,program_id=1,case_id=self.case)
        self.assertEqual(len(case['links']),1)
        self.assertEqual(len([e for e in case['timeline'] if e['action']=='evidence_linked']),1)

    def test_source_cross_program_reference_is_rejected(self):
        with self.assertRaises(LookupError):
            research.link_source(self.c,program_id=1,case_id=self.case,source_kind='finding',source_id=2,timestamp=STAMP)
        with self.assertRaises(LookupError):
            research.get_case(self.c,program_id=2,case_id=self.case)
        self.assertEqual(len(research.get_case(self.c,program_id=1,case_id=self.case)['links']),0)

    def test_agent_analysis_is_conservative_and_repeatable(self):
        for kind in ('authz_case','behavior_case'):
            research.link_source(self.c,program_id=1,case_id=self.case,source_kind=kind,source_id=1,timestamp=STAMP)
        initial=research.analyze(self.c,program_id=1,case_id=self.case,timestamp=STAMP)
        self.assertEqual(initial['notes_generated'],4)
        self.assertIn('unverified',initial['disclaimer'].lower())
        c=research.get_case(self.c,program_id=1,case_id=self.case)
        self.assertEqual(len(c['notes']),4)
        self.assertTrue(any(n['code']=='cross_source' for n in c['notes']))
        research.analyze(self.c,program_id=1,case_id=self.case,timestamp=STAMP)
        self.assertEqual(len(research.get_case(self.c,program_id=1,case_id=self.case)['notes']),4)

    def test_human_note_remains_after_reanalysis(self):
        research.add_note(self.c,program_id=1,case_id=self.case,agent='human',note_type='counterevidence',
                          code='human_note',note='The fixture result is ambiguous and needs further independent review.',timestamp=STAMP)
        research.analyze(self.c,program_id=1,case_id=self.case,timestamp=STAMP)
        notes=research.get_case(self.c,program_id=1,case_id=self.case)['notes']
        self.assertEqual(sum(n['agent']=='human' for n in notes),1)

    def test_no_agent_impersonation_or_arbitrary_codes(self):
        with self.assertRaises(ValueError):
            research.add_note(self.c,program_id=1,case_id=self.case,agent='correlation',
                              note_type='hypothesis',code='cross_source',note='Pretend AI judgement',timestamp=STAMP)
        self.assertEqual(len(research.get_case(self.c,program_id=1,case_id=self.case)['notes']),0)

    def test_pii_urls_and_credentials_rejected(self):
        for title in ('https://sample.example/path', 'Bearer secret', 'john@example.com'):
            with self.assertRaises(ValueError):
                research.create_case(self.c,program_id=1,title=title,category='session',resource_tag='item',timestamp=STAMP)
        for note in ('See https://example.com/real-path','Bearer abc.def.ghi', 'Person: test@example.com'):
            with self.assertRaises(ValueError):
                research.add_note(self.c,program_id=1,case_id=self.case,agent='human',
                                  note_type='observation',code='human_note',note=note,timestamp=STAMP)
        with self.assertRaises(ValueError):
            research.create_case(self.c,program_id=1,title='Plain review',category='session',
                                 resource_tag='account-123456',timestamp=STAMP)

    def test_invalid_state_and_review_gate(self):
        with self.assertRaises(ValueError):
            research.change_state(self.c,program_id=1,case_id=self.case,state='Confirmed',review_note='fake',timestamp=STAMP)
        with self.assertRaises(ValueError):
            research.change_state(self.c,program_id=1,case_id=self.case,state='Closed',review_note='no',timestamp=STAMP)
        result=research.change_state(self.c,program_id=1,case_id=self.case,state='In Review',
            review_note='Independently confirmed the synthetic expected-access policy, but impact remains unverified.',timestamp=STAMP)
        self.assertEqual(result['state'],'In Review')

    def test_stale_sources_not_counted_as_active_evidence(self):
        research.link_source(self.c,program_id=1,case_id=self.case,source_kind='authz_case',source_id=1,timestamp=STAMP)
        self.c.execute('DELETE FROM authz_review_cases WHERE id=1')
        self.assertFalse(research.get_case(self.c,program_id=1,case_id=self.case)['links'][0]['exists'])
        result=research.analyze(self.c,program_id=1,case_id=self.case,timestamp=STAMP)
        self.assertEqual(result['source_classes'],[])

    def test_no_automatic_links_or_cross_case_contamination(self):
        research.link_source(self.c,program_id=1,case_id=self.case,source_kind='behavior_case',source_id=1,timestamp=STAMP)
        second=research.create_case(self.c,program_id=1,title='Other synthetic case',
                                    category='workflow',resource_tag='other_tag',timestamp=STAMP)['case_id']
        self.assertEqual(research.get_case(self.c,program_id=1,case_id=second)['links'],[])
        self.assertEqual(len(research.get_case(self.c,program_id=1,case_id=self.case)['links']),1)


class ResearchApiTests(unittest.TestCase):
    def test_full_case_workflow_via_local_http_api(self):
        import app.main as main_mod
        old=main_mod.DB
        with tempfile.TemporaryDirectory() as folder:
            main_mod.DB=Path(folder)/'research.sqlite3'
            try:
                main_mod.init_db()
                api=TestClient(main_mod.app)
                programs=api.get('/api/programs').json()
                pid=next(p['id'] for p in programs if p['name']=='Demo Sandbox')
                form={'program_id':pid,'title':'Synthetic account boundary','category':'session','resource_tag':'example_one'}
                c=api.post('/api/research/cases',json=form)
                self.assertEqual(c.status_code,201,c.text)
                case_id=c.json()['case_id']
                self.assertEqual(api.get('/api/research/overview',params={'program_id':pid}).status_code,200)
                self.assertEqual(api.post(f'/api/research/cases/{case_id}/notes',json={
                    'program_id':pid,'note_type':'review','note':'A limited synthetic statement under manual review only.'}).status_code,201)
                r=api.post(f'/api/research/cases/{case_id}/analyze',params={'program_id':pid})
                self.assertEqual(r.status_code,200,r.text)
                self.assertEqual(r.json()['source_classes'],[])
                self.assertEqual(api.post(f'/api/research/cases/{case_id}/state',json={
                    'program_id':pid,'state':'Closed','review_note':'Review completed on the synthetic scenario; no real target was checked.'}).status_code,200)
                self.assertIn('id="view-research"',api.get('/').text)
                self.assertEqual(api.get('/static/research.js').status_code,200)
                self.assertEqual(api.post(f'/api/research/cases/{case_id}/evidence',json={
                    'program_id':pid,'source_kind':'finding','source_id':99999}).status_code,404)
                self.assertEqual(api.post('/api/research/cases',json={**form,'resource_tag':'real/path'}).status_code,422)
            finally:
                main_mod.DB=old


if __name__ == '__main__':unittest.main()
