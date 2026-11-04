"""Synthetic, offline evaluations for the research intelligence layer."""
import sqlite3
import unittest
from app import intelligence, research

NOW="2026-01-01T00:00:00Z"

def fixture():
    c=sqlite3.connect(":memory:")
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.executescript("""
    CREATE TABLE programs(id INTEGER PRIMARY KEY);
    CREATE TABLE authz_review_cases(id INTEGER PRIMARY KEY,program_id INTEGER);
    CREATE TABLE behavior_cases(id INTEGER PRIMARY KEY,program_id INTEGER);
    CREATE TABLE findings(id INTEGER PRIMARY KEY,program_id INTEGER);
    INSERT INTO programs VALUES(1),(2);
    INSERT INTO authz_review_cases VALUES(1,1);
    INSERT INTO behavior_cases VALUES(1,1);
    INSERT INTO findings VALUES(1,2);
    """)
    research.migrate(c)
    cid=research.create_case(c,program_id=1,title="Synthetic access boundary review",
        category="authorization",resource_tag="demo_record",timestamp=NOW)["case_id"]
    return c,cid

class ReasoningTests(unittest.TestCase):
    def setUp(self):
        self.c,self.cid=fixture()
    def tearDown(self):
        self.c.close()
    def evaluate(self):
        return intelligence.assess(self.c,1,self.cid)

    def test_empty_cases_are_not_bugs(self):
        result=self.evaluate()
        self.assertEqual(result["review_tier"],"Insufficient context")
        self.assertFalse(result["confirmed"])
        self.assertEqual(result["linked_references"],[])

    def test_multiple_sources_not_automatic_confirmation(self):
        for kind in ("authz_case","behavior_case"):
            research.link_source(self.c,program_id=1,case_id=self.cid,source_kind=kind,source_id=1,timestamp=NOW)
        result=self.evaluate()
        self.assertEqual(result["review_tier"],"Multiple signals")
        self.assertEqual(len(result["linked_references"]),2)
        self.assertFalse(result["confirmed"])
        self.assertTrue(any("ownership" in x for x in result["review_questions"]))

    def test_counterevidence_downgrades_priority(self):
        research.link_source(self.c,program_id=1,case_id=self.cid,source_kind="authz_case",source_id=1,timestamp=NOW)
        research.add_note(self.c,program_id=1,case_id=self.cid,agent="human",note_type="counterevidence",
            code="human_note",note="A control observation suggests access was actually denied.",timestamp=NOW)
        self.assertEqual(self.evaluate()["review_tier"],"Conflicting evidence")

    def test_stale_records_marked_explicitly(self):
        research.link_source(self.c,program_id=1,case_id=self.cid,source_kind="authz_case",source_id=1,timestamp=NOW)
        self.c.execute("DELETE FROM authz_review_cases")
        result=self.evaluate()
        self.assertEqual(result["stale_links"],1)
        self.assertEqual(result["review_tier"],"Insufficient context")

    def test_program_boundary(self):
        with self.assertRaises(LookupError): intelligence.assess(self.c,2,self.cid)

    def test_local_model_off_by_default(self):
        summary=self.evaluate()
        self.assertIn("disabled",intelligence.local_narrative(summary).lower())
