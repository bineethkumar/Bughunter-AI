"""v6.2 offline application model tests; no live replay."""
import json
import sqlite3
import unittest
from copy import deepcopy
from app import application_model as m
from benchmark.application_runner import run, FIXTURE

class ApplicationIntelligenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads(FIXTURE.read_text(encoding="utf-8"))

    def classified(self):
        return {r["id"]:r["outcome"] for r in run()["results"]}

    def test_ground_truth_fixture(self):
        result=run()
        self.assertEqual(result["metrics"]["tp"],2)
        self.assertEqual(result["metrics"]["fp"],0)
        self.assertEqual(result["metrics"]["fn"],0)
        self.assertEqual(result["total"],17)

    def test_denial_and_sharing(self):
        result=self.classified()
        self.assertEqual(result["c_private_denial"],"denied")
        self.assertEqual(result["b_sharing"],"allowed")
        self.assertEqual(result["b_private_leak"],"candidate")

    def test_workflow_denied_and_lead(self):
        result=self.classified()
        self.assertEqual(result["m_approve"],"allowed")
        self.assertEqual(result["b_approve_unexpected"],"candidate")
        self.assertEqual(result["c_approval_denied"],"denied")

    def test_abstain_on_inconclusive_evidence(self):
        result=self.classified()
        for name in ("v_admin_generic","b_admin_mismatch","b_unknown_rule","c_ui_only","b_ship_unknown"):
            self.assertEqual(result[name],"inconclusive")

    def test_secrets_and_unmodeled_fields_rejected(self):
        sample=deepcopy(self.data["model"])
        sample["resources"][0]["url"]="https://example.invalid/path?token=secret"
        with self.assertRaises(m.ModelError):m.validate_model(sample)
        event=deepcopy(self.data["observations"][0]);event["cookie"]="session=secret"
        with self.assertRaises(m.ModelError):m.evaluate(self.data["model"],[event])

    def test_duplicate_workflow_rules_rejected(self):
        sample=deepcopy(self.data["model"])
        sample["workflows"][0]["rules"].append(deepcopy(sample["workflows"][0]["rules"][0]))
        with self.assertRaises(m.ModelError):m.validate_model(sample)

    def test_program_isolation_and_revision_invalidation(self):
        c=sqlite3.connect(":memory:");c.row_factory=sqlite3.Row
        c.executescript("CREATE TABLE programs(id INTEGER PRIMARY KEY,authorized INTEGER,policy_notes TEXT);INSERT INTO programs VALUES(1,1,''),(2,1,''),(3,0,'');")
        m.migrate(c)
        obj=m.save_model(c,1,self.data["model"])
        self.assertEqual(m.get_model(c,1,obj["id"])["name"],self.data["model"]["name"])
        with self.assertRaises(LookupError):m.get_model(c,2,obj["id"])
        with self.assertRaises(m.ModelError):m.save_model(c,3,self.data["model"])
        c.execute("UPDATE programs SET policy_notes='new scope' WHERE id=1")
        with self.assertRaises(m.ModelError):m.get_model(c,1,obj["id"])
        c.close()

    def test_unverified_server_abstains(self):
        event=deepcopy(self.data["observations"][1]);event["server_verified"]=False
        self.assertEqual(m.evaluate(self.data["model"],[event])["counts"]["candidate"],0)

    def test_duplicate_observation_rejected(self):
        event=self.data["observations"][0]
        with self.assertRaises(m.ModelError):m.evaluate(self.data["model"],[event,event])

if __name__=="__main__":unittest.main()
