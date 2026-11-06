"""v7.1 local-only offline authorization intake.

These tests use fictional, abstract record observations only; the test suite
does not log into Juice Shop, replay sessions or contact external targets.
"""
from __future__ import annotations
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from fastapi.testclient import TestClient

import app.main as main
from app import lab_authz_review

ROOT = Path(__file__).resolve().parents[1]
DEMO_POLICY = json.loads((ROOT / "app" / "static" / "application_model_demo.json").read_text())["model"]
DEMO_OBS = json.loads((ROOT / "app" / "static" / "lab_authz_demo.json").read_text())

class LabAuthzEngineTests(unittest.TestCase):
    def test_fictional_owner_control_prioritizes_exactly_one_case(self):
        result = lab_authz_review.review(DEMO_POLICY, copy.deepcopy(DEMO_OBS["observations"]))
        self.assertEqual(result["review_priority"], 1)
        self.assertEqual(result["evaluated_resources"], 5)
        self.assertFalse(result["confirmed"])
        self.assertFalse(result["live_browser_verified"])
        decisions = {r["observation_id"]: r for r in result["decisions"]}
        self.assertEqual(decisions["b_private_leak"]["review_tier"], "review_priority")
        self.assertEqual(decisions["b_private_leak"]["controls"], ["a_owner"])
        self.assertEqual(decisions["a_owner"]["review_tier"], "expected_behavior")
        self.assertEqual(decisions["maria_denied"]["review_tier"], "expected_behavior")
        self.assertEqual(decisions["b_public"]["review_tier"], "expected_behavior")
        self.assertEqual(decisions["maria_generic"]["review_tier"], "abstain")

    def test_ambiguous_status_and_missing_controls_cannot_be_prioritized(self):
        events = copy.deepcopy(DEMO_OBS["observations"])
        events[0].pop("record_fingerprint")
        result = lab_authz_review.review(DEMO_POLICY, events)
        self.assertEqual(result["review_priority"], 0)
        self.assertEqual(result["preliminary"], 1)

    def test_counterevidence_downgrades_lead(self):
        notes = [{"observation_id": "b_private_leak", "code": "cached_response_possible"}]
        result = lab_authz_review.review(DEMO_POLICY, copy.deepcopy(DEMO_OBS["observations"]), notes)
        self.assertEqual(result["review_priority"], 0)
        row = next(r for r in result["decisions"] if r["observation_id"] == "b_private_leak")
        self.assertEqual(row["review_tier"], "conflicting_evidence")

    def test_rejects_secrets_or_unmodeled_fields(self):
        events = copy.deepcopy(DEMO_OBS["observations"])
        events[1]["cookie"] = "SENSITIVE_TEST_COOKIE_SHOULD_NOT_PERSIST"
        with self.assertRaises(ValueError):
            lab_authz_review.review(DEMO_POLICY, events)


class LabAuthzAPITests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.db_before = main.DB
        self.auth_env = mock.patch.dict(os.environ, {"BUGHUNT_AUTH_REQUIRED": "0"})
        self.auth_env.start()
        main.DB = Path(self.folder.name) / "bughunt-v71-test.sqlite3"
        main.init_db()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main.DB = self.db_before
        self.auth_env.stop()
        self.folder.cleanup()

    def program(self, **changes):
        body = {
            "name": "Owned Juice Shop Training Lab", "platform": "Internal lab",
            "allowed_hosts": ["127.0.0.1"], "excluded_hosts": [],
            "authorized": True, "automation_policy": "Permitted",
            "policy_notes": "Fictional lab evidence only, never public targets.",
        }
        body.update(changes)
        resp = self.client.post("/api/programs", json=body)
        self.assertEqual(resp.status_code, 201, resp.text)
        return resp.json()["id"]

    def model(self, program_id):
        resp = self.client.post("/api/application-models", json={
            "program_id": program_id, "model": DEMO_POLICY,
        })
        self.assertEqual(resp.status_code, 201, resp.text)
        return resp.json()["id"]

    def body(self, program_id, model_id):
        return {
            "program_id": program_id, "model_id": model_id,
            "observations": copy.deepcopy(DEMO_OBS["observations"]),
            "counterevidence": [], "confirm": False,
        }

    def test_preview_then_import_review_priority_and_dedupe(self):
        pid = self.program()
        mid = self.model(pid)
        data = self.body(pid, mid)
        with main.connect() as c:
            before = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            before_artifacts = c.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
        preview = self.client.post("/api/lab-browser/authz/preview", json=data)
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertEqual(preview.json()["review_priority"], 1)
        with main.connect() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM findings").fetchone()[0], before)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], before_artifacts)
        self.assertEqual(self.client.post("/api/lab-browser/authz/submit", json=data).status_code, 422)

        data["confirm"] = True
        save = self.client.post("/api/lab-browser/authz/submit", json=data)
        self.assertEqual(save.status_code, 201, save.text)
        self.assertEqual(save.json()["saved"]["created"], 1)
        self.assertTrue(save.json()["saved"]["requires_human_validation"])
        repeat = self.client.post("/api/lab-browser/authz/submit", json=data)
        self.assertEqual(repeat.status_code, 201, repeat.text)
        self.assertEqual(repeat.json()["saved"]["created"], 0)
        self.assertEqual(repeat.json()["saved"]["duplicates"], 1)
        findings = [
            x for x in self.client.get("/api/findings").json()
            if x["source"] == "Offline Lab Authorization"
        ]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["status"], "Needs Review")
        self.assertEqual(findings[0]["severity"], "Info")
        self.assertEqual(findings[0]["confidence"], "Low")
        self.assertNotIn("SENSITIVE_TEST_COOKIE", json.dumps(findings))
        with main.connect() as c:
            rows = c.execute(
                "SELECT observations FROM artifacts WHERE kind='lab_authz'").fetchall()
            self.assertEqual(len(rows), 2)
            for item in rows:
                saved = json.loads(item["observations"])
                self.assertNotIn("record_fingerprint", str(saved))
                self.assertNotIn("cookie", str(saved))
                self.assertNotIn("a"*64, str(saved))

    def test_denied_controls_and_uncertainty_never_enter_findings(self):
        pid, mid = self.program(), None
        mid = self.model(pid)
        data = self.body(pid, mid)
        data["counterevidence"] = [{
            "observation_id": "b_private_leak", "code": "identity_mismatch_possible"
        }]
        data["confirm"] = True
        res = self.client.post("/api/lab-browser/authz/submit", json=data)
        self.assertEqual(res.status_code, 201, res.text)
        self.assertEqual(res.json()["saved"]["created"], 0)

    def test_rejects_nonlab_program_and_cross_program_model(self):
        pid = self.program()
        mid = self.model(pid)
        foreign = self.program(name="Public scoped program", platform="Other",
                               allowed_hosts=["example.org"])
        data = self.body(foreign, mid)
        r = self.client.post("/api/lab-browser/authz/preview", json=data)
        self.assertEqual(r.status_code, 403)
        other_lab = self.program(name="Other separate lab")
        data = self.body(other_lab, mid)
        r = self.client.post("/api/lab-browser/authz/preview", json=data)
        self.assertEqual(r.status_code, 404)

    def test_invalid_evidence_is_rejected_without_persistence(self):
        pid = self.program()
        mid = self.model(pid)
        data = self.body(pid, mid)
        data["observations"][1]["authorization"] = "made_up"
        res = self.client.post("/api/lab-browser/authz/preview", json=data)
        self.assertEqual(res.status_code, 422)
        with main.connect() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM artifacts WHERE kind='lab_authz'").fetchone()[0], 0)

    def test_dashboard_controls_available(self):
        html = self.client.get("/").text
        self.assertIn('id="lab-authz-panel"', html)
        self.assertIn("/static/lab_authz.js", html)
        script = self.client.get("/static/lab_authz.js").text
        self.assertIn("/api/lab-browser/authz/preview", script)


if __name__ == "__main__":
    unittest.main()
