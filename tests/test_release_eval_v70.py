"""v7.0 integration tests — independent synthetic evaluation and scoped review pulse."""
from __future__ import annotations

import copy
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import reasoning, release_eval
from benchmark import release_runner


class ReleaseV70Tests(unittest.TestCase):
    def test_holdout_scores_expose_known_false_negative(self):
        result = release_runner.run()
        self.assertTrue(result["synthetic_only"])
        self.assertFalse(result["production_ready"])
        self.assertEqual(len(result["suites"]), 2)
        m = result["metrics"]
        self.assertEqual(m["cases"], 26)
        self.assertEqual(m["true_positives"], 3)
        self.assertEqual(m["false_positives"], 0)
        self.assertEqual(m["false_negatives"], 1)
        self.assertEqual(m["true_negatives"], 17)
        self.assertEqual(m["unknown_cases"], 5)
        self.assertEqual(m["correct_abstentions"], 5)
        self.assertEqual(m["precision"], 1.0)
        self.assertEqual(m["recall"], 0.75)

    def test_patched_controls_eliminate_priority_candidates(self):
        result = release_runner.run(patched=True)
        metrics = result["metrics"]
        self.assertEqual(metrics["review_priority"], 0)
        self.assertEqual(metrics["false_positives"], 0)
        self.assertEqual(metrics["false_negatives"], 0)
        self.assertEqual(metrics["true_positives"], 0)
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertTrue(result["patched"])

    def test_weak_positive_stays_preliminary_not_overclaimed(self):
        data = release_runner.load_fixture()
        suite = data["suites"][1]
        result = reasoning.assess(suite["model"], suite["observations"])
        observations = {x["observation_id"]:x for x in result["dossiers"]}
        weak = observations["sofia_feedback_weak"]
        self.assertEqual(weak["review_tier"], "preliminary_lead")
        self.assertFalse(weak["confirmed"])
        self.assertFalse(weak["impact_verified"])

    def test_legitimate_sharing_not_flagged(self):
        data = release_runner.load_fixture()
        suite = data["suites"][0]
        result = reasoning.assess(suite["model"], suite["observations"])
        rows = {x["observation_id"]:x for x in result["dossiers"]}
        self.assertEqual(rows["finn_shared_allowed"]["review_tier"], "expected_behavior")
        self.assertEqual(rows["visitor_shared_denied"]["review_tier"], "expected_behavior")

    def test_unknown_policy_abstains(self):
        data = release_runner.load_fixture()
        suite = data["suites"][0]
        result = reasoning.assess(suite["model"],suite["observations"])
        rows = {x["observation_id"]:x for x in result["dossiers"]}
        self.assertEqual(rows["visitor_unknown_rule"]["review_tier"], "abstain")

    def test_missing_truth_label_rejected(self):
        fixture = release_runner.load_fixture()
        fixture = copy.deepcopy(fixture)
        del fixture["suites"][0]["truth"]["ela_private_control"]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "corrupt.json"
            path.write_text(json.dumps(fixture), encoding="utf-8")
            with patch.object(release_runner, "FIXTURE", path):
                with self.assertRaises(ValueError):
                    release_runner.load_fixture()

    def test_bad_patched_ids_rejected(self):
        fixture = release_runner.load_fixture()
        fixture = copy.deepcopy(fixture)
        fixture["suites"][0]["patched_ids"] = []
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "corrupt.json"
            path.write_text(json.dumps(fixture), encoding="utf-8")
            with patch.object(release_runner, "FIXTURE", path):
                with self.assertRaises(ValueError):
                    release_runner.load_fixture()

    def test_unauthorized_pulse_rejected_before_counts(self):
        conn=sqlite3.connect(":memory:")
        conn.row_factory=sqlite3.Row
        conn.execute("CREATE TABLE programs (id INTEGER PRIMARY KEY,authorized INTEGER)")
        conn.execute("INSERT INTO programs VALUES (1,0)")
        try:
            with self.assertRaises(PermissionError):
                release_eval.pulse(conn,1)
            with self.assertRaises(LookupError):
                release_eval.pulse(conn,999)
        finally:
            conn.close()

    def test_synthetic_benchmark_api(self):
        from fastapi.testclient import TestClient
        from app.main import app
        client=TestClient(app)
        r=client.get("/api/release/benchmark")
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(r.json()["metrics"]["false_negatives"],1)
        self.assertFalse(r.json()["production_ready"])
        patched=client.get("/api/release/benchmark?patched=true")
        self.assertEqual(patched.status_code,200)
        self.assertEqual(patched.json()["metrics"]["review_priority"],0)

    def test_program_pulse_api_scope_and_purity(self):
        from fastapi.testclient import TestClient
        from app.main import app
        client=TestClient(app)
        r=client.get("/api/release/program?program_id=1")
        self.assertEqual(r.status_code,200,r.text)
        data=r.json()
        self.assertEqual(data["program_id"],1)
        self.assertTrue(data["unverified"])
        self.assertEqual(len(data["gates"]),4)
        self.assertIn("application_models",data["counts"])
        missing=client.get("/api/release/program?program_id=999999")
        self.assertEqual(missing.status_code,404)

    def test_dashboard_evaluation_view(self):
        from fastapi.testclient import TestClient
        from app.main import app
        html=TestClient(app).get("/").text
        for marker in ('data-view="evaluation"','id="view-evaluation"',
                       'id="ev-benchmark"','id="ev-pulse"',
                       'src="/static/evaluation.js"'):
            self.assertIn(marker,html)
        js=(Path(__file__).resolve().parents[1]/"app/static/evaluation.js").read_text()
        self.assertIn("/api/release/benchmark",js)
        self.assertIn("/api/release/program",js)
        self.assertNotIn("/api/live/",js)


if __name__ == "__main__":
    unittest.main()
