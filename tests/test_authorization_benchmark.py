import copy
import unittest

from benchmark.oracle import Observation, SyntheticApp, allowed, classify, evaluate, load_fixture


class AuthorizationBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load_fixture()
        cls.resources = {x["id"]: x for x in cls.data["resources"]}

    def test_seeded_exposure_detection(self):
        result = evaluate(self.data)
        self.assertEqual(result["metrics"]["true_positives"], 2)
        self.assertEqual(result["metrics"]["false_positives"], 0)
        self.assertEqual(result["metrics"]["false_negatives"], 0)
        self.assertEqual(result["metrics"]["precision"], 1.0)
        self.assertEqual(result["metrics"]["recall"], 1.0)

    def test_patched_app_has_no_candidates(self):
        result = evaluate(self.data, patched=True)
        self.assertEqual(result["metrics"]["true_positives"], 0)
        self.assertEqual(result["metrics"]["false_positives"], 0)
        self.assertFalse(any(x["outcome"] == "candidate" for x in result["cases"]))

    def test_same_owner_allowed(self):
        app = SyntheticApp(self.data)
        result = classify(True, app.observe("alice", "doc-alice"), app.observe("alice", "doc-alice"))
        self.assertEqual(result.outcome, "allowed")

    def test_shared_resource_is_legitimately_allowed(self):
        self.assertTrue(allowed(self.data, "bob", self.resources["shared-note"]))
        res = evaluate(self.data)
        self.assertEqual(next(x for x in res["cases"] if x["case_id"] == "legitimate_share")["outcome"], "allowed")

    def test_false_positive_generic_200_abstains(self):
        result = evaluate(self.data)
        self.assertEqual(next(x for x in result["cases"] if x["case_id"] == "generic_200_not_a_leak")["outcome"], "inconclusive")

    def test_unknown_policy_abstains(self):
        self.assertIsNone(allowed(self.data, "bob", self.resources["uncertain-rule"]))
        result = evaluate(self.data)
        self.assertEqual(next(x for x in result["cases"] if x["case_id"] == "ambiguous_policy_abstains")["outcome"], "inconclusive")

    def test_mismatched_fingerprint_cannot_flag_exposure(self):
        observed = Observation(200, "record", "diff")
        reference = Observation(200, "record", "reference")
        self.assertEqual(classify(False, observed, reference).outcome, "inconclusive")

    def test_missing_baseline_cannot_flag_exposure(self):
        self.assertEqual(classify(False, Observation(200, "record", "abc"), None).outcome, "inconclusive")

    def test_denial_status_not_vulnerability(self):
        self.assertEqual(classify(False, Observation(403, "denial"), None).outcome, "denied")

    def test_fixture_rejects_duplicate_cases(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        import json
        data = copy.deepcopy(self.data)
        data["cases"].append(dict(data["cases"][0]))
        with TemporaryDirectory() as directory:
            p = Path(directory) / "bad.json"
            p.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_fixture(p)


if __name__ == "__main__":
    unittest.main()
