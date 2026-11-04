"""Offline adversarial tests of v6.3 evidence-cited reasoning."""
from __future__ import annotations
import copy
import json
import unittest
from app import reasoning
from benchmark.reasoning_runner import FIXTURE, run

class ReasoningV63Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.example=json.loads(FIXTURE.read_text(encoding="utf-8"))

    def sample(self):
        d=copy.deepcopy(self.example)
        for e in d["observations"]:
            if e["id"]=="a_owner":
                e["record_fingerprint"]="a"*64
        return d["model"],d["observations"]

    def find(self, result, key):
        return next(d for d in result["dossiers"] if d["observation_id"]==key)

    def test_synthetic_baseline_and_patched(self):
        normal=run()
        self.assertEqual(normal["benchmark"]["cases"],17)
        self.assertEqual(normal["benchmark"]["true_positives"],2)
        self.assertEqual(normal["benchmark"]["false_positives"],0)
        self.assertEqual(normal["benchmark"]["false_negatives"],0)
        self.assertGreater(normal["benchmark"]["abstentions"],0)
        self.assertFalse(normal["confirmed"])
        patched=run(patched=True)
        self.assertEqual(patched["summary"]["review_priority"],0)

    def test_correlated_record_control_has_exact_citations(self):
        model,events=self.sample()
        case=self.find(reasoning.assess(model,events),"b_private_leak")
        self.assertEqual(case["review_tier"],"review_priority")
        self.assertEqual(case["control_observations"],["a_owner"])
        self.assertFalse(case["confirmed"])
        refs={c["ref"] for c in case["citations"]}
        self.assertIn("policy:resource:alice_report",refs)
        self.assertIn("observation:b_private_leak",refs)
        self.assertIn("observation:a_owner",refs)

    def test_matching_fingerprint_required_for_control(self):
        model,events=self.sample()
        events[0].pop("record_fingerprint")
        case=self.find(reasoning.assess(model,events),"b_private_leak")
        self.assertEqual(case["review_tier"],"preliminary_lead")
        self.assertEqual(case["control_observations"],[])

    def test_workflow_permitted_control(self):
        model,events=self.sample()
        case=self.find(reasoning.assess(model,events),"b_approve_unexpected")
        self.assertEqual(case["review_tier"],"review_priority")
        self.assertIn("m_approve",case["control_observations"])

    def test_conflicting_denial_downgrades_priority(self):
        model,events=self.sample()
        events.append({"id":"b_denied_later","type":"resource","actor":"bob",
                       "resource":"alice_report","status":403,"kind":"denial",
                       "server_verified":True})
        case=self.find(reasoning.assess(model,events),"b_private_leak")
        self.assertEqual(case["review_tier"],"conflicting_evidence")
        self.assertIn("b_denied_later",case["conflicting_observations"])

    def test_analyst_counterevidence_downgrades(self):
        model,events=self.sample()
        note={"observation_id":"b_private_leak","code":"sharing_may_apply"}
        case=self.find(reasoning.assess(model,events,[note]),"b_private_leak")
        self.assertEqual(case["review_tier"],"conflicting_evidence")
        self.assertEqual(case["counterevidence_codes"],["sharing_may_apply"])

    def test_unknown_policy_abstains(self):
        model,events=self.sample()
        case=self.find(reasoning.assess(model,events),"b_unknown_rule")
        self.assertEqual(case["review_tier"],"abstain")

    def test_generic_http_success_not_vulnerability(self):
        model,events=self.sample()
        case=self.find(reasoning.assess(model,events),"v_admin_generic")
        self.assertEqual(case["review_tier"],"abstain")

    def test_rejects_raw_cookie_field(self):
        model,events=self.sample()
        events[0]["cookie"]="dont_accept"
        with self.assertRaises(ValueError):
            reasoning.assess(model,events)

    def test_rejects_bad_counterevidence(self):
        model,events=self.sample()
        with self.assertRaises(reasoning.ReasoningError):
            reasoning.assess(model,events,[{"observation_id":"a_owner","code":"confirmed_bug"}])
        with self.assertRaises(reasoning.ReasoningError):
            reasoning.assess(model,events,[{"observation_id":"invented","code":"sharing_may_apply"}])

    def test_rejects_duplicate_notes(self):
        model,events=self.sample()
        note={"observation_id":"b_private_leak","code":"sharing_may_apply"}
        with self.assertRaises(reasoning.ReasoningError):
            reasoning.assess(model,events,[note,note])

    def test_empty_input_never_produces_findings(self):
        model,_=self.sample()
        result=reasoning.assess(model,[])
        self.assertEqual(result["total"],0)
        self.assertEqual(result["summary"]["review_priority"],0)
        self.assertFalse(result["confirmed"])

    def test_optional_commentary_off_by_default(self):
        from unittest.mock import patch
        with patch("app.llm.is_enabled",return_value=False):
            self.assertIn("disabled",reasoning.local_commentary(run()).lower())

    def test_scoped_api_and_output(self):
        from fastapi.testclient import TestClient
        from app.main import app
        client=TestClient(app)
        model,events=self.sample()
        response=client.post("/api/application-models",json={"program_id":1,"model":model})
        self.assertEqual(response.status_code,201,response.text)
        mid=response.json()["id"]
        result=client.post("/api/application-models/%d/reason?program_id=1"%mid,
                           json={"observations":events,"counterevidence":[]})
        self.assertEqual(result.status_code,200,result.text)
        self.assertEqual(result.json()["summary"]["review_priority"],2)
        self.assertFalse(result.json()["confirmed"])
        self.assertEqual(client.post("/api/application-models/%d/reason?program_id=999"%mid,
                                    json={"observations":events}).status_code,404)

    def test_api_rejects_unknown_fields_and_invalid_notes(self):
        from fastapi.testclient import TestClient
        from app.main import app
        client=TestClient(app)
        model,events=self.sample()
        r=client.post("/api/application-models",json={"program_id":1,"model":model})
        self.assertEqual(r.status_code,201,r.text)
        mid=r.json()["id"]
        path="/api/application-models/%d/reason?program_id=1"%mid
        self.assertEqual(client.post(path,json={"observations":events,"secret":"x"}).status_code,422)
        self.assertEqual(client.post(path,json={"observations":events,"counterevidence":[
            {"observation_id":"a_owner","code":"invalid"}]}).status_code,422)

    def test_dashboard_contains_dossier_controls(self):
        from fastapi.testclient import TestClient
        from app.main import app
        from pathlib import Path
        html=TestClient(app).get("/").text
        for marker in ('id="am-reason"','id="am-counter-json"','id="am-reason-results"'):
            self.assertIn(marker,html)
        js=(Path(__file__).resolve().parents[1]/"app/static/application_model.js").read_text(encoding="utf-8")
        self.assertIn("/reason?program_id=",js)
        self.assertNotIn("/api/live/",js)

if __name__=="__main__":
    unittest.main()
