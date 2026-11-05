"""Lab-browser integration tests. All browser results are synthetic; no network.

Real Juice Shop testing is a separate manual acceptance test after installing
the sibling BugHunt-LiveBrowser project in a trusted local virtual environment.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import app.main as main
from app import lab_browser_bridge as bridge


def fixture():
    return {
        "schema_version": "0.1",
        "agent": "bughunt_livebrowser_lab_observer",
        "target": "loopback_juice_shop_only",
        "automated_actions": "safe_get_navigation_only",
        "browser_profile": "ephemeral",
        "confirmed_vulnerabilities": [],
        "pages": [
            {"route": "/", "document_status": 200, "form_count": 1,
             "password_field_count": 0, "cumulative_page_errors": 0},
            {"route": "/about", "document_status": 200, "form_count": 0,
             "password_field_count": 0, "cumulative_page_errors": 0},
        ],
        "review_candidates": [
            {"kind": "passive_header_review", "code": "csp_not_observed",
             "route": "/", "priority": "informational", "confirmed": False,
             "message": "External text is not trusted by the importer."},
        ],
        "summary": {"bugs_confirmed": 0},
        "trace": [{"step": 1, "raw_cookie": "MUST_NEVER_BE_STORED"}],
        "secret_extraneous_field": "EXCLUDED_BY_ALLOWLIST",
    }


class BrowserEvidenceSchemaTests(unittest.TestCase):
    def test_strips_opaque_fields_and_keeps_only_coarse_evidence(self):
        result = bridge.normalize(fixture())
        self.assertEqual(len(result["pages"]), 2)
        self.assertEqual(result["candidates"], [{"route": "/", "code": "csp_not_observed"}])
        self.assertNotIn("MUST_NEVER_BE_STORED", str(result))
        self.assertNotIn("EXCLUDED_BY_ALLOWLIST", str(result))

    def test_rejects_unexpected_provenance_and_codes(self):
        for field, value in [
            ("target", "public_site"), ("browser_profile", "personal_chrome"),
            ("automated_actions", "replay_other_users"),
            ("confirmed_vulnerabilities", ["something"]),
        ]:
            item = fixture()
            item[field] = value
            with self.subTest(field=field), self.assertRaises(bridge.LabBridgeError):
                bridge.normalize(item)
        item = fixture()
        item["review_candidates"][0]["code"] = "idor_confirmed"
        with self.assertRaises(bridge.LabBridgeError):
            bridge.normalize(item)

    def test_rejects_raw_urls_and_unsanitized_routes(self):
        for route in ("https://example.org/private", "/users/123?q=secret",
                      "//evil", "/..", "/login%2fadmin"):
            item = fixture()
            item["pages"][0]["route"] = route
            item["review_candidates"][0]["route"] = route
            with self.subTest(route=route), self.assertRaises(bridge.LabBridgeError):
                bridge.normalize(item)

    def test_deduplicates_repeated_signals(self):
        item = fixture()
        item["review_candidates"].append(dict(item["review_candidates"][0]))
        self.assertEqual(len(bridge.normalize(item)["candidates"]), 1)

    def test_only_internal_lab_eligible(self):
        base = {
            "platform": "Internal lab", "authorized": 1,
            "automation_policy": "Permitted",
            "allowed_hosts": '["127.0.0.1"]', "excluded_hosts": "[]",
        }
        bridge.require_local_program(base)
        for k, v in [
            ("platform", "HackerOne"), ("authorized", 0),
            ("automation_policy", "Unknown"),
            ("allowed_hosts", '["public.example.org"]'),
            ("excluded_hosts", '["127.0.0.1"]'),
        ]:
            item = dict(base)
            item[k] = v
            with self.subTest(k=k), self.assertRaises(bridge.LabBridgeError):
                bridge.require_local_program(item)


class BrowserAPIWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.previous_db = main.DB
        self.env = mock.patch.dict(os.environ, {"BUGHUNT_AUTH_REQUIRED": "0"})
        self.env.start()
        main.DB = Path(self.temp.name) / "lab_bughunt.sqlite3"
        main.init_db()
        self.client = TestClient(main.app)

    def tearDown(self):
        self.client.close()
        main.DB = self.previous_db
        self.env.stop()
        self.temp.cleanup()

    def program(self, **kwargs):
        details = dict(
            name="My Local Juice Shop", platform="Internal lab",
            allowed_hosts=["127.0.0.1"], excluded_hosts=[],
            automation_policy="Permitted", authorized=True,
            policy_notes="Own local container only; bounded read-only metadata."
        )
        details.update(kwargs)
        resp = self.client.post("/api/programs", json=details)
        self.assertEqual(resp.status_code, 201, resp.text)
        return resp.json()["id"]

    def test_reports_package_status_without_launching(self):
        with mock.patch.object(bridge, "collect") as collector:
            res = self.client.get("/api/lab-browser/status")
            self.assertEqual(res.status_code, 200)
            self.assertTrue(res.json()["review_required"])
            self.assertEqual(res.json()["target"], bridge.LAB_ASSET)
            collector.assert_not_called()

    def test_rejects_absent_approval_and_nonlab_programs(self):
        pid = self.program()
        r = self.client.post("/api/lab-browser/run", json={
            "program_id": pid, "max_pages": 2, "confirm": False})
        self.assertEqual(r.status_code, 422)
        public = self.program(name="Public program", platform="HackerOne",
                              allowed_hosts=["example.org"], policy_url="https://example.org/policy")
        with mock.patch.object(bridge, "collect") as run:
            res = self.client.post("/api/lab-browser/run", json={
                "program_id": public, "max_pages": 2, "confirm": True})
            self.assertEqual(res.status_code, 403)
            run.assert_not_called()

    def test_report_creates_only_review_items_and_deduplicates(self):
        pid = self.program()
        clean = bridge.normalize(fixture())
        with mock.patch.object(bridge, "collect", return_value=clean):
            request = {"program_id": pid, "max_pages": 2, "confirm": True}
            first = self.client.post("/api/lab-browser/run", json=request)
            self.assertEqual(first.status_code, 201, first.text)
            self.assertEqual(first.json()["findings_created"], 1)
            self.assertEqual(first.json()["pages_observed"], 2)
            self.assertTrue(first.json()["requires_human_validation"])
            repeat = self.client.post("/api/lab-browser/run", json=request)
            self.assertEqual(repeat.status_code, 201, repeat.text)
            self.assertEqual(repeat.json()["findings_created"], 0)
            self.assertEqual(repeat.json()["duplicates"], 1)
        findings = [f for f in self.client.get("/api/findings").json()
                    if f["source"] == "Local Lab Browser"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "Info")
        self.assertEqual(findings[0]["status"], "Needs Review")
        self.assertNotIn("MUST_NEVER_BE_STORED", str(findings))
        artifacts = self.client.get("/api/artifacts").json()
        self.assertTrue(any(a["kind"] == "lab_browser" for a in artifacts))

    def test_missing_engine_is_an_explicit_503(self):
        pid = self.program()
        with mock.patch.object(bridge, "collect", side_effect=RuntimeError("not installed")):
            res = self.client.post("/api/lab-browser/run", json={
                "program_id": pid, "max_pages": 2, "confirm": True})
        self.assertEqual(res.status_code, 503)

    def test_review_buttons_and_navigation_exist(self):
        html = self.client.get("/").text
        self.assertIn('id="view-lab-browser"', html)
        self.assertIn('id="lab-browser-start"', html)
        self.assertIn("/static/lab_browser.js", html)
        js = self.client.get("/static/app.js").text
        self.assertIn("'lab-browser':'Local browser lab'", js)


if __name__ == "__main__":
    unittest.main()
