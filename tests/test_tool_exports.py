"""Offline import tests with synthetic URLs and deliberately fake secrets."""
import json
import unittest
from app import tool_exports, appmap

BURP="""<items>
  <item><url>https://demo.example.test/api/users/9361?token=FAKE_SECRET</url><method>GET</method>
    <status>200</status><mimetype>application/json</mimetype>
    <request base64="true">ZmFrZS1yZXF1ZXN0</request><response base64="true">ZmFrZS1yZXNwb25zZQ==</response>
  </item>
  <item><url>https://blocked.example.test/</url><method>GET</method><status>403</status></item>
</items>"""

class ExportParserTests(unittest.TestCase):
    def test_burp_xml_discards_raw_message_values(self):
        rows=tool_exports.parse_export("burp_xml",BURP)
        self.assertEqual(len(rows),2)
        self.assertNotIn("request",rows[0])
        self.assertNotIn("response",rows[0])
        safe, reason=appmap.normalized_record(rows[0],["demo.example.test"],[])
        self.assertIsNone(reason)
        self.assertEqual(safe["route"],"/api/users/{value}")
        self.assertNotIn("FAKE_SECRET",str(safe))
        out, why=appmap.normalized_record(rows[1],["demo.example.test"],[])
        self.assertEqual(why,"out_of_scope")
        self.assertIsNone(out)

    def test_rejects_entities_and_large_exports(self):
        with self.assertRaises(tool_exports.ImportErrorSafe):
            tool_exports.parse_export("burp_xml", '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><items/>')
        with self.assertRaises(tool_exports.ImportErrorSafe):
            tool_exports.parse_export("burp_xml", "x" * (tool_exports.MAX_INPUT+1))

    def test_zap_normalized_json_records(self):
        x={"messages":[{"url":"https://demo.example.test/projects/42?sid=FAKE","method":"GET",
                        "status":200,"contentType":"application/json","requestBody":"FAKE_TOKEN"}]}
        rows=tool_exports.parse_export("zap_json",json.dumps(x))
        self.assertEqual(set(rows[0]),{"url","method","status","content_type"})
        safe,why=appmap.normalized_record(rows[0],["demo.example.test"],[])
        self.assertIsNone(why)
        self.assertEqual(safe["route"],"/projects/{value}")

    def test_rejects_unsupported_shape(self):
        for kind,text in [("zap_json",json.dumps({"alerts":[]})),
                          ("unknown",json.dumps({})),("burp_xml","not xml")]:
            with self.assertRaises(tool_exports.ImportErrorSafe):
                tool_exports.parse_export(kind,text)
