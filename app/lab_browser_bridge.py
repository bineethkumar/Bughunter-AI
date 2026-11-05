"""Safe local Juice Shop bridge for the separate BugHunt-LiveBrowser package.

Never accepts a target URL or credentials. Real-world bounty programs cannot use
this route. Imported signals are always informational and await human review.
"""
from __future__ import annotations

import asyncio
import json
import re

LAB_ASSET = "http://127.0.0.1:3000/"
MAX_PAGES = 4
MAX_CANDIDATES = 24
ROUTE = re.compile(r"/(?:[a-z0-9_-]+|\{value\}|\{version\})(?:/(?:[a-z0-9_-]+|\{value\}|\{version\})){0,9}\Z|/\Z")
CODES = {
    "csp_not_observed": (
        "CSP header not observed",
        "The observed document lacked a Content-Security-Policy header. This is informational, not proof of XSS.",
        "Review the appropriate Content-Security-Policy for the application.",
    ),
    "nosniff_not_observed": (
        "X-Content-Type-Options header not observed",
        "The observed document lacked X-Content-Type-Options. Exploitability was not established.",
        "Consider X-Content-Type-Options: nosniff after reviewing content types.",
    ),
    "frame_policy_not_observed": (
        "Frame embedding protection not observed",
        "No X-Frame-Options or CSP frame-ancestors was observed on the document.",
        "Review the intended frame-embedding policy for this page.",
    ),
}

class LabBridgeError(ValueError):
    pass

def require_local_program(program):
    """Check this is specifically an approved, locally owned training lab."""
    if (program["platform"] != "Internal lab"
            or not program["authorized"]
            or program["automation_policy"] != "Permitted"
            or json.loads(program["allowed_hosts"]) != ["127.0.0.1"]
            or "127.0.0.1" in json.loads(program["excluded_hosts"])):
        raise LabBridgeError(
            "Only an authorized Internal lab with 127.0.0.1 explicitly allowed "
            "and automation marked Permitted can use the local browser agent."
        )

def _route(value):
    if type(value) is not str or len(value) > 160 or not ROUTE.fullmatch(value):
        raise LabBridgeError("Invalid sanitized lab route")
    return value

def normalize(report):
    """Whitelist and re-derive the source output before storing any fields."""
    if not isinstance(report, dict) or (
        report.get("schema_version") != "0.1"
        or report.get("agent") != "bughunt_livebrowser_lab_observer"
        or report.get("target") != "loopback_juice_shop_only"
        or report.get("automated_actions") != "safe_get_navigation_only"
        or report.get("browser_profile") != "ephemeral"
        or report.get("confirmed_vulnerabilities") != []
    ):
        raise LabBridgeError("Unexpected browser report provenance")
    pages, candidates = report.get("pages"), report.get("review_candidates")
    summary = report.get("summary")
    if (not isinstance(pages, list) or not isinstance(candidates, list)
            or len(pages) > MAX_PAGES or len(candidates) > MAX_CANDIDATES
            or not isinstance(summary, dict)
            or type(summary.get("bugs_confirmed")) is not int
            or summary["bugs_confirmed"] != 0):
        raise LabBridgeError("Invalid browser report shape or safety claim")
    clean_pages = []
    for page in pages:
        if not isinstance(page, dict):
            raise LabBridgeError("Invalid browser page")
        route = _route(page.get("route"))
        status = page.get("document_status")
        forms = page.get("form_count")
        password_fields = page.get("password_field_count")
        if (status is not None and (type(status) is not int or not 100 <= status <= 599)):
            raise LabBridgeError("Invalid document status")
        if type(forms) is not int or not 0 <= forms <= 100:
            raise LabBridgeError("Invalid form count")
        if type(password_fields) is not int or not 0 <= password_fields <= 100:
            raise LabBridgeError("Invalid password field count")
        clean_pages.append({"route": route, "status": status,
                            "form_count": forms, "password_field_count": password_fields})
    valid_routes = {p["route"] for p in clean_pages}
    clean_candidates, seen = [], set()
    for item in candidates:
        if not isinstance(item, dict):
            raise LabBridgeError("Invalid review signal")
        route = _route(item.get("route"))
        code = item.get("code")
        if (item.get("kind") != "passive_header_review"
                or code not in CODES or item.get("priority") != "informational"
                or item.get("confirmed") is not False or route not in valid_routes):
            raise LabBridgeError("Unexpected or unproven browser review signal")
        key = (code, route)
        if key in seen:
            continue
        seen.add(key)
        clean_candidates.append({"code": code, "route": route})
    # Only whitelisted fields survive; ignore traces, bodies, headers and URLs.
    return {"pages": clean_pages, "candidates": clean_candidates}

def collect(max_pages: int):
    """Run the separately installed package with a hard timeout and no target parameter."""
    if type(max_pages) is not int or not 1 <= max_pages <= MAX_PAGES:
        raise LabBridgeError("Maximum pages must be between 1 and 4")
    try:
        from bughunt_browser.agent import LabAgent
    except ImportError as exc:
        raise RuntimeError("Install BugHunt-LiveBrowser in the BugHunt Python environment") from exc

    async def run():
        return await asyncio.wait_for(LabAgent(max_pages=max_pages).run(), timeout=55)
    return normalize(asyncio.run(run()))

def store(conn, program_id, data, *, created_at):
    """Create a linked artifact and low-confidence review entries, never auto-confirm."""
    artifact = conn.execute(
        "INSERT INTO artifacts(program_id,asset,kind,observations,status,created_at,processed_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (program_id, LAB_ASSET, "lab_browser", json.dumps({
            "pages": data["pages"], "candidate_codes": data["candidates"]}),
         "Processed", created_at, created_at),
    )
    artifact_id = artifact.lastrowid
    created = duplicates = 0
    for signal in data["candidates"]:
        title, details, remediation = CODES[signal["code"]]
        route = signal["route"]
        location = LAB_ASSET.rstrip("/") + route
        kind = "lab." + signal["code"]
        from .engine import fingerprint
        signature = fingerprint(program_id, LAB_ASSET, {"kind": kind, "location": location})
        insert = conn.execute(
            "INSERT OR IGNORE INTO findings "
            "(program_id,artifact_id,asset,title,kind,details,evidence,remediation,"
            "location,severity,confidence,source,status,validation_notes,fingerprint,"
            "ai_review,created_at,updated_at) VALUES "
            "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (program_id, artifact_id, LAB_ASSET, title, kind, details,
             "Browser-observed informational signal on sanitized route " + route,
             remediation, location, "Info", "Low", "Local Lab Browser",
             "Needs Review", "", signature, "", created_at, created_at),
        )
        if insert.rowcount:
            created += 1
        else:
            duplicates += 1
    return {"artifact_id": artifact_id, "findings_created": created,
            "duplicates": duplicates, "pages_observed": len(data["pages"]),
            "signals_observed": len(data["candidates"]),
            "pages": data["pages"], "requires_human_validation": True,
            "confirmed": False}
