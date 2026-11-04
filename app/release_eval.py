"""v7.0 integrated research progress: aggregate, local, read-only program health.

No new scanner, no remote requests, no raw evidence, no automatic confirmation.
Routes must first enforce current program authorization and policy freshness.
"""
from __future__ import annotations


def _count(conn, table, program_id, condition="", extra=()):
    """table and condition must be trusted in-code constants, never request input."""
    sql = "SELECT count(*) FROM " + table + " WHERE program_id=?" + condition
    return int(conn.execute(sql, (program_id, *extra)).fetchone()[0])


def pulse(conn, program_id):
    program = conn.execute("SELECT id,authorized FROM programs WHERE id=?",
                           (program_id,)).fetchone()
    if program is None:
        raise LookupError("Program not found")
    if not program["authorized"]:
        raise PermissionError("Program authorization required")
    models = _count(conn, "application_models", program_id)
    authz = _count(conn, "authz_review_cases", program_id)
    behavior = _count(conn, "behavior_cases", program_id)
    cases = _count(conn, "research_cases", program_id)
    under_review = _count(conn, "research_cases", program_id,
                          " AND state=?", ("In Review",))
    closed = _count(conn, "research_cases", program_id,
                    " AND state=?", ("Closed",))
    findings = _count(conn, "findings", program_id)
    manually_confirmed = _count(conn, "findings", program_id,
                                " AND status=?", ("Confirmed",))
    artifacts = _count(conn, "artifacts", program_id)
    counts = {
        "application_models": models,
        "authorization_review_cases": authz,
        "session_workflow_review_cases": behavior,
        "research_cases": cases,
        "research_in_review": under_review,
        "research_closed": closed,
        "passive_findings": findings,
        "manually_marked_confirmed": manually_confirmed,
        "imported_artifacts": artifacts,
    }
    gates = [
        {"id": "scope", "title": "Current program authorization",
         "met": True, "note": "Passed by the protected API route; manual program attestation."},
        {"id": "model", "title": "Application policy model",
         "met": bool(models), "note": "Defines expected roles and resource access."},
        {"id": "evidence", "title": "Research evidence review",
         "met": bool(authz + behavior + cases),
         "note": "Presence is not independent corroboration or proof of impact."},
        {"id": "human", "title": "Human review underway",
         "met": bool(under_review + closed + manually_confirmed),
         "note": "Human markings are not independent vulnerability verification."},
    ]
    actions = []
    if not models:
        actions.append("Define a verified application model with explicit policy provenance.")
    if not (authz + behavior + cases):
        actions.append("Import authorized sanitized evidence, then record review candidates.")
    if not (under_review + closed + manually_confirmed):
        actions.append("Document counterevidence and conduct an independent human review.")
    if not actions:
        actions.append("Confirm policy freshness, scope and actual impact before any disclosure.")
    return {
        "program_id": program_id,
        "counts": counts, "gates": gates, "next_actions": actions,
        "release": "v7.0", "unverified": True,
        "warning": ("This dashboard measures research workflow activity, not verified "
                    "vulnerability discovery, penetration-test coverage, or bounty eligibility."),
    }
