"""v7.1 controlled offline local-lab authorization review intake.

Uses the existing v6.2 policy evaluation and v6.3 reasoning instead of a new
detector. Does not fetch URLs, log in, replay sessions, or claim live IDOR.
Only validated abstract evidence IDs and classifications enter the database.
"""
from __future__ import annotations

import json
from . import application_model, reasoning
from .engine import fingerprint

LAB_ASSET = "http://127.0.0.1:3000/"
MAX_OBSERVATIONS = 24
MAX_NOTES = 12

class LocalAuthzReviewError(ValueError):
    pass

def review(model: dict, observations: list[dict], counterevidence: list[dict] | None = None) -> dict:
    """Evaluate abstract local training observations; ignore untrusted prose."""
    if (type(observations) is not list or len(observations) > MAX_OBSERVATIONS
            or type(counterevidence) not in (list, type(None))
            or len(counterevidence or []) > MAX_NOTES):
        raise LocalAuthzReviewError("Too many observations or analyst caveats")

    # The engine requires policy provenance, server-verified evidence, and a
    # matching legitimate control to award a review_priority tier.
    outcome = reasoning.assess(model, observations, counterevidence or [])
    indexed = {e["id"]: e for e in observations}
    decisions = []
    for d in outcome["dossiers"]:
        e = indexed[d["observation_id"]]
        # Restrict this intake to resource-ownership comparisons. Workflow
        # evaluations remain available in the Application Intelligence tab.
        if e["type"] != "resource":
            continue
        decisions.append({
            "observation_id": d["observation_id"],
            "actor": e["actor"],
            "resource": e["resource"],
            "review_tier": d["review_tier"],
            "classification": d["classification"],
            "policy_provenance": d["policy_provenance"],
            "controls": list(d["control_observations"]),
            "caveats": list(d["counterevidence_codes"]),
            "confirmed": False,
        })
    return {
        "mode": "operator_supplied_abstract_evidence",
        "live_browser_verified": False,
        "confirmed": False,
        "model": outcome["model"],
        "evaluated_resources": len(decisions),
        "review_priority": sum(d["review_tier"] == "review_priority" for d in decisions),
        "preliminary": sum(d["review_tier"] == "preliminary_lead" for d in decisions),
        "inconclusive": sum(d["review_tier"] in ("abstain", "conflicting_evidence") for d in decisions),
        "decisions": decisions,
        "warning": "Operator-supplied offline observations are not proof of real Juice Shop data exposure."
    }

def store(conn, program_id: int, model_id: int, result: dict, *, created_at: str) -> dict:
    """Persist only high-priority abstract leads; never assert vulnerability."""
    artifact_row = conn.execute(
        "INSERT INTO artifacts(program_id,asset,kind,observations,status,created_at,processed_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (program_id, LAB_ASSET, "lab_authz",
         json.dumps({
             "model_id": model_id,
             "mode": result["mode"],
             "review_priority": result["review_priority"],
             "case_ids": [d["observation_id"] for d in result["decisions"]],
         }, sort_keys=True),
         "Processed", created_at, created_at),
    )
    created = duplicate = 0
    for d in result["decisions"]:
        if d["review_tier"] != "review_priority" or not d["controls"]:
            continue
        location = f"/lab-authorization/model/{model_id}/{d['actor']}/{d['resource']}"
        fp = fingerprint(program_id, LAB_ASSET, {
            "kind": "lab_authz_offline_review",
            "location": location,
        })
        evidence = (
            f"Offline observation ID: {d['observation_id']}; "
            f"permitted control IDs: {', '.join(d['controls'])}; "
            f"policy provenance: {d['policy_provenance']}. "
            "All evidence is supplied by the operator as abstract labels. "
            "Neither live browser identity nor protected content was verified."
        )
        result_insert = conn.execute(
            "INSERT OR IGNORE INTO findings "
            "(program_id,artifact_id,asset,title,kind,details,evidence,remediation,"
            "location,severity,confidence,source,status,validation_notes,fingerprint,"
            "ai_review,created_at,updated_at) VALUES "
            "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                program_id, artifact_row.lastrowid, LAB_ASSET,
                "Offline authorization policy contradiction (unverified)",
                "lab_authz_offline_review",
                "A documented deny rule conflicts with an operator-attested "
                "record observation and matching permitted control. "
                "Validate identity, ownership, sharing, caching and server evidence independently.",
                evidence,
                "Validate ownership and server-side authorization, then correct any confirmed "
                "missing resource-level access controls.",
                location, "Info", "Low", "Offline Lab Authorization",
                "Needs Review", "", fp, "", created_at, created_at,
            ),
        )
        if result_insert.rowcount == 1:
            created += 1
        else:
            duplicate += 1
    return {
        "artifact_id": artifact_row.lastrowid,
        "created": created,
        "duplicates": duplicate,
        "requires_human_validation": True,
        "confirmed": False,
        "source": "Offline Lab Authorization",
    }
