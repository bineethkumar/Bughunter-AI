"""v6.3 offline evidence-cited research dossiers; never confirms vulnerabilities.

No active requests, authentication, credential handling, or remote submissions.
Only the v6.2 validated abstract policy and observation schema is accepted.
"""
from __future__ import annotations
from . import application_model

COUNTER_CODES = frozenset({
    "sharing_may_apply", "delegation_may_apply", "cached_response_possible",
    "identity_mismatch_possible", "policy_changed", "independent_denial_observed",
})
ALTERNATIVES = {
    "resource": [
        "The object may have been shared or access delegated.",
        "A cached or generic response could have been mistaken for protected data.",
        "The supplied fingerprint or test identity may have been mislabeled.",
    ],
    "workflow": [
        "The actor may have been delegated additional privileges.",
        "An apparent transition may represent an unrelated prior state change.",
        "The declared workflow rule may describe a different application version.",
    ],
}

class ReasoningError(ValueError):
    """An invalid or unsafe structured research input."""

def _notes(notes, known):
    if not isinstance(notes, list) or len(notes) > 50:
        raise ReasoningError("Counterevidence must be a list of at most 50 labels")
    seen, result = set(), {}
    for note in notes:
        if (not isinstance(note, dict) or set(note) != {"observation_id", "code"}
            or type(note.get("observation_id")) is not str
            or note["observation_id"] not in known
            or note.get("code") not in COUNTER_CODES):
            raise ReasoningError("Only known observation IDs and counterevidence codes are accepted")
        key = (note["observation_id"], note["code"])
        if key in seen:
            raise ReasoningError("Duplicate counterevidence label")
        seen.add(key)
        result.setdefault(note["observation_id"], []).append(note["code"])
    return result

def _same_subject(a, b):
    if a["type"] != b["type"]:
        return False
    if a["type"] == "resource":
        return a["resource"] == b["resource"]
    return (a["workflow"], a["from"], a["to"], a["action"]) == (
            b["workflow"], b["from"], b["to"], b["action"])

def _controls(candidate, observations, outcomes):
    controls = []
    for e in observations:
        if (e["id"] == candidate["id"] or not _same_subject(candidate, e)
            or outcomes[e["id"]] != "allowed" or not e["server_verified"]):
            continue
        if candidate["type"] == "resource":
            if (not e.get("record_fingerprint")
                or e["record_fingerprint"] != candidate.get("record_fingerprint")):
                continue
        elif e["effect"] != "changed":
            continue
        controls.append(e["id"])
    return controls

def _contradictions(candidate, observations, outcomes):
    return [e["id"] for e in observations
            if e["id"] != candidate["id"] and e["actor"] == candidate["actor"]
            and _same_subject(candidate, e) and e["server_verified"]
            and outcomes[e["id"]] == "denied"]

def _policy_ref(model, e):
    if e["type"] == "resource":
        r = next(r for r in model["resources"] if r["tag"] == e["resource"])
        return "policy:resource:" + r["tag"], r["policy_source"]
    role = next(a["role"] for a in model["actors"] if a["tag"] == e["actor"])
    flow = next(w for w in model["workflows"] if w["tag"] == e["workflow"])
    rules = [r for r in flow["rules"] if
             (r["from"], r["to"], r["action"], r["role"]) ==
             (e["from"], e["to"], e["action"], role)]
    provenance = rules[0]["policy_source"] if len(rules) == 1 else "unknown"
    return "policy:workflow:" + flow["tag"] + ":" + e["action"] + ":" + role, provenance

def assess(model, observations, counterevidence=None):
    """Review evidence, cite exact abstract IDs, and explicitly retain uncertainty."""
    evaluation = application_model.evaluate(model, observations)
    model = application_model.validate_model(model)
    evidence = {e["id"]: e for e in observations}
    outcomes = {r["id"]: r["outcome"] for r in evaluation["results"]}
    notes = _notes([] if counterevidence is None else counterevidence, set(evidence))
    dossiers = []
    for row in evaluation["results"]:
        e = evidence[row["id"]]
        ref, provenance = _policy_ref(model, e)
        classification = row["outcome"]
        controls = _controls(e, observations, outcomes) if classification == "candidate" else []
        conflicts = _contradictions(e, observations, outcomes) if classification == "candidate" else []
        caveats = notes.get(e["id"], [])
        if classification == "candidate":
            if conflicts or caveats:
                tier, explanation = "conflicting_evidence", "Contradictory observation or analyst caveat requires review."
            elif controls:
                tier, explanation = "review_priority", "Verified deny-rule conflict has a matching permitted control."
            else:
                tier, explanation = "preliminary_lead", "Potential contradiction has no matching permitted control."
        elif classification == "inconclusive":
            tier, explanation = "abstain", "Policy or server-side evidence is insufficient."
        else:
            tier, explanation = "expected_behavior", "No contradiction to the declared rule was established."
        citations = [{"ref": ref, "purpose": "policy_rule"},
                     {"ref": "observation:" + e["id"], "purpose": "result"}]
        citations += [{"ref": "observation:" + x, "purpose": "permitted_control"} for x in controls]
        citations += [{"ref": "observation:" + x, "purpose": "conflicting_denial"} for x in conflicts]
        missing = []
        if provenance not in application_model.VERIFIED:
            missing.append("Independently document the expected permission rule.")
        if classification == "candidate" and not controls:
            missing.append("Capture a matching permitted, server-verified control.")
        if conflicts or caveats:
            missing.append("Reconcile contradictory observations or analyst caveats.")
        if tier == "abstain":
            missing.append("Obtain server-side evidence and verified policy provenance.")
        if classification == "candidate":
            missing.append("Human-review authorization, identity, time and actual impact.")
        dossiers.append({
            "observation_id": e["id"], "category": e["type"],
            "classification": classification, "review_tier": tier,
            "hypothesis": "Possible policy contradiction" if classification == "candidate" else "No demonstrated policy contradiction",
            "rationale": explanation, "policy_provenance": provenance,
            "citations": citations, "control_observations": controls,
            "conflicting_observations": conflicts, "counterevidence_codes": list(caveats),
            "benign_alternatives": ALTERNATIVES[e["type"]] if classification == "candidate" else [],
            "missing_verification": missing,
            "confirmed": False, "impact_verified": False,
        })
    counts = {tier: sum(d["review_tier"] == tier for d in dossiers)
              for tier in ("review_priority", "preliminary_lead", "conflicting_evidence",
                           "abstain", "expected_behavior")}
    return {
        "model": model["name"], "total": len(dossiers), "summary": counts,
        "dossiers": dossiers, "confirmed": False, "evidence_only": True,
        "warning": "An evidence-cited lead is not a proven vulnerability. Control observations and fingerprints depend on operator-supplied labels.",
    }

def local_commentary(result):
    """Optional local Ollama commentary cannot alter evidence, citations, or tiers."""
    from . import llm
    if not llm.is_enabled():
        return "Optional local AI commentary disabled."
    counts = result["summary"]
    return llm.local_review({
        "kind": "offline_authorization_dossier",
        "title": "Unverified policy observations",
        "details": "Review: %d; preliminary: %d; contradictory: %d" % (
            counts["review_priority"], counts["preliminary_lead"], counts["conflicting_evidence"]),
        "evidence": "Abstract policy labels and synthetic observation references only.",
        "severity": "Unassessed",
    })
