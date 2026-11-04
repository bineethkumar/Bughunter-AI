"""Evidence-grounded, offline case analysis. Does not classify a case as a proven bug."""
from __future__ import annotations
from . import research

def assess(conn, program_id: int, case_id: int) -> dict:
    case = research.get_case(conn, program_id=program_id, case_id=case_id)
    active = [{"kind": l["source_kind"], "id": l["source_id"]}
              for l in case["links"] if l["exists"]]
    stale = sum(not l["exists"] for l in case["links"])
    sources = sorted(set(x["kind"] for x in active))
    human_notes = [n for n in case["notes"] if n["agent"] == "human"]
    counter = sum(n["note_type"] == "counterevidence" for n in human_notes)
    hypotheses = sum(n["note_type"] == "hypothesis" for n in human_notes)
    human_reviews = sum(n["note_type"] == "review" for n in human_notes)

    if case["state"] == "Closed":
        tier, reason = "Closed", "A human has closed the investigation."
    elif counter:
        tier, reason = "Conflicting evidence", "Human counterevidence needs resolution."
    elif not active:
        tier, reason = "Insufficient context", "No active source references are linked."
    elif stale:
        tier, reason = "Evidence needs refresh", "One or more linked records no longer exist."
    elif len(sources) >= 2 and human_reviews:
        tier, reason = "Review priority", "Several source types are linked and human review notes exist."
    elif len(sources) >= 2:
        tier, reason = "Multiple signals", "Multiple source categories are linked; these may not be independent."
    else:
        tier, reason = "Preliminary lead", "Only one source category is currently linked."

    checks = [
        "Confirm current program scope, eligibility and allowed research methods.",
        "Check whether linked observations are independent or repeat the same event.",
        "Record an explicit expected rule and authoritative policy source.",
        "Review an alternative benign explanation and any counterevidence.",
        "Validate impact independently before considering disclosure.",
    ]
    if "authz_case" in sources:
        checks.insert(2, "Review ownership assumptions and user-role permissions.")
    if "behavior_case" in sources:
        checks.insert(2, "Review session/workflow labels against the documented state model.")
    if stale:
        checks.insert(0, "Replace stale links with current, program-matched evidence.")

    return {
        "case_id":case_id, "program_id":program_id,
        "status":case["state"], "category":case["category"],
        "review_tier":tier, "reason":reason,
        "linked_references":active, "source_classes":sources, "stale_links":stale,
        "human_review_notes":human_reviews, "counterevidence_notes":counter,
        "hypothesis_notes":hypotheses,
        "review_questions":checks,
        "confirmed":False,
        "warning":"A ranked review lead is not a demonstrated vulnerability or exploit chain.",
    }

def local_narrative(summary: dict) -> str:
    """Optional locally hosted text commentary on sanitized structured fields only."""
    from .llm import local_review, is_enabled
    if not is_enabled():
        return "Local AI narrative is disabled; the evidence-grounded summary is still available."
    source_list = ",".join(summary["source_classes"])
    return local_review({
        "kind":"research_case",
        "title":"Evidence review (unverified)",
        "details":f'{summary["category"]}; {summary["review_tier"]}; {summary["reason"]}',
        "evidence":f'Linked source types: {source_list}; stale links: {summary["stale_links"]}; '
                   f'human counterevidence count: {summary["counterevidence_notes"]}',
        "severity":"Unassessed",
    })
