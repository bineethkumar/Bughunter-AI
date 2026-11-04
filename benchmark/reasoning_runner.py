"""Offline v6.3 reasoning evaluation, based entirely on synthetic known-truth data."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
from app import reasoning

FIXTURE = Path(__file__).parent / "fixtures" / "application_scenarios.json"

def run(patched=False):
    scenario = json.loads(FIXTURE.read_text(encoding="utf-8"))
    events = copy.deepcopy(scenario["observations"])
    for e in events:
        if e["id"] == "a_owner":
            e["record_fingerprint"] = "a" * 64
        if patched and e["id"] == "b_private_leak":
            e.update({"status":403,"kind":"denial"})
            e.pop("record_fingerprint", None)
            e.pop("reference_fingerprint", None)
        if patched and e["id"] == "b_approve_unexpected":
            e.update({"status":403,"effect":"none"})
    result = reasoning.assess(scenario["model"], events)
    predicted = {d["observation_id"] for d in result["dossiers"]
                 if d["review_tier"] == "review_priority"}
    truth = set() if patched else set(scenario["truth"])
    result["benchmark"] = {
        "cases": len(events), "seeded_defects": len(truth),
        "true_positives": len(truth & predicted),
        "false_positives": len(predicted - truth),
        "false_negatives": len(truth - predicted),
        "abstentions": result["summary"]["abstain"],
        "limitation": "In-sample synthetic test only; not evidence of real-world precision.",
    }
    return result

def main(argv=None):
    parser = argparse.ArgumentParser(description="Synthetic offline dossier evaluation")
    parser.add_argument("--patched", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = run(args.patched)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps(result["summary"], indent=2))
        print(json.dumps(result["benchmark"], indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
