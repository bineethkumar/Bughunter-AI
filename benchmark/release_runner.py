"""BugHunt v7.0 independent synthetic benchmark runner.

Uses deliberately constructed holdout fixtures separate from the earlier
v6.1–v6.3 benchmark. Observations are local JSON, never network responses.
The classifier never receives labels or patch IDs.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

from app import reasoning

FIXTURE = Path(__file__).parent / "fixtures" / "release_holdout.json"
LABELS = {"positive", "negative", "unknown"}


def load_fixture():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("suites"), list):
        raise ValueError("Expected synthetic suite collection")
    if len(data["suites"]) < 2 or len(data["suites"]) > 12:
        raise ValueError("Expected 2–12 independently described evaluation suites")
    names = set()
    for suite in data["suites"]:
        if not isinstance(suite, dict) or set(suite) != {
                "name", "model", "observations", "truth", "patched_ids"}:
            raise ValueError("Malformed evaluation suite")
        name = suite["name"]
        if not isinstance(name, str) or not name or name in names:
            raise ValueError("Suite name must be unique")
        names.add(name)
        if not isinstance(suite["observations"], list):
            raise ValueError("Observations must be an array")
        ids = [e["id"] for e in suite["observations"]]
        if len(set(ids)) != len(ids):
            raise ValueError("Duplicate observation IDs in suite")
        labels = suite["truth"]
        if (not isinstance(labels, dict) or set(ids) != set(labels)
                or any(label not in LABELS for label in labels.values())):
            raise ValueError("Every observation needs a declared ground-truth label")
        patched_ids = suite["patched_ids"]
        if (not isinstance(patched_ids, list) or len(set(patched_ids)) != len(patched_ids)
                or set(patched_ids) != {key for key, value in labels.items()
                                       if value == "positive"}):
            raise ValueError("Every seeded positive requires a patched control")
    return data


def _patch_observations(observations, patched_ids):
    events = copy.deepcopy(observations)
    for event in events:
        if event["id"] not in patched_ids:
            continue
        event["status"] = 403
        if event["type"] == "resource":
            event["kind"] = "denial"
            event.pop("record_fingerprint", None)
            event.pop("reference_fingerprint", None)
        else:
            event["effect"] = "none"
    return events


def run(patched=False):
    data = load_fixture()
    summary = {"true_positives": 0, "false_positives": 0,
               "false_negatives": 0, "true_negatives": 0,
               "unknown_cases": 0, "correct_abstentions": 0,
               "preliminary_leads": 0, "review_priority": 0}
    suite_results = []
    for suite in data["suites"]:
        observations = (_patch_observations(suite["observations"], set(suite["patched_ids"]))
                        if patched else copy.deepcopy(suite["observations"]))
        result = reasoning.assess(suite["model"], observations)
        outcomes = {row["observation_id"]: row for row in result["dossiers"]}
        if set(outcomes) != set(suite["truth"]):
            raise ValueError("Evaluation results do not match supplied observations")
        suite_counts = {key: 0 for key in summary}
        examples = []
        for oid, original_label in suite["truth"].items():
            label = ("negative" if patched and oid in suite["patched_ids"]
                     else original_label)
            tier = outcomes[oid]["review_tier"]
            predicted = tier == "review_priority"
            if tier == "preliminary_lead":
                suite_counts["preliminary_leads"] += 1
            if predicted:
                suite_counts["review_priority"] += 1
            if label == "positive":
                suite_counts["true_positives" if predicted else "false_negatives"] += 1
            elif label == "negative":
                suite_counts["false_positives" if predicted else "true_negatives"] += 1
            else:
                suite_counts["unknown_cases"] += 1
                if tier == "abstain":
                    suite_counts["correct_abstentions"] += 1
            examples.append({"id": oid, "label": label, "tier": tier})
        for key in summary:
            summary[key] += suite_counts[key]
        suite_results.append({"name": suite["name"], "cases": len(observations),
                              "metrics": suite_counts, "results": examples})

    tp, fp, fn, tn = (summary[x] for x in (
        "true_positives", "false_positives", "false_negatives", "true_negatives"))
    summary["precision"] = tp / (tp + fp) if tp + fp else None
    summary["recall"] = tp / (tp + fn) if tp + fn else None
    summary["false_positive_rate"] = fp / (fp + tn) if fp + tn else None
    summary["cases"] = sum(item["cases"] for item in suite_results)
    summary["evaluation_limitations"] = (
        "Hand-authored synthetic holdouts are not independent real-world validation. "
        "Reported precision and recall are for review-priority classification only. "
        "Abstentions and uncorroborated leads are not confirmed vulnerabilities."
    )
    return {"release": "v7.0", "synthetic_only": True, "patched": patched,
            "suites": suite_results, "metrics": summary, "production_ready": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description="BugHunt independent synthetic benchmark")
    parser.add_argument("--patched", action="store_true",
                        help="Turn off the seeded defects in local fixture observations")
    parser.add_argument("--json", action="store_true", help="Output full JSON report")
    args = parser.parse_args(argv)
    report = run(args.patched)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(json.dumps({"suites": len(report["suites"]),
                          "patched": report["patched"], "metrics": report["metrics"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
