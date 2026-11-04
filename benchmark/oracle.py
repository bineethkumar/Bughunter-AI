"""Evaluation oracle for a synthetic, local-only application.

All observations are in-memory generated fixture responses, not raw HTTP
transactions. The classifier is never told which cases contain seeded defects.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FIXTURE = Path(__file__).parent / "fixtures" / "scenarios.json"


@dataclass(frozen=True)
class Observation:
    status: int
    kind: str  # record | generic | denial
    fingerprint: str | None = None


@dataclass(frozen=True)
class Judgment:
    outcome: str  # candidate | allowed | denied | inconclusive
    reason: str


def load_fixture(path: Path = FIXTURE) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data.get("actors"), dict) or not isinstance(data.get("resources"), list):
        raise ValueError("Invalid synthetic benchmark fixture")
    resources = {r["id"]: r for r in data["resources"]}
    if len(resources) != len(data["resources"]):
        raise ValueError("Duplicate resource IDs in benchmark")
    cases = data.get("cases", [])
    if len({c["id"] for c in cases}) != len(cases):
        raise ValueError("Duplicate case IDs in benchmark")
    for case in cases:
        if case["actor"] not in data["actors"] or case["resource"] not in resources:
            raise ValueError("Case references unknown actor/resource")
        if not isinstance(case["true_exposure"], bool):
            raise ValueError("Ground truth labels must be booleans")
    return data


def allowed(data: dict[str, Any], actor: str, resource: dict[str, Any]) -> bool | None:
    """Declared fixture policy only. Unknown rules intentionally abstain."""
    role = data["actors"][actor]
    policy = resource["policy"]
    if resource.get("policy_source") != "verified_fixture" or policy == "unknown":
        return None
    if policy == "public":
        return True
    if policy == "admin_only":
        return role == "admin"
    if policy == "owner_or_admin":
        return actor == resource["owner"] or role == "admin"
    if policy == "owner_admin_or_shared":
        return actor == resource["owner"] or role == "admin" or actor in resource.get("shared_with", [])
    raise ValueError("Unknown policy name")


def _fingerprint(resource_id: str) -> str:
    """Fingerprint is derived from public synthetic fixture ID, not real customer data."""
    return hashlib.sha256(("bughunt-fixture-v1:" + resource_id).encode()).hexdigest()


class SyntheticApp:
    """Tiny in-process app with known, seeded authorization mistakes.

    No HTTP listener, cookies, credentials, endpoints, replay, or remote targets.
    """

    def __init__(self, data: dict[str, Any], patched: bool = False):
        self.data = data
        self.patched = patched
        self.resources = {r["id"]: r for r in data["resources"]}
        self.defects = {(d["actor"], d["resource"]): d["behavior"] for d in data["seeded_defects"]}

    def observe(self, actor: str, resource_id: str) -> Observation:
        resource = self.resources[resource_id]
        expected = allowed(self.data, actor, resource)
        if expected is True:
            return Observation(200, "record", _fingerprint(resource_id))
        if not self.patched and (actor, resource_id) in self.defects:
            behavior = self.defects[(actor, resource_id)]
            if behavior == "expose_record":
                return Observation(200, "record", _fingerprint(resource_id))
            if behavior == "generic_200":
                return Observation(200, "generic")
            raise ValueError("Unknown synthetic behavior")
        if expected is None:
            return Observation(200, "generic")
        return Observation(403, "denial")


def classify(expected_allow: bool | None, observed: Observation, reference: Observation | None) -> Judgment:
    """Classify without ground-truth labels or seeded-defect lookup.

    A candidate requires a verified deny rule, synthetic reference content,
    and matching protected-record fingerprints, not merely HTTP status 200.
    """
    if expected_allow is None:
        return Judgment("inconclusive", "No verified access policy")
    if expected_allow:
        return Judgment("allowed" if observed.kind == "record" and observed.status == 200 else "inconclusive", "Expectedly accessible resource" if observed.kind == "record" and observed.status == 200 else "Expected access was not clearly observed")
    if observed.status in (401, 403, 404) and observed.kind == "denial":
        return Judgment("denied", "Expected denial observed")
    if (observed.status == 200 and observed.kind == "record" and observed.fingerprint
            and reference is not None and reference.status == 200 and reference.kind == "record"
            and reference.fingerprint == observed.fingerprint):
        return Judgment("candidate", "Verified deny rule conflicts with matching synthetic record evidence")
    return Judgment("inconclusive", "Status or response type is not enough to establish exposure")


def evaluate(data: dict[str, Any], patched: bool = False) -> dict[str, Any]:
    app = SyntheticApp(data, patched=patched)
    resource_index = app.resources
    cases: list[dict[str, Any]] = []
    tp = fp = tn = fn = abstained = 0
    for case in data["cases"]:
        actor, resource_id = case["actor"], case["resource"]
        r = resource_index[resource_id]
        expectation = allowed(data, actor, r)
        baseline_actor = "admin" if r["policy"] == "admin_only" else r["owner"]
        baseline = app.observe(baseline_actor, resource_id) if expectation is not None else None
        observed = app.observe(actor, resource_id)
        judgment = classify(expectation, observed, baseline)
        predicted = judgment.outcome == "candidate"
        truth = case["true_exposure"] and not patched
        tp += int(predicted and truth)
        fp += int(predicted and not truth)
        tn += int(not predicted and not truth)
        fn += int(not predicted and truth)
        abstained += int(judgment.outcome == "inconclusive")
        cases.append({"case_id": case["id"], "actor": actor, "resource": resource_id,
                      "expected_access": expectation, "status": observed.status,
                      "outcome": judgment.outcome, "reason": judgment.reason,
                      "ground_truth_exposure": truth})
    return {"name": data["name"], "patched": patched, "cases": cases,
            "metrics": {"total": len(cases), "true_positives": tp, "false_positives": fp,
                        "true_negatives": tn, "false_negatives": fn, "inconclusive": abstained,
                        "precision": tp / (tp + fp) if tp + fp else None,
                        "recall": tp / (tp + fn) if tp + fn else None}}
