# Upgrade v6.2 to v6.3 — Evidence-grounded research dossiers

v6.3 adds an offline analysis endpoint and dashboard review controls. Existing programs,
application models and SQLite data remain intact; there is no schema migration.

## Steps

1. Create and verify an encrypted backup, then stop the local worker and dashboard.
2. Pull the updated main branch after merging PR, and install existing requirements.
3. Run: python -m unittest discover -s tests -q
4. Run: python -m benchmark.reasoning_runner
5. Run: python -m benchmark.reasoning_runner --patched
6. Launch the secure localhost dashboard. In Application model, load the synthetic
   example, save it, and select Build research dossier.

## Research result tiers

- review_priority: verified deny rule and a matching permitted control observation.
- preliminary_lead: rule contradiction without a matching permitted control.
- conflicting_evidence: another denial or analyst counterevidence needs review.
- abstain: unknown policy or insufficient server-side evidence.
- expected_behavior: no contradiction demonstrated.

Evidence citations use abstract observation IDs and declared policy references.
Optional counterevidence uses a list of objects with observation_id and code.
Allowed codes: sharing_may_apply, delegation_may_apply, cached_response_possible,
identity_mismatch_possible, policy_changed, independent_denial_observed.
No freeform narrative, cookies, tokens, URLs, raw requests, or customer data.

The HTTP endpoint is POST /api/application-models/{model_id}/reason?program_id=N.
All observations are processed in memory; the server only logs an aggregate count.
The optional Ollama commentary is explicitly unverified and cannot change tiers.

## Boundaries

This is not live request replay, automated vulnerability discovery, or a proof
of actual impact. Fingerprints and server verification are operator attestations.
The in-sample synthetic benchmark does not establish real-world precision.
Do not deploy the local dashboard publicly.
