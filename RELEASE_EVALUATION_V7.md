# BugHunt AI v7.0 — Independent Synthetic Evaluation

## What this release actually evaluates

The `benchmark/fixtures/release_holdout.json` file defines **two separately
authored, fictional application scenarios**, with independent policy models,
observations, ground-truth labels and patched-control IDs. They are separate
from the earlier v6.1–v6.3 fixtures, but are still authored synthetic data,
not real-world independent field validation.

The deterministic `app.reasoning` reviewer receives **only policy models and
abstract observations**. The benchmark runner retains ground truth and uses
it strictly for scoring afterward. It never sends HTTP requests.

## Run the release checks

```bash
python -m unittest discover -s tests -q
python -m benchmark.release_runner
python -m benchmark.release_runner --patched
python -m benchmark.release_runner --json
```

The unpatched fixture contains 26 observations across two local scenarios:
four known seeded policy violations, legitimate shared/public access,
denials, ambiguous responses and unverified policy.

The review-priority rule is intentionally conservative: matching verified
policy contradiction **plus** a matching permitted control observation.
In this particular fixture it prioritizes three of four seeded positives,
has zero review-priority false positives against the 17 labeled negatives,
and leaves one true exposure as a preliminary lead because a control is
missing. Five ambiguous/unknown cases are correctly abstained.

**These are hand-authored, in-sample release-test figures**, not estimates
of field accuracy. A separate external evaluation using independently
collected authorized data, adjudicated by reviewers blind to predictions,
would be needed before discussing real-world performance.

### Metric definitions

- True positive: labeled seeded violation receives `review_priority`.
- False negative: labeled seeded violation does *not* receive priority,
  including one `preliminary_lead`. Therefore recall is not inflated.
- False positive: labeled negative incorrectly receives priority.
- Correct abstention: an unknown/ambiguous label receives `abstain`.
- Patched suite: seeded defects are replaced with explicit denial observations.
- Precision and recall may be null when no positive prediction/truth exists.

## Integrated local dashboard

`Research evaluation` provides two **read-only** capabilities:

1. `GET /api/release/benchmark?patched=false` — fixed packaged benchmark.
   It cannot accept URLs, credentials, external fixtures or network targets.
2. `GET /api/release/program?program_id=N` — aggregate research-workflow
   counts (models, review cases, investigations, imported artifacts and
   manually marked findings). It enforces an authorized program and current
   policy review before reading those counts.

The research pulse measures **activity, not discovered or confirmed bugs**.
No raw evidence bodies, cookies, access tokens, or personal records are copied
into its response. Adding a new workspace does not change the security
boundaries of the existing ones.

## What v7.0 does NOT mean

Not a production-safe public deployment, multi-tenant service, autonomous
IDOR/logic bug hunter, verification of real customer data access, trusted
external penetration test, nor a guarantee of bounty payment. The app is
local-first and must remain localhost only. Evidence-backed agent suggestions
require independent human verification and program-specific permission.
