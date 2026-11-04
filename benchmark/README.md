# BugHunt v6.1 — Offline Authorization Oracle Benchmark

This is a reproducible **synthetic** authorization-differential evaluation harness. It executes no network requests, uses no real session cookies, does not replay traffic against websites, and includes no credentials. It is intentionally separate from the active live-review engine.

## Run locally (Python 3.11+; no dependencies)

```bash
python -m benchmark.runner
python -m benchmark.runner --patched
python -m benchmark.runner --json
python -m unittest benchmark.tests.test_oracle -v
```

## What it tests

The in-process `SyntheticApp` represents fictional accounts and fictional resources. The input file `fixtures/scenarios.json` documents expected ownership rules, permitted sharing, intentionally faulty cases, and separate ground-truth labels. The classifier is **not given the labels or defect list**; these are used only to measure detection quality afterward.

The oracle classifies an exposure candidate only when the user-defined fixture says **deny**, the observed response is a structured record success, and its fingerprint matches the authorized synthetic owner's baseline. Otherwise it records allowed, denied, or inconclusive. `200 OK` and UI-only responses do not prove an IDOR.

## Current benchmark results

The included synthetic fixture has 13 cases, two deliberately seeded record exposures, and one intentionally misleading generic-200 response. It is designed to exercise the partial oracle; high scores on this fixture **do not predict real-world performance**.

## Next validation work

Add independent fixture sets from multiple controlled application designs, negative cases involving sharing/caching and access revocation, trace normalization, and adjudication by someone other than the rule author. Do not use this evaluation harness to perform live cross-account replay or send cookies to remote targets.


## v6.2 — Application model benchmark
Run python -m benchmark.application_runner to classify 17 independently labeled synthetic observations including two seeded policy contradictions. Truth labels are used after classification only. Synthetic success does not measure real-world bounty performance.
