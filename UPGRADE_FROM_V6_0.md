# Upgrade from v6.0 to the v6.1 evaluation milestone

This first v6.1 milestone adds a **standalone offline authorization benchmark**. It does not migrate databases or change existing live assessment behavior.

1. Review the PR's new `benchmark/` module and synthetic fixtures.
2. In the cloned project root, run `python -m unittest discover -s tests -q` using the existing environment.
3. Run `python -m benchmark.runner` to inspect synthetic allow, deny, candidate, and inconclusive outcomes.
4. Run `python -m benchmark.runner --patched` to verify that correcting the seeded defects removes all candidates.
5. Do not point this evaluation harness at bounty programs; it makes **zero network requests** and has no credential or traffic-replay capability.

The precision/recall results are meaningful only for the included synthetic benchmark. Future milestones should add independent ground-truth datasets, reproducibility evaluation, and human policy review before considering live integrations.
