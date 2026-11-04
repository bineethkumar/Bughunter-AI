# BugHunt AI v6.2 — Application Intelligence

1. Stop the localhost server and offline worker; create and verify an encrypted SQLite backup.
2. Merge this PR, then pull main. Run `python -m pip install -r requirements.txt -r requirements-dev.txt`.
3. Start BugHunt using the secure localhost launcher. Select **Application intelligence**, click **Load synthetic example**, save a model, and evaluate it.
4. Run `python -m benchmark.application_runner` and `python -m unittest discover -s tests -q`.

This release adds program-scoped, policy-revision-bound application models and an additive SQLite migration. It stores abstract models, not imported observations or credentials. When scope changes, re-create your model after checking current program rules.

No live session replay, token handling, network scanning, or automatic bounty reporting is added. Results are unverified leads, and the 17-case synthetic benchmark does not predict real-world detection accuracy. Keep the app on localhost; it is not a production-hosted multi-user service.
