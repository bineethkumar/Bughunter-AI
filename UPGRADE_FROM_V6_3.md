# Upgrade BugHunt AI v6.3 → v7.0

1. Verify that v6.3 has been merged into `main`. Stop the existing
   application and offline workers.
2. Create and verify an encrypted backup, keep the backup passphrase safe.
3. Pull the reviewed v7.0 release into your local checkout.
4. Install from `requirements.txt` and `requirements-dev.txt` in your
   trusted Python environment.
5. Run all tests: `python -m unittest discover -s tests -q`.
6. Run both release evaluation modes:
   `python -m benchmark.release_runner` and
   `python -m benchmark.release_runner --patched`.
7. Start the **secure localhost launcher**, open `Research evaluation` and
   run the fixed synthetic benchmark. Use the program dropdown to review
   aggregate activity for your manually authorized program.

There are no new database tables and no migration of raw evidence. The new
read-only views intentionally do not store submitted data. All existing
v6.3 case analysis and research sections remain available.

## Operational expectations

- If a program's scope or approval expires, the per-program pulse denies
  access rather than silently treating its counts as current.
- A missing model, research evidence or human review generates a suggested
  next action, not a vulnerability finding.
- The release benchmark has a known missed seeded case (false negative).
  That is deliberate and documented in `RELEASE_EVALUATION_V7.md`.
- Existing optional Ollama commentary is not a verifier or proof of impact.
- Never expose the dashboard publicly; do not use it for unauthorized
  authenticated testing, account replay, or bug-bounty submission automation.
