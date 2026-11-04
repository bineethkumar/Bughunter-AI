# Upgrade v5.5 → v6.0

1. Pause offline schedules and shut down the dashboard and workers.
2. Create a passphrase-protected backup (`python -m app.backup create`) and verify with `python -m app.backup verify`.
3. Update source and dependencies in your virtual environment; keep the existing `data` directory and passphrases.
4. Run `python -m unittest discover -s tests -q`, then start secure localhost mode.
5. Run `python -m app.readiness --strict`; review every failure. The validator is **local-only** and explicitly never approves internet exposure.
6. Resume offline schedules only after checking each program's current automation and scope rules.
