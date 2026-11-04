# Upgrade v5.4 → v5.5

Stop existing workers and dashboard, then back up your research database. Install updated source, launch the app to apply the additive schedules migration, and verify the regression tests. Schedule creation is opt-in: nothing is automatically enabled for existing programs. Start `python -m app.schedule_worker --poll-seconds 60` in a separate process only after you create an authorized offline schedule and review its scope. Live assessment endpoints remain manual-only.
