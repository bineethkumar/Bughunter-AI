'use strict';
/* v7.0 local research and synthetic release evaluation UI.
   Read-only. No browser requests to external targets or active account replay. */
(() => {
  const el = id => document.getElementById(id);
  if (!el('view-evaluation')) return;

  const notify = (message, error=false) => {
    const feedback = el('ev-feedback');
    feedback.textContent = message;
    feedback.classList.toggle('error', error);
  };

  async function loadPrograms() {
    const response = await api('/api/programs');
    const selected = el('ev-program');
    const current = selected.value;
    selected.replaceChildren();
    for (const program of response) {
      if (!program.authorized) continue;
      const option = document.createElement('option');
      option.value = String(program.id);
      option.textContent = program.name;
      selected.append(option);
    }
    if ([...selected.options].some(option => option.value === current)) {
      selected.value = current;
    }
    el('ev-pulse-output').textContent = 'Choose Refresh program review to see the current counts.';
    notify('Local program summary available. Synthetic evaluation never accesses bounty targets.');
  }

  el('ev-benchmark').addEventListener('click', async () => {
    try {
      const patched = el('ev-patched').checked;
      const report = await api('/api/release/benchmark?patched='+(patched?'true':'false'));
      const metrics = report.metrics;
      const overview = {
        release: report.release,
        synthetic_only: report.synthetic_only,
        production_ready: report.production_ready,
        patched: report.patched,
        suites: report.suites.map(item => ({name:item.name,cases:item.cases})),
        metrics
      };
      el('ev-benchmark-output').textContent = JSON.stringify(overview,null,2);
      notify('Synthetic evaluation completed; these scores do not prove real-world vulnerability discovery.');
    } catch (error) {
      notify(error.message,true);
    }
  });

  el('ev-pulse').addEventListener('click', async () => {
    try {
      const pid = Number(el('ev-program').value);
      if (!pid) throw Error('Select an authorized program');
      const result = await api('/api/release/program?program_id='+pid);
      el('ev-pulse-output').textContent = JSON.stringify(result,null,2);
      notify('Offline research activity summarized. Human confirmations remain unverified.');
    } catch (error) {
      notify(error.message,true);
    }
  });

  el('nav').addEventListener('click', event => {
    if (event.target.closest('[data-view="evaluation"]')) {
      loadPrograms().catch(error => notify(error.message,true));
    }
  });
})();
