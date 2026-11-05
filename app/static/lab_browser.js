'use strict';
// An explicitly started local Juice Shop observation run. No browser traffic
// occurs during page load or refresh, and no URL or credentials are accepted.
(() => {
  const $lab = id => document.getElementById(id);

  function eligibleLabPrograms() {
    return (state.programs || []).filter(p =>
      p.platform === 'Internal lab' &&
      p.authorized && !p.policy_due &&
      p.automation_policy === 'Permitted' &&
      JSON.stringify(p.allowed_hosts || []) === '["127.0.0.1"]' &&
      !(p.excluded_hosts || []).includes('127.0.0.1')
    );
  }

  function updateLabPrograms() {
    const select = $lab('lab-browser-program');
    if (!select) return;
    const chosen = select.value;
    const items = eligibleLabPrograms();
    select.replaceChildren();
    if (!items.length) {
      select.add(new Option('No eligible local lab programs', ''));
    } else {
      for (const p of items) select.add(new Option(p.name, String(p.id)));
      if (items.some(p => String(p.id) === chosen)) select.value = chosen;
    }
    $lab('lab-browser-start').disabled = items.length === 0;
  }

  async function checkLabEngine() {
    const status = $lab('lab-browser-status');
    status.textContent = 'Checking local browser package…';
    try {
      const result = await api('/api/lab-browser/status');
      status.textContent = result.available
        ? 'Browser engine package is installed. Target fixed to ' + result.target +
          '. Start Juice Shop locally before launching.'
        : 'Browser engine not installed in BugHunt’s Python environment. Follow setup instructions in the BugHunt-LiveBrowser repository.';
    } catch (err) {
      status.textContent = 'Status unavailable: ' + err.message;
    }
  }

  async function launchLab(e) {
    e.preventDefault();
    const id = Number($lab('lab-browser-program').value);
    const error = $lab('lab-browser-error');
    const output = $lab('lab-browser-output');
    const button = $lab('lab-browser-start');
    error.textContent = '';
    if (!id || !$lab('lab-browser-confirm').checked) {
      error.textContent = 'Select an approved local lab and confirm your ownership.';
      return;
    }
    button.disabled = true;
    output.textContent = 'Launching a disposable lab browser and gathering read-only observations…';
    try {
      const data = await api('/api/lab-browser/run', {
        method: 'POST',
        body: JSON.stringify({
          program_id: id, max_pages: Number($lab('lab-browser-pages').value), confirm: true
        }),
      });
      output.textContent = JSON.stringify({
        artifact_id: data.artifact_id,
        pages_observed: data.pages_observed,
        informational_signals: data.signals_observed,
        new_review_items: data.findings_created,
        deduplicated: data.duplicates,
        pages: data.pages,
        human_validation_required: true,
        reminder: 'These informational signals are not confirmed vulnerabilities.'
      }, null, 2);
      $lab('lab-browser-confirm').checked = false;
      await refresh();
      toast('Local lab observations saved. Review any candidates in Findings.');
    } catch (err) {
      error.textContent = err.message;
      output.textContent = 'No lab results were saved.';
    } finally {
      updateLabPrograms();
    }
  }

  $lab('lab-browser-form').addEventListener('submit', launchLab);
  $lab('lab-browser-check').addEventListener('click', checkLabEngine);
  $lab('lab-browser-findings').addEventListener('click', () => go('findings'));
  $lab('nav').addEventListener('click', e => {
    if (e.target.closest('[data-view="lab-browser"]')) {
      updateLabPrograms();
      checkLabEngine();
    }
  });

  const precedingRefresh = refresh;
  refresh = async (...args) => {
    await precedingRefresh(...args);
    updateLabPrograms();
  };
  updateLabPrograms();
})();
