'use strict';
/* Offline deterministic authorization reasoning — no URL requests, replay
   or browser credentials. The only POSTs are to localhost BugHunt APIs. */
(() => {
  const el = id => document.getElementById(id);
  if (!el('lab-authz-panel')) return;

  const feedback = (message, error = false) => {
    const node = el('lab-authz-error');
    node.textContent = message;
    node.classList.toggle('error', error);
  };

  async function loadModels() {
    const select = el('lab-authz-model');
    const pid = Number(el('lab-browser-program')?.value || 0);
    const original = select.value;
    select.replaceChildren();
    if (!pid) {
      select.add(new Option('Select an authorized local lab program', ''));
      return;
    }
    const response = await api('/api/application-models?program_id=' + pid);
    const models = response.models || [];
    if (!models.length) {
      select.add(new Option('Save a policy model in Application intelligence first', ''));
      return;
    }
    for (const model of models) {
      select.add(new Option('#' + model.id + ' — ' + model.name, String(model.id)));
    }
    if (models.some(model => String(model.id) === original)) select.value = original;
  }

  function formData(confirm) {
    const program_id = Number(el('lab-browser-program').value);
    const model_id = Number(el('lab-authz-model').value);
    if (!program_id || !model_id) throw Error('Choose an approved local lab and an existing policy model.');
    return {
      program_id,
      model_id,
      observations: JSON.parse(el('lab-authz-observations').value),
      counterevidence: JSON.parse(el('lab-authz-counterevidence').value || '[]'),
      confirm: Boolean(confirm)
    };
  }

  async function run(submit) {
    const button = el(submit ? 'lab-authz-submit' : 'lab-authz-preview');
    const output = el('lab-authz-result');
    feedback('');
    try {
      if (submit && !el('lab-authz-confirm').checked) {
        throw Error('Explicitly acknowledge human validation before saving review leads.');
      }
      const payload = formData(submit);
      button.disabled = true;
      const endpoint = submit ? '/api/lab-browser/authz/submit' : '/api/lab-browser/authz/preview';
      const result = await api(endpoint, {method: 'POST', body: JSON.stringify(payload)});
      output.textContent = JSON.stringify(result, null, 2);
      if (submit) {
        el('lab-authz-confirm').checked = false;
        await refresh();
        toast('Offline leads imported. Validate independently in the Findings inbox.');
      } else {
        toast('Offline authorization evidence reviewed; no data saved.');
      }
    } catch (err) {
      feedback(err.message, true);
    } finally {
      button.disabled = false;
    }
  }

  el('lab-authz-sample').addEventListener('click', async () => {
    try {
      const response = await fetch('/static/lab_authz_demo.json', {cache: 'no-store'});
      if (!response.ok) throw Error('Bundled offline example unavailable');
      const example = await response.json();
      el('lab-authz-observations').value = JSON.stringify(example.observations, null, 2);
      el('lab-authz-counterevidence').value = JSON.stringify(example.counterevidence, null, 2);
      el('lab-authz-confirm').checked = false;
      feedback('Loaded fictional observations, not captured from Juice Shop.');
    } catch (err) { feedback(err.message, true); }
  });
  el('lab-authz-refresh').addEventListener('click', () => loadModels().catch(e => feedback(e.message, true)));
  el('lab-authz-preview').addEventListener('click', () => run(false));
  el('lab-authz-submit').addEventListener('click', () => run(true));
  el('lab-browser-program').addEventListener('change', () => loadModels().catch(e => feedback(e.message, true)));
  el('nav').addEventListener('click', event => {
    if (event.target.closest('[data-view="lab-browser"]'))
      loadModels().catch(e => feedback(e.message, true));
  });
})();
