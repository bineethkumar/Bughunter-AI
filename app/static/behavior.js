'use strict';
/* v4.1: no network target testing; local API only. Text from API is escaped. */
(() => {
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  const pid = () => Number($('behavior-program').value);
  const feedback = (message, isError=false) => {
    const el=$('behavior-feedback'); el.textContent=message; el.classList.toggle('error',isError);
  };
  async function refresh() {
    const sel=$('behavior-program'), saved=sel.value;
    if (!state.programs?.length) return;
    sel.innerHTML=state.programs.map(p=>`<option value="${p.id}" ${p.authorized?'':'disabled'}>${esc(p.name)}</option>`).join('');
    if (state.programs.some(p=>String(p.id)===saved && p.authorized))sel.value=saved;
    await load();
  }
  async function load() {
    if (!pid()) return;
    try {
      const result=await api(`/api/behavior/overview?program_id=${pid()}`);
      $('behavior-summary').textContent=`${result.batches.length} recent event batches · ${result.policies.length} explicitly defined workflow rules`;
      $('behavior-policies').innerHTML=result.policies.length ? `<div class="map-scroll"><table class="data-table"><thead><tr><th>Workflow</th><th>Role</th><th>Transition</th><th>Expected</th></tr></thead><tbody>${result.policies.map(p=>`<tr><td>${esc(p.workflow_name)}</td><td>${esc(p.role_label)}</td><td>${esc(p.action)}: ${esc(p.from_state)} → ${esc(p.to_state)}</td><td>${esc(p.expected)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No workflow policies yet. Session transitions use built-in abstract rules.</div>';
    } catch(err) {feedback(err.message,true);}
  }
  async function importEvents(e) {
    e.preventDefault();
    const file=$('behavior-file').files[0];
    if (!file) return feedback('Choose an abstract JSON fixture first.',true);
    if (file.size>150000) return feedback('File too large. Maximum 150 KB.',true);
    try {
      const json=JSON.parse(await file.text());
      if(!Array.isArray(json.events))throw new Error('Expected JSON with events array.');
      const result=await api('/api/behavior/import',{method:'POST',body:JSON.stringify({
        program_id:pid(),scenario_label:$('behavior-scenario').value.trim(),events:json.events
      })});
      feedback(`${result.accepted} events imported as local abstract records. No live network requests.`);
      await load();
    }catch(err){feedback(err.message,true);}
  }
  async function addRule(e) {
    e.preventDefault();
    const form=e.target;
    const body={program_id:pid()};
    for(const key of ['workflow_name','role_label','action','from_state','to_state','expected','source']) body[key]=form.elements[key].value.trim();
    try {await api('/api/behavior/policies',{method:'POST',body:JSON.stringify(body)});await load();feedback('Workflow expectation saved; this is not a verified application rule.');}
    catch(err){feedback(err.message,true);}
  }
  async function evaluate() {
    try {
      const r=await api(`/api/behavior/evaluate?program_id=${pid()}`,{method:'POST'});
      $('behavior-summary').textContent=`${r.events_evaluated} events · ${r.policy_count} workflow rules · ${r.candidate_count} review candidates · ${r.inconclusive.length} inconclusive`;
      $('behavior-cases').innerHTML=r.candidates.length?r.candidates.map(c=>`<div class="authz-case"><div><strong>Case #${c.case_id} — ${esc(c.check_code.replaceAll('_',' '))}</strong> <span class="authz-state">${esc(c.state)}</span></div>
        <p class="tiny muted">${esc(c.scenario_label)} · ${esc(c.actor_label)} · ${esc(c.action)} · ${esc(c.workflow_name ? c.from_state+' → '+c.to_state:'session')} · ${esc(c.resource_relation)}</p>
        <p>Operator-attested ${esc(c.outcome)} outcome. This is not proof of unauthorized access or a business logic vulnerability.</p>
        <textarea class="input" rows="3" id="behavior-notes-${c.case_id}" maxlength="3000" placeholder="Independent verification: authorized context, observed evidence, limitations and impact"></textarea>
        <div class="authz-case-buttons"><button class="btn btn-outline btn-sm" data-behavior-case="${c.case_id}" data-state="Dismissed">Dismiss</button><button class="btn btn-outline btn-sm" data-behavior-case="${c.case_id}" data-state="Validated">Mark validated</button></div></div>`).join(''):'<div class="empty">No candidate contradictions. This does not establish that the application is secure.</div>';
      feedback(r.disclaimer);
    } catch(err){feedback(err.message,true);}
  }
  async function reviewCase(btn) {
    const caseId=Number(btn.dataset.behaviorCase), notes=$(`behavior-notes-${caseId}`)?.value||'';
    try {
      await api(`/api/behavior/cases/${caseId}/review`,{method:'POST',body:JSON.stringify({program_id:pid(),state:btn.dataset.state,reviewer_notes:notes})});
      await evaluate();feedback(`Case #${caseId} updated; no external bounty submission was made.`);
    }catch(err){feedback(err.message,true);}
  }
  $('behavior-program').addEventListener('change',load);
  $('behavior-refresh').addEventListener('click',refresh);
  $('behavior-import-form').addEventListener('submit',importEvents);
  $('behavior-rule-form').addEventListener('submit',addRule);
  $('behavior-evaluate').addEventListener('click',evaluate);
  $('behavior-cases').addEventListener('click',e=>{const b=e.target.closest('button[data-behavior-case]');if(b)reviewCase(b);});
  $('nav').addEventListener('click',e=>{if(e.target.closest('[data-view="behavior"]'))refresh();});
})();
