'use strict';
/* v4.0: explicit, human-authored authorization expectations + offline observations.
   Nothing in this view launches network security tests or marks vulnerabilities confirmed. */
(() => {
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  let selectedMap = null;
  let selectedEvaluation = null;
  function feedback(message, error=false) {
    const node = $('authz-feedback'); if (!node) return;
    node.textContent = message; node.classList.toggle('error', error);
  }
  async function populate() {
    const selector = $('authz-program');
    if (!selector || !state.programs?.length) return;
    const saved = selector.value;
    selector.innerHTML = state.programs.map(p=>`<option value="${p.id}" ${p.authorized?'':'disabled'}>${esc(p.name)}</option>`).join('');
    if (state.programs.some(p=>String(p.id)===saved && p.authorized)) selector.value=saved;
    await chooseProgram();
  }
  async function chooseProgram() {
    const pid = Number($('authz-program').value);
    if (!pid) return;
    try {
      selectedMap = await api(`/api/app-map?program_id=${pid}`);
      const routes = selectedMap.routes || [];
      $('authz-route').innerHTML = routes.map((r,i)=>`<option value="${i}">${esc(r.method)} ${esc(r.host)}${esc(r.route)}</option>`).join('');
      $('authz-route').disabled = routes.length===0;
      if (selectedMap.role_labels.length && !$('authz-role').value.trim())
        $('authz-role').value=selectedMap.role_labels[0];
      await refreshPolicies();
      selectedEvaluation=null;
      $('authz-results').innerHTML='<div class="empty">Save policy expectations and select Evaluate offline.</div>';
      feedback(routes.length ? `Loaded ${routes.length} coarse routes. Choose a role and resource relationship.` : 'Import mapped HAR observations first using Application map.');
    } catch(err) { feedback(err.message,true); }
  }
  async function refreshPolicies() {
    const pid=Number($('authz-program').value);
    const rules=await api(`/api/authz/policies?program_id=${pid}`);
    $('authz-policies').innerHTML = rules.length ? `<div class="map-scroll"><table class="data-table"><thead><tr><th>Route</th><th>Role / relationship</th><th>Expected</th><th>Policy source</th></tr></thead><tbody>${rules.map(p=>`<tr><td>${esc(p.method)} ${esc(p.host)}<div class="table-sub">${esc(p.route_template)}</div></td><td>${esc(p.role_label)} · ${esc(p.resource_relation)}</td><td>${esc(p.expectation)}</td><td>${esc(p.policy_source)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No explicit access policies have been added.</div>';
  }
  async function savePolicy(e) {
    e.preventDefault();
    const route = selectedMap?.routes?.[Number($('authz-route').value)];
    if (!route) return feedback('Choose an observed route first.',true);
    try {
      const body = {
        program_id:Number($('authz-program').value),host:route.host,
        route_template:route.route,method:route.method,
        role_label:$('authz-role').value.trim(),
        resource_relation:$('authz-relation').value,
        expected:$('authz-expectation').value,
        policy_source:$('authz-source').value
      };
      await api('/api/authz/policies',{method:'POST',body:JSON.stringify(body)});
      await refreshPolicies();
      feedback('Policy saved. This is a declared expectation, not a verified application rule.');
    } catch(err){feedback(err.message,true);}
  }
  async function evaluate() {
    try {
      selectedEvaluation = await api(`/api/authz/evaluate?program_id=${Number($('authz-program').value)}`,{method:'POST'});
      const result=selectedEvaluation;
      $('authz-metrics').textContent = `${result.rules_count} rules · ${result.candidate_count} candidates · ${result.inconclusive.length} inconclusive observations · ${result.unobserved_rules} rules without matching observations`;
      $('authz-results').innerHTML = result.candidates.length ? result.candidates.map(c=>`<div class="authz-case">
        <div><strong>Case #${c.case_id} — Potential policy contradiction</strong> <span class="authz-state">${esc(c.state)}</span></div>
        <div class="tiny muted">${esc(c.method)} ${esc(c.host)}${esc(c.route)} · ${esc(c.role_label)} · ${esc(c.resource_relation)} · ${esc(c.samples)} samples</div>
        <p>Expected <b>${esc(c.expected)}</b>, observed <b>HTTP ${c.status}</b> (${esc(c.content_class)}). This is not proof of unauthorized data access.</p>
        <label class="tiny" for="authz-notes-${c.case_id}">Independent reviewer evidence (required to validate)</label>
        <textarea class="input" rows="3" id="authz-notes-${c.case_id}" maxlength="3000" placeholder="Describe authorized independent validation, observed contents, limitations, and impact."></textarea>
        <div class="authz-case-buttons"><button type="button" class="btn btn-outline btn-sm" data-authz-case="${c.case_id}" data-state="Dismissed">Dismiss</button><button type="button" class="btn btn-outline btn-sm" data-authz-case="${c.case_id}" data-state="Validated">Mark independently validated</button></div>
      </div>`).join('') : '<div class="empty">No suspicious policy/JSON status contradictions found. This does not prove the application is secure.</div>';
      feedback(result.disclaimer);
    } catch(err) {feedback(err.message,true);}
  }
  async function reviewCase(button) {
    const caseId=Number(button.dataset.authzCase);
    const state=button.dataset.state;
    const notes=$(`authz-notes-${caseId}`)?.value||'';
    try {
      await api(`/api/authz/cases/${caseId}/review`,{method:'POST',body:JSON.stringify({
        program_id:Number($('authz-program').value),state,reviewer_notes:notes
      })});
      await evaluate();
      feedback(`Case #${caseId} updated to ${state}. No bounty report was submitted.`);
    } catch(err){feedback(err.message,true);}
  }
  $('authz-form').addEventListener('submit',savePolicy);
  $('authz-program').addEventListener('change',chooseProgram);
  $('authz-evaluate').addEventListener('click',evaluate);
  $('authz-refresh').addEventListener('click',populate);
  $('authz-results').addEventListener('click',event=>{
    const btn=event.target.closest('button[data-authz-case]');if(btn)reviewCase(btn);
  });
  $('nav').addEventListener('click',event=>{
    if (event.target.closest('[data-view="authz"]')) populate();
  });
})();
