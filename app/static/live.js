'use strict';
// Live runs are only started by the operator. No page-load scanner, timer-driven
// target calls, or auto-submission. All controls use the existing authenticated-
// local-only backend and rely on server-side approval and scope rechecks.
function selectedLiveProgram(){
  const id=Number($('#live-program')?.value||0);
  return (state.programs||[]).find(p=>p.id===id);
}
function liveReady(p){
  return !!(p&&p.authorized&&p.live_approved&&!p.policy_due&&p.automation_policy==='Permitted'&&p.platform!=='Local Demo');
}
function renderLive(){
  const select=$('#live-program');if(!select)return;
  const previous=select.value;
  const choices=(state.programs||[]).filter(p=>p.platform!=='Local Demo');
  const wanted=choices.map(p=>p.id).join(',');
  if(select.dataset.choices!==wanted){
    select.innerHTML=choices.map(p=>`<option value="${p.id}">${esc(p.name)} · ${esc(p.platform)}</option>`).join('')||'<option value="">No real programs configured</option>';
    select.dataset.choices=wanted;
    if(choices.some(p=>String(p.id)===previous))select.value=previous;
  }
  const p=selectedLiveProgram();
  const ready=liveReady(p);
  $('#live-run-button').disabled=!ready;
  const status=$('#live-program-status');
  const actions=$('#live-policy-actions');
  if(!p){
    status.innerHTML='<div class="notice">Create a program under <b>Programs</b>, verify its scope, and review its current testing rules.</div>';
    actions.innerHTML='';
  }else{
    const restrictions=[];
    if(!p.authorized)restrictions.push('Program needs policy reauthorization');
    if(p.policy_due)restrictions.push('Program policy recheck due');
    if(p.automation_policy!=='Permitted')restrictions.push('Automation is '+(p.automation_policy||'Unknown'));
    if(!p.live_approved)restrictions.push('Live approval not recorded');
    status.innerHTML=`<div class="live-status-header"><span class="${ready?'state-ok':'state-off'}">● ${ready?'Approved for a bounded run':'Not yet eligible'}</span></div>`+
      `<div class="tiny muted">Allowed: ${esc((p.allowed_hosts||[]).join(', '))}</div>`+
      (p.excluded_hosts?.length?`<div class="tiny muted">Excluded: ${esc(p.excluded_hosts.join(', '))}</div>`:'')+
      `<div class="tiny muted" style="margin-top:7px">Program automation: <b>${esc(p.automation_policy)}</b> · Last review: ${esc(p.policy_checked_at||'not recorded')}</div>`+
      (restrictions.length?`<p class="tiny live-restrictions">${restrictions.map(esc).join(' · ')}</p>`:'')+
      (p.policy_url?`<a href="${esc(p.policy_url)}" target="_blank" rel="noopener noreferrer" class="tiny">Open official program rules ↗</a>`:'<p class="tiny">No policy URL recorded</p>');
    actions.innerHTML=`<button type="button" class="btn btn-outline btn-sm" data-policy-review="${p.id}">Review current rules</button> `+
      (p.live_approved?`<button type="button" class="btn btn-outline btn-sm" id="live-revoke">Revoke live approval</button>`:
        `<button type="button" class="btn btn-primary btn-sm" id="live-approve" ${p.authorized&&!p.policy_due&&p.automation_policy==='Permitted'?'':'disabled'}>Approve read-only live runs</button>`);
    $('#live-approve')?.addEventListener('click',()=>liveApprovalDialog(p));
    $('#live-revoke')?.addEventListener('click',()=>revokeLiveApproval(p));
  }
  const rows=(state.liveRuns||[]);
  $('#live-runs-list').innerHTML=rows.length?`<table class="data-table"><thead><tr><th>Run / Target</th><th>Program</th><th>Status</th><th>Requests</th><th>Candidate findings</th><th>Started</th></tr></thead><tbody>${rows.map(r=>`<tr class="row-link" data-live-run="${r.id}"><td><div class="table-title">#${r.id} · ${esc(r.seed_url)}</div><div class="table-sub">Depth ${r.depth} · Max ${r.request_limit} GET requests</div></td><td>${esc(r.program_name)}</td><td>${esc(r.status)}</td><td>${r.requests_made}</td><td>${r.findings_created}</td><td class="nowrap">${friendly(r.started_at)}</td></tr>`).join('')}</tbody></table>`:'<div class="empty">No live requests have been made. Check permissions and create a small, single-run plan to begin.</div>';
}
function liveApprovalDialog(p){
  showModal(modalHeading('Approve live read-only reviews','Manual confirmation for this program; not a blanket scanning authorization')+
   `<div class="notice"><strong>${esc(p.name)}</strong><p>Only proceed if the current program brief explicitly allows this form of automation. The app does not verify the external policy.</p>Allowlisted hosts: ${esc((p.allowed_hosts||[]).join(', '))}<p class="tiny">Allowed mode: public HTTPS GET-only, low-volume, robots compliant, no authentication or exploitation.</p></div>`+
   `<form id="live-approval-form"><div class="field"><label>What rules did you check, and what testing is explicitly allowed?</label><textarea class="input" id="live-approval-note" minlength="30" rows="5" maxlength="1000" required placeholder="I reviewed the latest program brief. It permits low-volume read-only GET requests to the selected public hosts, with no authentication or state-changing operations."></textarea></div>`+
   `<label class="drawer-check"><input type="checkbox" id="live-approval-confirm" required/> I independently checked the official rules and accept responsibility for staying within scope.</label><div id="live-approval-error" class="error"></div><div class="form-actions"><button type="button" class="btn btn-outline" data-close-modal>Cancel</button><button type="submit" class="btn btn-primary">Record live approval</button></div></form>`);
  $('#live-approval-form').addEventListener('submit',async e=>{
    e.preventDefault();try{
      await api(`/api/programs/${p.id}/live-approval`,{method:'POST',body:JSON.stringify({approved:true,note:$('#live-approval-note').value})});
      closeModal();await refresh();toast('Live approval recorded for this program');
    }catch(err){$('#live-approval-error').textContent=err.message}
  });
}
async function revokeLiveApproval(p){
  // Revocation is always available; it stops further requests between pages.
  if(!window.confirm(`Revoke live approval for ${p.name}? Any current run will stop before its next page.`))return;
  try{
    await api(`/api/programs/${p.id}/live-approval`,{method:'POST',body:JSON.stringify({approved:false,note:'Operator revoked live testing approval for this program.'})});
    await refresh();toast('Live approval revoked');
  }catch(e){toast(e.message,true)}
}
function liveRunDetails(id){
  showModal(modalHeading(`Live review #${Number(id)}`,'Sanitized request log; raw page bodies and secrets are not persisted')+
    '<div id="live-run-details">Loading read-only run record…</div>');
  api(`/api/live/runs/${Number(id)}`).then(r=>{
    const output=$('#live-run-details');if(!output)return;
    output.innerHTML=`<div class="digest-grid"><div class="digest-stat"><b>${r.requests_made}</b><small>HTTPS requests</small></div><div class="digest-stat"><b>${r.artifacts_created}</b><small>Evidence records</small></div><div class="digest-stat"><b>${r.findings_created}</b><small>New candidates</small></div><div class="digest-stat"><b>${esc(r.status)}</b><small>Run status</small></div></div>`+
      `<h3 style="margin-top:20px">Visited paths</h3><div class="live-path-list">${r.pages.map(page=>`<div><b>${esc(page.path)}</b> <span>${Number(page.status)} · ${esc(page.type)}</span></div>`).join('')||'No pages visited.'}</div>`+
      (r.errors.length?`<h3 style="margin-top:20px">Warnings</h3><div class="notice">${r.errors.map(x=>`<p>${esc(x)}</p>`).join('')}</div>`:'')+
      `<p class="tiny muted">Scope, robots rules and program approval are rechecked between requests. These observations are not confirmed vulnerabilities.</p>`;
  }).catch(e=>{const output=$('#live-run-details');if(output)output.textContent=e.message});
}
$('#live-program').addEventListener('change',renderLive);
$('#live-refresh').addEventListener('click',async()=>{await refresh();toast('Live run history refreshed')});
$('#live-form').addEventListener('submit',async e=>{
  e.preventDefault();$('#live-error').textContent='';
  const p=selectedLiveProgram();if(!liveReady(p)){$('#live-error').textContent='Current program is not eligible for a live run.';return}
  const payload={program_id:p.id,seed_url:$('#live-seed').value,request_limit:Number($('#live-budget').value),depth:Number($('#live-depth').value),confirmed:$('#live-confirm').checked};
  const button=$('#live-run-button');button.disabled=true;
  try{
    const res=await api('/api/live/runs',{method:'POST',body:JSON.stringify(payload)});
    $('#live-confirm').checked=false;await refresh();toast(`Run #${res.run_id} created. Review the activity log for its results.`);
  }catch(err){$('#live-error').textContent=err.message;toast(err.message,true)}
  finally{button.disabled=!liveReady(selectedLiveProgram())}
});
document.addEventListener('click',e=>{
  const r=e.target.closest('[data-live-run]');if(r)liveRunDetails(Number(r.dataset.liveRun));
});
// Client polling reads only our localhost run-history API; never triggers scans.
setInterval(()=>{if(state.view==='live' && (state.liveRuns||[]).some(r=>['Queued','Running'].includes(r.status))) refresh()},6000);
if(state.summary)renderLive();
