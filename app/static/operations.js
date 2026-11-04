'use strict';
// Enhancements to the local v1 dashboard. Values from API are escaped by app.js.
function renderOps(){
  const clusters=state.correlations||[];
  $('#correlations-list').innerHTML=clusters.map(g=>`<div class="panel cluster-card"><div class="panel-eyebrow">${esc(g.program_name)}</div><h3>${esc(g.host)}</h3><p>${esc(g.category)}</p><div class="cluster-stats"><span>${g.count} independent signals</span><span>${g.unreviewed} need review</span></div><div class="cluster-ids">${g.findings.map(id=>`<button class="btn btn-outline btn-sm" data-open="${id}">#${id}</button>`).join('')}</div></div>`).join('') || '<div class="panel empty">No multi-signal groups yet. Import and analyze authorized evidence to populate this view.</div>';
  const s=state.settings||{};
  $('#setting-auto').checked=Boolean(s.auto_process);
  $('#setting-watch').checked=Boolean(s.watch_inbox);
  $('#setting-notifications').checked=Boolean(s.notify_on_new);
  $('#setting-days').value=String(s.policy_review_days||30);
  const digest=state.digest||{};
  $('#operations-digest').innerHTML=`<div class="digest-grid">${[
      ['Review queue',digest.new_candidates||0], ['Confirmed',digest.confirmed||0],
      ['Evidence queued',digest.queued||0], ['Policy rechecks due',digest.policy_due||0],
      ['Unread alerts',digest.unread||0], ['Drafts',digest.report_drafts||0]
    ].map(([name,value])=>`<div class="digest-stat"><b>${value}</b><small>${esc(name)}</small></div>`).join('')}</div>`;
  $('#runs-table').innerHTML=(state.runs||[]).slice(0,12).map(r=>`<div class="run-item"><div><strong>${esc(r.trigger_kind)} run · #${r.id}</strong><small>${friendly(r.created_at)}</small></div><div class="run-counts">${r.processed} reviewed · ${r.created} new · ${r.duplicates} duplicate${r.blocked?' · '+r.blocked+' deferred/blocked':''}</div></div>`).join('')||'<div class="empty">No agent runs recorded yet.</div>';
  $('#notifications-list').innerHTML=(state.notifications||[]).map(n=>`<div class="notification-row ${n.is_read?'is-read':''}"><div class="notice-icon">${n.kind==='policy'?'!':'◉'}</div><div class="notification-main"><strong>${esc(n.title)}</strong><p>${esc(n.description)}</p><small>${friendly(n.created_at)}</small></div><div class="notification-actions">${n.finding_id?`<button class="btn btn-outline btn-sm" data-open="${n.finding_id}">View finding</button>`:''}${n.is_read?'':`<button class="btn btn-outline btn-sm" data-notification-read="${n.id}">Mark read</button>`}</div></div>`).join('')||'<div class="empty">No notifications. New findings and policy reminders will appear here.</div>';
  $$('.program-card').forEach((card,i)=>{
    const p=state.programs[i];if(!p)return;
    const footer=document.createElement('div');footer.className='program-actions';
    footer.innerHTML=`${p.policy_due?'<span class="pill-warning">Policy review due</span>':''}<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-outline btn-sm" data-program-edit="${p.id}">Edit scope</button><button class="btn btn-outline btn-sm" data-policy-review="${p.id}">${p.authorized?'Review current rules':'Reauthorize program'}</button></div>`;
    card.appendChild(footer);
  });
}
function policyReviewDialog(id){
  const p=state.programs.find(x=>x.id===Number(id));if(!p)return;
  showModal(modalHeading('Reattest program policy','Read current official scope and restrictions before continuing')+
   `<div class="notice"><b>${esc(p.name)}</b><br>Current policy: ${p.policy_url?`<a href="${esc(p.policy_url)}" target="_blank" rel="noopener noreferrer">Open official policy ↗</a>`:'No URL recorded'}<br>Automation: ${esc(p.automation_policy||'Unknown')}<br>Hosts: ${esc(p.allowed_hosts.join(', '))}</div><form id="policy-review-form">${p.authorized?'':'<label class="drawer-check"><input type="checkbox" name="authorize" required> I have checked the official program policy and confirm I am authorized to analyze evidence from these hosts.</label>'}<div class="field"><label>What did you manually review?</label><textarea class="input" name="note" minlength="15" rows="5" required placeholder="Summarize the rules, exclusions and why the listed hosts remain authorized."></textarea></div><div class="error" id="policy-review-error"></div><div class="form-actions"><button type="button" class="btn btn-outline" data-close-modal>Cancel</button><button type="submit" class="btn btn-primary">Record policy recheck</button></div></form>`);
  $('#policy-review-form').addEventListener('submit',async e=>{
    e.preventDefault();try{
      await api(`/api/programs/${id}/review-policy`,{method:'POST',body:JSON.stringify({review_note:e.target.elements.note.value,authorize:!p.authorized&&e.target.elements.authorize.checked})});
      closeModal();await refresh();toast('Manual policy review recorded');
    }catch(err){$('#policy-review-error').textContent=err.message}
  });
}

function editProgramDialog(id){
 const p=state.programs.find(x=>x.id===Number(id));if(!p)return;
 showModal(modalHeading('Edit program rules','Changes pause the program until you manually reauthorize it')+
 `<div class="notice"><b>${esc(p.name)}</b> — Your existing queued evidence cannot be processed until you reapprove the revised scope.</div><form id="program-edit-form"><div class="field"><label>Allowed hosts, comma-separated</label><textarea class="input" name="allowed_hosts" rows="3" required>${esc(p.allowed_hosts.join(', '))}</textarea></div><div class="field"><label>Excluded hosts</label><input class="input" name="excluded_hosts" value="${esc(p.excluded_hosts.join(', '))}"></div><div class="field"><label>Policy URL</label><input class="input" type="url" name="policy_url" value="${esc(p.policy_url||'')}"></div><div class="field"><label>Automation restriction</label><select class="input" name="automation_policy">${['Unknown','Prohibited','Restricted','Permitted'].map(x=>`<option ${p.automation_policy===x?'selected':''}>${x}</option>`).join('')}</select></div><div class="field"><label>Program rule notes</label><textarea class="input" name="policy_notes" rows="3">${esc(p.policy_notes||'')}</textarea></div><div class="error" id="edit-error"></div><div class="form-actions"><button type="button" class="btn btn-outline" data-close-modal>Cancel</button><button type="submit" class="btn btn-primary">Save and suspend pending re-review</button></div></form>`);
 const form=$('#program-edit-form');
 form.addEventListener('submit',async e=>{
  e.preventDefault();const split=v=>v.split(/[\n,]+/).map(x=>x.trim()).filter(Boolean);
  const data={allowed_hosts:split(form.elements.allowed_hosts.value),excluded_hosts:split(form.elements.excluded_hosts.value),policy_url:form.elements.policy_url.value,automation_policy:form.elements.automation_policy.value,policy_notes:form.elements.policy_notes.value};
  try{await api(`/api/programs/${id}`,{method:'PUT',body:JSON.stringify(data)});closeModal();await refresh();toast('Scope saved; program suspended pending policy reauthorization')}catch(err){$('#edit-error').textContent=err.message}
 });
}

function platformReportModal(){
  showModal(modalHeading('My submitted reports','Read-only information from your researcher accounts')+
    `<div class="form-grid"><button class="btn btn-outline" id="load-h1-submissions">Load HackerOne reports</button><button class="btn btn-outline" id="load-bc-submissions">Load Bugcrowd submissions</button></div><div class="notice">API credentials must be configured locally. Nothing is saved, and this application never submits a report.</div><div class="platform-report-list" id="platform-reports">Choose a source to load report summaries.</div>`);
  async function load(kind){
    const output=$('#platform-reports');output.textContent='Loading account summaries…';
    try{
      const result=await api(kind==='h1'?'/api/platforms/hackerone/my-reports':'/api/platforms/bugcrowd/my-submissions');
      const rows=result.reports||result.submissions||[];
      output.innerHTML=rows.map(x=>`<div class="platform-report"><div><b>${esc(x.title||'Untitled report')}</b><small>${esc(x.id)} · ${esc(x.program||x.engagement_id||'')}</small></div><span>${esc(x.state||'Unknown')}${x.needs_action?' · Needs action':''}</span></div>`).join('')||'<div class="empty">No summaries in the first API page.</div>';
    }catch(err){output.textContent='Unable to retrieve account reports: '+err.message}
  }
  $('#load-h1-submissions').addEventListener('click',()=>load('h1'));
  $('#load-bc-submissions').addEventListener('click',()=>load('bc'));
}
$('#settings-form').addEventListener('submit',async e=>{
 e.preventDefault();const data={auto_process:$('#setting-auto').checked,watch_inbox:$('#setting-watch').checked,notify_on_new:$('#setting-notifications').checked,policy_review_days:Number($('#setting-days').value)};
 try{await api('/api/settings',{method:'PUT',body:JSON.stringify(data)});await refresh();$('#settings-message').textContent='Preferences saved. Start the local worker in a separate terminal for continuous processing.';toast('Automation preferences saved')}catch(err){$('#settings-message').textContent=err.message;toast(err.message,true)}
});
$('#operations-run').addEventListener('click',processAll);
$('#mark-all-read').addEventListener('click',async()=>{try{await api('/api/notifications/read-all',{method:'POST'});await refresh();toast('Alerts marked read')}catch(err){toast(err.message,true)}});
$('#reports-platform').addEventListener('click',platformReportModal);
document.addEventListener('click',async e=>{
  const nr=e.target.closest('[data-notification-read]');
  if(nr){try{await api(`/api/notifications/${Number(nr.dataset.notificationRead)}/read`,{method:'POST'});await refresh()}catch(err){toast(err.message,true)}return}
  const pr=e.target.closest('[data-policy-review]');if(pr)policyReviewDialog(Number(pr.dataset.policyReview));
  const pe=e.target.closest('[data-program-edit]');if(pe)editProgramDialog(Number(pe.dataset.programEdit));
});

if(state.summary)renderOps();
