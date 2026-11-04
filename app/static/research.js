'use strict';
/* v4.2 offline research case ledger. All API strings are HTML-escaped. */
(() => {
  const $ = id => document.getElementById(id);
  const esc = x => String(x ?? '').replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const pid = () => Number($('research-program').value);
  let selected = null;
  let overview = {cases:[],sources:[]};
  const feedback = (msg,error=false) => { const el=$('research-feedback');el.textContent=msg;el.classList.toggle('error',error); };
  async function refresh() {
    const select=$('research-program'), old=select.value;
    if (!state.programs?.length) { feedback('Register an approved program first.',true);return; }
    select.innerHTML=state.programs.map(p=>`<option value="${Number(p.id)}" ${p.authorized?'':'disabled'}>${esc(p.name)}</option>`).join('');
    if (state.programs.some(p=>String(p.id)===old && p.authorized))select.value=old;
    await load();
  }
  async function load() {
    if (!pid()) return;
    try {
      overview=await api(`/api/research/overview?program_id=${pid()}`);
      const rows=overview.cases;
      $('research-list').innerHTML=rows.length?`<div class="map-scroll"><table class="data-table"><thead><tr><th>Case</th><th>Category</th><th>State</th><th>References</th><th>Inspect</th></tr></thead><tbody>${rows.map(c=>`<tr><td><strong>#${c.id} — ${esc(c.title)}</strong><div class="tiny muted">${esc(c.resource_tag)}</div></td><td>${esc(c.category)}</td><td>${esc(c.state)}</td><td>${Number(c.evidence_count)} links · ${Number(c.note_count)} notes</td><td><button class="btn btn-outline btn-sm" data-research-id="${Number(c.id)}">Open</button></td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">Create a case to organize approved research observations.</div>';
      if (selected && !rows.some(c=>c.id===selected))selected=null;
      if (selected) await show(selected);
    } catch(e) { feedback(e.message,true); }
  }
  async function show(caseId) {
    selected=caseId;
    try {
      const c=await api(`/api/research/cases/${caseId}?program_id=${pid()}`);
      const options=overview.sources.map(s=>`<option value="${esc(s.kind)}:${Number(s.id)}">${esc(s.label)}</option>`).join('');
      $('research-detail').innerHTML=`<div class="panel-head"><div><div class="panel-eyebrow">CASE #${c.id} / ${esc(c.category)}</div><h3>${esc(c.title)}</h3><p class="tiny muted">Abstract tag: ${esc(c.resource_tag)} · ${esc(c.state)}</p></div><button id="research-analyze" class="btn btn-outline btn-sm">Analyze linked references</button></div>
      <div class="notice"><strong>Evidence remains unverified.</strong> Linked records are references to existing candidate findings and cannot independently prove a vulnerability. Auto-generated notes describe metadata only.</div>
      <div class="form-grid" style="margin:16px 0"><form id="research-link-form"><h3>Link a source</h3><select class="input" id="research-source" required>${options}</select><button class="btn btn-outline btn-sm" style="margin-top:9px" ${options?'':'disabled'}>+ Link selected evidence</button></form>
      <form id="research-note-form"><h3>Human investigation note</h3><select class="input" name="note_type"><option value="observation">Observation</option><option value="hypothesis">Hypothesis</option><option value="counterevidence">Counter-evidence</option><option value="review">Review</option></select><textarea name="note" class="input" rows="3" maxlength="700" placeholder="Sanitized reasoning only, no URLs or secrets" required></textarea><button class="btn btn-outline btn-sm" style="margin-top:9px">+ Save note</button></form></div>
      <h3>Linked evidence</h3><div class="research-records">${c.links.length?c.links.map(l=>`<p>${esc(l.source_kind)} #${Number(l.source_id)} · ${l.exists?'available':'source removed or changed'}</p>`).join(''):'<div class="empty">No evidence references yet.</div>'}</div>
      <h3>Agent contributions</h3><div class="research-records">${c.notes.length?c.notes.map(n=>`<p><strong>${esc(n.agent)} / ${esc(n.note_type)}</strong> · ${esc(n.code)}<span class="tiny muted"> — ${esc(n.note)}</span></p>`).join(''):'<div class="empty">No notes yet. Add evidence and run offline analysis.</div>'}</div>
      <form id="research-state-form" style="margin:15px 0"><h3>Human decision</h3><div class="form-grid"><select name="state" class="input"><option ${c.state==='Open'?'selected':''}>Open</option><option ${c.state==='In Review'?'selected':''}>In Review</option><option ${c.state==='Closed'?'selected':''}>Closed</option></select><textarea class="input" name="review_note" maxlength="700" rows="3" placeholder="At least 40 characters of independent reviewer notes for In Review or Closed"></textarea></div><button class="btn btn-outline btn-sm" style="margin-top:10px">Save review state</button></form>
      <h3>Case timeline</h3><div class="research-records">${c.timeline.length?c.timeline.map(x=>`<p class="tiny">${esc(x.created_at)} · ${esc(x.action)} · ${esc(x.detail)}</p>`).join(''):'<div class="empty">No events.</div>'}</div>`;
      $('research-link-form').addEventListener('submit',async e=>{
        e.preventDefault();const [kind,id]=$('research-source').value.split(':');
        await command(`/api/research/cases/${caseId}/evidence`,{program_id:pid(),source_kind:kind,source_id:Number(id)},'Evidence reference saved.');
      });
      $('research-note-form').addEventListener('submit',async e=>{
        e.preventDefault();const f=e.target;
        await command(`/api/research/cases/${caseId}/notes`,{program_id:pid(),note_type:f.elements.note_type.value,note:f.elements.note.value.trim()},'Human note saved.');
      });
      $('research-state-form').addEventListener('submit',async e=>{
        e.preventDefault();const f=e.target;
        await command(`/api/research/cases/${caseId}/state`,{program_id:pid(),state:f.elements.state.value,review_note:f.elements.review_note.value.trim()},'Review state saved.');
      });
      $('research-analyze').addEventListener('click',()=>command(`/api/research/cases/${caseId}/analyze?program_id=${pid()}`,null,'Offline agent notes refreshed.'));
    } catch(e) { feedback(e.message,true); }
  }
  async function command(url,body,success) {
    try { await api(url,{method:'POST',...(body?{body:JSON.stringify(body)}:{})}); feedback(success);await load(); }
    catch(e){feedback(e.message,true);}
  }
  $('research-new-form').addEventListener('submit',async e=>{
    e.preventDefault();const f=e.target;
    try {const result=await api('/api/research/cases',{method:'POST',body:JSON.stringify({program_id:pid(),title:f.elements.title.value.trim(),category:f.elements.category.value,resource_tag:f.elements.resource_tag.value.trim()})}); selected=result.case_id;feedback(`Case #${selected} created.`);await load();}
    catch(err){feedback(err.message,true);}
  });
  $('research-program').addEventListener('change',()=>{selected=null;$('research-detail').innerHTML='<div class="empty">Choose a case.</div>';load();});
  $('research-refresh').addEventListener('click',refresh);
  $('research-list').addEventListener('click',e=>{const b=e.target.closest('[data-research-id]');if(b)show(Number(b.dataset.researchId));});
  $('nav').addEventListener('click',e=>{if(e.target.closest('[data-view="research"]'))refresh();});
})();
