'use strict';
/* v6.0: Single-operator UI for previously added local-only release APIs. */
(() => {
  const byId = id => document.getElementById(id);
  const panel = byId('view-release-tools');
  if (!panel) return;
  const feedback = (message, error=false) => {
    const el=byId('rt-feedback');
    el.textContent=message;
    el.classList.toggle('error',error);
  };
  const getProgram = id => Number(byId(id).value);

  async function populatePrograms() {
    const programs=state.programs?.length?state.programs:await api('/api/programs');
    for (const id of ['rt-vault-program','rt-reason-program','rt-import-program','rt-schedule-program']) {
      const select=byId(id),previous=select.value;
      select.replaceChildren();
      for (const p of programs) {
        if (!p.authorized) continue;
        const opt=document.createElement('option');
        opt.value=String(p.id);
        opt.textContent=p.name;
        select.append(opt);
      }
      if ([...select.options].some(x=>x.value===previous)) select.value=previous;
    }
    await Promise.all([loadVault(),loadSchedules()]);
  }

  async function loadVault() {
    const pid=getProgram('rt-vault-program');
    const select=byId('rt-vault-records');
    select.replaceChildren();
    if (!pid) return;
    try {
      const data=await api('/api/vault/records?program_id='+pid);
      for (const record of data.records) {
        const opt=document.createElement('option');
        opt.value=String(record.id);
        opt.textContent='#'+record.id+' — '+record.label;
        select.append(opt);
      }
      if (!data.records.length) byId('rt-vault-output').textContent='No encrypted records for this program.';
    } catch (e) {
      byId('rt-vault-output').textContent='Vault unavailable: '+e.message;
    }
  }
  byId('rt-vault-program').addEventListener('change',loadVault);
  byId('rt-vault-form').addEventListener('submit',async e=>{
    e.preventDefault();
    try {
      await api('/api/vault/records',{method:'POST',body:JSON.stringify({
        program_id:getProgram('rt-vault-program'),
        label:byId('rt-vault-label').value.trim(),
        note:byId('rt-vault-note').value
      })});
      byId('rt-vault-note').value='';
      feedback('Evidence note encrypted; keep the vault passphrase in a password manager.');
      await loadVault();
    } catch (err) { feedback(err.message,true); }
  });
  byId('rt-vault-open').addEventListener('click',async()=>{
    try {
      const pid=getProgram('rt-vault-program');
      const rid=Number(byId('rt-vault-records').value);
      if (!rid) throw Error('Select an encrypted record');
      const r=await api('/api/vault/records/'+rid+'?program_id='+pid);
      byId('rt-vault-output').textContent=r.note;
    } catch (err) {feedback(err.message,true);}
  });

  byId('rt-reason-form').addEventListener('submit',async e=>{
    e.preventDefault();
    try {
      const pid=getProgram('rt-reason-program'),caseId=Number(byId('rt-reason-case').value);
      const optional=byId('rt-reason-llm').checked?'true':'false';
      const result=await api('/api/intelligence/cases/'+caseId+'?program_id='+pid+'&include_local_llm='+optional);
      byId('rt-reason-output').textContent=JSON.stringify(result,null,2);
    } catch (err) {feedback(err.message,true);}
  });

  byId('rt-import-form').addEventListener('submit',async e=>{
    e.preventDefault();
    try {
      const file=byId('rt-import-file').files[0];
      if (!file || file.size>1_000_000) throw Error('Choose an export under 1 MB');
      const result=await api('/api/tool-exports/import',{method:'POST',body:JSON.stringify({
        program_id:getProgram('rt-import-program'),
        role_label:byId('rt-import-role').value.trim(),
        export_type:byId('rt-import-kind').value,
        export_text:await file.text()
      })});
      byId('rt-import-output').textContent=JSON.stringify(result,null,2);
      byId('rt-import-file').value='';
      feedback('Scoped metadata imported; verify it against the original authorized record.');
    } catch (err) {feedback(err.message,true);}
  });

  async function loadSchedules() {
    const pid=getProgram('rt-schedule-program');
    const target=byId('rt-schedule-list');
    target.replaceChildren();
    if (!pid) return;
    try {
      const result=await api('/api/schedules?program_id='+pid);
      for (const item of result.schedules) {
        const row=document.createElement('p');
        row.textContent='#'+item.id+' · every '+item.interval_minutes+'m · '+item.last_status;
        if (item.enabled) {
          const pause=document.createElement('button');
          pause.textContent='Pause';
          pause.className='btn btn-outline btn-sm';
          pause.style.marginLeft='10px';
          pause.addEventListener('click',async()=>{
            try {
              await api('/api/schedules/'+item.id+'/pause?program_id='+pid,{method:'POST'});
              await loadSchedules();
            } catch (e) { feedback(e.message,true); }
          });
          row.append(pause);
        }
        target.append(row);
      }
      if (!result.schedules.length)target.textContent='No offline schedules for this program.';
    } catch (e) {target.textContent='Could not load schedules: '+e.message;}
  }
  byId('rt-schedule-program').addEventListener('change',loadSchedules);
  byId('rt-schedule-form').addEventListener('submit',async e=>{
    e.preventDefault();
    try {
      await api('/api/schedules',{method:'POST',body:JSON.stringify({
        program_id:getProgram('rt-schedule-program'),
        interval_minutes:Number(byId('rt-schedule-minutes').value),
        confirmed:byId('rt-schedule-confirm').checked
      })});
      byId('rt-schedule-confirm').checked=false;
      await loadSchedules();
      feedback('Schedule created. Start the separate offline schedule worker to process it.');
    } catch (err) {feedback(err.message,true);}
  });

  byId('rt-readiness-refresh').addEventListener('click',async()=>{
    try {
      const data=await api('/api/ops/readiness');
      byId('rt-readiness-output').textContent=JSON.stringify(data,null,2);
    } catch (err) {
      byId('rt-readiness-output').textContent='Readiness unavailable: '+err.message;
    }
  });

  document.getElementById('nav').addEventListener('click',e=>{
    if (e.target.closest('[data-view="release-tools"]')) {
      populatePrograms().catch(err=>feedback(err.message,true));
    }
  });
})();
