'use strict';
/* v6.2: Offline model workspace. Never sends requests to bounty assets. */
(() => {
  const el=id=>document.getElementById(id);
  if (!el('view-models')) return;
  const say=(message, error=false)=>{el('am-feedback').textContent=message;el('am-feedback').classList.toggle('error',error);};
  async function reload(){
    const programs=await api('/api/programs'),sel=el('am-program'),old=sel.value;
    sel.replaceChildren();
    for(const p of programs){if(!p.authorized)continue;const o=document.createElement('option');o.value=String(p.id);o.textContent=p.name;sel.append(o);}
    if([...sel.options].some(x=>x.value===old))sel.value=old;
    await models();
  }
  async function models(){
    const pid=Number(el('am-program').value),sel=el('am-model');sel.replaceChildren();
    if(!pid)return;
    const result=await api('/api/application-models?program_id='+pid);
    for(const r of result.models){const o=document.createElement('option');o.value=String(r.id);o.textContent='#'+r.id+' — '+r.name;sel.append(o);}
  }
  el('am-program').addEventListener('change',()=>models().catch(e=>say(e.message,true)));
  el('am-demo').addEventListener('click',async()=>{
    try{const response=await fetch('/static/application_model_demo.json',{cache:'no-store'});
      if(!response.ok)throw Error('Synthetic example unavailable');
      const sample=await response.json();
      el('am-model-json').value=JSON.stringify(sample.model,null,2);
      el('am-events-json').value=JSON.stringify(sample.observations,null,2);
      say('Synthetic example loaded; no external site contacted.');
    }catch(e){say(e.message,true);}
  });
  el('am-save').addEventListener('click',async()=>{
    try{
      const pid=Number(el('am-program').value);
      if(!pid)throw Error('Select an authorized program first');
      const r=await api('/api/application-models',{method:'POST',body:JSON.stringify({program_id:pid,model:JSON.parse(el('am-model-json').value)})});
      await models();el('am-model').value=String(r.id);say('Validated abstract application model saved.');
    }catch(e){say(e.message,true);}
  });
  el('am-evaluate').addEventListener('click',async()=>{
    try{
      const mid=Number(el('am-model').value),pid=Number(el('am-program').value);
      if(!mid||!pid)throw Error('Save or select an application model');
      const r=await api('/api/application-models/'+mid+'/evaluate?program_id='+pid,
        {method:'POST',body:JSON.stringify({observations:JSON.parse(el('am-events-json').value)})});
      el('am-results').textContent=JSON.stringify(r,null,2);
      say('Evaluated offline; all candidates require human validation.');
    }catch(e){say(e.message,true);}
  });
  el('am-reason').addEventListener('click',async()=>{
    try {
      const mid=Number(el('am-model').value),pid=Number(el('am-program').value);
      if(!mid||!pid) throw Error('Select a saved application model first');
      const observations=JSON.parse(el('am-events-json').value);
      const counterevidence=JSON.parse(el('am-counter-json').value||'[]');
      const optional=el('am-reason-llm').checked?'true':'false';
      const result=await api('/api/application-models/'+mid+'/reason?program_id='+pid+
        '&include_local_llm='+optional,{method:'POST',
        body:JSON.stringify({observations,counterevidence})});
      el('am-reason-results').textContent=JSON.stringify(result,null,2);
      say('Offline research dossier generated. Evidence and impact require human validation.');
    } catch(e) {say(e.message,true);}
  });
  el('nav').addEventListener('click',e=>{
    if(e.target.closest('[data-view="models"]'))reload().catch(err=>say(err.message,true));
  });
})();
