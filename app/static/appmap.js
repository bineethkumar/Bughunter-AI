'use strict';
// v3.1 intentionally parses HAR in the browser and transmits only normalized
// metadata to the local server. Never send HAR headers, cookies or bodies.
(() => {
  const $map = id => document.getElementById(id);
  const escMap = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const ROUTE_WORDS = new Set(`api v1 v2 v3 v4 graphql users user me accounts account profile profiles settings session sessions auth login logout register registration oauth callback verify projects project tasks task tickets ticket issues issue comments comment notes note orders order invoices invoice items item products product carts cart checkout billing payment payments subscriptions subscription plans plan workspaces workspace organizations organization orgs org members member teams team employees employee roles role permissions permission groups group admin public private data documents document files file attachments attachment images image media uploads upload download reports report analytics dashboard metrics health status versions version events event logs log audit audits notifications notification preferences preference requests request approvals approval benefits benefit coverage dependents dependent search filter list details detail view edit create update delete export import jobs job clients client applications application services service resources resource categories category addresses address inventory collections collection messages message`.split(' '));
  function localSanitizeURL(raw) {
    const url = new URL(raw);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw Error('Unsupported URL');
    const parts = url.pathname.split('/').filter(Boolean).slice(0,12).map(s => {
      let t; try {t=decodeURIComponent(s).toLowerCase()} catch {return '{value}'}
      return /^v\d{1,2}$/.test(t) ? '{version}' : ROUTE_WORDS.has(t) ? t : '{value}';
    });
    const path = '/' + parts.join('/') + (url.pathname.split('/').filter(Boolean).length>12? '/{more}':'');
    // Never retain URL search, fragment, original path IDs, or credentials.
    return `${url.protocol}//${url.hostname}${url.port?':'+url.port:''}${path}`;
  }
  async function renderMap() {
    const programId = Number($map('map-program')?.value);
    if (!programId) return;
    try {
      const result = await api(`/api/app-map?program_id=${programId}`);
      $map('map-stats').textContent = `${result.total_routes} unique method/routes · ${result.total_observations} observations · ${result.role_labels.length} role labels · ${result.role_variations} status variations`;
      $map('map-table').innerHTML = result.routes.length ? `<div class="map-scroll"><table class="data-table"><thead><tr><th>Host / coarse route</th><th>Method</th><th>Observed role → response</th><th>Count</th></tr></thead><tbody>${result.routes.map(x=>`<tr><td><b>${escMap(x.host)}</b><div class="table-sub">${escMap(x.route)}</div></td><td>${escMap(x.method)}</td><td>${Object.entries(x.roles).map(([role,d])=>`<span class="map-role">${escMap(role)}: ${escMap(Object.keys(d.statuses).join(', '))}</span>`).join(' ')}${x.role_variation?'<div class="tiny muted">Different response codes observed (not a vulnerability claim)</div>':''}</td><td>${x.samples}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">No route metadata yet. Import a sanitized HAR file for this program.</div>';
      $map('map-imports').innerHTML = result.imports.length ? result.imports.map(i=>`<div class="map-history">${escMap(i.role_label)} · ${i.accepted} accepted / ${i.excluded} outside scope / ${i.invalid} invalid <span class="muted">${escMap(i.created_at.slice(0,16))}</span></div>`).join('') : 'No HAR imports yet.';
    } catch(e) { $map('map-feedback').textContent=e.message; }
  }
  function updatePrograms() {
    const el=$map('map-program'); if(!el || !state.programs?.length) return;
    const previous=el.value;
    el.innerHTML=state.programs.map(p=>`<option value="${p.id}">${escMap(p.name)}${p.authorized?'':' (not authorized)'}</option>`).join('');
    if(state.programs.some(p=>String(p.id)===previous)) el.value=previous;
    renderMap();
  }
  async function handleHarImport(e) {
    e.preventDefault();
    const feedback=$map('map-feedback'); feedback.textContent='';
    const file=$map('map-file').files[0];
    if(!file) { feedback.textContent='Choose a .har or .json file first.'; return; }
    if(file.size>8*1024*1024){feedback.textContent='HAR is larger than the 8 MB local import limit.';return;}
    const role=$map('map-role').value.trim();
    if(!/^[a-zA-Z0-9 _-]{1,32}$/.test(role)){feedback.textContent='Use a short synthetic role label (e.g. Guest or Account A).';return;}
    try {
      feedback.textContent='Reading HAR locally and removing sensitive fields...';
      const fileText=await file.text();
      const doc=JSON.parse(fileText);
      const entries=doc?.log?.entries;
      if(!Array.isArray(entries) || !entries.length) throw Error('Not a HAR file: log.entries is missing or empty.');
      if(entries.length>1200) throw Error('This version supports at most 1,200 HAR entries per file.');
      const records=entries.map(entry => {
        try {
          return { url:localSanitizeURL(entry?.request?.url),
            method:String(entry?.request?.method||'').slice(0,12),
            status:Number(entry?.response?.status),
            content_type:String(entry?.response?.content?.mimeType||'').split(';')[0].slice(0,120) };
        } catch { return null; }
      }).filter(Boolean);
      if(!records.length) throw Error('No parsable HTTP URL records found in this HAR file.');
      const response=await api('/api/app-map/import', {method:'POST',body:JSON.stringify({
        program_id:Number($map('map-program').value),role_label:role,resource_relation:$map('map-resource-relation').value,records
      })});
      feedback.textContent=`Imported ${response.accepted} of ${response.provided} sanitized records (resource relationship: ${$map('map-resource-relation').value}). ${response.out_of_scope_skipped} outside scope, ${response.invalid_skipped} invalid. No headers, bodies, query strings or cookies were sent.`;
      $map('map-file').value='';
      await renderMap();
    } catch(err) { feedback.textContent=`Import failed: ${err.message}`; }
  }
  $map('map-form').addEventListener('submit', handleHarImport);
  $map('map-program').addEventListener('change',renderMap);
  $map('map-refresh').addEventListener('click',renderMap);
  $map('nav').addEventListener('click',e=>{if(e.target.closest('[data-view="appmap"]'))updatePrograms()});
  const originalRefresh=refresh;
  refresh=async (...args)=>{await originalRefresh(...args);if(state.view==='appmap') updatePrograms()};
  updatePrograms();
})();
