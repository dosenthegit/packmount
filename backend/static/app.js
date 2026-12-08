'use strict';
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const byId = id => document.getElementById(id);
const state = { authenticated:false, sessionEpoch:0, snapshotValid:false, lastSuccessfulRefresh:null, page:'overview', mounts:[], shares:[], logs:[], system:{}, settings:null, editMount:null, editShare:null, busy:false, refreshing:false, path:null, pathParent:null };
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const val = id => byId(id).value;
const checked = id => byId(id).checked;
const num = id => val(id)==='' ? null : Number(val(id));
const set = (id,value) => { byId(id).value=value ?? ''; };
const setCheck = (id,value) => { byId(id).checked=!!value; };
const post = (url,data={}) => api(url,{method:'POST',body:JSON.stringify(data)});
const put = (url,data) => api(url,{method:'PUT',body:JSON.stringify(data)});
const remove = url => api(url,{method:'DELETE'});
const errorStates = new Set(['Error','Unreachable','Retry limit reached']);
const busyStates = new Set(['Mounting','Reconnecting','Stopping']);
const enc = encodeURIComponent;
const mountUrl = id => '/api/mounts/'+enc(id);
const shareUrl = id => '/api/shares/'+enc(id);

function toast(text, error=false) {
  const node=byId('toast'); node.textContent=String(text); node.classList.toggle('error',error); node.hidden=false;
  clearTimeout(toast.timer); toast.timer=setTimeout(()=>node.hidden=true,error?8500:4200);
}
function formatError(data,status) {
  if(Array.isArray(data?.detail)) return data.detail.map(e=>`${(e.loc||[]).slice(1).join('.')}: ${e.msg||'Invalid value'}`).join('\n');
  return typeof data?.detail==='string'?data.detail:`Request failed (HTTP ${status})`;
}
async function request(path,options={}) {
  const response=await fetch(path,{credentials:'same-origin',cache:'no-store',...options,headers:{'Content-Type':'application/json',...(options.headers||{})}});
  if(!response.ok){
    const data=await response.json().catch(()=>({}));
    if(response.status===401 && path!=='/api/login') showLogin();
    throw new Error(formatError(data,response.status));
  }
  return response;
}
async function api(path,options={}) {return (await request(path,options)).json();}
async function download(path,options={},fallback='packmount-download') {
  const response=await request(path,options), blob=await response.blob();
  const name=/filename="?([^";]+)"?/i.exec(response.headers.get('Content-Disposition')||'')?.[1]||fallback;
  const href=URL.createObjectURL(blob), anchor=document.createElement('a');
  anchor.href=href; anchor.download=name; document.body.appendChild(anchor); anchor.click(); anchor.remove(); setTimeout(()=>URL.revokeObjectURL(href),3000);
}
async function perform(button,fn) {
  if(state.busy) return;
  state.busy=true;
  const original=button?.innerHTML;
  if(button){button.disabled=true;button.textContent='Working...';}
  try {await fn();} catch(err){toast(err.message||String(err),true);}
  finally {state.busy=false;if(button?.isConnected){button.disabled=false;button.innerHTML=original;}}
}
function showLogin(){
  state.sessionEpoch++;state.snapshotValid=false;state.lastSuccessfulRefresh=null;state.authenticated=false;state.mounts=[];state.shares=[];state.logs=[];state.system={};state.settings=null;state.editMount=null;state.editShare=null;
  byId('appShell').hidden=true;byId('loginBackdrop').hidden=false;
  ['loginPassword','sourcePassword','smbPassword','webhookUrl','currentPassword','newPassword','confirmPassword','backupPassword','restorePassword','newToken'].forEach(id=>set(id,''));
  ['mountForm','shareForm','settingsForm','passwordForm','logFilterForm'].forEach(id=>byId(id).reset());
  ['mountForm','shareForm','tokenResult','diagnosticsResult'].forEach(id=>byId(id).hidden=true);
  ['overviewMounts','overviewShares','activityList','mountRows','shareList','logRows','clientList','diagnosticsResult','dialogBody','directoryList'].forEach(id=>byId(id).textContent='');
  for(const id of ['pathDialog','actionDialog']){if(byId(id).open)byId(id).close();}
}
function hideLogin(){state.sessionEpoch++;state.authenticated=true;byId('loginBackdrop').hidden=true;byId('appShell').hidden=false;}
function applyTheme(mode){
  const selected=['auto','dark','light'].includes(mode)?mode:'auto';
  byId('themeSelect').value=selected;document.documentElement.dataset.theme=selected==='auto'?(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'):selected;
  try {localStorage.setItem('packmount-theme',selected);}catch(_){/* browser storage disabled */}
}
function formatDate(value){if(!value)return 'Not checked';const date=new Date(value);return Number.isNaN(date.getTime())?String(value):date.toLocaleString();}
function formatTime(value){if(!value)return '';const date=new Date(value);return Number.isNaN(date.getTime())?'':date.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'});}
function formatBytes(n){if(n==null||!Number.isFinite(Number(n)))return 'Unknown';let bytes=Math.max(0,Number(n)),units=['B','KiB','MiB','GiB','TiB','PiB'],i=0;while(bytes>=1024&&i<units.length-1){bytes/=1024;i++;}return `${bytes.toFixed(i>=3?1:0)} ${units[i]}`;}
function duration(value){if(!value)return '';const ms=Date.now()-new Date(value).getTime();if(!Number.isFinite(ms))return '';const seconds=Math.max(0,Math.floor(ms/1000)),days=Math.floor(seconds/86400),hours=Math.floor(seconds%86400/3600),minutes=Math.floor(seconds%3600/60);return days?`${days}d ${hours}h`:hours?`${hours}h ${minutes}m`:`${minutes}m`;}
function statusClass(status){
  const key=String(status||'Unknown').trim().toUpperCase();
  if(['OK','MOUNTED','ACTIVE','OPERATIONAL','SUCCESS'].includes(key))return 'ok';
  if(['ERROR','UNREACHABLE','RETRY LIMIT REACHED','FAILED','CRITICAL','FATAL'].includes(key))return 'bad';
  if(['UNKNOWN','CHECKING','MOUNTING','WAITING','RECONNECTING','STOPPING','SUSPENDED','CREATED','WARN','WARNING'].includes(key))return 'warn';
  return ['INFO','DEBUG','NOTICE'].includes(key)?'info':'neutral';
}
function activityClass(log){
  const level=String(log.level||'').trim().toUpperCase();
  if(['ERROR','CRITICAL','FATAL','WARN','WARNING','SUCCESS'].includes(level))return statusClass(level);
  if(level==='INFO'&&/^(Mounted |Mount recovered:|(?:Enabled|Restarted|Updated) (SMB|NFS) share |RAR archive validation passed|Webhook test delivered)/i.test(log.message||''))return 'ok';
  return statusClass(level);
}
function badge(status){return `<span class="status ${statusClass(status)}">${escapeHtml(status||'Unknown')}</span>`;}
function sourceType(type){return type==='local'?'Local folder':String(type||'').toUpperCase();}
function storage(m,compact=false){
  if(m.total_bytes==null||m.free_bytes==null||m.total_bytes<=0)return '<small>Capacity unavailable</small>';
  const percent=Math.max(0,Math.min(100,Math.round((1-m.free_bytes/m.total_bytes)*100)));
  return `<div class="progress-track" role="img" aria-label="${percent}% used"><span style="width:${percent}%"></span></div><small>${escapeHtml(formatBytes(m.free_bytes))} free${compact?'':` / ${escapeHtml(formatBytes(m.total_bytes))}`}</small>`;
}
function healthList(health){return Object.entries(health||{}).map(([name,value])=>`<div class="health-row"><span>${escapeHtml(name==='FUSE'?'FUSE / rar2fs':name==='SMB'?'Samba (SMB)':name==='NFS'?'NFS server':name)}</span>${badge(value)}</div>`).join('')||'<p class="empty">No service information.</p>';}
function systemStatus(health,mounts,shares,valid){
  if(!valid)return {kind:'warn',detail:'Current status unavailable'};
  const values=Object.values(health||{}), statuses=[...values,...mounts.map(m=>m.status),...shares.map(s=>s.status)];
  if(statuses.some(v=>statusClass(v)==='bad'))return {kind:'bad',detail:'Issues detected'};
  if(!['API','FUSE','SMB','NFS'].every(k=>Object.hasOwn(health||{},k))||statuses.some(v=>!['OK','Mounted','Active','Operational','Stopped','Disabled'].includes(v)))return {kind:'warn',detail:'Status pending or unverified'};
  return {kind:'ok',detail:'All enabled services operational'};
}
function renderSystemStatus(health){
  const button=byId('systemStatusBtn');
  const result=systemStatus(health,state.mounts,state.shares,state.snapshotValid);
  for(const kind of ['ok','bad','warn'])button.classList.toggle(kind,kind===result.kind);
  button.title=`${result.detail}. Open Settings to view service status.`;
  button.setAttribute('aria-label',`System Status: ${result.detail}. Open Settings to view service status.`);
}
function invalidateSnapshot(){
  if(!state.authenticated)return;
  state.snapshotValid=false;
  state.mounts=state.mounts.map(m=>({...m,status:'Unknown',health:'Unknown',mounted:false,total_bytes:null,free_bytes:null,checked_at:null,mounted_since:null,next_retry_at:null,last_error:null}));
  state.shares=state.shares.map(s=>({...s,status:'Unknown',last_error:null}));
  state.system={...state.system,health:Object.fromEntries([...new Set(['API','FUSE','SMB','NFS',...Object.keys(state.system.health||{})])].map(k=>[k,'Unknown']))};
  renderOverview();renderMounts();renderShares();
}
function shareResultToast(result){
  const returned=result?.item;
  const item=returned&&(state.shares.find(s=>s.id===returned.id)||returned);
  if(!item||!state.snapshotValid){toast('Share configuration saved; status unavailable',true);return;}
  const expected=item.enabled?'Active':'Disabled';
  if(item.status===expected){toast(item.enabled?'Share active':'Share disabled');return;}
  toast(`Share configuration saved, but status is ${item.status||'Unknown'}. ${item.last_error||'Export not verified.'}`,true);
}
function renderOverview(){
  const mounted=state.mounts.filter(m=>m.status==='Mounted').length, stopped=state.mounts.filter(m=>m.status==='Stopped').length;
  const active=state.shares.filter(s=>s.status==='Active'), errors=state.mounts.filter(m=>errorStates.has(m.status)).length+state.shares.filter(s=>s.status==='Error').length;
  const available=state.snapshotValid;
  for(const id of ['mountedCount','stoppedCount','shareCount','errorCount'])byId(id).classList.toggle('status-unavailable',!available);
  byId('mountedCount').textContent=available?mounted:'--';byId('stoppedCount').textContent=available?stopped:'--';byId('shareCount').textContent=available?active.length:'--';
  byId('shareBreakdown').textContent=available?`${active.filter(s=>s.share_type==='smb').length} SMB / ${active.filter(s=>s.share_type==='nfs').length} NFS`:'Status unavailable';
  byId('errorCount').textContent=available?errors:'--';byId('errorCount').classList.toggle('has-errors',available&&errors>0);
  const health=state.system.health||{};renderSystemStatus(health);
  byId('overviewMounts').innerHTML=state.mounts.slice(0,6).map(m=>`<div class="overview-row"><div class="item-name"><strong>${escapeHtml(m.mount_name)}</strong><small>${escapeHtml(sourceType(m.source_type))}${m.mount_group?' &middot; '+escapeHtml(m.mount_group):''} &middot; ${escapeHtml(m.source_path)}</small></div><div class="storage-mini">${storage(m,true)}</div>${badge(m.status)}</div>`).join('')||(available?'<p class="empty">No mounts configured. Add a source to get started.</p>':'<p class="empty">Mount status unavailable.</p>');
  byId('systemHealthList').innerHTML=healthList(health);
  byId('overviewShares').innerHTML=state.shares.slice(0,5).map(s=>`<div class="share-summary-row"><div class="item-name"><strong>${escapeHtml(s.share_name)}</strong><small>${escapeHtml(s.share_type.toUpperCase())} &middot; ${s.permission==='rw'?'Read/write':'Read-only'} &middot; ${escapeHtml(s.path)}</small></div>${badge(s.status)}</div>`).join('')||(available?'<p class="empty">No shares configured.</p>':'<p class="empty">Share status unavailable.</p>');
  byId('activityList').innerHTML=state.logs.slice(0,5).map(l=>`<div class="activity-row"><span class="event-dot ${activityClass(l)}" title="${escapeHtml(l.level||'Unknown')}" aria-label="${escapeHtml(l.level||'Unknown')}"></span><span class="event-message">${escapeHtml(l.message)}</span><time title="${escapeHtml(formatDate(l.created_at))}">${escapeHtml(formatTime(l.created_at))}</time></div>`).join('')||'<p class="empty">No events yet.</p>';
  byId('lastRefreshed').textContent=available?`Last refreshed ${new Date(state.lastSuccessfulRefresh).toLocaleTimeString()} | Capacity and health are sampled; end-to-end client reads are not tested.`:`Current status unavailable - API refresh failed. ${state.lastSuccessfulRefresh?'Last successful refresh: '+new Date(state.lastSuccessfulRefresh).toLocaleTimeString():'No successful refresh yet.'}`;
  byId('settingsHealth').innerHTML=healthList(health);byId('sambaStatus').innerHTML=badge(health.SMB||'Unknown');byId('nfsStatus').innerHTML=badge(health.NFS||'Unknown');byId('installedVersion').textContent=`Installed version: ${state.system.version||'Unknown'}`;
}
function groupOptions(){
  const groups=[...new Set(state.mounts.map(m=>m.mount_group||''))].sort(), filter=byId('groupFilter'), previous=filter.value;
  filter.innerHTML='<option value="*">All groups</option>'+groups.map(g=>`<option value="${escapeHtml(g)}">${escapeHtml(g||'Ungrouped')}</option>`).join('');
  filter.value=[...filter.options].some(o=>o.value===previous)?previous:'*';
  byId('groupSuggestions').innerHTML=groups.filter(Boolean).map(g=>`<option value="${escapeHtml(g)}"></option>`).join('');
  const mountFilter=byId('logMount'), old=mountFilter.value;
  mountFilter.innerHTML='<option value="">All mounts</option>'+state.mounts.map(m=>`<option value="${escapeHtml(m.id)}">${escapeHtml(m.mount_name)}</option>`).join('');
  mountFilter.value=[...mountFilter.options].some(o=>o.value===old)?old:'';
}
function mountButton(id,action,label,disabled=false,danger=false){return `<button class="${danger?'danger-btn':'secondary-btn'}" data-mount-action="${action}" data-id="${escapeHtml(id)}" ${disabled?'disabled':''}>${label}</button>`;}
function renderMounts(){
  const group=val('groupFilter'), selected=state.mounts.filter(m=>group==='*'||(m.mount_group||'')===group);
  byId('mountSummary').textContent=`${selected.length} of ${state.mounts.length} registered mounts`;
  $$('[data-bulk]').forEach(b=>{b.disabled=!state.snapshotValid||selected.length===0;b.textContent=`${b.dataset.bulk[0].toUpperCase()+b.dataset.bulk.slice(1)} ${group==='*'?'all':'group'}`;});
  byId('mountRows').innerHTML=selected.map(m=>{
    const id=m.id,isBusy=!state.snapshotValid||busyStates.has(m.status),isActive=m.status==='Mounted';
    const retry=m.next_retry_at?`Next attempt ${formatDate(m.next_retry_at*1000)}`:m.status==='Retry limit reached'?'Automatic attempt limit reached':'';
    return `<article class="mount-card"><div class="mount-card-head"><div class="item-name"><strong>${escapeHtml(m.mount_name)}</strong><small>${escapeHtml(sourceType(m.source_type))} &middot; ${escapeHtml(m.mount_group||'Ungrouped')} &middot; ${escapeHtml(m.source_path)}</small></div>${badge(m.status)}</div>
      ${m.last_error?`<p class="mount-error">${escapeHtml(m.last_error)}</p>`:''}
      <div class="mount-details"><div><span>Destination</span><p>${escapeHtml(m.mount_to)}</p><small>${m.read_only?'Read-only':'Read/write'} &middot; ${m.automount?'Automount':'Manual'}</small></div><div><span>Health / recovery</span><p>${m.mounted_since&&m.status==='Mounted'?'Uptime '+escapeHtml(duration(m.mounted_since)):escapeHtml(m.health||'Unknown')}</p><small>${escapeHtml(retry||`Checked: ${formatDate(m.checked_at)}`)}</small>${m.retry_count?`<small>Failed automatic attempts: ${escapeHtml(m.retry_count)} / ${escapeHtml(m.retry_limit_effective||'unlimited')}</small>`:''}</div><div><span>Source capacity</span>${storage(m)}</div></div>
      <div class="mount-actions">${mountButton(id,'start','Start',isBusy||isActive)}${mountButton(id,'stop','Stop',isBusy||(!m.mounted&&!m.desired_running))}${mountButton(id,'restart','Restart',isBusy)}${mountButton(id,'edit','Edit',isBusy)}${mountButton(id,'clone','Clone',isBusy)}${mountButton(id,'preview','Preview',!isActive)}${mountButton(id,'validate','Validate RAR',!isActive)}${mountButton(id,'delete','Delete',isBusy,true)}</div></article>`;
  }).join('')||'<p class="empty">No mounts in this group.</p>';
}
function mountChoices(selected){
  const select=byId('sharePath'); const current=selected??select.value;
  select.innerHTML='<option value="">Select mounted folder</option>'+state.mounts.map(m=>`<option value="${escapeHtml(m.mount_to)}" ${m.status!=='Mounted'&&!(state.editShare&&m.mount_to===current)?'disabled':''}>${escapeHtml(m.mount_name)} (${escapeHtml(m.status)}) &mdash; ${escapeHtml(m.mount_to)}</option>`).join('');
  select.value=[...select.options].some(o=>o.value===current&&(state.editShare||state.mounts.some(m=>m.mount_to===current&&m.status==='Mounted')))?current:'';
}
function renderShares(){
  byId('shareList').innerHTML=state.shares.map(s=>`<article class="share-card"><div class="share-card-head"><div class="item-name"><strong>${escapeHtml(s.share_name)} &middot; ${escapeHtml(s.share_type.toUpperCase())}</strong><small>${escapeHtml(s.path)} &middot; ${s.permission==='rw'?'Read/write':'Read-only'} &middot; ${s.allow_network?'Network access':'Local only'}</small><small>Clients: ${escapeHtml(s.allowed_clients||(!s.allow_network?'Localhost':'Not restricted'))}${s.share_type==='smb'&&s.allow_guest?' &middot; Guest enabled':''}</small></div>${badge(s.status)}</div>${s.last_error?`<p class="mount-error">${escapeHtml(s.last_error)}</p>`:''}<div class="share-actions">${['edit','copy','restart','toggle','delete'].map(a=>`<button class="${a==='delete'?'danger-btn':'secondary-btn'}" data-share-action="${a}" data-id="${escapeHtml(s.id)}" ${(!state.snapshotValid&&a!=='copy')||(a==='restart'&&s.status!=='Active')?'disabled':''}>${({edit:'Edit',copy:'Copy address',restart:'Restart',toggle:s.enabled?'Disable':'Enable',delete:'Delete'})[a]}</button>`).join('')}</div></article>`).join('')||'<p class="empty">No shares configured.</p>';
  if(byId('shareForm').hidden||!state.editShare) mountChoices();
}
async function refreshAll(){
  if(!state.authenticated)return;
  if(state.refreshPromise){
    try{await state.refreshPromise;}catch(_){}
    if(!state.authenticated)return;
    if(state.refreshPromise)return refreshAll();
  }
  state.refreshing=true;
  const pending=fetchSnapshot();state.refreshPromise=pending;
  try{await pending;}finally{if(state.refreshPromise===pending){state.refreshPromise=null;state.refreshing=false;}}
}
async function fetchSnapshot(){
  const epoch=state.sessionEpoch, controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),20000);
  try{
    const options={signal:controller.signal};
    const [mounts,shares,logs,system]=await Promise.all([api('/api/mounts',options),api('/api/shares',options),api('/api/logs?limit=5',options),api('/api/system',options)]);
    if(!state.authenticated||epoch!==state.sessionEpoch)return;
    if(!Array.isArray(mounts.items)||!Array.isArray(shares.items)||!Array.isArray(logs.items)||!system.health||typeof system.health!=='object'||Array.isArray(system.health))throw new Error('Invalid status response');
    state.mounts=mounts.items;state.shares=shares.items;state.logs=logs.items;state.system=system;
    state.snapshotValid=true;state.lastSuccessfulRefresh=Date.now();
    groupOptions();renderOverview();renderMounts();renderShares();
  }catch(err){
    if(state.authenticated&&epoch===state.sessionEpoch)invalidateSnapshot();
    throw err;
  }finally{clearTimeout(timer);controller.abort();}
}
async function navigate(page){
  if(!['overview','mounts','shares','settings','logs'].includes(page)||!state.authenticated)return;
  if(state.busy)return;
  if(state.page==='settings'&&page!=='settings'){set('newToken','');byId('tokenResult').hidden=true;}
  state.page=page;
  $$('.page').forEach(el=>el.hidden=el.id!==`page-${page}`);
  $$('.nav-item').forEach(b=>{const active=b.dataset.section===page;b.classList.toggle('active',active);if(active)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');});
  byId('pageTitle').textContent=page[0].toUpperCase()+page.slice(1);
  window.scrollTo({top:0});
  try{if(page==='settings'){await loadSettings();await refreshAll();}else if(page==='logs')await loadLogs();else await refreshAll();}catch(err){toast(err.message,true);}
}
function sourceFields(){
  const type=val('sourceType');byId('browseBtn').hidden=false;
  for(const id of ['smbUserField','smbPasswordField','smbVersionField'])byId(id).hidden=type!=='smb';
  byId('nfsVersionField').hidden=type!=='nfs';byId('remoteOptionsField').hidden=type==='local';
  byId('sourcePath').placeholder=({local:'/data/archive',smb:'//nas or //nas/archive',nfs:'nas or nas:/exports/archive'})[type];
}
function openMountForm(m=null){
  state.editMount=m?.id||null;byId('mountForm').reset();byId('mountForm').hidden=false;
  byId('mountFormTitle').textContent=m?'Edit mount':'Add source';byId('mountSubmit').textContent=m?'Save changes':'Mount';
  set('sourceType',m?.source_type||'local');set('mountName',m?.mount_name);set('sourcePath',m?.source_path);set('mountTo',m?.mount_to||'');
  byId('mountTo').placeholder=(state.system.mount_root||'/mnt/packmount')+'/archive';
  set('sourceUsername',m?.source_username);set('sourcePassword','');byId('sourcePassword').type='password';byId('toggleSourcePassword').textContent='Show';
  set('mountGroup',m?.mount_group);const defaults=state.system.defaults||{};
  setCheck('readOnly',m?m.read_only:defaults.default_read_only??true);setCheck('automount',m?m.automount:defaults.default_automount??true);
  set('mountTimeout',m?.timeout_seconds);set('startupDelay',m?.startup_delay);set('retryLimit',m?.retry_limit);
  byId('mountTimeout').placeholder=`Default: ${defaults.mount_timeout??60}`;byId('startupDelay').placeholder=`Default: ${defaults.startup_delay??0}`;byId('retryLimit').placeholder=`Default: ${defaults.retry_limit??0}`;
  set('nfsVersion',m?.nfs_version||'auto');set('smbVersion',m?.smb_version||'3.0');set('remoteOptions',m?.remote_options);set('fuseOptions',m?.fuse_options);sourceFields();
  byId('mountForm').scrollIntoView({block:'start',behavior:'smooth'});
}
function closeMountForm(){state.editMount=null;byId('mountForm').reset();set('sourcePassword','');byId('mountForm').hidden=true;}
function mountPayload(test=false){
  const type=val('sourceType');return {source_type:type,source_path:val('sourcePath').trim(),mount_to:val('mountTo').trim()||(test?(state.system.mount_root||'/mnt/packmount')+'/test':''),mount_name:val('mountName').trim()||(test?'Connection test':''),username:type==='smb'?val('sourceUsername').trim()||null:null,password:type==='smb'?val('sourcePassword')||null:null,automount:checked('automount'),read_only:checked('readOnly'),mount_group:val('mountGroup').trim(),timeout_seconds:num('mountTimeout'),startup_delay:num('startupDelay'),retry_limit:num('retryLimit'),nfs_version:val('nfsVersion'),smb_version:val('smbVersion'),remote_options:type==='local'?'':val('remoteOptions').trim(),fuse_options:val('fuseOptions').trim()};
}
async function copyText(text){try{await navigator.clipboard.writeText(text);toast('Copied to clipboard');}catch(_){window.prompt('Copy the value:',text);}}
function openDialog(title,html){byId('dialogTitle').textContent=title;byId('dialogBody').innerHTML=html;if(!byId('actionDialog').open)byId('actionDialog').showModal();}
async function warnClients(mounts,action){
  const paths=new Set(mounts.map(m=>m.mount_to));const related=state.shares.filter(s=>s.share_type==='smb'&&s.enabled&&paths.has(s.path));
  let warning='';
  if(related.length){
    try{const clients=await api('/api/shares/clients');if(!clients.available)warning=' SMB client status is unavailable; active clients may be interrupted.';
      else{const raw=JSON.stringify(clients.shares??clients.sessions??'').toLowerCase();if(related.some(s=>raw.includes(s.share_name.toLowerCase()))||Object.keys(clients.open_files||{}).length>0)warning=' Active SMB clients or open files may be interrupted.';}
    }catch(_){warning=' SMB client status could not be checked.';}
  }
  return confirm(`${action} ${mounts.length===1?mounts[0].mount_name:`${mounts.length} mounts`}?${warning}${action==='Delete'?' Associated shares will also be deleted.':''}`);
}
async function mountAction(button){
  const m=state.mounts.find(x=>x.id===button.dataset.id);if(!m)return;
  const action=button.dataset.mountAction;
  if(action==='edit'){openMountForm(m);return;}
  if(action==='clone'){
    openDialog('Clone mount',`<form id="cloneForm"><p class="footnote">The copied configuration will be stopped. Shares are not copied.</p><div class="field"><label for="cloneName">Mount name</label><input id="cloneName" required maxlength="80" value="${escapeHtml((m.mount_name+' copy').slice(0,80))}"></div><div class="field"><label for="cloneTo">New mount destination</label><input id="cloneTo" required value="${escapeHtml(m.mount_to+'-copy')}"></div><button class="primary-btn" type="submit">Clone configuration</button></form>`);
    byId('cloneForm').onsubmit=e=>{e.preventDefault();perform(e.submitter,async()=>{await post(mountUrl(m.id)+'/clone',{mount_name:val('cloneName'),mount_to:val('cloneTo')});byId('actionDialog').close();await refreshAll();toast('Mount configuration cloned');});};return;
  }
  if(action==='preview'){
    await perform(button,async()=>{const result=await api(mountUrl(m.id)+'/preview');openDialog('Preview: '+m.mount_name,`<p class="footnote">Up to 200 entries in the mounted view.</p><pre>${escapeHtml((result.items||[]).map(x=>(x.directory?'[DIR] ':'')+x.name).join('\n')||'Empty directory')}</pre>`);});return;
  }
  if(action==='validate'){
    openDialog('Validate RAR: '+m.mount_name,`<form id="archiveForm"><p class="footnote">Enter the first .rar volume relative to the original source, not the unpacked view. This runs UnRAR test mode without extracting files. Encrypted archives may require separate manual testing.</p><div class="field"><label for="archivePath">Relative archive path</label><input id="archivePath" required placeholder="folder/archive.part01.rar"></div><div class="field"><label for="archiveTimeout">Timeout (seconds)</label><input id="archiveTimeout" type="number" min="10" max="600" value="120" required></div><button class="primary-btn" type="submit">Validate archive</button></form><div id="archiveResult"></div>`);
    byId('archiveForm').onsubmit=e=>{e.preventDefault();perform(e.submitter,async()=>{const result=await post(mountUrl(m.id)+'/validate-archive',{archive:val('archivePath'),timeout:Number(val('archiveTimeout'))});byId('archiveResult').innerHTML=`<hr>${badge(result.ok?'OK':'Error')}<p class="footnote">UnRAR exit code ${escapeHtml(result.exit_code)}</p><pre>${escapeHtml(result.message)}</pre>`;});};return;
  }
  await perform(button,async()=>{
    if(['stop','restart','delete'].includes(action)&&!await warnClients([m],action[0].toUpperCase()+action.slice(1)))return;
    if(action==='delete')await remove(mountUrl(m.id));else await post(mountUrl(m.id)+'/'+action);
    toast('Mount '+action+' completed');await refreshAll();
  });
}
function shareFields(){byId('guestField').hidden=val('shareType')!=='smb';if(val('shareType')!=='smb')setCheck('allowGuest',false);}
function openShareForm(s=null){
  state.editShare=s?.id||null;byId('shareForm').reset();byId('shareForm').hidden=false;
  byId('shareFormTitle').textContent=s?'Edit share':'Add share';byId('shareSubmit').textContent=s?'Save changes':'Enable sharing';
  set('shareType',s?.share_type||'smb');byId('shareType').disabled=!!s;mountChoices(s?.path||'');byId('sharePath').disabled=!!s;
  set('shareName',s?.share_name);set('permission',s?.permission||'ro');set('allowedClients',s?.allowed_clients);setCheck('allowNetwork',s?s.allow_network:true);setCheck('allowGuest',s?.allow_guest);shareFields();byId('shareForm').scrollIntoView({behavior:'smooth',block:'start'});
}
function closeShareForm(){state.editShare=null;byId('shareForm').reset();byId('shareType').disabled=false;byId('sharePath').disabled=false;byId('shareForm').hidden=true;}
function sharePayload(){return {share_type:val('shareType'),share_name:val('shareName').trim(),path:val('sharePath'),permission:val('permission'),allow_network:checked('allowNetwork'),allow_guest:val('shareType')==='smb'&&checked('allowGuest'),allowed_clients:val('allowedClients').trim()||null};}
function showClients(result){
  if(!result.available){byId('clientList').className='empty';byId('clientList').textContent=result.reason||'Client information unavailable';return;}
  const format=data=>typeof data==='string'?data:JSON.stringify(data??{},null,2);
  byId('clientList').className='';byId('clientList').innerHTML=`<h3>Connected SMB sessions</h3><pre>${escapeHtml(format(result.sessions)||'No sessions')}</pre>${result.shares?`<h3>Connected shares</h3><pre>${escapeHtml(format(result.shares))}</pre>`:''}<h3>Open files</h3><pre>${escapeHtml(format(result.open_files)||'No open files')}</pre>`;
}
const settingFields={retry_seconds:'retrySeconds',log_limit:'logLimit',startup_delay:'defaultDelay',mount_timeout:'defaultTimeout',retry_limit:'defaultRetryLimit',session_max_age:'sessionMaxAge',smb_min_protocol:'smbMinProtocol',smb_username:'smbUsername'};
const settingChecks={default_read_only:'defaultReadOnly',default_automount:'defaultAutomount',samba_enabled:'sambaEnabled',nfs_enabled:'nfsEnabled',webhook_enabled:'webhookEnabled'};
async function loadSettings(){
  let settings;try{settings=await api('/api/settings');}catch(err){invalidateSnapshot();throw err;}state.settings=settings;
  for(const [key,id] of Object.entries(settingFields))set(id,settings[key]);for(const [key,id] of Object.entries(settingChecks))setCheck(id,settings[key]);
  set('allowedRoots',(settings.allowed_local_roots||[]).join('\n'));set('smbPassword','');set('webhookUrl','');
  byId('trustedRoots').textContent='Trusted host roots: '+(settings.trusted_local_roots||[]).join(', ');
  byId('webhookConfigured').textContent=settings.webhook_configured?'A URL is configured. Leave blank to keep it.':'No webhook URL configured.';
  byId('tokenState').textContent=settings.monitoring_token_configured?'A monitoring token is configured.':'No monitoring token configured.';
  byId('revokeToken').disabled=!settings.monitoring_token_configured;
  const serviceHealth=state.snapshotValid?settings.health:Object.fromEntries(['API','FUSE','SMB','NFS'].map(k=>[k,'Unknown']));
  byId('sambaStatus').innerHTML=badge(serviceHealth?.SMB||'Unknown');byId('nfsStatus').innerHTML=badge(serviceHealth?.NFS||'Unknown');
  byId('settingsHealth').innerHTML=healthList(serviceHealth);byId('installedVersion').textContent=`Installed version: ${settings.version||state.system.version||'Unknown'}`;
}
function settingsPayload(){
  const result={};for(const [key,id] of Object.entries(settingFields))result[key]=byId(id).type==='number'?Number(val(id)):val(id).trim();for(const [key,id] of Object.entries(settingChecks))result[key]=checked(id);
  result.allowed_local_roots=val('allowedRoots').split(/[\n,]+/).map(x=>x.trim()).filter(Boolean);
  result.smb_password=val('smbPassword')||null;result.webhook_url=val('webhookUrl').trim()||null;return result;
}
function logQuery(exporting=false){const params=new URLSearchParams({search:val('logSearch').trim(),severity:val('logSeverity'),mount_id:val('logMount')});if(!exporting)params.set('limit',val('logLimitSelect'));return params.toString();}
async function loadLogs(){
  const result=await api('/api/logs?'+logQuery());if(state.page!=='logs')return;
  byId('logRows').innerHTML=(result.items||[]).map(l=>`<div class="log-line"><time>${escapeHtml(formatDate(l.created_at))}</time>${badge(l.level==='WARN'?'WARNING':l.level)}<div><p>${escapeHtml(l.message)}</p>${l.mount_id?`<small>Mount: ${escapeHtml(state.mounts.find(m=>m.id===l.mount_id)?.mount_name||l.mount_id)}</small>`:''}${l.details?`<small>${escapeHtml(l.details)}</small>`:''}</div></div>`).join('')||'<p class="empty">No matching log entries.</p>';
}
async function browsePath(path=''){
  byId('pathDialogTitle').textContent='Choose local folder';byId('browseNotice').hidden=true;byId('pathUpBtn').hidden=false;byId('selectPathBtn').hidden=false;byId('selectPathBtn').textContent='Select this folder';byId('rootList').hidden=false;
  const data=await api('/api/path'+(path?'?path='+enc(path):''));state.path=data.path;state.pathParent=data.parent;
  byId('pathCurrent').textContent=data.path;byId('rootList').innerHTML=(data.roots||[]).map(r=>`<button class="secondary-btn" data-folder="${escapeHtml(r)}">${escapeHtml(r)}</button>`).join('');
  byId('directoryList').innerHTML=(data.entries||[]).map(e=>`<button data-folder="${escapeHtml(e.path)}">${escapeHtml(e.name)}</button>`).join('')||'<p class="empty">No subfolders.</p>';
  byId('pathUpBtn').disabled=!data.parent||data.parent===data.path||!(data.roots||[]).some(root=>data.parent===root||data.parent.startsWith(root+'/'));
  if(!byId('pathDialog').open)byId('pathDialog').showModal();
}
async function browseRemote(){
  const type=val('sourceType'), source=val('sourcePath').trim();
  if(!source)throw new Error('Enter the server hostname or IP address first.');
  const result=await post('/api/remote-browse',{source_type:type,source_path:source,username:type==='smb'?val('sourceUsername'):'',password:type==='smb'?val('sourcePassword'):'',smb_version:val('smbVersion'),nfs_version:val('nfsVersion')});
  if(!state.authenticated)return;
  byId('pathDialogTitle').textContent=type==='smb'?'Choose SMB share':'Choose NFS export';
  byId('pathCurrent').textContent=result.server;
  byId('rootList').hidden=true;byId('rootList').textContent='';byId('pathUpBtn').hidden=true;byId('selectPathBtn').hidden=true;
  byId('browseNotice').hidden=false;byId('browseNotice').textContent=[`Checked ${result.checked} paths. Select a readable source below.`,...(result.warnings||[])].join(' ');
  byId('directoryList').innerHTML=(result.entries||[]).map(e=>`<button type="button" data-remote-source="${escapeHtml(e.path)}"><strong>${escapeHtml(e.name)}</strong><small>${escapeHtml(e.path)}</small></button>`).join('')||'<p class="empty">No accessible sources found. You can enter a known path manually.</p>';
  if(!byId('pathDialog').open)byId('pathDialog').showModal();
}
function bind(){
  byId('loginForm').onsubmit=e=>{e.preventDefault();perform(e.submitter,async()=>{await post('/api/login',{username:val('loginUsername'),password:val('loginPassword'),remember:checked('rememberMe')});set('loginPassword','');hideLogin();state.page='overview';$$('.page').forEach(p=>p.hidden=p.id!=='page-overview');$$('.nav-item').forEach(b=>{b.classList.toggle('active',b.dataset.section==='overview');if(b.dataset.section==='overview')b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');});byId('pageTitle').textContent='Overview';await refreshAll();});};
  byId('logoutBtn').onclick=e=>perform(e.currentTarget,async()=>{try{await post('/api/logout');}finally{showLogin();}});
  byId('refreshBtn').onclick=e=>perform(e.currentTarget,async()=>{await refreshAll();if(state.page==='logs')await loadLogs();toast('Refreshed');});
  $$('.nav-item,[data-go]').forEach(b=>b.onclick=()=>navigate(b.dataset.section||b.dataset.go));
  byId('themeSelect').onchange=e=>applyTheme(e.target.value);
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change',()=>{if(val('themeSelect')==='auto')applyTheme('auto');});
  byId('addMountBtn').onclick=()=>openMountForm();byId('cancelMount').onclick=closeMountForm;
  byId('sourceType').onchange=()=>{set('sourcePath','');set('sourceUsername','');set('sourcePassword','');set('remoteOptions','');sourceFields();};
  byId('toggleSourcePassword').onclick=e=>{const input=byId('sourcePassword');input.type=input.type==='password'?'text':'password';e.currentTarget.textContent=input.type==='password'?'Show':'Hide';};
  byId('testSource').onclick=e=>perform(e.currentTarget,async()=>{if(!val('sourcePath').trim())throw new Error('Enter a source path');await post('/api/test-source'+(state.editMount?'?mount_id='+enc(state.editMount):''),mountPayload(true));toast('Source is accessible');});
  byId('mountForm').onsubmit=e=>{e.preventDefault();perform(e.submitter,async()=>{const editing=state.editMount;if(editing&&!confirm('Save changes? An active mount and its shares will be interrupted.'))return;try{if(editing)await put(mountUrl(editing),mountPayload());else await post('/api/mounts',mountPayload());closeMountForm();toast(editing?'Mount updated':'Mount created');}finally{await refreshAll();}});};
  byId('groupFilter').onchange=renderMounts;byId('mountRows').onclick=e=>{const b=e.target.closest('[data-mount-action]');if(b&&!state.busy)mountAction(b).catch(err=>toast(err.message,true));};
  $$('[data-bulk]').forEach(b=>b.onclick=()=>perform(b,async()=>{const group=val('groupFilter');const mounts=state.mounts.filter(m=>group==='*'||(m.mount_group||'')===group);if(!mounts.length)return;const action=b.dataset.bulk;if(action==='start'? !confirm(`Start ${mounts.length} mounts?`):!await warnClients(mounts,action[0].toUpperCase()+action.slice(1)))return;const result=await post('/api/mounts/bulk',{action,group:group==='*'?null:group});await refreshAll();openDialog('Group operation results',`<pre>${escapeHtml(result.items.map(x=>`${x.name}: ${x.ok?'OK':x.error}`).join('\n'))}</pre>`);}));
  byId('browseBtn').onclick=e=>perform(e.currentTarget,async()=>{if(val('sourceType')!=='local'){await browseRemote();return;}try{await browsePath(val('sourcePath').trim());}catch(_){await browsePath();}});
  byId('closePathBtn').onclick=()=>byId('pathDialog').close();byId('pathUpBtn').onclick=()=>browsePath(state.pathParent).catch(err=>toast(err.message,true));
  ['rootList','directoryList'].forEach(id=>byId(id).onclick=e=>{const remote=e.target.closest('[data-remote-source]');if(remote){set('sourcePath',remote.dataset.remoteSource);byId('pathDialog').close();return;}const b=e.target.closest('[data-folder]');if(b)browsePath(b.dataset.folder).catch(err=>toast(err.message,true));});
  byId('selectPathBtn').onclick=()=>{set('sourcePath',state.path);byId('pathDialog').close();};
  byId('closeActionDialog').onclick=()=>{byId('actionDialog').close();byId('dialogBody').textContent='';};
  byId('addShareBtn').onclick=()=>openShareForm();byId('cancelShare').onclick=closeShareForm;byId('shareType').onchange=shareFields;
  byId('shareForm').onsubmit=e=>{e.preventDefault();perform(e.submitter,async()=>{const payload=sharePayload();if(!payload.path)throw new Error('Select a mounted folder');let result;try{result=state.editShare?await put(shareUrl(state.editShare),payload):await post('/api/shares',payload);closeShareForm();}finally{await refreshAll();}shareResultToast(result);});};
  byId('shareList').onclick=e=>{const b=e.target.closest('[data-share-action]');if(!b||state.busy)return;const s=state.shares.find(x=>x.id===b.dataset.id);if(!s)return;const action=b.dataset.shareAction;if(action==='edit'){openShareForm(s);return;}if(action==='copy'){const host=location.hostname.includes(':')?`[${location.hostname.replace(/^\[|\]$/g,'')}]`:location.hostname;copyText(s.share_type==='smb'?`//${host}/${s.share_name}`:`${host}:${s.path}`);return;}perform(b,async()=>{if((action==='delete'||action==='restart'||(action==='toggle'&&s.enabled))&&!confirm(`${action==='toggle'?'Disable':action[0].toUpperCase()+action.slice(1)} ${s.share_name}? Active clients may be disconnected.`))return;let result;try{result=action==='delete'?await remove(shareUrl(s.id)):await post(shareUrl(s.id)+'/'+action);}finally{await refreshAll();}if(action==='delete')toast('Share removed');else shareResultToast(result);});};
  byId('refreshClients').onclick=e=>perform(e.currentTarget,async()=>showClients(await api('/api/shares/clients')));
  byId('reloadSettings').onclick=e=>perform(e.currentTarget,async()=>{if(confirm('Reload saved settings and discard unsaved changes?'))await loadSettings();});
  byId('settingsForm').onsubmit=e=>{e.preventDefault();perform(e.submitter,async()=>{const payload=settingsPayload();if(!confirm('Apply settings? Service or credential changes may interrupt clients.'))return;await put('/api/settings',payload);await loadSettings();await refreshAll();toast('Settings saved');});};
  byId('passwordForm').onsubmit=e=>{e.preventDefault();perform(e.submitter,async()=>{if(val('newPassword')!==val('confirmPassword'))throw new Error('Passwords do not match');await post('/api/settings/password',{current_password:val('currentPassword'),new_password:val('newPassword')});showLogin();toast('Password changed. Sign in again.');});};
  byId('testWebhook').onclick=e=>perform(e.currentTarget,async()=>{await post('/api/settings/webhook/test');toast('Saved webhook test delivered');});
  byId('generateToken').onclick=e=>perform(e.currentTarget,async()=>{if(!confirm('Generate a token? Any existing monitoring token will stop working.'))return;const result=await post('/api/settings/monitoring-token');set('newToken',result.token);byId('tokenResult').hidden=false;byId('tokenState').textContent='A monitoring token is configured.';byId('revokeToken').disabled=false;toast('Token generated');});
  byId('copyToken').onclick=()=>copyText(val('newToken'));
  byId('revokeToken').onclick=e=>perform(e.currentTarget,async()=>{if(!confirm('Revoke the monitoring token?'))return;await remove('/api/settings/monitoring-token');set('newToken','');byId('tokenResult').hidden=true;byId('tokenState').textContent='No monitoring token configured.';toast('Token revoked');});
  byId('downloadBackup').onclick=e=>perform(e.currentTarget,async()=>{const password=val('backupPassword');if(!password&&!confirm('Create an unencrypted backup containing sensitive configuration?'))return;await download('/api/settings/backup',{method:'POST',body:JSON.stringify({password})},'packmount-config.json');set('backupPassword','');toast('Backup created');});
  byId('restoreBackup').onclick=e=>perform(e.currentTarget,async()=>{const file=byId('restoreFile').files[0];if(!file)throw new Error('Select a backup file');if(file.size>32*1024*1024)throw new Error('Backup exceeds size limit');if(!confirm('Replace the configuration, interrupt mounts and sign out? Only restore a trusted PackMount backup.'))return;await post('/api/settings/restore',{content:await file.text(),password:val('restorePassword'),confirm:true});set('restorePassword','');byId('restoreFile').value='';showLogin();toast('Configuration restored. Sign in again.');});
  byId('runDiagnostics').onclick=e=>perform(e.currentTarget,async()=>{const report=await api('/api/diagnostics');byId('diagnosticsResult').hidden=false;byId('diagnosticsResult').innerHTML=`<h3>Dependencies</h3>${Object.entries(report.versions||{}).map(([k,v])=>`<div class="health-row"><span>${escapeHtml(k)}</span><small>${escapeHtml(v)}</small></div>`).join('')}<h3>Mount propagation</h3><pre>${escapeHtml(JSON.stringify(report.propagation||{},null,2))}</pre><p class="footnote">${escapeHtml(report.note||'')}</p>`;toast('Diagnostics completed');});
  byId('exportDiagnostics').onclick=e=>perform(e.currentTarget,()=>download('/api/diagnostics/export',{},'packmount-diagnostics.json'));
  byId('checkUpdates').onclick=e=>perform(e.currentTarget,async()=>{const r=await api('/api/settings/update-check');byId('updateResult').textContent=r.latest?`Installed: ${r.current} | Latest stable tag: ${r.latest} | ${r.update_available?'Update available':'No newer tag found'}`:r.message||'No version information';});
  byId('logFilterForm').onsubmit=e=>{e.preventDefault();perform(e.submitter,loadLogs);};byId('exportLogs').onclick=e=>perform(e.currentTarget,()=>download('/api/logs/export?'+logQuery(true),{},'packmount-logs.csv'));
  byId('clearLogs').onclick=e=>perform(e.currentTarget,async()=>{if(!confirm('Permanently clear the activity log?'))return;await post('/api/logs/clear',{confirm:true});await loadLogs();await refreshAll();toast('Logs cleared');});
}
document.addEventListener('DOMContentLoaded',async()=>{
  bind();let theme='auto';try{theme=localStorage.getItem('packmount-theme')||'auto';}catch(_){}applyTheme(theme);
  try{await api('/api/me');hideLogin();}catch(_){showLogin();}
  if(state.authenticated)try{await refreshAll();}catch(err){toast(err.message,true);}
  window.addEventListener('offline',()=>invalidateSnapshot());
  setInterval(()=>{if(state.authenticated&&!state.busy&&!state.refreshing){refreshAll().catch(err=>toast(err.message,true));if(state.page==='logs'&&checked('logAutoRefresh'))loadLogs().catch(err=>toast(err.message,true));}},10000);
});
