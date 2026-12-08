'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const source=fs.readFileSync(path.join(__dirname,'../backend/static/app.js'),'utf8');
const health={API:'OK',FUSE:'OK',SMB:'OK',NFS:'Disabled'};
function frontend(){
  const elements=new Map();
  function element(id){
    if(!elements.has(id)){
      const classes=new Set();
      elements.set(id,{textContent:'',innerHTML:'',value:id==='groupFilter'?'*':'',hidden:true,options:[],classList:{toggle:(k,on)=>on?classes.add(k):classes.delete(k),contains:k=>classes.has(k)},setAttribute(k,v){this[k]=v;}});
    }
    return elements.get(id);
  }
  const fixture={mounts:{items:[{id:'m',mount_name:'Archive',source_type:'smb',source_path:'//nas/media',mount_to:'/mnt/packmount/media',status:'Mounted',health:'OK',mounted:true,desired_running:true,total_bytes:100,free_bytes:20}]},shares:{items:[{id:'s',share_name:'media',share_type:'smb',path:'/mnt/packmount/media',status:'Active',enabled:true}]},logs:{items:[]},system:{version:'1.5.3',health}};
  const network={fail:false};
  const context=vm.createContext({document:{querySelectorAll:()=>[],getElementById:element,addEventListener:()=>{}},console,AbortController,setTimeout,clearTimeout,fetch:async(url)=>{
    if(network.fail)throw new Error('network offline');
    const key=url.split('/')[2].split('?')[0];return {ok:true,json:async()=>structuredClone(fixture[key])};
  }});
  vm.runInContext(source,context);
  return {run:code=>vm.runInContext(code,context),element,network,fixture};
}
test('system status includes mounts, shares, partial observations and errors',()=>{
  const {run}=frontend();
  const h=JSON.stringify(health);
  for(const status of ['Checking','Waiting','Created','Mounting','Reconnecting','Stopping','Unknown'])assert.equal(run(`systemStatus(${h},[{status:'${status}'}],[],true).kind`),'warn');
  for(const status of ['Suspended','Unknown'])assert.equal(run(`systemStatus(${h},[],[{status:'${status}'}],true).kind`),'warn');
  assert.equal(run(`systemStatus(${h},[{status:'Stopped'}],[{status:'Disabled'}],true).kind`),'ok');
  assert.equal(run(`systemStatus(${h},[{status:'Unreachable'}],[{status:'Unknown'}],true).kind`),'bad');
  assert.equal(run(`systemStatus({API:'OK'},[],[],true).kind`),'warn');
  assert.equal(run(`systemStatus(${h},[],[],false).kind`),'warn');
});
test('activity severity overrides success-like text',()=>{
  const {run}=frontend();
  assert.equal(run("activityClass({level:'ERROR',message:'Enabled SMB share media'})"),'bad');
  assert.equal(run("activityClass({level:'WARN',message:'Enabled operation not verified for SMB share media'})"),'warn');
  assert.equal(run("activityClass({level:'INFO',message:'Enabled SMB share media'})"),'ok');
  assert.equal(run("activityClass({level:'INFO',message:'Stopped mount media'})"),'info');
  assert.equal(run("statusClass('Stopped')"),'neutral');
});
test('failed refresh invalidates every cached status and recovers on next success',async()=>{
  const {run,element,network}=frontend();run('state.authenticated=true');
  await run('refreshAll()');assert.equal(element('mountedCount').textContent,1);assert.equal(element('systemStatusBtn').classList.contains('ok'),true);
  network.fail=true;await assert.rejects(run('refreshAll()'),/network offline/);
  assert.equal(run('state.snapshotValid'),false);assert.equal(run('state.mounts[0].status'),'Unknown');assert.equal(run('state.shares[0].status'),'Unknown');
  assert.equal(element('mountedCount').textContent,'--');assert.equal(element('shareCount').textContent,'--');assert.equal(element('systemStatusBtn').classList.contains('ok'),false);assert.equal(element('systemStatusBtn').classList.contains('warn'),true);
  assert.match(element('settingsHealth').innerHTML,/Unknown/);assert.doesNotMatch(element('settingsHealth').innerHTML,/status ok/);assert.match(element('mountRows').innerHTML,/Unknown/);assert.match(element('shareList').innerHTML,/Unknown/);assert.match(element('lastRefreshed').textContent,/API refresh failed/);
  network.fail=false;await run('refreshAll()');assert.equal(element('systemStatusBtn').classList.contains('ok'),true);assert.equal(element('mountedCount').textContent,1);assert.equal(run('state.shares[0].status'),'Active');
});
