const $=s=>document.querySelector(s);
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function download(name,content,type="application/json"){const blob=new Blob([content],{type});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
async function sha256Hex(str){const buf=new TextEncoder().encode(str);const h=await crypto.subtle.digest("SHA-256",buf);return[...new Uint8Array(h)].map(b=>b.toString(16).padStart(2,"0")).join("");}
async function refreshEncStatus(){try{const st=await chrome.runtime.sendMessage({type:"lockStatus"});$("#enc-off").hidden=st.encrypted;$("#enc-on").hidden=!st.encrypted;$("#locked-banner").hidden=!(st.encrypted&&!st.unlocked);return st;}catch(e){return{encrypted:false,unlocked:true};}}
async function safeGetLog(){try{const r=await chrome.runtime.sendMessage({type:"getLog"});if(!r.ok)return{error:r.error||"unknown",log:[]};return{log:r.log||[]};}catch(e){return{error:String(e.message||e),log:[]};}}
async function renderStats(){
  const el=$("#stats");
  const st=await refreshEncStatus();
  if(st.encrypted&&!st.unlocked){el.innerHTML='<span class="err">Log is encrypted and locked. Unlock from the popup first.</span>';return;}
  const{log,error}=await safeGetLog();
  if(error){el.innerHTML='<span class="err">Could not read log: '+esc(error)+'</span>';return;}
  if(!log.length){el.textContent="No entries yet.";return;}
  const byA={},byO={};let min=Infinity,max=0;
  for(const e of log){byA[e.action]=(byA[e.action]||0)+1;byO[e.origin]=(byO[e.origin]||0)+1;if(e.ts<min)min=e.ts;if(e.ts>max)max=e.ts;}
  const top=Object.entries(byO).sort((a,b)=>b[1]-a[1]).slice(0,10);
  el.innerHTML=`<div class="stat-grid"><div><div class="num">${log.length}</div><div class="lbl">entries</div></div><div><div class="num">${Object.keys(byO).length}</div><div class="lbl">origins</div></div><div><div class="num">${Object.keys(byA).length}</div><div class="lbl">action types</div></div></div><h3>Top origins</h3><ul class="stat-list">${top.map(([o,c])=>`<li><span>${esc(o)}</span><span>${c}</span></li>`).join("")}</ul><h3>Actions</h3><ul class="stat-list">${Object.entries(byA).sort((a,b)=>b[1]-a[1]).map(([a,c])=>`<li><span>${esc(a)}</span><span>${c}</span></li>`).join("")}</ul><p class="small">Range: ${new Date(min).toLocaleString()} — ${new Date(max).toLocaleString()}</p>`;
}
async function verifyChain(){
  const out=$("#verify-out");
  out.innerHTML="Checking…";
  const st=await refreshEncStatus();
  if(st.encrypted&&!st.unlocked){out.innerHTML='<span class="err">Log is encrypted and locked. Unlock from the popup first.</span>';return;}
  const{log,error}=await safeGetLog();
  if(error){out.innerHTML='<span class="err">Could not read log: '+esc(error)+'</span>';return;}
  if(!log.length){out.innerHTML='<span class="ok">Log is empty — nothing to verify.</span>';return;}
  for(let i=0;i<log.length;i++){
    const e=log[i];
    const expected=await sha256Hex(JSON.stringify({ts:e.ts,origin:e.origin,action:e.action,detail:e.detail,risk:e.risk,prev:e.prev}));
    if(expected!==e.hash){out.innerHTML=`<span class="err">BROKEN at entry #${i+1} (${esc(e.action)} on ${esc(e.origin)}). Hash mismatch.</span>`;return;}
    const expectedPrev=i===0?"0".repeat(64):log[i-1].hash;
    if(e.prev!==expectedPrev){out.innerHTML=`<span class="err">BROKEN at entry #${i+1} — prev link mismatch.</span>`;return;}
  }
  out.innerHTML=`<span class="ok">Chain intact: ${log.length} entries verified. Log has not been tampered with.</span>`;
}
document.addEventListener("click",async ev=>{const t=ev.target;
if(t.matches("#enc-enable")){const p1=$("#enc-pass").value,p2=$("#enc-pass2").value;if(p1.length<8){$("#enc-err").textContent="Min 8 characters.";return}if(p1!==p2){$("#enc-err").textContent="Passphrases do not match.";return}const r=await chrome.runtime.sendMessage({type:"enableEncryption",passphrase:p1});if(!r.ok){$("#enc-err").textContent=r.error||"failed";return}$("#enc-err").textContent="";$("#enc-pass").value="";$("#enc-pass2").value="";await refreshEncStatus();await renderStats();}
else if(t.matches("#enc-disable")){if(!confirm("Decrypt log and store as plaintext? Removes passphrase protection."))return;const r=await chrome.runtime.sendMessage({type:"disableEncryption"});if(!r.ok){$("#enc-err").textContent=r.error||"failed";return}await refreshEncStatus();await renderStats();}
else if(t.matches("#enc-lock")){await chrome.runtime.sendMessage({type:"lock"});await refreshEncStatus();await renderStats();}
else if(t.matches("#verify-btn")){await verifyChain();}
else if(t.matches("#export-plain")){const{log,error}=await safeGetLog();if(error){$("#import-err").textContent="Cannot export: "+error;return;}download(`agentledger-${new Date().toISOString().slice(0,10)}.json`,JSON.stringify(log,null,2));}
else if(t.matches("#import-btn")){const file=$("#import-file").files[0];if(!file){$("#import-err").textContent="Choose a file first.";return}try{const parsed=JSON.parse(await file.text());const entries=Array.isArray(parsed)?parsed:(parsed.log||[]);if(!Array.isArray(entries)){$("#import-err").textContent="Not a valid export.";return}const r=await chrome.runtime.sendMessage({type:"mergeLog",entries});$("#import-err").textContent=r.ok?`Imported ${r.count} entries.`:(r.error||"Import failed.");await renderStats();}catch(e){$("#import-err").textContent="Import failed: "+e.message;}}
else if(t.matches("#clear-all")){if(!confirm("Clear ALL local data? Cannot be undone."))return;await chrome.storage.local.clear();await chrome.storage.session.clear();$("#clear-err").textContent="All data cleared.";await refreshEncStatus();await renderStats();}});
(async()=>{await refreshEncStatus();await renderStats();})();