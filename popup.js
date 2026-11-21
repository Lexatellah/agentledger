const $=s=>document.querySelector(s),$$=s=>document.querySelectorAll(s);
let state={log:[],blocks:{},observe:[],locked:false,filter:"all",range:"all"};
function fmtTime(ts){return new Date(ts).toTimeString().slice(0,8)}
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function loadState(){const st=await chrome.runtime.sendMessage({type:"lockStatus"});state.locked=st.encrypted&&!st.unlocked;$("#lock-btn").hidden=!(st.encrypted&&st.unlocked);$("#status").textContent=st.encrypted?(st.unlocked?"encrypted · unlocked":"encrypted · locked"):"local · plaintext";if(state.locked){$("#lock-panel").hidden=false;$("#activity-main").hidden=true;return;}$("#lock-panel").hidden=true;$("#activity-main").hidden=false;const[l,b,o]=await Promise.all([chrome.runtime.sendMessage({type:"getLog"}),chrome.runtime.sendMessage({type:"getBlocks"}),chrome.runtime.sendMessage({type:"getObserve"})]);state.log=l.log||[];state.blocks=b.blocks||{};state.observe=o.observe||[];}
async function loadCurrentTab(){const[tab]=await chrome.tabs.query({active:true,currentWindow:true});const show=!!(tab&&tab.url&&tab.url.startsWith("http"));$("#observe-current").hidden=!show;$("#stop-observe-current").hidden=!show;if(!show)return;let origin;try{origin=new URL(tab.url).origin}catch{return}const observing=state.observe.includes(origin);$("#observe-current").hidden=observing;$("#stop-observe-current").hidden=!observing;$("#observe-current").dataset.origin=origin;$("#stop-observe-current").dataset.origin=origin;$("#observe-current").textContent="Observe "+origin;$("#stop-observe-current").textContent="Stop observing "+origin;}
function rangeMs(){if(state.range==="1h")return 3600e3;if(state.range==="24h")return 86400e3;if(state.range==="7d")return 604800e3;return Infinity}
function groupSessions(entries){
  // entries arrive newest-first already
  const grouped=[];
  for(const e of entries){
    const last=grouped[grouped.length-1];
    const sameOrigin=last&&last.origin===e.origin;
    const closeInTime=last&&Math.abs(last.lastTs-e.ts)<5*60*1000;
    const bothNavigate=e.action==="navigate"&&last&&last.action==="navigate";
    if(sameOrigin&&closeInTime&&bothNavigate){last.count++;last.lastTs=e.ts;}
    else grouped.push({origin:e.origin,action:e.action,detail:e.detail,risk:e.risk,ts:e.ts,lastTs:e.ts,count:1});
  }
  return grouped;
}
function renderLog(){
  const q=($("#search").value||"").toLowerCase();
  const cutoff=Date.now()-rangeMs();
  const list=$("#log-list");list.innerHTML="";
  const filtered=state.log.filter(e=>{
    if(e.ts<cutoff)return false;
    if(state.filter==="risk"&&!e.risk)return false;
    if(state.filter==="blocked"&&e.action!=="blocked")return false;
    if(!q)return true;
    return e.origin.toLowerCase().includes(q)||e.action.toLowerCase().includes(q)||(e.detail||"").toLowerCase().includes(q);
  });
  if(!filtered.length){list.innerHTML='<li class="empty">No matching entries.</li>';return;}
  const grouped=groupSessions(filtered.slice().reverse());
  for(const e of grouped){
    const li=document.createElement("li");
    if(e.risk)li.classList.add("risk-"+e.risk);
    if(e.action==="blocked")li.classList.add("blocked-row");
    const blocked=!!state.blocks[e.origin];
    const countLabel=e.count>1?` <span style="color:#8fb0ff;font-size:10px">×${e.count}</span>`:"";
    li.innerHTML=`<span class="ts" title="${esc(new Date(e.ts).toLocaleString())}">${fmtTime(e.ts)}</span><span class="action">${esc(e.action)}${countLabel}</span><span class="origin" title="${esc(e.detail||"")}">${esc(e.origin)}</span><button class="block-btn" data-origin="${esc(e.origin)}" data-blocked="${blocked?"0":"1"}">${blocked?"unblock":"block"}</button>`;
    list.appendChild(li);
  }
}
function renderBlocks(){const list=$("#block-list");const origins=Object.keys(state.blocks);list.innerHTML="";if(!origins.length){list.innerHTML='<li class="empty">No blocked origins.</li>';return;}for(const o of origins){const li=document.createElement("li");li.innerHTML=`<span>${esc(o)}</span><button data-origin="${esc(o)}">unblock</button>`;list.appendChild(li);}}
const PROVIDERS=[{id:"google",name:"Google — Connected apps",url:"https://myaccount.google.com/connections"},{id:"microsoft",name:"Microsoft — My apps",url:"https://myapps.microsoft.com"},{id:"github",name:"GitHub — Authorized apps",url:"https://github.com/settings/applications"},{id:"dropbox",name:"Dropbox — Connected apps",url:"https://www.dropbox.com/account/connected_apps"}];
function timeAgo(ts){const s=Math.floor((Date.now()-ts)/1000);if(s<60)return"just now";const m=Math.floor(s/60);if(m<60)return m+"m ago";const h=Math.floor(m/60);if(h<24)return h+"h ago";const d=Math.floor(h/24);if(d<30)return d+"d ago";return Math.floor(d/30)+"mo ago";}
async function renderAccounts(){const{checked}=await chrome.runtime.sendMessage({type:"getAccountsChecked"});const list=$("#accounts-list");list.innerHTML="";for(const p of PROVIDERS){const last=checked[p.id];const ago=last?timeAgo(last):"never checked";const li=document.createElement("li");li.innerHTML=`<a href="${p.url}" target="_blank" rel="noopener" data-provider="${p.id}">${esc(p.name)}</a><span class="meta">${esc(ago)}</span>`;list.appendChild(li);}}
document.addEventListener("click",async ev=>{const t=ev.target;
if(t.matches("nav button")){$$("nav button").forEach(b=>b.classList.remove("active"));t.classList.add("active");$$("main > section").forEach(s=>s.hidden=true);const sec=document.getElementById("tab-"+t.dataset.tab);if(sec)sec.hidden=false;if(t.dataset.tab==="activity"){await loadState();renderLog();await loadCurrentTab();}if(t.dataset.tab==="blocks"){await loadState();renderBlocks();}if(t.dataset.tab==="accounts")renderAccounts();}
else if(t.matches(".chip")){$$(".chip").forEach(c=>c.classList.remove("active"));t.classList.add("active");state.filter=t.dataset.filter;renderLog();}
else if(t.matches(".block-btn")){await chrome.runtime.sendMessage({type:"setBlock",origin:t.dataset.origin,blocked:t.dataset.blocked==="1"});await loadState();renderLog();renderBlocks();}
else if(t.matches("#block-list button")){await chrome.runtime.sendMessage({type:"setBlock",origin:t.dataset.origin,blocked:false});await loadState();renderLog();renderBlocks();}
else if(t.matches("#observe-current")){const origin=t.dataset.origin;const granted=await chrome.permissions.request({origins:[origin+"/*"]});if(!granted)return;await chrome.runtime.sendMessage({type:"addObserve",origin});await loadState();await loadCurrentTab();}
else if(t.matches("#stop-observe-current")){await chrome.runtime.sendMessage({type:"removeObserve",origin:t.dataset.origin});await loadState();await loadCurrentTab();}
else if(t.matches("#open-options")){await chrome.runtime.openOptionsPage();}
else if(t.matches("#unlock-btn")){const res=await chrome.runtime.sendMessage({type:"unlock",passphrase:$("#unlock-pass").value});if(!res.ok){$("#unlock-err").textContent=res.error||"Unlock failed";return;}$("#unlock-err").textContent="";await loadState();renderLog();}
else if(t.matches("#lock-btn")){await chrome.runtime.sendMessage({type:"lock"});await loadState();}
else if(t.matches("#accounts-list a")){await chrome.runtime.sendMessage({type:"markAccountChecked",provider:t.dataset.provider});setTimeout(renderAccounts,300);}});
$("#search").addEventListener("input",renderLog);
$("#range").addEventListener("change",e=>{state.range=e.target.value;renderLog();});
(async()=>{await loadState();renderLog();renderBlocks();renderAccounts();await loadCurrentTab();})();