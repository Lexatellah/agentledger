# =====================================================================
# AgentLedger v1.0.0 — full installer
# Creates a complete, production-quality MV3 extension on your Desktop.
# Usage: powershell -ExecutionPolicy Bypass -File .\install-agentledger-full.ps1
# =====================================================================
$ErrorActionPreference = "Stop"
$root = Join-Path $env:USERPROFILE "Desktop\AgentLedger"
New-Item -ItemType Directory -Force -Path $root | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding($false)
function W($n, $c) { [System.IO.File]::WriteAllText((Join-Path $root $n), $c, $utf8); Write-Host "  $n" }
Write-Host "Writing AgentLedger v1.0.0 to $root"

# ---------------------------- manifest.json ----------------------------
W "manifest.json" @'
{
  "manifest_version": 3,
  "name": "AgentLedger",
  "version": "1.0.0",
  "description": "Local-first audit of browser activity with tamper-evident log, per-origin blocks, optional encryption. No telemetry.",
  "permissions": ["storage", "webNavigation", "tabs", "scripting"],
  "optional_host_permissions": ["*://*/*"],
  "background": { "service_worker": "background.js", "type": "module" },
  "action": { "default_popup": "popup.html", "default_title": "AgentLedger" },
  "options_ui": { "page": "options.html", "open_in_tab": true }
}
'@

# ---------------------------- crypto.js ----------------------------
W "crypto.js" @'
// Crypto utilities — Web Crypto API only, no external deps.
const PBKDF2_ITER = 250000, SALT_LEN = 16, IV_LEN = 12;

export async function sha256Hex(str) {
  const buf = new TextEncoder().encode(str);
  const h = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, "0")).join("");
}
export function randomBytes(n) { return crypto.getRandomValues(new Uint8Array(n)); }
export function b64(b) { return btoa(String.fromCharCode(...new Uint8Array(b))); }
export function unb64(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }

async function derive(pass, salt) {
  const base = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITER, hash: "SHA-256" },
    base, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]
  );
}

export async function makeKeyMaterial(pass) {
  const salt = randomBytes(SALT_LEN);
  const key = await derive(pass, salt);
  const raw = await crypto.subtle.exportKey("raw", key);
  return { salt: b64(salt), rawKeyB64: b64(raw) };
}
export async function importRawKey(b64key) {
  return crypto.subtle.importKey("raw", unb64(b64key), "AES-GCM", false, ["encrypt", "decrypt"]);
}
export async function deriveFromPassphrase(pass, saltB64) {
  return derive(pass, unb64(saltB64));
}
export async function encrypt(key, plaintext) {
  const iv = randomBytes(IV_LEN);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext)
  );
  return { iv: b64(iv), ct: b64(ct) };
}
export async function decrypt(key, payload) {
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(payload.iv) }, key, unb64(payload.ct)
  );
  return new TextDecoder().decode(pt);
}
export async function verifyKey(key) {
  const t = "agentledger-verify";
  return (await decrypt(key, await encrypt(key, t))) === t;
}
'@

# ---------------------------- background.js ----------------------------
W "background.js" @'
import {
  sha256Hex, encrypt, decrypt, importRawKey,
  deriveFromPassphrase, makeKeyMaterial, verifyKey, b64
} from "./crypto.js";

const LOG_KEY = "al_log", BLOCK_KEY = "al_blocks", OBSERVE_KEY = "al_observe";
const ENC_KEY = "al_enc", SESSION_KEY = "al_session_key", MAX_ENTRIES = 10000;

const RISK_RULES = {
  financial: ["bank","chase","wellsfargo","paypal","stripe","venmo","cash.app","coinbase","binance","kraken"],
  email: ["mail.google","outlook","yahoo","protonmail","fastmail","zoho"],
  social: ["facebook","twitter","x.com","instagram","tiktok","linkedin","reddit","discord"],
  shopping: ["amazon","ebay","etsy","walmart","target","shopify","aliexpress"],
  dev: ["github","gitlab","bitbucket","npmjs","pypi","vercel","netlify"]
};
function riskTag(origin) {
  const host = origin.replace(/^https?:\/\//, "").split("/")[0];
  for (const [cat, list] of Object.entries(RISK_RULES))
    if (list.some(d => host.includes(d))) return cat;
  return null;
}

async function getSessionKey() {
  const { [SESSION_KEY]: k } = await chrome.storage.session.get(SESSION_KEY);
  if (!k) return null;
  try { return await importRawKey(k); } catch { return null; }
}
async function setSessionKey(key) {
  const raw = await crypto.subtle.exportKey("raw", key);
  await chrome.storage.session.set({ [SESSION_KEY]: b64(raw) });
}
async function clearSessionKey() { await chrome.storage.session.remove(SESSION_KEY); }
async function encEnabled() {
  const { [ENC_KEY]: e } = await chrome.storage.local.get(ENC_KEY);
  return !!(e && e.enabled);
}

async function readLog() {
  const { [LOG_KEY]: s } = await chrome.storage.local.get(LOG_KEY);
  if (!s) return [];
  if (!(await encEnabled())) return Array.isArray(s) ? s : [];
  if (typeof s !== "object" || !s.iv || !s.ct) return [];
  const key = await getSessionKey();
  if (!key) throw new Error("LOCKED");
  return JSON.parse(await decrypt(key, s));
}
async function writeLog(log) {
  if (log.length > MAX_ENTRIES) log.splice(0, log.length - MAX_ENTRIES);
  if (!(await encEnabled())) {
    await chrome.storage.local.set({ [LOG_KEY]: log });
    return;
  }
  const key = await getSessionKey();
  if (!key) throw new Error("LOCKED");
  await chrome.storage.local.set({ [LOG_KEY]: await encrypt(key, JSON.stringify(log)) });
}
async function append(entry) {
  let log;
  try { log = await readLog(); } catch (e) { if (e.message === "LOCKED") return; throw e; }
  const prev = log.length ? log[log.length - 1].hash : "0".repeat(64);
  const rec = { ts: Date.now(), origin: entry.origin, action: entry.action,
                detail: (entry.detail || "").slice(0, 300), risk: riskTag(entry.origin), prev };
  rec.hash = await sha256Hex(JSON.stringify(rec));
  log.push(rec);
  await writeLog(log);
  try { await chrome.action.setBadgeText({ text: String(Math.min(log.length, 99)) }); } catch {}
}

chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0) return;
  if (!d.url || !d.url.startsWith("http")) return;
  let origin; try { origin = new URL(d.url).origin; } catch { return; }
  const { [BLOCK_KEY]: blocks } = await chrome.storage.local.get({ [BLOCK_KEY]: {} });
  if (blocks[origin]) {
    await append({ origin, action: "blocked", detail: d.url });
    const bu = chrome.runtime.getURL(
      "blocked.html?origin=" + encodeURIComponent(origin) + "&url=" + encodeURIComponent(d.url)
    );
    try { await chrome.tabs.update(d.tabId, { url: bu }); } catch {}
    return;
  }
  let path = "/"; try { path = new URL(d.url).pathname; } catch {}
  await append({ origin, action: "navigate", detail: path });
});

chrome.webNavigation.onCommitted.addListener(async (d) => {
  if (d.frameId !== 0) return;
  const { [OBSERVE_KEY]: obs } = await chrome.storage.local.get({ [OBSERVE_KEY]: [] });
  if (!obs.length) return;
  let origin; try { origin = new URL(d.url).origin; } catch { return; }
  if (!obs.includes(origin)) return;
  const has = await chrome.permissions.contains({ origins: [origin + "/*"] });
  if (!has) return;
  try {
    await chrome.scripting.executeScript({ target: { tabId: d.tabId }, files: ["content.js"] });
  } catch {}
});

chrome.runtime.onMessage.addListener((msg, _s, respond) => {
  (async () => {
    try {
      if (msg.type === "log") {
        await append(msg); respond({ ok: true });
      } else if (msg.type === "getLog") {
        respond({ ok: true, log: await readLog() });
      } else if (msg.type === "getBlocks") {
        const { [BLOCK_KEY]: b } = await chrome.storage.local.get({ [BLOCK_KEY]: {} });
        respond({ ok: true, blocks: b });
      } else if (msg.type === "setBlock") {
        const { [BLOCK_KEY]: b } = await chrome.storage.local.get({ [BLOCK_KEY]: {} });
        if (msg.blocked) b[msg.origin] = true; else delete b[msg.origin];
        await chrome.storage.local.set({ [BLOCK_KEY]: b });
        await append({ origin: msg.origin, action: msg.blocked ? "block_added" : "block_removed" });
        respond({ ok: true });
      } else if (msg.type === "getObserve") {
        const { [OBSERVE_KEY]: o } = await chrome.storage.local.get({ [OBSERVE_KEY]: [] });
        respond({ ok: true, observe: o });
      } else if (msg.type === "addObserve") {
        const { [OBSERVE_KEY]: o } = await chrome.storage.local.get({ [OBSERVE_KEY]: [] });
        if (!o.includes(msg.origin)) o.push(msg.origin);
        await chrome.storage.local.set({ [OBSERVE_KEY]: o });
        await append({ origin: msg.origin, action: "observe_added" });
        respond({ ok: true });
      } else if (msg.type === "removeObserve") {
        const { [OBSERVE_KEY]: o } = await chrome.storage.local.get({ [OBSERVE_KEY]: [] });
        const i = o.indexOf(msg.origin); if (i >= 0) o.splice(i, 1);
        await chrome.storage.local.set({ [OBSERVE_KEY]: o });
        await append({ origin: msg.origin, action: "observe_removed" });
        try { await chrome.permissions.remove({ origins: [msg.origin + "/*"] }); } catch {}
        respond({ ok: true });
      } else if (msg.type === "clearLog") {
        await chrome.storage.local.set({ [LOG_KEY]: (await encEnabled()) ? null : [] });
        try { await chrome.action.setBadgeText({ text: "" }); } catch {}
        respond({ ok: true });
      } else if (msg.type === "lockStatus") {
        const e = await encEnabled(), k = await getSessionKey();
        respond({ ok: true, encrypted: e, unlocked: !!k });
      } else if (msg.type === "unlock") {
        const { [ENC_KEY]: e } = await chrome.storage.local.get(ENC_KEY);
        if (!e || !e.enabled) { respond({ ok: false, error: "encryption not enabled" }); return; }
        const key = await deriveFromPassphrase(msg.passphrase, e.salt);
        if (!(await verifyKey(key))) { respond({ ok: false, error: "wrong passphrase" }); return; }
        await setSessionKey(key);
        respond({ ok: true });
      } else if (msg.type === "enableEncryption") {
        const { salt, rawKeyB64 } = await makeKeyMaterial(msg.passphrase);
        const key = await importRawKey(rawKeyB64);
        const { [LOG_KEY]: existing } = await chrome.storage.local.get(LOG_KEY);
        const plaintext = Array.isArray(existing) ? existing : [];
        await chrome.storage.local.set({
          [LOG_KEY]: await encrypt(key, JSON.stringify(plaintext)),
          [ENC_KEY]: { enabled: true, salt }
        });
        await setSessionKey(key);
        respond({ ok: true });
      } else if (msg.type === "disableEncryption") {
        const key = await getSessionKey();
        if (!key) { respond({ ok: false, error: "locked" }); return; }
        let log = []; try { log = await readLog(); } catch {}
        await chrome.storage.local.set({ [LOG_KEY]: log });
        await chrome.storage.local.remove(ENC_KEY);
        await clearSessionKey();
        respond({ ok: true });
      } else if (msg.type === "lock") {
        await clearSessionKey(); respond({ ok: true });
      } else if (msg.type === "getAccountsChecked") {
        const { al_accounts_checked: c } = await chrome.storage.local.get({ al_accounts_checked: {} });
        respond({ ok: true, checked: c });
      } else if (msg.type === "markAccountChecked") {
        const { al_accounts_checked: c } = await chrome.storage.local.get({ al_accounts_checked: {} });
        c[msg.provider] = Date.now();
        await chrome.storage.local.set({ al_accounts_checked: c });
        respond({ ok: true });
      } else if (msg.type === "mergeLog") {
        // Import: append entries preserving their action/detail
        for (const e of msg.entries) {
          await append({ origin: e.origin, action: "imported_" + e.action, detail: e.detail || "" });
        }
        respond({ ok: true, count: msg.entries.length });
      } else {
        respond({ ok: false, error: "unknown: " + msg.type });
      }
    } catch (e) { respond({ ok: false, error: String(e && e.message || e) }); }
  })();
  return true;
});
'@

# ---------------------------- content.js ----------------------------
W "content.js" @'
// Content observer. Injected ONLY on origins the user explicitly opted into.
// Captures: clicks (element label, NOT input values), form submits (action origin, NOT fields).
// NEVER captures: text typed into inputs, textarea content, password values, clipboard.
(function () {
  if (window.__agentledger_active) return;
  window.__agentledger_active = true;

  function send(action, detail) {
    try {
      chrome.runtime.sendMessage({ type: "log", origin: location.origin, action, detail: (detail || "").slice(0, 200) });
    } catch {}
  }

  document.addEventListener("click", (ev) => {
    const el = ev.target;
    if (!el || !el.tagName) return;
    const tag = el.tagName.toLowerCase();
    if (tag === "input") { send("click_input", tag + "[" + (el.type || "text") + "]"); return; }
    if (tag === "textarea" || tag === "select") { send("click_input", tag); return; }
    let label = "";
    if (["button", "a"].includes(tag) || el.getAttribute("role") === "button") {
      label = (el.innerText || el.getAttribute("aria-label") || el.textContent || "")
        .trim().replace(/\s+/g, " ").slice(0, 50);
    }
    send("click", tag + (label ? ": " + label : ""));
  }, true);

  document.addEventListener("submit", (ev) => {
    const form = ev.target;
    if (!form || form.tagName.toLowerCase() !== "form") return;
    let actionOrigin = "unknown";
    try { actionOrigin = new URL(form.action || location.href, location.href).origin; } catch {}
    send("form_submit", (form.method || "get").toUpperCase() + " -> " + actionOrigin);
  }, true);
})();
'@

# ---------------------------- popup.html ----------------------------
W "popup.html" @'
<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="popup.css"></head><body>
<header><div class="brand"><h1>AgentLedger</h1><span class="sub" id="status">…</span></div>
<button id="lock-btn" class="ghost" hidden>Lock</button></header>
<nav>
  <button data-tab="activity" class="active">Activity</button>
  <button data-tab="accounts">Accounts</button>
  <button data-tab="blocks">Blocks</button>
  <button data-tab="settings">Settings</button>
</nav>
<main>
  <section id="tab-activity">
    <div id="lock-panel" hidden>
      <p class="hint">Log is encrypted. Enter passphrase to unlock.</p>
      <input type="password" id="unlock-pass" placeholder="Passphrase">
      <button id="unlock-btn">Unlock</button>
      <p class="err" id="unlock-err"></p>
    </div>
    <div id="activity-main">
      <div class="toolbar"><input type="search" id="search" placeholder="filter origin, action, detail…"></div>
      <div class="toolbar">
        <button id="observe-current" hidden>Observe this site</button>
        <button id="stop-observe-current" hidden>Stop observing</button>
      </div>
      <ul id="log-list"></ul>
    </div>
  </section>
  <section id="tab-accounts" hidden>
    <p class="hint">Each link opens the provider's official connected-apps page. Review what has access. This tool never reads those pages for you.</p>
    <ul id="accounts-list" class="links"></ul>
  </section>
  <section id="tab-blocks" hidden>
    <p class="hint">Blocked origins are intercepted before page load.</p>
    <ul id="block-list"></ul>
  </section>
  <section id="tab-settings" hidden>
    <p class="hint">Encryption, export, import, stats, danger zone.</p>
    <button id="open-options" class="primary">Open settings page</button>
    <p class="small">No network. No telemetry. Everything local.</p>
  </section>
</main>
<script type="module" src="popup.js"></script></body></html>
'@

# ---------------------------- popup.css ----------------------------
W "popup.css" @'
*{box-sizing:border-box}
body{margin:0;font:13px/1.4 system-ui,-apple-system,"Segoe UI",sans-serif;color:#e8e8e8;background:#17181c;width:400px;height:560px;display:flex;flex-direction:column}
header{padding:10px 12px 6px;border-bottom:1px solid #262830;display:flex;justify-content:space-between;align-items:center}
h1{margin:0;font-size:15px}
.sub{font-size:11px;color:#7f8391}
.ghost{background:transparent;border:1px solid #383b45;color:#9aa0ac;padding:4px 8px;border-radius:4px;cursor:pointer;font-size:11px}
nav{display:flex;border-bottom:1px solid #262830}
nav button{flex:1;background:transparent;border:0;color:#9aa0ac;padding:9px;cursor:pointer;font-size:12px}
nav button.active{color:#fff;border-bottom:2px solid #5b8def}
main{flex:1;overflow-y:auto;padding:8px 10px}
.toolbar{display:flex;gap:6px;margin-bottom:8px}
.toolbar input{flex:1;background:#23252c;border:1px solid #2f323c;color:#e8e8e8;padding:6px 8px;border-radius:4px;font-size:12px}
.toolbar button{flex:1;background:#23252c;border:1px solid #2f323c;color:#d6d9e0;padding:6px;border-radius:4px;cursor:pointer;font-size:12px}
.toolbar button:hover{background:#2b2e37}
ul{list-style:none;padding:0;margin:0}
#log-list li{padding:6px 8px;border-bottom:1px solid #22242b;font-size:12px;display:flex;gap:6px;align-items:baseline;flex-wrap:wrap}
#log-list li.empty{color:#6a6f7c;justify-content:center}
#log-list .ts{color:#6a6f7c;font-size:11px;min-width:56px;font-variant-numeric:tabular-nums}
#log-list .action{color:#8fb0ff;font-weight:600;min-width:68px}
#log-list .origin{color:#e8e8e8;word-break:break-all;flex:1;min-width:0}
#log-list .block-btn{background:transparent;border:1px solid #383b45;color:#9aa0ac;font-size:10px;padding:2px 6px;border-radius:3px;cursor:pointer;flex-shrink:0}
#log-list .block-btn:hover{border-color:#d04a4a;color:#ff7676}
#log-list .block-btn.on{border-color:#5b8def;color:#8fb0ff}
#log-list li.risk-financial .action{color:#ffb060}
#log-list li.risk-email .action{color:#c68bff}
#log-list li.risk-social .action{color:#7ad1ff}
#log-list li.risk-shopping .action{color:#8cffa0}
#log-list li.risk-dev .action{color:#d0d0ff}
.hint{color:#7f8391;font-size:11px;margin:4px 0 10px}
.links li{padding:8px 0;border-bottom:1px solid #22242b;display:flex;justify-content:space-between;align-items:center;gap:8px}
.links a{color:#8fb0ff;text-decoration:none;font-size:12px}
.links a:hover{text-decoration:underline}
.links .meta{color:#6a6f7c;font-size:11px;flex-shrink:0}
#block-list li{padding:6px 8px;border-bottom:1px solid #22242b;display:flex;justify-content:space-between;align-items:center;font-size:12px;gap:8px}
#block-list li.empty{color:#6a6f7c;justify-content:center}
#block-list button{background:transparent;border:1px solid #383b45;color:#ff7676;font-size:10px;padding:2px 6px;border-radius:3px;cursor:pointer;flex-shrink:0}
.err{color:#ff7676;font-size:11px;margin:4px 0 0}
.small{color:#6a6f7c;font-size:11px;margin-top:12px}
#lock-panel{padding:12px;background:#1e2028;border:1px solid #2f323c;border-radius:6px}
#lock-panel input{width:100%;background:#23252c;border:1px solid #2f323c;color:#e8e8e8;padding:6px 8px;border-radius:4px;margin-bottom:6px;font-size:12px}
#lock-panel button{background:#5b8def;color:white;border:0;padding:6px 12px;border-radius:4px;cursor:pointer;font-size:12px}
.primary{background:#5b8def;color:white;border:0;padding:8px 12px;border-radius:4px;cursor:pointer;font-size:12px}
'@

# ---------------------------- popup.js ----------------------------
W "popup.js" @'
const $ = s => document.querySelector(s), $$ = s => document.querySelectorAll(s);
let state = { log: [], blocks: {}, observe: [], locked: false };

function fmtTime(ts){return new Date(ts).toTimeString().slice(0,8)}
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}

async function loadState(){
  const st = await chrome.runtime.sendMessage({ type:"lockStatus" });
  state.locked = st.encrypted && !st.unlocked;
  $("#lock-btn").hidden = !(st.encrypted && st.unlocked);
  $("#status").textContent = st.encrypted ? (st.unlocked?"encrypted · unlocked":"encrypted · locked") : "local · plaintext";
  if (state.locked){ $("#lock-panel").hidden=false; $("#activity-main").hidden=true; return; }
  $("#lock-panel").hidden=true; $("#activity-main").hidden=false;
  const [l,b,o] = await Promise.all([
    chrome.runtime.sendMessage({type:"getLog"}),
    chrome.runtime.sendMessage({type:"getBlocks"}),
    chrome.runtime.sendMessage({type:"getObserve"})
  ]);
  state.log = l.log||[]; state.blocks = b.blocks||{}; state.observe = o.observe||[];
}

async function loadCurrentTab(){
  const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
  const show = !!(tab && tab.url && tab.url.startsWith("http"));
  $("#observe-current").hidden = !show; $("#stop-observe-current").hidden = !show;
  if (!show) return;
  let origin; try{origin=new URL(tab.url).origin}catch{return}
  const observing = state.observe.includes(origin);
  $("#observe-current").hidden = observing; $("#stop-observe-current").hidden = !observing;
  $("#observe-current").dataset.origin = origin; $("#stop-observe-current").dataset.origin = origin;
  $("#observe-current").textContent = "Observe " + origin;
  $("#stop-observe-current").textContent = "Stop observing " + origin;
}

function renderLog(){
  const q = ($("#search").value||"").toLowerCase();
  const list = $("#log-list"); list.innerHTML = "";
  const f = state.log.filter(e=>!q||e.origin.toLowerCase().includes(q)||e.action.toLowerCase().includes(q)||(e.detail||"").toLowerCase().includes(q));
  if (!f.length){ list.innerHTML='<li class="empty">No activity yet.</li>'; return; }
  for (const e of f.slice().reverse()){
    const li = document.createElement("li");
    if (e.risk) li.classList.add("risk-"+e.risk);
    const blocked = !!state.blocks[e.origin];
    li.innerHTML = `<span class="ts" title="${esc(new Date(e.ts).toLocaleString())}">${fmtTime(e.ts)}</span>
      <span class="action">${esc(e.action)}</span>
      <span class="origin" title="${esc(e.detail||"")}">${esc(e.origin)}</span>
      <button class="block-btn ${blocked?"on":""}" data-origin="${esc(e.origin)}" data-blocked="${blocked?"0":"1"}">${blocked?"unblock":"block"}</button>`;
    list.appendChild(li);
  }
}
function renderBlocks(){
  const list = $("#block-list"); const origins = Object.keys(state.blocks); list.innerHTML="";
  if (!origins.length){ list.innerHTML='<li class="empty">No blocked origins.</li>'; return; }
  for (const o of origins){
    const li = document.createElement("li");
    li.innerHTML = `<span>${esc(o)}</span><button data-origin="${esc(o)}">unblock</button>`;
    list.appendChild(li);
  }
}
const PROVIDERS = [
  { id:"google", name:"Google — Connected apps", url:"https://myaccount.google.com/connections" },
  { id:"microsoft", name:"Microsoft — My apps", url:"https://myapps.microsoft.com" },
  { id:"github", name:"GitHub — Authorized apps", url:"https://github.com/settings/applications" },
  { id:"dropbox", name:"Dropbox — Connected apps", url:"https://www.dropbox.com/account/connected_apps" }
];
function timeAgo(ts){
  const s=Math.floor((Date.now()-ts)/1000); if(s<60)return"just now";
  const m=Math.floor(s/60); if(m<60)return m+"m ago";
  const h=Math.floor(m/60); if(h<24)return h+"h ago";
  const d=Math.floor(h/24); if(d<30)return d+"d ago";
  return Math.floor(d/30)+"mo ago";
}
async function renderAccounts(){
  const { checked } = await chrome.runtime.sendMessage({type:"getAccountsChecked"});
  const list = $("#accounts-list"); list.innerHTML="";
  for (const p of PROVIDERS){
    const last = checked[p.id]; const ago = last ? timeAgo(last) : "never checked";
    const li = document.createElement("li");
    li.innerHTML = `<a href="${p.url}" target="_blank" rel="noopener" data-provider="${p.id}">${esc(p.name)}</a><span class="meta">${esc(ago)}</span>`;
    list.appendChild(li);
  }
}

document.addEventListener("click", async ev=>{
  const t = ev.target;
  if (t.matches("nav button")){
    $$("nav button").forEach(b=>b.classList.remove("active")); t.classList.add("active");
    $$("main > section").forEach(s=>s.hidden=true);
    const sec = document.getElementById("tab-"+t.dataset.tab); if (sec) sec.hidden=false;
    if (t.dataset.tab==="activity"){ await loadState(); renderLog(); await loadCurrentTab(); }
    if (t.dataset.tab==="blocks"){ await loadState(); renderBlocks(); }
    if (t.dataset.tab==="accounts") renderAccounts();
  } else if (t.matches(".block-btn")){
    await chrome.runtime.sendMessage({type:"setBlock",origin:t.dataset.origin,blocked:t.dataset.blocked==="1"});
    await loadState(); renderLog(); renderBlocks();
  } else if (t.matches("#block-list button")){
    await chrome.runtime.sendMessage({type:"setBlock",origin:t.dataset.origin,blocked:false});
    await loadState(); renderLog(); renderBlocks();
  } else if (t.matches("#observe-current")){
    const origin = t.dataset.origin;
    const granted = await chrome.permissions.request({origins:[origin+"/*"]});
    if (!granted) return;
    await chrome.runtime.sendMessage({type:"addObserve",origin});
    await loadState(); await loadCurrentTab();
  } else if (t.matches("#stop-observe-current")){
    await chrome.runtime.sendMessage({type:"removeObserve",origin:t.dataset.origin});
    await loadState(); await loadCurrentTab();
  } else if (t.matches("#open-options")){
    await chrome.runtime.openOptionsPage();
  } else if (t.matches("#unlock-btn")){
    const res = await chrome.runtime.sendMessage({type:"unlock",passphrase:$("#unlock-pass").value});
    if (!res.ok){ $("#unlock-err").textContent = res.error||"Unlock failed"; return; }
    $("#unlock-err").textContent=""; await loadState(); renderLog();
  } else if (t.matches("#lock-btn")){
    await chrome.runtime.sendMessage({type:"lock"}); await loadState();
  } else if (t.matches("#accounts-list a")){
    await chrome.runtime.sendMessage({type:"markAccountChecked",provider:t.dataset.provider});
    setTimeout(renderAccounts,300);
  }
});
$("#search").addEventListener("input", renderLog);
(async()=>{ await loadState(); renderLog(); renderBlocks(); renderAccounts(); await loadCurrentTab(); })();
'@

# ---------------------------- options.html ----------------------------
W "options.html" @'
<!doctype html><html><head><meta charset="utf-8"><title>AgentLedger — Settings</title><link rel="stylesheet" href="options.css"></head><body>
<main>
<h1>AgentLedger — Settings</h1>
<p class="lede">Local-first. No network. No telemetry. All data stays on this device.</p>

<section>
  <h2>Encryption</h2>
  <p>Optionally encrypt the local log with a passphrase (AES-GCM-256, PBKDF2 250k iterations). You'll be asked to unlock after restarting the browser.</p>
  <div id="enc-off">
    <input type="password" id="enc-pass" placeholder="New passphrase (min 8 chars)">
    <input type="password" id="enc-pass2" placeholder="Confirm passphrase">
    <button id="enc-enable" class="primary">Enable encryption</button>
    <p class="err" id="enc-err"></p>
  </div>
  <div id="enc-on" hidden>
    <p class="ok">Encryption is enabled.</p>
    <button id="enc-disable" class="danger">Disable encryption (decrypt log)</button>
    <button id="enc-lock">Lock now</button>
  </div>
</section>

<section>
  <h2>Stats</h2>
  <div id="stats">Loading…</div>
</section>

<section>
  <h2>Export / Import</h2>
  <p class="warn">Exports are plaintext JSON. Store the file securely.</p>
  <button id="export-plain">Export log (plaintext JSON)</button>
  <div style="margin-top:8px">
    <input type="file" id="import-file" accept="application/json">
    <button id="import-btn">Import (merge)</button>
  </div>
  <p class="err" id="import-err"></p>
</section>

<section>
  <h2>Danger zone</h2>
  <button id="clear-all" class="danger">Clear all local data</button>
  <p class="err" id="clear-err"></p>
</section>

<section>
  <h2>About</h2>
  <p>AgentLedger v1.0.0. MIT licensed. <strong>Records:</strong> navigation, clicks (element label only), form submissions (origin + method only). <strong>Never records:</strong> text you type, input values, textarea content, password fields, clipboard. See README for boundaries.</p>
</section>
</main>
<script type="module" src="options.js"></script></body></html>
'@

# ---------------------------- options.css ----------------------------
W "options.css" @'
*{box-sizing:border-box}
body{margin:0;font:14px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;color:#e8e8e8;background:#17181c}
main{max-width:760px;margin:0 auto;padding:32px 24px}
h1{margin:0 0 6px;font-size:22px}
h2{margin:32px 0 10px;font-size:15px;color:#c9ccd4;text-transform:uppercase;letter-spacing:.5px;font-weight:600}
h3{margin:18px 0 6px;font-size:13px;color:#9aa0ac}
.lede{color:#7f8391;margin:0 0 12px}
section{padding:16px 0;border-top:1px solid #262830}
p{color:#c9ccd4}
input[type=password],input[type=file]{background:#23252c;border:1px solid #2f323c;color:#e8e8e8;padding:8px 10px;border-radius:4px;font-size:13px;margin-right:6px;margin-bottom:6px}
button{background:#23252c;border:1px solid #2f323c;color:#d6d9e0;padding:7px 12px;border-radius:4px;cursor:pointer;font-size:13px;margin-right:6px}
button:hover{background:#2b2e37}
button.primary{background:#5b8def;border-color:#5b8def;color:white}
button.primary:hover{background:#4a7ce0}
button.danger{border-color:#8a3a3a;color:#ff9090}
button.danger:hover{background:#3a2020}
.err{color:#ff7676;font-size:12px;margin-top:6px}
.ok{color:#7ad18c;font-size:12px}
.warn{color:#ffb060;font-size:12px}
.small{color:#6a6f7c;font-size:12px}
.stat-grid{display:flex;gap:16px;margin-bottom:12px}
.stat-grid>div{flex:1;background:#1e2028;border:1px solid #2f323c;border-radius:6px;padding:12px;text-align:center}
.stat-grid .num{font-size:22px;font-weight:600;color:#fff}
.stat-grid .lbl{font-size:11px;color:#7f8391;text-transform:uppercase;letter-spacing:.5px}
.stat-list{list-style:none;padding:0;margin:0}
.stat-list li{display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid #22242b;font-size:13px}
.stat-list li span:last-child{color:#8fb0ff;font-variant-numeric:tabular-nums}
'@

# ---------------------------- options.js ----------------------------
W "options.js" @'
const $ = s => document.querySelector(s);
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function download(name, content, type="application/json"){
  const blob = new Blob([content], {type}); const url = URL.createObjectURL(blob);
  const a = document.createElement("a"); a.href = url; a.download = name; a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function refreshEncStatus(){
  const st = await chrome.runtime.sendMessage({type:"lockStatus"});
  $("#enc-off").hidden = st.encrypted; $("#enc-on").hidden = !st.encrypted;
}
async function renderStats(){
  const { log } = await chrome.runtime.sendMessage({type:"getLog"});
  const el = $("#stats");
  if (!log || !log.length){ el.textContent = "No entries yet."; return; }
  const byA = {}, byO = {}; let min=Infinity,max=0;
  for (const e of log){ byA[e.action]=(byA[e.action]||0)+1; byO[e.origin]=(byO[e.origin]||0)+1; if(e.ts<min)min=e.ts; if(e.ts>max)max=e.ts; }
  const top = Object.entries(byO).sort((a,b)=>b[1]-a[1]).slice(0,10);
  el.innerHTML = `<div class="stat-grid">
    <div><div class="num">${log.length}</div><div class="lbl">entries</div></div>
    <div><div class="num">${Object.keys(byO).length}</div><div class="lbl">origins</div></div>
    <div><div class="num">${Object.keys(byA).length}</div><div class="lbl">action types</div></div>
  </div>
  <h3>Top origins</h3><ul class="stat-list">${top.map(([o,c])=>`<li><span>${esc(o)}</span><span>${c}</span></li>`).join("")}</ul>
  <h3>Actions</h3><ul class="stat-list">${Object.entries(byA).sort((a,b)=>b[1]-a[1]).map(([a,c])=>`<li><span>${esc(a)}</span><span>${c}</span></li>`).join("")}</ul>
  <p class="small">Range: ${new Date(min).toLocaleString()} — ${new Date(max).toLocaleString()}</p>`;
}
document.addEventListener("click", async ev=>{
  const t = ev.target;
  if (t.matches("#enc-enable")){
    const p1=$("#enc-pass").value,p2=$("#enc-pass2").value;
    if (p1.length<8){$("#enc-err").textContent="Min 8 characters.";return}
    if (p1!==p2){$("#enc-err").textContent="Passphrases do not match.";return}
    const r = await chrome.runtime.sendMessage({type:"enableEncryption",passphrase:p1});
    if (!r.ok){$("#enc-err").textContent=r.error;return}
    $("#enc-err").textContent=""; $("#enc-pass").value=""; $("#enc-pass2").value="";
    await refreshEncStatus(); await renderStats();
  } else if (t.matches("#enc-disable")){
    if (!confirm("Decrypt log and store as plaintext? Removes passphrase protection.")) return;
    const r = await chrome.runtime.sendMessage({type:"disableEncryption"});
    if (!r.ok){$("#enc-err").textContent=r.error;return}
    await refreshEncStatus(); await renderStats();
  } else if (t.matches("#enc-lock")){
    await chrome.runtime.sendMessage({type:"lock"}); await refreshEncStatus();
  } else if (t.matches("#export-plain")){
    const { log } = await chrome.runtime.sendMessage({type:"getLog"});
    download(`agentledger-${new Date().toISOString().slice(0,10)}.json`, JSON.stringify(log,null,2));
  } else if (t.matches("#import-btn")){
    const file = $("#import-file").files[0];
    if (!file){$("#import-err").textContent="Choose a file first.";return}
    try {
      const parsed = JSON.parse(await file.text());
      const entries = Array.isArray(parsed) ? parsed : (parsed.log||[]);
      if (!Array.isArray(entries)){$("#import-err").textContent="Not a valid export.";return}
      const r = await chrome.runtime.sendMessage({type:"mergeLog",entries});
      $("#import-err").textContent = r.ok ? `Imported ${r.count} entries.` : (r.error||"Import failed.");
      await renderStats();
    } catch(e){ $("#import-err").textContent = "Import failed: "+e.message; }
  } else if (t.matches("#clear-all")){
    if (!confirm("Clear ALL local data? Cannot be undone.")) return;
    await chrome.storage.local.clear(); await chrome.storage.session.clear();
    $("#clear-err").textContent="All data cleared."; await refreshEncStatus(); await renderStats();
  }
});
(async()=>{ await refreshEncStatus(); await renderStats(); })();
'@

# ---------------------------- blocked.html ----------------------------
W "blocked.html" @'
<!doctype html><html><head><meta charset="utf-8"><title>Blocked by AgentLedger</title><link rel="stylesheet" href="blocked.css"></head><body>
<div class="box">
  <h1>Blocked by AgentLedger</h1>
  <p>You blocked <code id="origin"></code>.</p>
  <p><a id="target" href="#" target="_blank" rel="noopener">Open once anyway</a></p>
  <p class="hint">To unblock permanently: open AgentLedger → Blocks → Unblock.</p>
</div>
<script src="blocked.js"></script></body></html>
'@
W "blocked.css" @'
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:#17181c;color:#e8e8e8;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{max-width:480px;padding:32px;background:#1e2028;border:1px solid #2f323c;border-radius:8px}
h1{margin-top:0;font-size:20px}code{background:#262830;padding:2px 6px;border-radius:3px;word-break:break-all}
a{color:#8fb0ff}.hint{color:#7f8391;font-size:13px}
'@
W "blocked.js" @'
const p = new URLSearchParams(location.search);
document.getElementById("origin").textContent = p.get("origin") || "";
const t = document.getElementById("target"); if (p.get("url")) t.href = p.get("url");
'@

# ---------------------------- README.md ----------------------------
W "README.md" @'
# AgentLedger v1.0.0

Local-first audit and kill-switch for your browser.

## What it does
- **Activity** — timeline of navigations, clicks, and form submissions. Hash-chained log (SHA-256; each entry links to the previous) so tampering is detectable.
- **Blocks** — per-origin block; intercepted before page load.
- **Observation** — opt-in per site. Captures clicks (element label only) and form submissions (origin + method only). Requires explicit host permission per origin.
- **Accounts** — one-click links to Google / Microsoft / GitHub / Dropbox connected-apps pages with "last checked" reminders.
- **Encryption** — optional passphrase (AES-GCM-256, PBKDF2 250k iterations). Key held in session storage only; cleared on browser restart.

## What it does NOT do (by design)
- No network calls, no telemetry, no remote code.
- Does NOT read the provider pages it links to (that data isn't exposed to extensions).
- Does NOT capture text you type, input values, textarea content, or password fields.
- Does NOT monitor OS processes (Playwright, Puppeteer, CDP ports). That requires a separate native app — not possible from an extension.
- Does NOT sync across devices or browsers (no server).

## Install (Chrome / Edge / Brave)
1. Open `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked** → select the `AgentLedger` folder on your Desktop
4. Pin the extension, click the icon

## Permissions, explained
- `storage` — local log, settings
- `webNavigation` — see navigations (metadata only, no content)
- `tabs` — redirect blocked navigations to the block page; the extension does not read tab content
- `scripting` — inject the content observer, only on origins you explicitly opt into

## Privacy
Everything stays in `chrome.storage.local` on your device. Export from Settings → Export.

## License
MIT
'@

# ---------------------------- LICENSE ----------------------------
W "LICENSE" @'
MIT License

Copyright (c) 2026 AgentLedger contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
'@

Write-Host ""
Write-Host "Done. AgentLedger v1.0.0 written to: $root"
Write-Host ""
Write-Host "Install:"
Write-Host "  1. chrome://extensions  ->  enable Developer mode"
Write-Host "  2. Load unpacked  ->  select $root"
Write-Host "  3. Pin the extension, click the icon"