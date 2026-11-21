const PBKDF2_ITER = 250000, SALT_LEN = 16, IV_LEN = 12;
export async function sha256Hex(str){const buf=new TextEncoder().encode(str);const h=await crypto.subtle.digest("SHA-256",buf);return[...new Uint8Array(h)].map(b=>b.toString(16).padStart(2,"0")).join("");}
export function randomBytes(n){return crypto.getRandomValues(new Uint8Array(n));}
export function b64(b){return btoa(String.fromCharCode(...new Uint8Array(b)));}
export function unb64(s){return Uint8Array.from(atob(s),c=>c.charCodeAt(0));}
async function derive(pass,salt){const base=await crypto.subtle.importKey("raw",new TextEncoder().encode(pass),"PBKDF2",false,["deriveKey"]);return crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:PBKDF2_ITER,hash:"SHA-256"},base,{name:"AES-GCM",length:256},true,["encrypt","decrypt"]);}
export async function makeKeyMaterial(pass){const salt=randomBytes(SALT_LEN);const key=await derive(pass,salt);const raw=await crypto.subtle.exportKey("raw",key);return{salt:b64(salt),rawKeyB64:b64(raw)};}
export async function importRawKey(b64key){return crypto.subtle.importKey("raw",unb64(b64key),"AES-GCM",true,["encrypt","decrypt"]);}
export async function deriveFromPassphrase(pass,saltB64){return derive(pass,unb64(saltB64));}
export async function encrypt(key,plaintext){const iv=randomBytes(IV_LEN);const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(plaintext));return{iv:b64(iv),ct:b64(ct)};}
export async function decrypt(key,payload){const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(payload.iv)},key,unb64(payload.ct));return new TextDecoder().decode(pt);}
export async function verifyKey(key){const t="agentledger-verify";return(await decrypt(key,await encrypt(key,t)))===t;}