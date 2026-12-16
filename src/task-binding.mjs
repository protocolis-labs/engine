// R4 host authority. No agent command, page fact or launch environment binds a task.
import { createHash, randomUUID } from 'node:crypto';
import { getDomain } from 'tldts';

export const deepFreeze = value => {
  if (value && typeof value === 'object') { for (const v of Object.values(value)) deepFreeze(v); Object.freeze(value); }
  return value;
};
const pointOrder = (a,b) => {
  const aa=Array.from(a, c=>c.codePointAt(0)), bb=Array.from(b,c=>c.codePointAt(0));
  for(let i=0;i<Math.min(aa.length,bb.length);i++) if(aa[i]!==bb[i]) return aa[i]-bb[i];
  return aa.length-bb.length;
};
// JSON text assembled directly: JS object enumeration would reorder integer keys.
export function canonicalTaskJSON(value, numberJSON=JSON.stringify) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return numberJSON(value);
  if (Array.isArray(value)) return `[${value.map(v=>canonicalTaskJSON(v,numberJSON)).join(',')}]`;
  if (value && Object.getPrototypeOf(value) === Object.prototype) return `{${Object.keys(value).sort(pointOrder)
    .map(k=>`${JSON.stringify(k)}:${canonicalTaskJSON(value[k],numberJSON)}`).join(',')}}`;
  throw new TypeError('task binding requires finite JSON data');
}
export const taskDigest = value => createHash('sha256').update(canonicalTaskJSON(value)).digest('hex');
const invalid = () => { throw new TypeError('invalid host task binding'); };
const object = (v, keys, required=keys) => {
  if (!v || Object.getPrototypeOf(v)!==Object.prototype || Object.keys(v).some(k=>!keys.includes(k))
    || required.some(k=>!Object.hasOwn(v,k))) invalid();
};
// BINDING hashes source, not a matching view. Fatal UTF-8 decoding also
// rejects lone UTF-16 surrogates that Buffer would otherwise replace. Keep a
// leading BOM as source data; grammar normalization belongs in the compiler.
const sourceDecoder = new TextDecoder('utf-8', {fatal:true,ignoreBOM:true});
function sourceHex(input) {
  if(typeof input.text!=='string' || !input.text.length)invalid();
  // Text-only host requests materialize the required canonical byte field.
  const hex=Object.hasOwn(input,'textUTF8Hex')?input.textUTF8Hex:Buffer.from(input.text,'utf8').toString('hex');
  if(typeof hex!=='string' || !/^(?:[0-9a-f]{2})+$/u.test(hex))invalid();
  let decoded;
  try {decoded=sourceDecoder.decode(Buffer.from(hex,'hex'));} catch {invalid();}
  if(decoded!==input.text)invalid();
  return hex;
}
export function normalizeTaskHostname(input) {
  if (typeof input !== 'string' || !input || /[\s\\]/u.test(input)) invalid();
  const u = new URL(input.includes('://') ? input : `https://${input}`);
  if (!['http:','https:'].includes(u.protocol) || u.username || u.password || !u.hostname) invalid();
  return u.hostname.toLowerCase().replace(/\.+$/u,'');
}
export function normalizeTaskSite(input) {
  const value = typeof input === 'string' ? {hostname:input,permittedHosts:[],regionalDomains:[]} : input;
  object(value,['hostname','registrableDomain','permittedHosts','regionalDomains'],['hostname','permittedHosts','regionalDomains']);
  const hostname=normalizeTaskHostname(value.hostname);
  const registrableDomain=getDomain(hostname,{allowPrivateDomains:true}) ?? hostname;
  if (value.registrableDomain !== undefined && normalizeTaskHostname(value.registrableDomain)!==registrableDomain) invalid();
  const list = v => { if(!Array.isArray(v)) invalid(); return [...new Set(v.map(normalizeTaskHostname))].sort(pointOrder); };
  return deepFreeze({hostname,registrableDomain,permittedHosts:list(value.permittedHosts),regionalDomains:list(value.regionalDomains)});
}
// Explicit integrator policy (D-320), never an implicit normalization or ORIGIN
// allowance. Replace the host list with exactly the apex/www pair; a caller
// wanting further hosts must bind those separately. Private suffixes stay on.
export function withTaskSiteWwwApexAllowance(input) {
  const site=normalizeTaskSite(input);
  const apex=getDomain(site.hostname,{allowPrivateDomains:true});
  if(!apex || ![apex,`www.${apex}`].includes(site.hostname)) invalid();
  return normalizeTaskSite({...site,permittedHosts:[apex,`www.${apex}`]});
}
// R2 must import this same normalization; registrable equality is never implicit permission.
export function taskHostAllowed(site, address) {
  try { const host=normalizeTaskHostname(address); return host===site.hostname || site.permittedHosts.includes(host)
    || site.regionalDomains.includes(host); } catch { return false; }
}
function canonicalBinding(input, boundAt) {
  object(input,['schema','id','text','textUTF8Hex','site','anchor','budget','boundAt','contract','claims'],['schema','id','text','site','anchor','budget']);
  if(input.schema!=='apc-task-binding.v1' || typeof input.id!=='string' || !input.id.trim()
    || !Number.isSafeInteger(input.budget) || input.budget<1) invalid();
  const textUTF8Hex=sourceHex(input);
  object(input.anchor,['date','zone']);
  const {date,zone}=input.anchor;
  if(typeof date!=='string' || !/^\d{4}-\d{2}-\d{2}$/u.test(date)
    || !Number.isFinite(Date.parse(`${date}T00:00:00.000Z`)) || new Date(`${date}T00:00:00.000Z`).toISOString().slice(0,10)!==date
    || typeof zone!=='string' || /^[+-]/u.test(zone)) invalid();
  try { new Intl.DateTimeFormat('en',{timeZone:zone}).format(0); } catch { invalid(); }
  if(typeof boundAt!=='string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(boundAt)
    || !Number.isFinite(Date.parse(boundAt))) invalid();
  // Host proposals are immutable JSON data inside the binding hash/generation.
  // Semantic and span validation belongs to admission, never to the socket.
  const proposal={};
  for(const key of ['contract','claims'])if(Object.hasOwn(input,key)){
    if(!input[key] || Object.getPrototypeOf(input[key])!==Object.prototype)invalid();
    proposal[key]=JSON.parse(canonicalTaskJSON(input[key]));
  }
  if(proposal.contract?.schema!==undefined && proposal.contract.schema!=='apc-task-contract.v1')invalid();
  return deepFreeze({schema:input.schema,id:input.id,text:input.text,textUTF8Hex,site:normalizeTaskSite(input.site),anchor:{date,zone},budget:input.budget,boundAt,...proposal});
}
export function createTaskBinding({now=()=>new Date().toISOString(),onGeneration=()=>{}}={}) {
  let current=null, token=null, conflict=false;
  const read=()=> current ? {binding:current,hash:token.hash,generation:token.generation,conflict} : {binding:null,conflict:false};
  const invalidate=()=> {current=null;token=null;conflict=false;onGeneration(null);};
  return Object.freeze({
    read, capture:()=>token,
    isCurrent:entry=>!!entry && entry===token && !conflict,
    bind(input) {
      let next;
      try { next=canonicalBinding(input,input?.boundAt ?? (current?.id===input?.id ? current.boundAt : now())); }
      catch(error) {if(current && input?.id===current.id) conflict=true;throw error;}
      if(current?.id===next.id) {
        if(canonicalTaskJSON(next)!==canonicalTaskJSON(current)) conflict=true;
        return {ok:!conflict,...(conflict?{code:'task_binding_conflict'}:{}),...read()};
      }
      // Revoke before any reset callback; no callback failure can leave an old token valid.
      invalidate();current=next;token=Object.freeze({generation:randomUUID(),hash:taskDigest(next),binding:next});
      onGeneration(token);return {ok:true,...read()};
    },
    release(){invalidate();return {ok:true,released:true};},
  });
}
