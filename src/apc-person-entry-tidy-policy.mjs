// PET0912. No credentials, writes, approval tokens or release-mode overrides.
// Called with the broker's verified pre-edit decision, never a command flag.
import {exactTidyOrigin} from './apc-person-entry-tidy-display.mjs';
export const tidyRefuse = (code='broker_tidy_ineligible') => { throw Object.assign(new Error('This tidy was not applied.'),{code}); };
const fields = new Set(['Title','Folder','URL','Notes','UserName']);
export const tidyEntryId = value => typeof value === 'string' && /^[A-Za-z0-9+/]{22}==$/u.test(value)
  && Buffer.from(value,'base64').toString('base64') === value && value !== 'AAAAAAAAAAAAAAAAAAAAAA==';
const literal = value => typeof value === 'string' && value.length <= 8192 && !/[\p{Cf}\u0000-\u0008\u000b-\u001f\u007f-\u009f\u2028\u2029]/u.test(value)
  && !/\{(?:REF:|S:|TOTP|PASSWORD|CMD:|URL:)|-----BEGIN [^-]*PRIVATE KEY-----|(?:password|passphrase|secret|api[ _-]?key|bearer|access[ _-]?token|refresh[ _-]?token|otp|recovery[ _-]?code)\s*[:=]|\bBearer\s+\S+|\botpauth:\/\/|\b(?:sk-|gh[pousr]_|xox[baprs]-)[\w-]{8,}/iu.test(value);
export function validateTidyCell(field,value) {
  if (!fields.has(field) || !literal(value)) tidyRefuse();
  if (field === 'Folder' && !tidyEntryId(value)) tidyRefuse('broker_tidy_folder_invalid');
  if (field === 'Title' && (!value.trim() || value.length>128 || /[\r\n\t]/u.test(value))) tidyRefuse();
  if (field === 'UserName' && /[\r\n\t]/u.test(value)) tidyRefuse();
  if (field === 'URL') exactTidyOrigin(value);
  return value;
}
export function validateTidyChanges(changes) {
  if (!Array.isArray(changes) || changes.length<1 || changes.length>fields.size) tidyRefuse();
  const seen=new Set();
  return Object.freeze(Array.from(changes,row=>{
    if (!row || Object.getPrototypeOf(row)!==Object.prototype || Object.keys(row).sort().join(',')!=='field,value'
      || !fields.has(row.field) || seen.has(row.field)) tidyRefuse();
    seen.add(row.field); return Object.freeze({field:row.field,value:validateTidyCell(row.field,row.value)});
  }));
}
// Distinct from a remembered one-shot fill. The source must be the broker's
// freshly read owner-decision store for THIS entry, never an imported mirror.
export function exactOwnerDestination(records, destination) {
  exactTidyOrigin(destination);
  return Array.isArray(records) && records.some(d=>d?.channel==='broker-app' && typeof d.who==='string' && d.who.trim().length>0 && Number.isFinite(Date.parse(d.when))
    && d.relationship?.pageOrigin===destination && d.relationship.frameOrigin===destination
    && Array.isArray(d.relationship.formOrigins) && d.relationship.formOrigins.length===1 && d.relationship.formOrigins[0]===destination);
}
// PETOFF1112 (owner, 11 Dec 2026: "i shouldnt need relay in my current setting for this to be done by the agent"):
// with the transfer gate off AND Site binding off, this entry's password already goes to any site where its fill is
// asked, so a site change grants nothing new and asks nobody. Site binding on keeps the one confirmation: there the
// saved site is what gates the release, and an agent moving it alone would defeat the owner's own switch. The settings
// are the broker's own, read at the decision; any other mode, or a setting that is not exactly these, decides as before.
export function effectiveTidyGate(release, siteChange, hasDurableOwnerRecord, { mode, siteBinding } = {}) {
  if(!['none','confirm','pin'].includes(release))return 'deny';
  if(release!=='none')return release;
  if(mode==='off' && siteBinding===false)return 'none';
  return siteChange && hasDurableOwnerRecord!==true ? 'confirm' : 'none';
}
