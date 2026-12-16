// Host file only. No APC_TASK_*, command, replay or tier override. The file states how
// much a NOT VERIFIED reply offers (items): it cannot turn the feature on or off and it selects
// no registry. A host that binds a task gets the feature; a host that binds none does not see it.
// Tier 3's default (a finish that names no `conditions` is checked as conditions:["all"]) always
// runs: the a reviewer-FIT wording measured on vs off on 14 Oct 2026 and the switch was retired.
import { createHash } from 'node:crypto';
import { statSync, readFileSync } from 'node:fs';
import { apcSettingsPath, parseEngineSettings } from './apc-settings.mjs';
// HOSTEDSWITCH census L / C3: hosted, the file is not read; the value is the settings in effect, and a receipt carries the
// digest of the settings in effect in place of a file's.
import { isHosted, hostedSettings, hostedSettingsDigest } from './apc-hosted.mjs';
export const TASK_DONE_DEFAULTS=Object.freeze({items:'full'});
export function createTaskDoneSettingsReader({filePath=apcSettingsPath(),stat=statSync,load=parseEngineSettings,read=readFileSync}={}) {
  if (isHosted()) {
    const value=Object.freeze({...TASK_DONE_DEFAULTS,...(hostedSettings().engine.taskDone ?? {})}), digest=hostedSettingsDigest();
    const reader=()=>value; reader.receipt=()=>({owner_settings_sha256:digest,taskDone:{...value}}); return reader;
  }
  let version=null,cached=TASK_DONE_DEFAULTS,digest=null;
  const reader=()=> {
    try {
      const s=stat(filePath,{bigint:true}); const key=`${s.dev}:${s.ino}:${s.size}:${s.mtimeNs}:${s.ctimeNs}`;
      if(key!==version){const raw=read(filePath,'utf8');cached=Object.freeze({...TASK_DONE_DEFAULTS,...(load(raw).engine.taskDone ?? {})});
        digest=createHash('sha256').update(raw).digest('hex');version=key;}
      return cached;
    } catch {version=null;digest=null;cached=TASK_DONE_DEFAULTS;return cached;}
  };
  reader.receipt=()=>{reader();return {owner_settings_sha256:digest,taskDone:{...cached}};};
  return reader;
}
