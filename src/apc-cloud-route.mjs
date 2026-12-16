// Cloud API v1 bridge. Contract and receipt validation: api-cloud-kit-v3/kit/client/core.mjs.
import { mkdir, chmod, writeFile, rename, readFile, readdir } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { apcSettingsPath, readCloudSettings } from './apc-settings.mjs';
import { cloudKeyOf as keyOf, cloudFingerprint as fingerprint, cloudHost as host, cloudJson as json, cloudAccount, call, cloudFailure } from './apc-cloud-call.mjs';
import { validateReceipt, validateCloudPoll } from './pure/apc-cloud-receipt.mjs';
export { cloudAccount, cloudFailure, call as cloudCall };
export const CLOUD_OPS = Object.freeze(['navigate', 'describe', 'read', 'extract', 'find', 'fill', 'search', 'refine', 'check', 'clickPhrase', 'submit', 'press', 'scroll', 'eval', 'finish', 'dismiss', 'back', 'forward', 'hover', 'drag', 'waitFor', 'verify']);
export function cloudRoute(options = {}) { const c = readCloudSettings(options); return c.use === 'cloud' ? { url: c.url, keyFile: c.keyFile, options } : null; }
export function cloudLabel(_prefix, label) { return label === 'default' ? 'default' : null; }
// Compatibility for old imports: no obsolete profile request is made.
export async function cloudProfile() { return { ok: false, code: 'cloud_protocol', error: 'Cloud API v1 has no client profile.' }; }
const validId = id => typeof id === 'string' && /^[A-Za-z0-9_-]{1,100}$/.test(id);
const fail = (write, code, error, extra = {}) => { write(`${JSON.stringify({ok:false, code, error, ...extra})}\n`); return 2; };
const baseDir = route => path.dirname(apcSettingsPath(route.options));
const journalDir = route => path.join(baseDir(route), 'apc-cloud-pending');
async function save(route, entry) {
  const dir = journalDir(route); await mkdir(dir, {recursive:true, mode:0o700}); await chmod(dir, 0o700);
  const tmp = path.join(dir, `.tmp-${randomUUID()}`), file = path.join(dir, `${entry.localId}.json`);
  await writeFile(tmp, JSON.stringify(entry), {mode:0o600, flag:'wx'}); await rename(tmp, file);
}
async function cache(route, value) {
  const dir = journalDir(route); await mkdir(dir, {recursive:true, mode:0o700}); await chmod(dir, 0o700);
  const tmp = path.join(dir, `.tmp-${randomUUID()}`); await writeFile(tmp, JSON.stringify(value), {mode:0o600, flag:'wx'}); await rename(tmp, path.join(dir, 'continuation.json'));
}
async function submit(route, pathname, body, stamp, fetchImpl, allowLegacy = false) {
  const entry = {localId:randomUUID(), origin:new URL(route.url).origin, fingerprint:stamp, path:pathname, started:Date.now(), state:'admission-unknown', attemptKind:pathname === '/v1/task' ? 'task' : 'operation', ...(body.taskId ? {taskId:body.taskId} : {})};
  await save(route, entry); // Never submit if recovery metadata cannot be persisted.
  const response = await call(route, pathname, {method:'POST', body, fetchImpl, timeoutMs:30000, expectedFingerprint:stamp});
  const value = json(response.text); const runId = validId(value?.runId) ? value.runId : null;
  const expectedTask = entry.attemptKind === 'task' ? runId : entry.taskId;
  if (runId) { entry.runId = runId; if (expectedTask) entry.taskId = expectedTask; entry.state = 'admitted-unconfirmed'; if (validId(value.taskId) && value.taskId !== expectedTask) { entry.reportedTaskId = value.taskId; entry.recoveryError = 'binding_mismatch'; entry.state = 'admission-unknown'; } }
  const legacy = allowLegacy && pathname === '/v1/task' && response.status === 202 && runId && Object.keys(value).length === 1;
  const valid = legacy || (response.status >= 200 && response.status < 300 && runId && value.taskId === expectedTask && value.state === 'running' && value.receipt === null);
  if (legacy) entry.legacy = true;
  if (valid) entry.state = 'accepted';
  else if (!runId && ((response.status === 401 && value?.error === 'device_revoked') || [400,401,403,404,409,422,429].includes(response.status) && ['task_invalid','invalid_model','invalid_declaration','mode','agent_mode_on','agent_mode_off','not_found','submission_in_progress','unauthorized','forbidden','busy'].includes(value?.error))) entry.state = 'rejected';
  if (response.status) entry.status = response.status;
  if (typeof value?.error === 'string' && /^[a-z0-9_]{1,80}$/.test(value.error)) entry.serverCode = value.error;
  try { await save(route, entry); } catch { throw Object.assign(Error(`Recovery journal update failed${runId ? `; reconcile run ID ${runId}` : ''}; do not resubmit.`), {runId}); }
  if (!valid) {
    const detail = entry.serverCode === 'device_revoked' && response.status === 401 && entry.state === 'rejected' ? ' This machine was disconnected; paste your key again to reconnect.' : entry.serverCode === 'agent_mode_off' ? ' The live cloud task route requires the saved cloud Agent mode ON; enable it in cloud settings if desired.' : '';
    throw Object.assign(Error(entry.state === 'rejected' ? `Submission rejected (HTTP ${response.status}${entry.serverCode ? `, ${entry.serverCode}` : ''}).${detail} Do not retry automatically.` : `Submission outcome may be ambiguous${runId ? `; run ID ${runId}` : ''}; do not retry; reconcile status/history.`), {runId, status:response.status || undefined, serverCode:entry.serverCode, rejected:entry.state === 'rejected'});
  }
  return legacy ? {runId, taskId:runId, legacy:true} : value;
}
async function poll(route, admission, kind, stamp, fetchImpl) {
  const deadline = Date.now() + (kind === 'task' ? 930000 : 120000); // task: 900 s allowance + 30 s
  while (Date.now() < deadline) {
    const answer = await call(route, `/v1/task/${encodeURIComponent(admission.runId)}`, {fetchImpl, timeoutMs:15000, expectedFingerprint:stamp});
    if (answer.status !== 200) { const f = cloudFailure(route, answer); throw Object.assign(Error(`${f.error} Reconcile run ID ${admission.runId}; do not resubmit.`), { code: f.code, runId: admission.runId }); }
    const value = json(answer.text);
    try { validateCloudPoll(value,{runId:admission.runId,taskId:admission.taskId,attemptKind:kind,legacy:admission.legacy===true}); }
    catch(e) { throw Object.assign(Error(`${e.message}; reconcile run ID ${admission.runId}; do not resubmit.`),{runId:admission.runId}); }
    if (value.state !== 'running') return value;
    await new Promise(resolve => setTimeout(resolve, 500));
  }
  throw Error(`Poll deadline exceeded; reconcile run ID ${admission.runId}; do not resubmit.`);
}
export function showCloudTerminal(value, asJson, write, continuationUsable = false) {
  if (asJson) { write(`${JSON.stringify(value)}\n`); return; }
  const totalsWire = value.receipt && !Object.hasOwn(value.receipt,'schema') && Object.hasOwn(value,'answer');
  const verification = totalsWire ? value.verified : value.receipt?.verified;
  const answer = totalsWire ? value.answer : value.receipt?.answer;
  const verified = verification === true ? 'true' : verification === false ? 'false' : 'unknown';
  const endReason = value.receipt?.endReason ?? 'unknown';
  const state = value.state === 'done' && verified !== 'true' ? 'done-unverified' : value.state;
  write(`Cloud result: ${state}; run ID: ${value.runId}; verified: ${verified}; end reason: ${endReason}; continuation: ${continuationUsable ? 'available' : 'unavailable'}.\n`);
  const r=value.receipt,number=x=>typeof x==='number'?String(x):'unknown';
  if(r&&['seconds','steps','modelCalls','costUsd','tokens'].every(k=>Object.hasOwn(r,k)))
    write(`Cloud totals: seconds: ${number(r.seconds)}; steps: ${number(r.steps)}; model calls: ${number(r.modelCalls)}; cost USD: ${number(r.costUsd)}; known cost USD: ${number(r.knownCostUsd)}; unpriced calls: ${number(r.unpricedCalls)}; cost status: ${r.costStatus??'unknown'}; tokens input/output/reasoning/cached: ${['input','output','reasoning','cached'].map(k=>number(r.tokens?.[k])).join('/')}.\n`);
  if (typeof answer === 'string') write(`${answer}\n`);
}
export function cloudTerminalExit(value, continuationUsable = false) {
  return value.state === 'done' || (value.state === 'handback' && continuationUsable) ? 0 : 2;
}
function checkSession(label) { return !label || label === 'default'; }
export async function runCloudDrive({route, args, env = process.env, fetchImpl = fetch, write = text => process.stdout.write(text)}) {
  if (!checkSession(args.session)) return fail(write,'cloud_session_unsupported','Cloud API supports only the default session.');
  const unsupported = [['--via',args.via],['--max-steps',args.maxSteps],['--time-limit',args.timeLimit],['--no-finish',args.fastFinish === false],['--done-to-agent',args.doneToAgent],['--agent-effort',args.agentEffort],['--complexity',args.complexity],['--stated',args.stated]].filter(([,v]) => v !== undefined && v !== null && v !== false).map(([k]) => k);
  if (unsupported.length) return fail(write,'cloud_option_unsupported',`Cloud API does not support ${unsupported.join(', ')}.`);
  const mode = ({auto:'adaptive',standard:'standard',lean:'lean'})[args.driveMode];
  if (args.driveMode && !mode) return fail(write,'cloud_option_unsupported','Unsupported cloud mode.');
  if (!args.task) return fail(write,'usage_error','A task is required.');
  const bound = keyOf(route); if (!bound.ok) return fail(write,bound.code,bound.error); const stamp = fingerprint(route,bound.key);
  const settingsAnswer = await call(route,'/v1/settings',{fetchImpl,expectedFingerprint:stamp});
  if (settingsAnswer.status !== 200) { const f = cloudFailure(route,settingsAnswer); return fail(write,f.code,f.error); }
  const settings = json(settingsAnswer.text), enabled = settings?.agentMode;
  if (typeof enabled !== 'boolean') return fail(write,'cloud_protocol','Invalid cloud agent switch.');
  const model = args.agentModel ?? env.APC_AGENT_MODEL;
  if (!enabled && !model) return fail(write,'cloud_model_required','The current hosted task route requires Agent mode ON. Enable it explicitly with apc cloud settings --json \'{"agentMode":true}\', or use standalone page operations. --agent-model alone does not enable the live task route.');
  const task = args.url ? `Open ${args.url} first.\n\n${args.task}` : args.task;
  if (task.length > 8000) return fail(write,'cloud_task_too_long','Cloud task exceeds the 8000-character gateway limit.');
  const body = {task, ...(mode ? {mode} : {}), ...(enabled && model ? {model} : {}), ...(!enabled ? {declaredModel:model} : {})};
  let previousContinuation = null;
  try {
    try { const prior = JSON.parse(await readFile(path.join(journalDir(route),'continuation.json'),'utf8')); if (prior.origin === new URL(route.url).origin && prior.fingerprint === stamp) previousContinuation = prior; } catch (e) { if (e.code !== 'ENOENT') throw Error('Cloud continuation metadata is unreadable; no task was submitted.'); }
    await cache(route,{origin:new URL(route.url).origin,fingerprint:stamp,protocol:'admission-pending',continuationAvailable:false});
    const admission = await submit(route,'/v1/task',body,stamp,fetchImpl,enabled); const terminal = await poll(route,admission,'task',stamp,fetchImpl);
    if (terminal.state === 'handback' && terminal.continuationAvailable === true && !enabled && !admission.legacy) await cache(route,{origin:new URL(route.url).origin,fingerprint:stamp,protocol:'linked',taskId:admission.taskId,runId:admission.runId,declaredModel:model,mode:terminal.receipt?.mode ?? mode ?? settings.mode ?? null});
    else await cache(route,{origin:new URL(route.url).origin,fingerprint:stamp,protocol:admission.legacy ? 'standalone' : 'linked',continuationAvailable:false});
    if (args.url && !args.json) write(`Requested the cloud agent to open ${args.url} first.\n`);
    const continuationUsable = terminal.state === 'handback' && terminal.continuationAvailable === true && !enabled && !admission.legacy;
    showCloudTerminal(terminal,args.json,write,continuationUsable); return cloudTerminalExit(terminal,continuationUsable);
  } catch (e) {
    if (e.rejected) {
      try { await cache(route,previousContinuation ?? {origin:new URL(route.url).origin,fingerprint:stamp,protocol:'standalone',continuationAvailable:false}); }
      catch { return fail(write,'cloud_submission','The task was rejected, but restoring continuation metadata failed; reconcile it before further page operations.'); }
    }
    return fail(write,(e.code === 'device_revoked' || e.rejected && e.status === 401 && e.serverCode === 'device_revoked') ? 'device_revoked' : 'cloud_submission',e.message,{...(e.runId ? {runId:e.runId} : {}), ...(e.status ? {status:e.status} : {}), ...(e.serverCode ? {serverCode:e.serverCode} : {})});
  }
}
// The deployed API accepts a synchronous standalone operation. Never treat its result as a task receipt,
// and never retry an ambiguous POST or downgrade an established linked task to this older contract.
async function standaloneCommand(route, command, stamp, fetchImpl, write) {
  const {op,...args} = command;
  const entry = {localId:randomUUID(),origin:new URL(route.url).origin,fingerprint:stamp,path:'/v1/do',started:Date.now(),state:'admission-unknown',attemptKind:'standalone-operation'};
  await save(route,entry);
  const answer = await call(route,'/v1/do',{method:'POST',body:{op,args},fetchImpl,timeoutMs:120000,expectedFingerprint:stamp});
  const value = json(answer.text), runId = validId(value?.run?.runId) ? value.run.runId : validId(value?.runId) ? value.runId : null;
  if (runId) entry.runId = runId;
  if (answer.status) entry.status = answer.status;
  const objectReply = value && typeof value === 'object' && !Array.isArray(value);
  const explicitFailure = objectReply && (value.ok === false || value.error != null || value.result?.ok === false || value.result?.error != null);
  const successfulRun = objectReply && validId(value.run?.runId) && value.run.outcome === 'done';
  // The live adapter wraps primitive/null native results too. Its successful run is the acknowledgement;
  // never invent ok:true, a receipt, or verification from a payload's type.
  const success = answer.status === 200 && successfulRun && !explicitFailure && (Object.hasOwn(value,'result') || value.ok === true);
  entry.state = success ? 'completed' : runId && (answer.status >= 400 || explicitFailure || ['failed','cancelled'].includes(value?.run?.outcome)) ? 'executed-failed' : 'outcome-unknown';
  // A run ID means admission happened, including errors returned after native dispatch. Such a reply
  // cannot be called a pre-dispatch rejection, regardless of its HTTP status.
  if (!runId && [400,401,403,404,409,422,429].includes(answer.status) && value && typeof value.error === 'string') entry.state = 'rejected';
  if (typeof value?.error === 'string' && /^[a-z0-9_]{1,80}$/.test(value.error)) entry.serverCode = value.error;
  await save(route,entry);
  if (success) { write(`${JSON.stringify(value)}\n`); return 0; }
  if (answer.status === 200 && objectReply) { write(`${JSON.stringify(value)}\n`); return 2; }
  const failure = cloudFailure(route,answer);
  return fail(write,entry.state === 'rejected' ? failure.code : entry.state === 'executed-failed' ? 'cloud_operation_failed' : 'cloud_submission',`${failure.error} ${entry.state === 'rejected' ? 'Request rejected.' : entry.state === 'executed-failed' ? 'The admitted run failed; inspect remote state.' : 'The operation may have executed; reconcile remote state.'} Do not retry automatically.`,{...(runId ? {runId} : {}),...(answer.status ? {status:answer.status} : {}),...(entry.serverCode ? {serverCode:entry.serverCode} : {})});
}
export async function runCloudCommands({route,label,commands,flags = [],fetchImpl = fetch,write = text => process.stdout.write(text)}) {
  if (!checkSession(label)) return fail(write,'cloud_session_unsupported','Cloud API supports only the default session.');
  if (commands.length !== 1 || !CLOUD_OPS.includes(commands[0]?.op)) return fail(write,'cloud_operation_unsupported','Cloud operations require one supported operation at a time.');
  if (flags.some(flag => !['--json','--verbose'].includes(flag))) return fail(write,'cloud_option_unsupported','Cloud page commands support --json and --verbose only.');
  const bound = keyOf(route); if (!bound.ok) return fail(write,bound.code,bound.error); const stamp = fingerprint(route,bound.key);
  let saved;
  try { saved = JSON.parse(await readFile(path.join(journalDir(route),'continuation.json'),'utf8')); }
  catch (e) { if (e.code !== 'ENOENT') return fail(write,'cloud_recovery_binding','Cloud continuation metadata is unreadable; reconcile it before sending a page operation.'); }
  if (saved && (saved.origin !== new URL(route.url).origin || saved.fingerprint !== stamp)) saved = null;
  if (!saved || saved.protocol === 'standalone') {
    try { return await standaloneCommand(route,commands[0],stamp,fetchImpl,write); }
    catch { return fail(write,'cloud_submission','The page operation did not settle safely; inspect the recovery journal and remote state before sending it again.'); }
  }
  if (saved.protocol !== 'linked' || !validId(saved.taskId) || !validId(saved.runId) || !saved.declaredModel) return fail(write,'cloud_continuation_unsupported','The preceding task has no available linked continuation; no standalone fallback was sent.');
  const declaredModel = process.env.APC_AGENT_MODEL; if (declaredModel && declaredModel !== saved.declaredModel) return fail(write,'cloud_model_changed','The driving model changed; start a new task.');
  const current = await call(route,`/v1/task/${encodeURIComponent(saved.runId)}`,{fetchImpl,expectedFingerprint:stamp}); const handback = json(current.text);
  if (current.status !== 200) { const f = cloudFailure(route,current); if (f.code === 'device_revoked') return fail(write,f.code,f.error); }
  if (current.status !== 200 || handback?.runId !== saved.runId || handback.state !== 'handback' || handback.continuationAvailable !== true) return fail(write,'cloud_continuation_unsupported','The current task has no available continuation; no standalone fallback was sent.');
  try { validateReceipt(handback.receipt,{runId:saved.runId,taskId:saved.taskId,attemptKind:'task'}); } catch { return fail(write,'cloud_protocol','Invalid current handback receipt.'); }
  const {op,...args} = commands[0];
  try { const admission = await submit(route,'/v1/do',{taskId:saved.taskId,op,args,declaredModel:saved.declaredModel},stamp,fetchImpl); const terminal = await poll(route,admission,'operation',stamp,fetchImpl); showCloudTerminal(terminal,flags.includes('--json'),write); return cloudTerminalExit(terminal); }
  catch (e) { return fail(write,(e.code === 'device_revoked' || e.rejected && e.status === 401 && e.serverCode === 'device_revoked') ? 'device_revoked' : 'cloud_submission',e.message,{...(e.runId ? {runId:e.runId} : {}), ...(e.status ? {status:e.status} : {}), ...(e.serverCode ? {serverCode:e.serverCode} : {})}); }
}
export async function cloudHelp({route,topic = '',asJson = false,write = text => process.stdout.write(text)}) { const help = {ok:true,server:host(route),text:'APC Cloud API: apc drive [--mode auto|standard|lean] [--agent-model MODEL] -- TASK. The saved cloud agent switch controls the task route. Page commands use the deployed standalone /v1/do contract; a new-protocol task uses linked continuation only when explicitly available.'}; if (topic) help.topic = topic; write(asJson ? `${JSON.stringify(help)}\n` : `${help.text}\n`); return 0; }
export async function cloudStatus({route,label,fetchImpl = fetch,write = text => process.stdout.write(text),pretty = true}) { if (!checkSession(label)) return fail(write,'cloud_session_unsupported','Cloud API supports only the default session.'); const answer = await call(route,'/v1/status',{fetchImpl}); if (answer.status !== 200) { const f = cloudFailure(route,answer); return fail(write,f.code,f.error); } const value = json(answer.text); if (!value || typeof value !== 'object') return fail(write,'cloud_protocol','Invalid status response.'); write(`${JSON.stringify(value,null,pretty ? 2 : 0)}\n`); return 0; }

// Explicit cloud controls use the same origin-bound credential and recovery journal.
export async function runCloudControl({route, action, runId, body, fetchImpl = fetch, write = text => process.stdout.write(text)}) {
  const bound = keyOf(route); if (!bound.ok) return fail(write,bound.code,bound.error); const stamp = fingerprint(route,bound.key);
  const origin = new URL(route.url).origin;
  const entries = async () => {
    let names; try { names = await readdir(journalDir(route)); } catch (e) { if (e.code === 'ENOENT') return []; throw e; }
    const rows = []; for (const n of names.filter(n => /^[0-9a-f-]{36}\.json$/.test(n))) { try { const row = JSON.parse(await readFile(path.join(journalDir(route),n),'utf8')); if (row.origin === origin && row.fingerprint === stamp) rows.push(row); } catch { /* skip corrupt metadata */ } }
    return rows.sort((a,b) => a.started - b.started);
  };
  try {
    if (action === 'pending') { write(`${JSON.stringify(await entries())}\n`); return 0; }
    if (action === 'poll') {
      if (!validId(runId)) return fail(write,'usage_error','A valid run ID is required.');
      const row = (await entries()).find(x => x.runId === runId);
      if (!row || !validId(row.taskId) || !['task','operation'].includes(row.attemptKind)) return fail(write,'cloud_recovery_binding','No matching origin and key-bound recovery record exists for this run.');
      const value = await poll(route,{runId,taskId:row.taskId,legacy:row.legacy === true},row.attemptKind,stamp,fetchImpl); write(`${JSON.stringify(value)}\n`); return cloudTerminalExit(value);
    }
    if (!['models','status','settings','history','detail','export'].includes(action)) return fail(write,'usage_error','Unknown cloud control.');
    if (action === 'detail' && !validId(runId)) return fail(write,'usage_error','A valid run ID is required.');
    if (body !== undefined && (action !== 'settings' || !body || typeof body !== 'object' || Array.isArray(body))) return fail(write,'usage_error','A settings object is required.');
    const pathname = action === 'detail' ? `/v1/history/${encodeURIComponent(runId)}` : action === 'export' ? '/v1/history/export' : `/v1/${action}`;
    const answer = await call(route,pathname,{method:body === undefined ? 'GET' : 'PATCH',body,fetchImpl,expectedFingerprint:stamp});
    if (answer.status < 200 || answer.status >= 300) { const f = cloudFailure(route,answer); return fail(write,f.code,f.error); }
    const value = json(answer.text); if (value === null) return fail(write,'cloud_protocol','Invalid JSON response.');
    write(`${JSON.stringify(value)}\n`); return 0;
  } catch (e) { return fail(write,'cloud_recovery',e.message); }
}
